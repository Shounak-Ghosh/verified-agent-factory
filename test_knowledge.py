import json
import os
import shutil
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from nacl.signing import SigningKey

import factory
import knowledge
import scoring
from okf_runtime import benchmark, release


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.bundle = knowledge.load()
        self.audit = Mock()

    def test_role_selection(self):
        state = self.root / "state"
        knowledge.initialize(state)
        index = knowledge.collection(state)
        for role in ("planner", "coder"):
            prompt = knowledge.context(self.bundle, index, role, self.audit)
            self.assertIn("unique(values)", prompt)
            self.assertNotIn("minimum_percent", prompt)
            self.assertEqual("[runbook]" in prompt, role == "coder")
            self.assertEqual("[decision]" in prompt, role == "planner")
        self.assertNotIn("unique(values)", str(self.audit.mock_calls))

    def test_index_divergence_blocks_before_agent(self):
        state = self.root / "state"
        knowledge.initialize(state)
        index = knowledge.collection(state)
        index.update(ids=["task"], documents=["untrusted"], embeddings=[[0.0] * 32])
        with patch("factory.create_deep_agent") as create:
            with self.assertRaisesRegex(release.Refused, "Indexed concept"):
                factory.run(root=self.root / "runs", state=state)
            create.assert_not_called()
        log = next(self.root.glob("runs/*/events.jsonl")).read_text()
        self.assertIn('"decision": "deny"', log)
        self.assertNotIn("untrusted", log)

    def test_modified_disk_computation_or_attester(self):
        for name in ("task.md", "score.md", "rule.json"):
            with self.subTest(name=name):
                directory = shutil.copytree(self.bundle.directory, self.root / name)
                with (directory / name).open("a") as stream:
                    stream.write(" ")
                with self.assertRaises(release.Refused):
                    knowledge.admitted(
                        replace(self.bundle, directory=directory), ["task"]
                    )

    def test_wrong_pin_publisher_or_reviewer(self):
        stranger = SigningKey.generate().verify_key
        for change in [
            dict(expected_sha256="0" * 64),
            dict(publisher=stranger),
            dict(reviewers={knowledge.ACTOR: stranger}),
        ]:
            with self.assertRaises(release.Refused):
                knowledge.admitted(replace(self.bundle, **change), ["task"])


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.directory = root / "run"
        self.directory.mkdir()
        self.state = root / "state"
        knowledge.initialize(self.state)
        self.bundle = knowledge.load()
        self.source = factory.SOLUTION.encode()
        self.request = dict(
            challenge="challenge",
            candidate_sha256=release.digest(self.source),
            release_sha256=self.bundle.expected_sha256,
        )
        for name in ["solution.py", "candidate.py"]:
            (self.directory / name).write_bytes(self.source)
        (self.directory / "request.json").write_bytes(release.canonical(self.request))

    def issue(self):
        def worker(candidate, cases):
            self.assertEqual(candidate, self.source)
            return "a" * 64, [[list(dict.fromkeys(v)), v] for v in cases]

        with patch.object(benchmark, "_execute", side_effect=worker):
            scoring.issue(self.directory, self.state)

    def verify(self, **kwargs):
        return scoring.verify(
            self.directory, self.state, self.bundle, self.request, self.source, **kwargs
        )[0]

    def test_verify_public_only_and_consume_once(self):
        self.issue()
        (self.state / "service.sk").unlink()
        self.assertTrue(self.verify(consume=True)["accepted"])
        self.assertTrue(self.verify()["accepted"])
        with self.assertRaisesRegex(release.Refused, "already accepted"):
            self.verify(consume=True)

    def test_swapped_evidence_candidate_challenge_and_key(self):
        self.issue()
        for name in (
            "candidate.py",
            "score.json",
            "answer.json",
            "score.dsse.json",
            "answer.dsse.json",
        ):
            with self.subTest(name=name):
                path = self.directory / name
                before = path.read_bytes()
                if name.endswith(".dsse.json"):
                    envelope = json.loads(before)
                    envelope["signatures"][0]["sig"] = "A" * 86 + "=="
                    path.write_bytes(release.canonical(envelope))
                elif name == "score.json":
                    path.write_bytes(before + b" ")
                else:
                    path.write_bytes(b"{}")
                with self.assertRaises(release.Refused):
                    self.verify()
                path.write_bytes(before)
        with patch.dict(self.request, challenge="different"):
            (self.directory / "request.json").write_bytes(
                release.canonical(self.request)
            )
            with self.assertRaises(release.Refused):
                self.verify()
        (self.directory / "request.json").write_bytes(release.canonical(self.request))
        (self.state / "service.vk").write_bytes(bytes(SigningKey.generate().verify_key))
        with self.assertRaises(release.Refused):
            self.verify()

    @unittest.skipUnless(os.getenv("VAF_DOCKER_TESTS") == "1", "requires Docker")
    def test_real_negative_score(self):
        code = b"def unique(values): return values"
        (self.directory / "solution.py").write_bytes(code)
        (self.directory / "candidate.py").write_bytes(code)
        self.request["candidate_sha256"] = release.digest(code)
        (self.directory / "request.json").write_bytes(release.canonical(self.request))
        self.source = code
        scoring.issue(self.directory, self.state)
        verdict = self.verify(consume=True)
        self.assertFalse(verdict["accepted"])
        self.assertLess(verdict["passed"], verdict["total"])
        self.assertFalse(list((self.state / "accepted").iterdir()))
