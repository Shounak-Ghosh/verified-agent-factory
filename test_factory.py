import json
import os
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import factory
import sandbox
from gateway import canonical


class HarnessTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def events(self):
        (path,) = self.root.glob("*/events.jsonl")
        return [json.loads(line) for line in path.read_text().splitlines()]

    @patch("sandbox.subprocess.run")
    def test_handoff_and_final_recheck(self, check):
        ids = iter(["a" * 64, "b" * 64])

        def docker(command, **kwargs):
            cid = next(ids)
            Path(command[command.index("--cidfile") + 1]).write_text(cid)
            self.assertEqual(kwargs["input"], factory.SOLUTION.encode())
            return subprocess.CompletedProcess(command, int(cid.startswith("b")))

        check.side_effect = docker
        self.assertFalse(factory.run(root=self.root))
        self.assertEqual(check.call_count, 2)
        events = self.events()
        self.assertEqual(
            [(e["role"], e["tool"]) for e in events if e["event"] == "tool_start"],
            [
                ("planner", "read_solution"),
                ("coder", "read_solution"),
                ("coder", "save_solution"),
                ("coder", "run_tests"),
            ],
        )
        tests = [e for e in events if e["event"] == "tests"]
        self.assertEqual([e["container_id"] for e in tests], ["a" * 64, "b" * 64])
        self.assertEqual([e["passed"] for e in tests], [True, False])
        for event in tests:
            self.assertGreater(event["duration_ms"], 0)
            self.assertEqual(event["image_digest"], sandbox.IMAGE.split("@")[1])
        identities = {e["name"]: e for e in events if e["event"] == "identity"}
        self.assertEqual(len({e["public_key"] for e in identities.values()}), 2)
        calls = [e for e in events if e["event"] == "gateway"]
        self.assertEqual(
            [e["tool"] for e in calls],
            ["read_solution", "read_solution", "save_solution", "run_tests"],
        )
        for event in calls:
            self.assertEqual(event["decision"], "allow")
            identity = identities[event["agent"]]
            self.assertEqual(identity["role"], event["role"])
            key = Ed25519PublicKey.from_public_bytes(
                bytes.fromhex(identity["public_key"])
            )
            payload = {
                field: event[field]
                for field in ("run", "agent", "tool", "args_hash", "nonce")
            }
            key.verify(bytes.fromhex(event["signature"]), canonical(payload))
        previous = "0" * 64
        for row in events:
            self.assertEqual(row["previous"], previous)
            self.assertNotIn(factory.SOLUTION, str(row))
            previous = row.pop("hash")
            self.assertEqual(factory.digest(row), previous)
        self.assertFalse(events[-1]["passed"])

    @patch("sandbox.subprocess.run", side_effect=FileNotFoundError)
    def test_no_host_fallback(self, check):
        with self.assertRaisesRegex(RuntimeError, "execution failed"):
            factory.run(root=self.root)
        events = self.events()
        self.assertEqual(events[-1]["event"], "aborted")
        attempt = next(e for e in events if e["event"] == "tests")
        self.assertIsNone(attempt["container_id"])
        self.assertIsNone(attempt["passed"])
        self.assertGreater(attempt["duration_ms"], 0)


@unittest.skipUnless(os.getenv("VAF_DOCKER_TESTS") == "1", "requires Docker and image")
class SandboxTests(unittest.TestCase):
    def test_invalid_candidates(self):
        for code in [
            "def unique(values): return sorted(set(values))",
            "raise SystemExit(0)",
            "def unique(values): values.clear(); return []",
        ]:
            with self.subTest(code=code):
                self.assertFalse(sandbox.check(code))

    def test_isolation(self):
        execution = sandbox.Execution()
        self.assertTrue(
            sandbox.check(
                """
import errno, os, socket
assert os.getuid() == 65534
assert not os.access('/', os.W_OK)
assert 'OPENAI_API_KEY' not in os.environ
# UDP connect checks route selection without sending a packet.
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    assert sock.connect_ex(('192.0.2.1', 9)) == errno.ENETUNREACH
"""
                + factory.SOLUTION,
                execution=execution,
            )
        )
        self.assertRegex(execution.container_id, r"^[a-f0-9]{64}$")
        self.assertGreater(execution.duration_ms, 0)
