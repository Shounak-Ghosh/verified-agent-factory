import asyncio
import json
import os
import shutil
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

import client
import factory
import knowledge
import provision
import sandbox
from common import canonical, request


class HarnessTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.state = self.base / "okf"
        self.root = self.base / "runs"
        for filename in ("gateway.py", "common.py", "sandbox.py", "policy.toml"):
            shutil.copy(Path(__file__).with_name(filename), self.base)
        provision.provision(self.base / ".vaf")
        self.enterContext(patch.object(client, "BASE", self.base))
        self.enterContext(
            patch.dict(
                os.environ,
                PATH=str(self.base) + os.pathsep + os.environ["PATH"],
                OPENAI_API_KEY="test-secret",
            )
        )
        # The Docker CLI shim runs in both the gateway and the host.
        docker = self.base / "docker"
        docker.write_text("""#!/bin/sh
[ -z "$OPENAI_API_KEY" ] || exit 125
if [ -f "$(dirname "$0")/first" ]; then
    id=b
    status=0
    python3 -c 'import json,sys; print(json.dumps([[[],case] for case in json.load(sys.stdin)["cases"]]))'
else
    touch "$(dirname "$0")/first"
    id=a
    status=0
fi
while [ "$1" != "--cidfile" ]; do shift; done
printf '%064d' 0 | tr 0 "$id" > "$2"
cat >/dev/null
exit "$status"
""")
        docker.chmod(0o700)

    def events(self):
        (path,) = self.root.glob("*/events.jsonl")
        return [json.loads(line) for line in path.read_text().splitlines()]

    def test_handoff_and_final_recheck(self):
        knowledge.initialize(self.state)
        self.assertEqual(
            factory.resolve_credential(factory.MODEL_CREDENTIAL), "test-secret"
        )
        with self.assertRaises(ValueError):
            factory.resolve_credential("credential://unregistered")
        self.assertFalse(factory.run(root=self.root, state=self.state))
        for path in self.root.glob("*/*"):
            self.assertNotIn("test-secret", path.read_text())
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
        pids = {e["gateway_pid"] for e in identities.values()}
        self.assertEqual(len(pids), 2)
        self.assertNotIn(os.getpid(), pids)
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

    def test_no_host_fallback(self):
        knowledge.initialize(self.state)
        (self.base / "docker").write_text("#!/bin/sh\nexit 125\n")
        with self.assertRaisesRegex(RuntimeError, "execution failed"):
            factory.run(root=self.root, state=self.state)
        events = self.events()
        self.assertEqual(events[-1]["event"], "aborted")
        attempt = next(e for e in events if e["event"] == "tests")
        self.assertIsNone(attempt["container_id"])
        self.assertIsNone(attempt["passed"])
        self.assertGreater(attempt["duration_ms"], 0)

    def test_gateway_ignores_claimed_policy_and_public_key(self):
        directory = self.base / "trial"
        directory.mkdir()
        source = directory / "solution.py"
        source.write_text("starter")
        key = Ed25519PrivateKey.from_private_bytes(
            (self.base / ".vaf/signers/planner").read_bytes()
        )
        other = Ed25519PrivateKey.generate()

        async def probe():
            async with client.connect("planner", directory) as (session, challenge):
                for signer, decision in [(other, "invalid_signature"), (key, "scope")]:
                    nonce = challenge + uuid4().hex
                    args = {"code": "changed"}
                    payload = request(
                        "trial", "planner-trial", "save_solution", args, nonce
                    )
                    meta = dict(
                        nonce=nonce,
                        signature=signer.sign(canonical(payload)).hex(),
                        role="coder",
                        public_key=signer.public_key().public_bytes_raw().hex(),
                        tools=["save_solution"],
                    )
                    with self.assertRaisesRegex(RuntimeError, decision):
                        await client.send(session, "save_solution", args, meta)

        asyncio.run(probe())
        restarted = subprocess.run(
            [client.sys.executable, str(self.base / "gateway.py"), "planner"],
            cwd=directory,
            input=b"",
            capture_output=True,
            timeout=10,
        )
        self.assertNotEqual(restarted.returncode, 0)
        self.assertIn(b"FileExistsError", restarted.stderr)
        self.assertEqual(source.read_text(), "starter")

    def test_independent_server_policy(self):
        config = self.base / "policy.toml"
        config.write_text(config.read_text().replace("budget = 8", "budget = 1"))
        directory = self.base / "job"
        directory.mkdir()
        (directory / "solution.py").write_text("starter")
        with client.agent_tools("planner", directory) as tools:
            self.assertEqual(tools[0](), "starter")
            with self.assertRaisesRegex(RuntimeError, "budget"):
                tools[0]()

    def test_provisioning_is_explicit(self):
        knowledge.initialize(self.state)
        with self.assertRaises(FileExistsError):
            provision.provision(self.base / ".vaf")
        (self.base / ".vaf/signers/planner").unlink()
        with self.assertRaisesRegex(RuntimeError, "Missing signer"):
            factory.run(root=self.root, state=self.state)
        self.assertFalse((self.base / ".vaf/signers/planner").exists())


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
