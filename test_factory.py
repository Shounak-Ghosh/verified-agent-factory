import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import factory
import sandbox


class HarnessTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def events(self):
        (path,) = self.root.glob("*/events.jsonl")
        return [json.loads(line) for line in path.read_text().splitlines()]

    @patch("sandbox.check", side_effect=[True, False])
    def test_handoff_and_final_recheck(self, check):
        self.assertFalse(factory.run(root=self.root))
        self.assertEqual(check.call_count, 2)
        check.assert_called_with(factory.SOLUTION)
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
        previous = "0" * 64
        for row in events:
            self.assertEqual(row["previous"], previous)
            self.assertNotIn(factory.SOLUTION, str(row))
            previous = row.pop("hash")
            self.assertEqual(factory.digest(row), previous)
        self.assertFalse(events[-1]["passed"])

    @patch("sandbox.check", side_effect=FileNotFoundError)
    def test_no_host_fallback(self, check):
        with self.assertRaises(FileNotFoundError):
            factory.run(root=self.root)
        self.assertEqual(self.events()[-1]["event"], "aborted")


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
                + factory.SOLUTION
            )
        )
