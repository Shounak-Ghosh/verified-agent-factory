import asyncio
import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp.shared.memory import create_connected_server_and_client_session

import factory
from gateway import SCOPES, Gateway, Identity, canonical, request, send


class GatewayTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.audit = factory.Audit(self.directory)
        self.key = Ed25519PrivateKey.generate()
        self.read = Mock(return_value="starter")
        self.save = Mock(return_value="saved")
        self.handlers = dict(
            read_solution=self.read, save_solution=self.save, run_tests=Mock()
        )

    def gateway(self, role="planner", budget=4):
        identity = Identity(
            role,
            role,
            self.key.public_key().public_bytes_raw().hex(),
            SCOPES[role][0],
            ("solution.py",),
            budget,
        )
        return Gateway(identity, self.audit, self.handlers)

    def sign(self, gateway, tool, args, run=None):
        nonce = uuid4().hex
        payload = request(
            run or self.directory.name, gateway.identity, tool, args, nonce
        )
        return dict(nonce=nonce, signature=self.key.sign(canonical(payload)).hex())

    def invoke(self, gateway, tool, args, meta=None):
        if meta is None:
            meta = self.sign(gateway, tool, args)
        return asyncio.run(send(gateway.server, tool, args, meta))

    def test_planner_scope_and_discovery(self):
        gateway = self.gateway()

        async def discover():
            async with create_connected_server_and_client_session(
                gateway.server
            ) as client:
                return [tool.name for tool in (await client.list_tools()).tools]

        self.assertEqual(asyncio.run(discover()), ["read_solution"])
        for tool, args in [
            ("save_solution", {"code": "private"}),
            ("run_tests", {}),
            ("merge", {}),
        ]:
            with self.assertRaisesRegex(RuntimeError, "scope"):
                self.invoke(gateway, tool, args)
        self.save.assert_not_called()
        self.handlers["run_tests"].assert_not_called()
        log = (self.directory / "events.jsonl").read_text()
        self.assertNotIn("private", log)
        self.assertEqual(
            [
                e["decision"]
                for e in map(json.loads, log.splitlines())
                if e["event"] == "gateway"
            ],
            ["scope"] * 3,
        )

    def test_missing_changed_wrong_run_and_wrong_key(self):
        gateway = self.gateway("coder")
        tool = "save_solution"
        args = {"code": "ok"}
        for meta in [
            {},
            self.sign(gateway, tool, {"code": "other"}),
            self.sign(gateway, tool, args, "other"),
        ]:
            with self.assertRaisesRegex(RuntimeError, "missing_auth|invalid_signature"):
                self.invoke(gateway, tool, args, meta)
        self.key = Ed25519PrivateKey.generate()
        with self.assertRaisesRegex(RuntimeError, "invalid_signature"):
            self.invoke(gateway, tool, args)
        self.save.assert_not_called()

    def test_replay_and_budget_across_sessions(self):
        gateway = self.gateway(budget=1)
        meta = self.sign(gateway, "read_solution", {})
        self.assertEqual(self.invoke(gateway, "read_solution", {}, meta), "starter")
        with self.assertRaisesRegex(RuntimeError, "replay"):
            self.invoke(gateway, "read_solution", {}, meta)
        with self.assertRaisesRegex(RuntimeError, "budget"):
            self.invoke(gateway, "read_solution", {})
        self.read.assert_called_once()

    def test_coder_fixed_path_and_limit(self):
        gateway = self.gateway("coder")
        for args in [{"path": "other.py", "code": "foo"}, {"code": "x" * 16385}]:
            with self.assertRaisesRegex(RuntimeError, "invalid_arguments"):
                self.invoke(gateway, "save_solution", args)
        with self.assertRaisesRegex(RuntimeError, "scope"):
            self.invoke(gateway, "merge", {})
        self.save.assert_not_called()

    @patch.dict(os.environ, OPENAI_API_KEY="test-secret")
    @patch("sandbox.check", return_value=True)
    def test_credential_stays_out_of_artifacts(self, check):
        self.assertEqual(
            factory.resolve_credential(factory.MODEL_CREDENTIAL), "test-secret"
        )
        with self.assertRaises(ValueError):
            factory.resolve_credential("credential://unregistered")
        self.assertTrue(factory.run(root=self.directory))
        for path in self.directory.glob("*/*"):
            self.assertNotIn("test-secret", path.read_text())
        for call in check.call_args_list:
            self.assertNotIn("test-secret", call.args[0])
