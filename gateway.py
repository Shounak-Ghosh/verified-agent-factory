"""Run-scoped MCP sessions. Only the trusted host handles signing keys."""

import asyncio
import hashlib
import json
from dataclasses import asdict, dataclass
from threading import Lock
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from mcp import types
from mcp.server import Server
from mcp.shared.memory import create_connected_server_and_client_session


def canonical(data):
    return json.dumps(
        data, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def digest(data):
    return hashlib.sha256(canonical(data)).hexdigest()


@dataclass(frozen=True)
class Identity:
    name: str
    role: str
    public_key: str
    tools: tuple[str, ...]
    paths: tuple[str, ...]
    budget: int


SCOPES = {
    "planner": (("read_solution",), 8),
    "coder": (("read_solution", "save_solution", "run_tests"), 32),
}


def request(run, identity, tool, args, nonce):
    return dict(
        run=run, agent=identity.name, tool=tool, args_hash=digest(args), nonce=nonce
    )


class Gateway:
    """One server per role and run. Its policy comes from the host, never the caller."""

    def __init__(self, identity, audit, handlers):
        self.identity = identity
        self.audit = audit
        self.handlers = handlers
        self.key = Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(identity.public_key)
        )
        self.used = set()
        self.lock = Lock()
        self.server = Server("verified-agent-factory")
        self.server.list_tools()(self.list_tools)
        # Validate here so even malformed arguments produce an audit decision.
        self.server.call_tool(validate_input=False)(self.dispatch)
        audit.record("identity", **asdict(identity))

    async def list_tools(self):
        return [
            types.Tool(
                name=name,
                description=self.handlers[name].__doc__,
                inputSchema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {"code": {"type": "string"}}
                    if name == "save_solution"
                    else {},
                    "required": ["code"] if name == "save_solution" else [],
                },
            )
            for name in self.identity.tools
        ]

    def denial(self, payload, signature, args):
        nonce = payload["nonce"]
        if (
            not isinstance(signature, str)
            or not isinstance(nonce, str)
            or len(nonce) != 32
        ):
            return "missing_auth"
        try:
            self.key.verify(bytes.fromhex(signature), canonical(payload))
        except (ValueError, InvalidSignature):
            return "invalid_signature"
        if nonce in self.used:
            return "replay"
        if len(self.used) >= self.identity.budget:
            return "budget"
        self.used.add(nonce)
        name = payload["tool"]
        if name not in self.identity.tools or "solution.py" not in self.identity.paths:
            return "scope"
        if name == "save_solution":
            if (
                set(args) != {"code"}
                or not isinstance(args["code"], str)
                or len(args["code"].encode()) > 16384
            ):
                return "invalid_arguments"
        elif args:
            return "invalid_arguments"
        return None

    async def dispatch(self, name, arguments):
        meta = self.server.request_context.meta
        nonce = getattr(meta, "nonce", None)
        signature = getattr(meta, "signature", None)
        payload = request(
            self.audit.directory.name, self.identity, name, arguments, nonce
        )
        with self.lock:
            reason = self.denial(payload, signature, arguments)
            fields = dict(
                agent=self.identity.name, tool=name, args_hash=payload["args_hash"]
            )
            if reason not in ("invalid_signature", "missing_auth"):
                fields.update(nonce=nonce, signature=signature)
            self.audit.record("gateway", **fields, decision=reason or "allow")
            if reason:
                return types.CallToolResult(
                    isError=True, content=[types.TextContent(type="text", text=reason)]
                )
            try:
                output = self.handlers[name](**arguments)
            except Exception as exc:
                self.audit.record(
                    "gateway_error",
                    agent=self.identity.name,
                    nonce=nonce,
                    error=type(exc).__name__,
                )
                return types.CallToolResult(
                    isError=True,
                    content=[types.TextContent(type="text", text="execution failed")],
                )
            return [types.TextContent(type="text", text=output)]


async def send(server, name, args, meta):
    async with create_connected_server_and_client_session(server) as client:
        result = await client.call_tool(name, args, meta=meta)
    if result.isError:
        raise RuntimeError(f"MCP {name}: {result.content[0].text}")
    return result.content[0].text


def agent_tools(role, audit, handlers):
    key = Ed25519PrivateKey.generate()
    names, budget = SCOPES[role]
    identity = Identity(
        f"{role}-{audit.directory.name}",
        role,
        key.public_key().public_bytes_raw().hex(),
        names,
        ("solution.py",),
        budget,
    )
    gateway = Gateway(identity, audit, handlers)

    def invoke(name, **args):
        nonce = uuid4().hex
        payload = request(audit.directory.name, identity, name, args, nonce)
        meta = dict(nonce=nonce, signature=key.sign(canonical(payload)).hex())
        return asyncio.run(send(gateway.server, name, args, meta))

    def read_solution() -> str:
        """Read this run's solution.py."""
        return invoke("read_solution")

    def save_solution(code: str) -> str:
        """Save complete Python source to solution.py (16 KiB maximum)."""
        return invoke("save_solution", code=code)

    def run_tests() -> str:
        """Test the saved solution in a disposable container."""
        return invoke("run_tests")

    wrappers = (read_solution, save_solution, run_tests)
    return [tool for tool in wrappers if tool.__name__ in names]
