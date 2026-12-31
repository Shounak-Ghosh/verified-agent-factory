"""Role-specific MCP server. Load trust and policy locally before serving stdin."""

import asyncio
import json
import os
import sys
import tomllib
from dataclasses import asdict, dataclass
from pathlib import Path
from threading import Lock
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from mcp import types
from mcp.server import Server
from mcp.server.stdio import stdio_server

from common import AuditLog, canonical, digest, request, verify

BASE = Path(__file__).resolve().parent


@dataclass(frozen=True)
class Identity:
    name: str
    role: str
    public_key: str
    tools: tuple[str, ...]
    paths: tuple[str, ...]
    budget: int


def enrolled(role, run):
    public = json.loads((BASE / ".vaf" / "public.json").read_text())
    policy = tomllib.loads((BASE / "policy.toml").read_text())
    if role not in ("planner", "coder") or set(public) != {"planner", "coder"}:
        raise ValueError("Unknown identity")
    keys = [bytes.fromhex(value) for value in public.values()]
    if len(set(keys)) != 2 or any(len(key) != 32 for key in keys):
        raise ValueError("Expected distinct Ed25519 public keys")
    config = policy[role]
    if (
        set(config) != {"budget", "tools", "paths"}
        or config["paths"] != ["solution.py"]
        or type(config["budget"]) is not int
        or config["budget"] <= 0
        or not isinstance(config["tools"], list)
        or not config["tools"]
        or not set(config["tools"]) <= {"read_solution", "save_solution", "run_tests"}
    ):
        raise ValueError("Invalid gateway policy")
    return Identity(
        f"{role}-{run}",
        role,
        public[role],
        tuple(config["tools"]),
        tuple(config["paths"]),
        config["budget"],
    )


def workspace(audit):
    source = audit.directory / "solution.py"
    if source.is_symlink() or not source.is_file() or source.stat().st_nlink != 1:
        raise ValueError("Expected a regular candidate file")

    def read_solution() -> str:
        """Read the current solution.py for this run."""
        return source.read_text()

    def save_solution(code: str) -> str:
        """Replace this run's solution.py with complete Python source."""
        source.write_text(code)
        audit.record("saved", source_hash=digest(code))
        return "Saved."

    def run_tests() -> str:
        """Check the current solution against the toy cases in Docker."""
        return "Passed" if verify(source, audit) else "Failed"

    return {fn.__name__: fn for fn in (read_solution, save_solution, run_tests)}


class Gateway:
    """One server per role and run. Its policy comes from local enrollment."""

    def __init__(self, identity, audit, handlers):
        self.identity = identity
        self.audit = audit
        self.handlers = handlers
        self.key = Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(identity.public_key)
        )
        self.used = set()
        self.lock = Lock()
        self.challenge = uuid4().hex
        self.server = Server("verified-agent-factory", instructions=self.challenge)
        self.server.list_tools()(self.list_tools)
        # Validate here so even malformed arguments produce an audit decision.
        self.server.call_tool(validate_input=False)(self.dispatch)
        audit.record(
            "identity",
            gateway_pid=os.getpid(),
            challenge=self.challenge,
            **asdict(identity),
        )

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
            or len(nonce) != 64
            or not nonce.startswith(self.challenge)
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
            self.audit.directory.name, self.identity.name, name, arguments, nonce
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


async def main(role):
    directory = Path.cwd()
    identity = enrolled(role, directory.name)
    # Never reset an issued role's budget or replay state by restarting it.
    (directory / f".{role}.issued").touch(exist_ok=False)
    audit = AuditLog(directory, role)
    server = Gateway(identity, audit, workspace(audit)).server
    async with stdio_server() as (reader, writer):
        await server.run(reader, writer, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))
