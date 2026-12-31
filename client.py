"""Host signing wrappers and a single stdio connection per role."""

import sys
from contextlib import asynccontextmanager, contextmanager
from datetime import timedelta
from pathlib import Path
from uuid import uuid4

from anyio.from_thread import start_blocking_portal
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from common import canonical, request

BASE = Path(__file__).resolve().parent


@asynccontextmanager
async def connect(role, directory):
    params = StdioServerParameters(
        command=sys.executable,
        args=[str(BASE / "gateway.py"), role],
        cwd=directory.resolve(),
    )
    failure = None
    async with stdio_client(params) as streams:
        async with ClientSession(
            *streams, read_timeout_seconds=timedelta(seconds=40)
        ) as client:
            init = await client.initialize()
            # Let the SDK close its task groups without wrapping caller failures.
            try:
                yield client, init.instructions
            except Exception as exc:
                failure = exc
    if failure is not None:
        raise failure


async def send(client, name, args, meta):
    result = await client.call_tool(name, args, meta=meta)
    if result.isError:
        raise RuntimeError(f"MCP {name}: {result.content[0].text}")
    return result.content[0].text


@contextmanager
def agent_tools(role, directory):
    if role not in ("planner", "coder"):
        raise ValueError("Unknown role")
    path = BASE / ".vaf" / "signers" / role
    if not path.is_file():
        raise RuntimeError("Missing signer. Run uv run provision.py before first use.")
    if path.is_symlink() or path.stat().st_mode & 0o077:
        raise PermissionError("Signing keys require owner-only access")
    key = Ed25519PrivateKey.from_private_bytes(path.read_bytes())

    def invoke(name, **args):
        nonce = challenge + uuid4().hex
        payload = request(directory.name, f"{role}-{directory.name}", name, args, nonce)
        meta = dict(nonce=nonce, signature=key.sign(canonical(payload)).hex())
        return portal.call(send, client, name, args, meta)

    def read_solution() -> str:
        """Read this run's solution.py."""
        return invoke("read_solution")

    def save_solution(code: str) -> str:
        """Save complete Python source to solution.py (16 KiB maximum)."""
        return invoke("save_solution", code=code)

    def run_tests() -> str:
        """Test the saved solution in a disposable container."""
        return invoke("run_tests")

    wrappers = {fn.__name__: fn for fn in (read_solution, save_solution, run_tests)}
    with start_blocking_portal() as portal:
        with portal.wrap_async_context_manager(connect(role, directory)) as (
            client,
            challenge,
        ):
            tools = portal.call(client.list_tools)
            yield [wrappers[tool.name] for tool in tools.tools]
