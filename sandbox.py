"""Run a single candidate without host mounts, network, or inherited credentials."""

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic_ns
from uuid import uuid4

IMAGE = "python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f"
CASES = [
    ([], []),
    ([3, 1, 3, 2, 1], [3, 1, 2]),
    ([0, -1, -1, 0], [0, -1]),
    ([4], [4]),
]

# The candidate runs only inside the disposable container.
RUNNER = (
    """
import sys
scope = {}
try:
    exec(sys.stdin.read(), scope)
except SystemExit:
    sys.exit(1)
for values, expected in %r:
    original = values.copy()
    try:
        result = scope["unique"](values)
    except SystemExit:
        sys.exit(1)
    if result != expected or values != original:
        sys.exit(1)
"""
    % CASES
)


@dataclass
class Execution:
    container_id: str | None = None
    image_digest: str = IMAGE.split("@", 1)[1]
    duration_ms: float | None = None


def check(source: str, *, execution: Execution | None = None) -> bool:
    with TemporaryDirectory() as directory:
        return _run(source, execution or Execution(), Path(directory) / "cid")


def _run(source: str, execution: Execution, cidfile: Path) -> bool:
    name = "vaf-" + uuid4().hex
    command = [
        "docker",
        "run",
        "--rm",
        "--cidfile",
        str(cidfile),
        "--pull=never",
        "--name",
        name,
        "-i",
        "--network=none",
        "--read-only",
        "--user=65534:65534",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--memory=128m",
        "--cpus=0.5",
        "--pids-limit=32",
        "--log-driver=none",
        IMAGE,
        "python",
        "-IB",
        "-c",
        RUNNER,
    ]
    env = {
        k: os.environ[k]
        for k in (
            "HOME",
            "PATH",
            "DOCKER_HOST",
            "DOCKER_CONTEXT",
            "DOCKER_CONFIG",
            "XDG_RUNTIME_DIR",
        )
        if k in os.environ
    }
    started = monotonic_ns()
    try:
        result = subprocess.run(
            command,
            env=env,
            input=source.encode(),
            timeout=15,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "rm", "-f", name], timeout=10, check=False, env=env)
        raise
    finally:
        execution.duration_ms = (monotonic_ns() - started) / 1_000_000
        execution.container_id = None
        if cidfile.exists():
            execution.container_id = cidfile.read_text().strip() or None
    if result.returncode in (125, 126, 127):
        raise RuntimeError(
            "Docker could not run the sandbox. Check the daemon and image."
        )
    if not execution.container_id:
        raise RuntimeError("Docker did not provide a container ID")
    return result.returncode == 0
