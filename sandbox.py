"""Run a single candidate without host mounts, network, or inherited credentials."""

import subprocess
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


def check(source: str) -> bool:
    name = "vaf-" + uuid4().hex
    command = [
        "docker",
        "run",
        "--rm",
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
    try:
        result = subprocess.run(
            command,
            input=source.encode(),
            timeout=15,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "rm", "-f", name], timeout=10, check=False)
        raise
    if result.returncode in (125, 126, 127):
        raise RuntimeError(
            "Docker could not run the sandbox. Check the daemon and image."
        )
    return result.returncode == 0
