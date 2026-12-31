"""Explicit, local key provisioning. Never invoked by the factory or gateway."""

import json
import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parent / ".vaf"


def provision(root=ROOT):
    root.mkdir(mode=0o700, exist_ok=True)
    signers = root / "signers"
    registry = root / "public.json"
    if registry.exists() or signers.exists():
        raise FileExistsError("Existing enrollment found. Refusing to overwrite it.")
    signers.mkdir(mode=0o700)
    public = {}
    for role in ("planner", "coder"):
        key = Ed25519PrivateKey.generate()
        fd = os.open(signers / role, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(key.private_bytes_raw())
        public[role] = key.public_key().public_bytes_raw().hex()
    with registry.open("x") as stream:
        json.dump(public, stream, indent=2)
    registry.chmod(0o400)


if __name__ == "__main__":
    provision()
    print("Enrolled planner and coder in", ROOT / "public.json")
