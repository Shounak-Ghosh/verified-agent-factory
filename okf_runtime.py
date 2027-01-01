"""Load the standalone API of the pinned sibling OKF Verify checkout."""

import hashlib
import os
import sys
from pathlib import Path

# Shounak-Ghosh/OKF-verify at 1ac14f8505f1956062861bd50a75fc775335f0e0.
ROOT = Path(
    os.environ.get(
        "OKF_VERIFY_ROOT", Path(__file__).resolve().parents[1] / "OKF-verify"
    )
).resolve()
fingerprint = hashlib.sha256()
for path in sorted((ROOT / "src").glob("*.py")):
    fingerprint.update(
        path.name.encode() + b"\0" + hashlib.sha256(path.read_bytes()).digest()
    )
if (
    fingerprint.hexdigest()
    != "3306f7d9f52e0a22231fe5d12fc55cf4938c0001eef0662cb4c96b9d444f0048"
):
    raise ImportError(
        "Missing or changed OKF Verify source. Check OKF_VERIFY_ROOT and README."
    )
sys.path.insert(0, str(ROOT))
try:
    import src

    if Path(src.__file__).resolve() != ROOT / "src/__init__.py":
        raise ImportError("Unexpected src package")
    from src import benchmark, intoto, okf, release, trust
finally:
    sys.path.pop(0)

__all__ = ["benchmark", "intoto", "okf", "release", "trust"]
