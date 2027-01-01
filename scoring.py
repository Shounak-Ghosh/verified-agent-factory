"""Issue signed OKF measurements in a child process and verify on the host."""

import argparse
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from google.protobuf.json_format import MessageToDict
from in_toto_attestation.v1.resource_descriptor import ResourceDescriptor
from in_toto_attestation.v1.statement import Statement
from nacl.signing import SigningKey, VerifyKey
from securesystemslib.dsse import Envelope
from securesystemslib.signer import CryptoSigner, SSlibKey

import knowledge
from common import digest
from okf_runtime import benchmark, intoto, release

MEDIA = "application/vnd.in-toto+json"


def write(path, data):
    with path.open("xb") as out:
        out.write(data)


def statements(evidence, answer):
    payload = release.decode(evidence)["payload"]
    binding = payload["binding"]
    for name, data, materials in [
        (
            "score.json",
            evidence,
            {
                "solution.py": binding["candidate_sha256"],
                "release.json": binding["release_sha256"],
                "computation": binding["computation_sha256"],
                "rule.json": binding["attester_sha256"],
            },
        ),
        ("answer.json", answer, {"score.json": release.digest(evidence)}),
    ]:
        subject = ResourceDescriptor(name=name, digest={"sha256": release.digest(data)})
        predicate = {
            "name": "benchmark-run" if name == "score.json" else "benchmark-answer",
            "materials": [
                {"name": k, "digest": {"sha256": v}} for k, v in materials.items()
            ],
            "environment": {
                "run_id": binding["run_id"],
                "challenge": binding["challenge"],
            },
        }
        statement = Statement(
            [subject.pb], "https://in-toto.io/attestation/link/v0.3", predicate
        )
        statement.validate()
        yield name.split(".")[0] + ".dsse.json", MessageToDict(statement.pb)


def issue(directory, state):
    request = release.decode((directory / "request.json").read_bytes())
    source = (directory / "candidate.py").read_bytes()
    bundle = knowledge.load()
    if (
        request["candidate_sha256"] != release.digest(source)
        or request["release_sha256"] != bundle.expected_sha256
    ):
        raise release.Refused("Scoring inputs changed")
    path = state / "service.sk"
    if path.is_symlink() or path.stat().st_mode & 0o077:
        raise PermissionError("Scoring key requires owner-only access")
    key = SigningKey(path.read_bytes())
    if bytes(key.verify_key) != (state / "service.vk").read_bytes():
        raise release.Refused("Scoring key differs from enrolled key")
    evidence = benchmark.score_candidate(
        bundle,
        "score",
        source,
        run_id=directory.name,
        challenge=request["challenge"],
        service=key,
    )
    verdict = release.decode(evidence)["payload"]["receipt"]["verdict"]
    answer = release.canonical(verdict)
    write(directory / "score.json", evidence)
    write(directory / "answer.json", answer)
    signer = CryptoSigner(Ed25519PrivateKey.from_private_bytes(bytes(key)))
    for filename, statement in statements(evidence, answer):
        envelope = Envelope(
            payload=release.canonical(statement), payload_type=MEDIA, signatures={}
        )
        envelope.sign(signer)
        write(directory / filename, release.canonical(envelope.to_dict()))


def verify(directory, state, bundle, request, source, *, consume=False):
    if (
        (directory / "request.json").read_bytes() != release.canonical(request)
        or request["release_sha256"] != bundle.expected_sha256
        or request["candidate_sha256"] != release.digest(source)
        or (directory / "candidate.py").read_bytes() != source
        or (directory / "solution.py").read_bytes() != source
    ):
        raise release.Refused("Candidate or release changed")
    key = VerifyKey((state / "service.vk").read_bytes())
    evidence = (directory / "score.json").read_bytes()
    answer = (directory / "answer.json").read_bytes()

    key_id = SSlibKey.from_crypto(Ed25519PublicKey.from_public_bytes(bytes(key))).keyid
    for filename, expected in statements(evidence, answer):
        envelope = release.decode((directory / filename).read_bytes())
        if (
            envelope["payloadType"] != MEDIA
            or not intoto.verify_real_ite6_statement(envelope, key, key_id)
            or intoto.decode_ite6_payload(envelope) != expected
        ):
            raise release.Refused("Invalid DSSE statement")
    payload = release.decode(evidence)["payload"]
    if answer != release.canonical(payload["receipt"]["verdict"]):
        raise release.Refused("Answer differs from receipt")
    verdict = benchmark.verify_score(
        evidence,
        bundle,
        "score",
        source,
        run_id=directory.name,
        challenge=request["challenge"],
        service=key,
        accept_once_in=state / "accepted" if consume else None,
    )
    return verdict, payload["receipt"]["container_id"], release.digest(evidence)


def evaluate(directory, state, bundle, audit):
    source = (directory / "solution.py").read_bytes()
    request = dict(
        challenge=secrets.token_hex(32),
        candidate_sha256=release.digest(source),
        release_sha256=bundle.expected_sha256,
    )
    write(directory / "candidate.py", source)
    write(directory / "request.json", release.canonical(request))
    audit.record("score_request", **request)
    env = {
        k: os.environ[k]
        for k in (
            "PATH",
            "HOME",
            "DOCKER_HOST",
            "DOCKER_CONTEXT",
            "DOCKER_CONFIG",
            "XDG_RUNTIME_DIR",
            "OKF_VERIFY_ROOT",
        )
        if k in os.environ
    }
    start = time.monotonic_ns()
    try:
        subprocess.run(
            [
                sys.executable,
                str(Path(__file__).resolve()),
                "issue",
                str(directory.resolve()),
                "--state",
                str(state.resolve()),
            ],
            env=env,
            timeout=45,
            check=True,
        )
        verdict, cid, sha = verify(
            directory, state, bundle, request, source, consume=True
        )
    except Exception as exc:
        audit.record("score_refused", error=type(exc).__name__)
        raise
    audit.record(
        "tests",
        passed=verdict["accepted"],
        container_id=cid,
        image_digest=benchmark.IMAGE.split("@")[1],
        duration_ms=(time.monotonic_ns() - start) / 1e6,
        source_hash=digest(source.decode()),
        evidence_sha256=sha,
        case_count=verdict["total"],
        passed_cases=verdict["passed"],
    )
    return verdict["accepted"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["issue", "verify"])
    parser.add_argument("directory", type=Path)
    parser.add_argument("--state", type=Path, default=knowledge.STATE)
    args = parser.parse_args()
    directory = args.directory.resolve()
    if args.action == "issue":
        issue(directory, args.state)
    else:
        verdict, _, _ = verify(
            directory,
            args.state,
            knowledge.load(),
            release.decode((directory / "request.json").read_bytes()),
            (directory / "solution.py").read_bytes(),
        )
        print(release.canonical(verdict).decode())
        sys.exit(0 if verdict["accepted"] else 1)
