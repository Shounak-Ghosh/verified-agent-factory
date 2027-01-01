"""Explicit demo publication, local enrollment and fail-closed project context."""

import argparse
import os
from pathlib import Path

import chromadb
from chromadb.config import Settings
from nacl.signing import SigningKey, VerifyKey

from okf_runtime import okf, release, trust

BASE = Path(__file__).resolve().parent
STATE = BASE / ".vaf" / "okf"
BUNDLE = "verified-agent-factory"
ACTOR = "human:demo-fixture"
ROLES = {
    "planner": ["task", "metric", "decision"],
    "coder": ["task", "runbook", "metric"],
    "benchmark": ["score"],
}
ALL = list(dict.fromkeys(cid for group in ROLES.values() for cid in group))


def publish_demo(root):
    """One-off fixture with synthetic review events, never called at run time."""
    bundle = root / "knowledge"
    publisher, reviewer = SigningKey.generate(), SigningKey.generate()
    claims = [
        trust.sign_trust_entry(BUNDLE, c, actor, at, kind, reviewer)
        for c in okf.parse_bundle(bundle, BUNDLE)
        for actor, at, kind in trust.trust_entries(c)
        if actor == ACTOR and kind == "verified"
    ]
    manifest = release.publish_release(
        bundle, BUNDLE, "unique-v1", publisher, trust_signatures=claims
    )
    pin = dict(
        sha256=release.digest(manifest),
        publisher=bytes(publisher.verify_key).hex(),
        reviewer=bytes(reviewer.verify_key).hex(),
    )
    for name, data in [
        ("release.json", manifest),
        ("trust.json", release.canonical(pin)),
    ]:
        with (root / name).open("xb") as stream:
            stream.write(data)


def load(root=BASE):
    pin = release.decode((root / "trust.json").read_bytes())
    return release.Release(
        root / "knowledge",
        BUNDLE,
        (root / "release.json").read_bytes(),
        pin["sha256"],
        VerifyKey(bytes.fromhex(pin["publisher"])),
        {ACTOR: VerifyKey(bytes.fromhex(pin["reviewer"]))},
    )


def admitted(bundle, ids):
    result = release.admit_context(bundle, ids, min_tier="human-reviewed")
    if result["canonicalization"] != "okf-concept/v2":
        raise release.Refused("Expected a v0.3 bundle")
    return result


def collection(state, create=False):
    db = chromadb.PersistentClient(
        path=str(state / "index"), settings=Settings(anonymized_telemetry=False)
    )
    method = db.create_collection if create else db.get_collection
    return method(name="vaf-project", embedding_function=None)


def metadata(bundle, c):
    return dict(
        release=bundle.expected_sha256,
        sha256=c["sha256"],
        tier=c["tier"],
        title=c["title"],
        type=c["type"],
    )


def initialize(state=STATE, root=BASE):
    bundle = load(root)
    items = admitted(bundle, ALL)["concepts"]
    state.mkdir(mode=0o700, parents=True, exist_ok=False)
    key = SigningKey.generate()
    with os.fdopen(
        os.open(state / "service.sk", os.O_WRONLY | os.O_EXCL | os.O_CREAT, 0o600), "wb"
    ) as stream:
        stream.write(bytes(key))
    (state / "service.vk").write_bytes(bytes(key.verify_key))
    (state / "accepted").mkdir()
    # Exact ID lookup only. Fingerprint vectors avoid embedding downloads.
    collection(state, True).add(
        ids=ALL,
        documents=[c["body"] for c in items],
        metadatas=[metadata(bundle, c) for c in items],
        embeddings=[list(bytes.fromhex(c["sha256"])) for c in items],
    )


def context(bundle, index, role, audit):
    ids = ROLES[role]
    try:
        result = admitted(bundle, ids)
        rows = index.get(ids=ids, include=["documents", "metadatas", "embeddings"])
        for c in result["concepts"]:
            cid = c["concept_id"]
            if cid not in rows["ids"]:
                raise release.Refused("Missing indexed concept")
            i = rows["ids"].index(cid)
            if (
                rows["documents"][i] != c["body"]
                or rows["metadatas"][i] != metadata(bundle, c)
                or list(rows["embeddings"][i]) != list(bytes.fromhex(c["sha256"]))
            ):
                raise release.Refused("Indexed concept differs from signed snapshot")
    except Exception as error:
        audit.record(
            "admission", role=role, decision="deny", ids=ids, error=type(error).__name__
        )
        raise
    audit.record(
        "admission",
        role=role,
        decision="allow",
        release_sha256=bundle.expected_sha256,
        merkle_root=result["merkle_root"],
        concepts=[
            {k: c[k] for k in ("concept_id", "sha256", "tier", "warnings")}
            for c in result["concepts"]
        ],
    )
    return "\n".join(f"[{c['concept_id']}] {c['body']}" for c in result["concepts"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["publish-demo", "init", "check"])
    action = parser.parse_args().action
    if action == "publish-demo":
        publish_demo(BASE)
    elif action == "init":
        initialize()
    print(admitted(load(), ALL)["release_sha256"])
