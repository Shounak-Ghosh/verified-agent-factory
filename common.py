"""Shared wire encoding and POSIX process-safe audit log."""

import fcntl
import hashlib
import json
from dataclasses import asdict
from datetime import datetime, timezone

import sandbox


def canonical(data):
    return json.dumps(
        data, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def digest(data):
    return hashlib.sha256(canonical(data)).hexdigest()


def request(run, agent, tool, args, nonce):
    return dict(run=run, agent=agent, tool=tool, args_hash=digest(args), nonce=nonce)


class AuditLog:
    def __init__(self, directory, role="factory"):
        self.directory = directory
        self.role = role

    def record(self, event, **fields):
        # Both processes append to one chain. Read its current tip under the same lock.
        with (self.directory / "events.jsonl").open("a+") as stream:
            fcntl.flock(stream, fcntl.LOCK_EX)
            stream.seek(0)
            last = None
            for line in stream:
                last = line
            previous = json.loads(last)["hash"] if last else "0" * 64
            row = dict(
                time=datetime.now(timezone.utc).isoformat(),
                run=self.directory.name,
                role=fields.pop("role", self.role),
                event=event,
                previous=previous,
                **fields,
            )
            row["hash"] = digest(row)
            print(json.dumps(row), file=stream)
            stream.flush()


def verify(source, audit):
    code = source.read_text()
    execution = sandbox.Execution()
    passed = None
    try:
        passed = sandbox.check(code, execution=execution)
        return passed
    finally:
        audit.record(
            "tests", passed=passed, source_hash=digest(code), **asdict(execution)
        )
