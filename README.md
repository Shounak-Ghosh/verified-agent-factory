# verified-agent-factory
A planner and coder solve a Python task using role-scoped MCP tools. OKF Verify admits signed project knowledge and verifies benchmark scores. Release merging is outside the current implementation.

## Days 1–2 · Planner and coder demo

The toy task is to remove duplicate integers in first-seen order without
mutating the input. Two LangChain Deep Agents graphs run in sequence.
The planner reads the starter and returns a plan with acceptance criteria.
The coder receives that plan, writes one candidate and can run tests.
The host checks the saved candidate again before reporting PASS or FAIL.

### Quick start

Install uv and start Docker. Use a trusted sibling checkout of
[OKF Verify](https://github.com/Shounak-Ghosh/OKF-verify/tree/1ac14f8505f1956062861bd50a75fc775335f0e0)
at `../OKF-verify` or set `OKF_VERIFY_ROOT` to its absolute path.
The standalone Python API is loaded from that checkout. The factory pins
the digest of its Python sources at commit
`1ac14f8505f1956062861bd50a75fc775335f0e0` and stops on a mismatch.
The factory lockfile includes the runtime dependencies.

Run these commands from the repository root.
If uv is installed in ~/.local/bin, include that directory on your PATH.

```sh
uv sync --locked
uv run --locked provision.py  # once per new checkout, before the first run
uv run --locked knowledge.py init  # once, also required on pre-Day-5 checkouts
docker pull "$(uv run --locked python -c 'from sandbox import IMAGE; print(IMAGE)')"
uv run --locked factory.py
```

Both setup commands refuse to overwrite existing keys. On an initialized
checkout, run only `uv run --locked factory.py` for another replay.

After setup, the default demo uses scripted model replies and real tool calls.
No model credentials are required. Each run prints its own directory under
`runs/` containing `plan.md`, `solution.py` and `events.jsonl`. Exit code 0
means the final check passed. Docker errors abort execution.

To opt into live inference, set OPENAI_API_KEY on the host and run
`uv run --locked factory.py --model MODEL_NAME` with a tool-capable OpenAI
model (i.e. `gpt-5.4-mini`). This sends prompts and tool results to the provider and may incur charges.

### Tests

```sh
uv run --locked python -m unittest -v
VAF_DOCKER_TESTS=1 uv run --locked python -m unittest -v
```

The first command mocks Docker and skips integration tests. The second also
checks incorrect solutions, the container user, root permissions, absence of
the API key and lack of an outbound IPv4 route.

### Boundaries

- The host exposes a fixed file per run, with save and test tools only for
  the coder. The workspace is a directory, with no Git operations or merge authority.
- Each test invocation starts a disposable Docker container with no host
  mounts, no external network, a read-only root, a non-root user, resource
  limits and a 15-second timeout. The host sends candidate text over stdin.
  Docker supplies process isolation here. OpenShell policy enforcement and
  credential brokering are outside this milestone.
- The toy checks share a Python process with the candidate. A malicious
  candidate could fake success. Never use this result to authorize a merge.
- JSONL records include role labels, timestamps, tool argument digests and a
  SHA-256 chain. Local files can be rewritten. Keep the root of trust and
  the evidence needed for an independent audit separately protected.

### Sandbox audit fields

Each `tests` event in `runs/<run-id>/events.jsonl` includes the following
fields in the hash chain for both coder attempts and the final factory check.

| Field | Meaning |
| --- | --- |
| `container_id` | Full ID from Docker's temporary `--cidfile`, or null if unavailable. |
| `image_digest` | Pinned SHA-256 manifest digest requested by the runner. |
| `duration_ms` | Elapsed milliseconds for a development Docker command or the complete scoring and verification step. |
| `passed` | True or false for a completed check, null if the runner raised an exception. |

Containers are still removed automatically. Earlier logs retain their original schema.

## Days 3–4 · Agent identities and MCP gateway

Each agent phase starts its own Python MCP gateway process. The client
uses local stdin/stdout pipes for the whole phase. No port is opened.
The server owns the candidate tools and launches a disposable Docker
container per test request. The scoring service starts a fresh container for the final benchmark. Built-in Deep Agents virtual filesystem and planning
operations stay local.

| Role | Candidate tools | Authenticated calls per run |
| --- | --- | --- |
| Planner | read_solution | 8 |
| Coder | read_solution, save_solution, run_tests | 32 |

### Enrollment and policy

On a fresh checkout run `uv run --locked provision.py` once. This separate
setup command refuses to replace existing keys. The factory and server
never auto-enroll a key. Keep the ignored `.vaf/` directory private.

- The client loads a persistent Ed25519 signing key from `.vaf/signers/<role>`.
  These raw, unencrypted 32-byte keys are owner-only (0600). The directory
  mode is 0700. The client signs for the role on behalf of the LLM.
- The server reads the independently provisioned `.vaf/public.json` registry
  and [policy.toml](policy.toml) relative to its own file. To use an external
  provisioning workflow, install matching raw private keys and a JSON object
  mapping planner and coder to distinct 32-byte hex-encoded public keys.
  Request metadata cannot register keys or set permissions.
- Each process loads its policy at startup. Edit the role's tools and budget
  before starting a new run. The only supported path is `solution.py`.
  To rotate a key, stop active runs, replace the matching private and public
  material together and start a fresh run. Existing processes retain their
  loaded policy and key. There is no online revocation service.

### Requests and audit records

The gateway returns a fresh challenge at MCP initialization. The signer
prefixes a random nonce with that challenge and signs the run ID, run-scoped
agent name, tool, argument digest and nonce as compact sorted JSON.
The gateway checks the session, signature, nonce reuse, budget, scope and
arguments before dispatch. Authenticated denials consume budget. Failed
candidate tests return Failed so the coder can retry. Gateway errors abort
the run. A per-role marker prevents starting a second session in the same
run directory. Start a new run after a crash.

Both processes append to `events.jsonl` under a POSIX file lock. The
`identity` events record gateway PIDs, public keys, challenges and policy.
The `gateway` events record decisions. Check signatures against the enrolled
keys using the log fields `run`, `agent`, `tool`, `args_hash` and `nonce`.
See [test_factory.py](test_factory.py) for process and signature tests.

### Trust boundary

This setup targets macOS and Linux. Processes have separate memory but
share an OS account. A compromised process running as that user can still
access the signing files or change local code, enrollment, policy or logs.
The orchestrator can sign for both roles. Independent administrative control
would require a separately protected service account or machine and isolated
signers. The audit chain has no external anchor.

Live inference uses a fixed `credential://openai` reference resolved when
the host constructs the model client. It reads OPENAI_API_KEY from the
environment or the repository's ignored .env file. Replay skips resolution.
No credential lookup tool is exposed to agents. Keep secrets out of prompts
and source files.

Run `uv run --locked python -m unittest -v test_gateway` to exercise denials.
The MCP SDK may warn about unlisted tools during these tests. The tests
submit those requests deliberately to check server-side enforcement.

## Days 5–6 · Signed project knowledge and scoring

### Admission

The [v0.3 bundle](knowledge/index.md) contains five concepts. The detached
[release](release.json) signs its exact file inventory, the Merkle root,
review claims and pins for both the benchmark computation and its rule.
The [trust configuration](trust.json) supplies the expected SHA-256 of the
whole release and the publisher and reviewer public keys. Treat that file
as trusted host input. Never take replacement pins from a proposed bundle.

| Consumer | Required IDs |
| --- | --- |
| Planner | task, metric, decision |
| Coder | task, runbook, metric |
| Scoring service | score |

Before constructing each prompt, the host calls OKF Verify's
`admit_context` on the exact IDs at the human-reviewed tier and requires
`okf-concept/v2` canonicalization. It compares the returned bodies,
metadata and digest vectors against a persistent local ChromaDB collection.
The index uses explicit ID lookup and SHA-256 byte vectors. There is no
semantic search or embedding download. Only the verified snapshot text
enters the prompt. Missing or divergent records stop the run. The planner's
generated plan and tool results remain dynamic inputs outside the bundle.
Audit events retain concept IDs, tiers, hashes and decisions.

**Demo trust only.** The bundled release uses a synthetic
`human:demo-fixture` reviewer and separate disposable publisher and reviewer
keys. The review tier exercises the API. No independent human approved this
release. The public trust file and bundle share a checkout, so protect the
trust file separately before accepting untrusted updates. For real approvals
use separate key holders and OKF Verify's review and publication workflow.

To inspect the disk release without initializing a database or signing keys:

```sh
uv run --locked knowledge.py check
```

For a new demo fixture, use `knowledge.py publish-demo` only in a separate
staging checkout without an existing release.json or trust.json. This
generates a new pair of disposable signing keys. Preserve the old release,
pins and verifier for historical audits. Initialize a separate state directory
in the new checkout. Normal runs never re-sign or silently repair the index.

### Benchmark and evidence

The coder's development tests provide feedback. The final result comes
from the signed [score computation](knowledge/score.md) and
[rule](knowledge/rule.json). The host snapshots the exact candidate and
records its digest, release pin and a fresh random challenge. A child
process re-admits the computation and launches OKF Verify's
`okf-python-unique/v1` worker in a disposable Docker container. The host
side of the scorer judges eight returned lists and reported input states.
All eight must pass. Incomplete worker runs abort without an accepted score.

| File under runs/&lt;run-id&gt;/ | Evidence |
| --- | --- |
| candidate.py, request.json | Candidate snapshot and expected bindings |
| score.json | OKF service signature, run and challenge, computation and rule pins, image, worker, outputs and verdict |
| answer.json | Exact verdict, including per-case results |
| score.dsse.json | Signed in-toto Link statement over the score and its inputs |
| answer.dsse.json | Signed in-toto Link statement binding the answer to that score |

The factory verifies both DSSE statements and the OKF signature, rechecks
the pinned inputs and independently recomputes the verdict before recording
PASS. Only a successful verdict consumes a run ID in `.vaf/okf/accepted/`.
To repeat the audit without consuming it again, set RUN_ID to the printed run
directory name. Exit 0 means accepted. A failing verdict or invalid evidence
exits nonzero.

```sh
uv run --locked scoring.py verify "runs/$RUN_ID"
```

Verification needs the original bundle, pins, scorer code and trusted
`.vaf/okf/service.vk`. For a public-only audit use `--state PATH` with a
directory containing that public key. Keep the original run directory name.
The signing process uses the ignored, owner-only `.vaf/okf/service.sk`.
It is a separate key from the MCP role signers. The processes still share
one local account. Keep independent copies of expected run IDs, challenges
and candidate digests when auditing outside the factory.

The benchmark measures finite observations. Candidate code can misreport
its post-call input state. The service signature establishes who signed the
measurement under the local trust assumptions. It provides neither hardware
attestation nor authority to merge.
