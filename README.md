# verified-agent-factory
A multi-agent software engineering factory featuring cryptographic agent identities, role-scoped MCP permissions, signed context admission via OKF Verify, and deterministic, attestation-gated release merges.

## Days 1–2 · Planner and coder demo

The toy task is to remove duplicate integers in first-seen order without
mutating the input. Two LangChain Deep Agents graphs run in sequence.
The planner reads the starter and returns a plan with acceptance criteria.
The coder receives that plan, writes one candidate and can run tests.
The host checks the saved candidate again before reporting PASS or FAIL.

### Quick start

Install uv and start Docker. Run these commands from the repository root.
If uv is installed in ~/.local/bin, include that directory on your PATH.

```sh
uv sync --locked
uv run --locked provision.py  # once per new checkout, before the first run
docker pull "$(uv run --locked python -c 'from sandbox import IMAGE; print(IMAGE)')"
uv run --locked factory.py
```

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
  SHA-256 chain. Local files can be rewritten. Signed context admission and
  release attestations are future work.

### Sandbox audit fields

Each `tests` event in `runs/<run-id>/events.jsonl` includes the following
fields in the hash chain for both coder attempts and the final factory check.

| Field | Meaning |
| --- | --- |
| `container_id` | Full ID from Docker's temporary `--cidfile`, or null if unavailable. |
| `image_digest` | Pinned SHA-256 manifest digest requested by the runner. |
| `duration_ms` | Host monotonic elapsed milliseconds for the Docker command, including startup and any timeout cleanup. |
| `passed` | True or false for a completed check, null if the runner raised an exception. |

Containers are still removed automatically. Earlier logs retain their original schema.

## Days 3–4 · Agent identities and MCP gateway

Each agent phase starts its own Python MCP gateway process. The client
uses local stdin/stdout pipes for the whole phase. No port is opened.
The server owns the candidate tools and launches a disposable Docker
container per test request. The factory performs its final check directly
in a fresh container. Built-in Deep Agents virtual filesystem and planning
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
