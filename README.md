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

Run the same quick start. Each run issues a fresh Ed25519 key pair per role.
The host holds the private keys in memory and records the public identities
and policy in `events.jsonl`. No key files or separate server setup are required.

| Role | Candidate tools | Authenticated calls per run |
| --- | --- | --- |
| Planner | read_solution | 8 |
| Coder | read_solution, save_solution, run_tests | 32 |

The host signs the run ID, agent name, tool name, SHA-256 argument digest
and a one-use nonce. An MCP client sends the signature and nonce in request
metadata over an in-memory transport. Each role's server checks the signature,
nonce, budget, scope and arguments before accessing the run's fixed
`solution.py` or starting a disposable Docker container. Signed requests
consume budget even on scope or argument denial. A gateway error aborts
the run. A failing candidate returns Failed so the coder can retry.

Inspect the `identity` and `gateway` events for public keys and decisions.
Authenticated requests include the signature and nonce. The signed payload
uses the log fields `run`, `agent`, `tool`, `args_hash` and `nonce`, serialized
as compact sorted JSON. See `test_factory.py` for verification. The host
performs the final check directly in a fresh container after the coder exits.

### Trust boundary

The orchestrator, signer and gateway share a trusted Python process.
Signatures identify the host-assigned role for this run. A compromised host
could replace both the log and its public keys. There is no external trust
root or durable revocation service. Built-in Deep Agents planning and virtual
filesystem operations stay local. The gateway covers the three candidate tools.

Live inference uses a fixed `credential://openai` reference resolved when
the host constructs the model client. It reads OPENAI_API_KEY from the
environment or the repository's ignored .env file. Replay skips resolution.
No credential lookup tool is exposed to agents. Keep secrets out of prompts
and source files.

Run `uv run --locked python -m unittest -v test_gateway` to exercise denials.
The MCP SDK may warn about unlisted tools during these tests. The tests
submit those requests deliberately to check server-side enforcement.
