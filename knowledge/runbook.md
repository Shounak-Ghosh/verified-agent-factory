---
type: Runbook
title: Candidate workflow
status: stable
verified: {by: "human:demo-fixture", at: "2026-12-30"}
sources: [{resource: task.md}]
---
Inspect the starter with read_solution. Submit a complete Python module with save_solution, then call run_tests. Use only the standard library. The development tests run in a fresh network-disabled container. A failing test can be retried after a correction.
