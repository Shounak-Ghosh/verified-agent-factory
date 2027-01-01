---
type: Attested Computation
title: Stable deduplication benchmark
status: stable
runtime: okf-python-unique/v1
verified: {by: "human:demo-fixture", at: "2026-12-30"}
attester: {resource: rule.json}
sources: [{resource: task.md}, {resource: metric.md}]
---
# Computation

```json
{
  "image": "python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f",
  "cases": [[], [4], [0, -1, -1, 0], [3, 1, 3, 2, 1], [2, 2, 2], [5, -9, 1, -9, 5, 0], [9, 3, 0, -1], [-5, 0, -5, 5, 0, -1]],
  "minimum_percent": 100
}
```
