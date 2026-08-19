# Exact-18 spider frontier POC

This is a known, non-blind systems calibration of the executable research
campaign loop.  The repository's planning seed records literature-reported
positive coverage through 34 edges; this run neither refreshes that literature
status nor claims novelty.  It asks the retained bounded DFS for every sorted
six-arm profile with exactly 18 edges, checks each returned certificate with
both retained verifiers, and records only singleton `tests` evidence.

`plan.json` is the result-free canonical plan.  `result.json` is the canonical
descriptive workbench report.  `certificates.json` retains the exact certificate
payloads in base64 so the focused offline test can replay their mathematics.
The temporary CAS, SQLite journal, timing, and process state were deliberately
discarded: this dataset verifies certificate mathematics and report bindings,
not the complete campaign journal or graph Artifact/edge provenance.

Replay without executing search:

```console
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:. python3 -B -m unittest \
  tests.test_spider_frontier_exact18_result
```

All authority, closure, universal-result, originality, and novelty fields stay
false.  The deterministic ordering is a structural proxy, not measured solver
hardness.
