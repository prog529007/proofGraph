# Total Coloring campaign canary — 2026-08-30

This is the measured, bounded, no-model control for the generic Total Coloring
campaign route. It ran four authority-inert stages on the degree-six star:

1. CaDiCaL proposed a positive total-color certificate;
2. two target predicates replayed the certificate and a deterministic worker
   consumed those exact bytes into a recoloring handoff;
3. a fixed structured lemma fixture consumed the exact handoff; and
4. a fixed structured skeptic fixture consumed the exact lemma record and
   handoff, with no predecessor free-form prose channel.

The run completed 4 steps with 0 failures and stopped with `no_actions` in
under one second. The fixture lemma and skeptic content test plumbing only;
they are not discoveries or mathematical evidence. Every retained research
record has `authority_effect: none`.

Reproduce from the repository root:

```bash
PYTHONPATH=src python3 tools/run_total_coloring_campaign_canary.py \
  --solver /usr/bin/cadical \
  --timeout-seconds 10 \
  --run-date 2026-08-30 \
  --output benchmarks/poc/total_coloring_campaign_canary_2026_08_30/result.json
```
