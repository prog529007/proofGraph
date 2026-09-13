# Adaptive Tuza delta-eight V1

This package launches the first fresh ProofGraph campaign for Tuza's
triangle-packing/covering conjecture at maximum degree eight. The target was
ranked second in the 2026-08-29 problem tournament and is the highest-ranked
candidate that has not already received a live full campaign; the first-ranked
Total Coloring target already completed a live distributed Wave A.

The launch-day literature check on 2026-09-13 found a proof through maximum
degree seven at arXiv:2608.06538v1 and no degree-eight resolution in a targeted
search. That is a provisional research-status judgment, not an exhaustive or
authoritative openness certificate. The problem brief instructs the campaign
to repeat the status check before relying on it.

## Runtime shape

The current arbitrary-problem adaptive launcher is distributed internally:
four durable broker worker identities, fenced coordinator state, leases,
per-worker caches/outboxes, and the adaptive UI. All components still run on
one Linux VM and connect over loopback; this is not the separate multi-process
Total Coloring portfolio and not a multi-host deployment.

This host cannot safely admit two theorem-strength Codex nodes at once. The
launcher therefore keeps four workers available for durable scheduling and
failover but admits one live node at a time. Each node keeps the fixed
maximum-reasoning model, unrestricted research internet, shell, Python, Lean,
CaDiCaL, and C/C++ tools, with 90 minutes, 512 tool calls, 128 search events,
16 GiB `MemoryHigh`, 20 GiB `MemoryMax`, and 8 GiB swap. Node count and causal
depth are unlimited inside one fixed 24-hour campaign window.

## Launch

From a clean retained checkout as root:

```sh
problems/adaptive_tuza_delta8_v1_2026_09_13/launch.sh
```

The default run root is
`/root/proofgraph-runs/adaptive-tuza-delta8-v1-20260913`, and the UI binds to
`127.0.0.1:8785`. From another machine:

```sh
ssh -N -L 8785:127.0.0.1:8785 root@YOUR_VM_HOST
```

Then open <http://127.0.0.1:8785/>. Read the durable `status.json`, rather than
the outer service exit label alone, to classify the completed run.
