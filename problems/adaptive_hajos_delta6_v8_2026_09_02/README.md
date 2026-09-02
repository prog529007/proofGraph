# Adaptive Hajos delta-six V8 continuation

V8 is a fresh adaptive campaign seeded from the durable, checked research
frontier of V7.  It does not resume V7's broker, leases, deadline, compiler
identity, or journal.  The generated `problem.txt` contains one compressed,
content-addressed continuation archive with all outputs from V7's 32
checker-accepted terminal attempts, the exact adaptive graph records and UI
snapshot, the original V7 target, and one explicitly unaccepted timeout
transcript that may help recover unfinished order-13 work.

The archive is evidence and causal context, not mathematical authority.  V7's
packet checker established shape, binding, and telemetry constraints; it did
not prove the mathematical claims.  V8 agents may reuse, replay, criticize, or
ignore any inherited route.

Regenerate the target from the frozen V7 run with:

```sh
PYTHONPATH=src python3 problems/adaptive_hajos_delta6_v8_2026_09_02/build.py
```

The builder verifies the retained launch identity, replays the adaptive
journal, checks every accepted submission payload against its digest and the
content store, constructs a deterministic tar archive, compresses it with XZ,
and enforces the launcher's 8 MiB target limit.

Launch the fresh 24-hour campaign as root with:

```sh
problems/adaptive_hajos_delta6_v8_2026_09_02/launch.sh
```

The launcher uses one full-strength Codex worker, unlimited adaptive nodes and
depth until the 24-hour deadline, one active node at a time, and per-node
20 GiB high / 24 GiB maximum RAM plus 8 GiB swap containment. It temporarily
keeps a separate 3 GiB host admission reserve. It temporarily runtime-masks
Ubuntu's daily update jobs so the exact compiler identity cannot change between
node checks, then restores the timers when the campaign exits. The UI binds to
`127.0.0.1:8785`.
