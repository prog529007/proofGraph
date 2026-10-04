# Single-VM benchmark pilot — 2026-09-20

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

This is the approved development pilot, not the held-out paper evaluation.
The [task recipe and protocol](../../../benchmarks/pilot_2026_09_20/README.md) specify
four tasks, four same-model arms, and one repetition (16 trials). Research
internet remains enabled. The full matrix reserves at most 16 worker-hours;
sequential producer deadlines sum to 12 elapsed hours, plus setup/checking.
At most two research nodes run concurrently, with 8 GiB maximum RAM each and
a 4 GiB host reserve. No additional hosts or API credentials were provisioned.

## Launch identity

- Started: 2026-09-20 06:53:57 UTC.
- VM service: `proofgraph-benchmark-pilot-20260920-v1.service`.
- Private run root: `/root/proofgraph-runs/benchmark-pilot-20260920-v1`.
- Frozen experiment: `sha256:592dfebc895dec54de74e413025478eacdf534666428f94e619a1d0fc647af88`.
- Source base: main `454da285a7eb29515f5a5a69aa93ca472a69ff47`, plus the
  benchmark preparation changes retained in the run's separate `snapshot/src`.
  Executed source bytes are bound by the experiment, not merely by the base commit.
- First scheduled trial: `spider43--000--adaptive_serial`.
- Service restart is disabled. The operator-level 14-hour cap exceeds the
  matrix's sum of search budgets; it does not enlarge any individual allowance.

The run uses a source snapshot independent of ongoing checkout edits. Do not
upgrade its native tools or alter frozen inputs while it is active. Raw run
directories contain private operator/worker credentials and model logs: they
are not a public paper artifact and must not be published wholesale.

## Preparation and qualification

- Corrected direct single-node controls to solve/revise/check internally,
  without relying on successors that cannot execute. These remain native
  ProofGraph controls, not a separate published agent implementation.
- Added a clamped per-node time cap: adaptive nodes receive 15 minutes;
  direct controls receive their full trial allocation. Campaign allowances
  remain 60 minutes for single-worker arms and 30 for two-worker arms.
- Preserve complete runner-owned gateway usage after cutoff without promoting
  partial provider observations. This pilot uses existing CLI authentication,
  not the optional API gateway; equal token/dollar budgets are not claimed.
- Before snapshot/checking, clean up Linux scopes belonging to the exact
  stopped launcher and verify empty cgroups. A real model-free regression
  exercised both normal launcher exit and external timeout.
- Guard sequential execution against invalid evidence, checker/output-limit
  failures, and unsuccessful producer exits within the first minute. Ordinary
  unproved results and search deadlines continue. Every started attempt stays
  in the record; the wrapper does not silently retry failed trials.
- Native two-worker tool preflight passed without model calls.
- Combined focused regression suite: 105 tests, one optional OpenProver skip.
- Frozen-source offline calibration: two checked graceful-labeling certificates;
  independent replay agreed. This is setup evidence, not discovery or an
  adaptive-versus-baseline result.

## Inspect the live queue

```sh
systemctl status proofgraph-benchmark-pilot-20260920-v1.service
journalctl -u proofgraph-benchmark-pilot-20260920-v1.service -f
```

Each live campaign's private `artifacts/NNN/process.log` gives its loopback
explorer URL. Ports are selected independently for each trial and close when
that campaign exits. Do not steer benchmark campaigns: that would add human
intervention to the frozen comparison. A running trial has `started.json`
but no `result.json` yet; the ordinary report currently labels such unfinished
slots as `interrupted`, so consult the service/journal for live status.

Generate the verified report with the same frozen implementation:

```sh
PYTHONPATH=/root/proofgraph-runs/benchmark-pilot-20260920-v1/snapshot/src \
  /usr/bin/python3.14 -B -m proofgraph_research.experiment_cli report \
  /root/proofgraph-runs/benchmark-pilot-20260920-v1/experiment
```

The final analysis must distinguish exact checked root certificates from
accepted research packets, report every planned slot, and retain resource or
infrastructure failures. Four development tasks cannot establish statistical
superiority or mathematical novelty. A held-out matrix, reuse study, and
24-hour discovery cases remain subsequent approvals, not part of this launch.
