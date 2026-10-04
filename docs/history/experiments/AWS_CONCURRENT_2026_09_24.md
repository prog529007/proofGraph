# Concurrent AWS total-coloring comparison

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

Historical experiment record: launch commands and any "live" status below
describe the run at the time, not current services. See
[the runbook](../../RUNNING_PROOFGRAPH.md) for current campaign instructions.

The user approved replacing the underutilized sequential AWS experiment with
one fresh, concurrent pair on the same Ohio `m8a.8xlarge`. No additional EC2
instance is needed. Each method receives twelve hours, starting independently
from the same public problem, with no previous discoveries or checkpoints.

| Method | Research CPU set | Aggregate research RAM | Researchers |
| --- | --- | --- | --- |
| Single stream | 0–15 | 48 GiB | 1 |
| Adaptive ProofGraph | 16–31 | 48 GiB | Up to 4, each capped at 12 GiB |

Research workers run in dedicated systemd slices with kernel-enforced CPU sets
and aggregate memory ceilings. The optional `--systemd-slice` reaches the actual
Codex scopes, not merely the parent launcher. Standalone probes verified that
processes cannot widen their effective CPU sets outside their partition.
Controllers and evaluators use the host headroom outside the research slices;
24 GiB is reserved when planning both research allocations together. The OS
reports about 123 GiB total usable RAM. No worker swap is allowed.

Both methods retain the same model/reasoning, full research internet, public
inputs, unchanged mathematical checker, 64-GiB scratch allowance, 8,000,000
scratch entries, and 512-MiB retained-evidence allowance. Node count and causal
depth remain unlimited; individual sessions retain their 90-minute cap.
The finite diagnostic cases do not certify a general theorem.

This is a shared-host, equal research CPU/RAM allocation and elapsed-time case
study, not an equal-token comparison. Storage, network, host-controller overhead,
and remote model/account capacity are shared and can cause contention. A single
pair does not establish statistical superiority or multi-VM scalability.

## Pilot preservation

The original [sequential comparison](AWS_TWELVEHOUR_2026_09_24.md) was intentionally
stopped at September 24, 04:30:25 UTC. It had three completed research packets and
one active session. Its service reports exit 130 (`operator_interrupt`), not an
unexpected infrastructure failure. Its queued adaptive arm never started.

All original artifacts remain at
`/srv/proofgraph/runs/total-coloring-aws-twelvehour-20260924-v1`, with an additional
copy on Hetzner under `/root/proofgraph-runs/aws-pilot-20260924/`. This interrupted
pilot is not a completed twelve-hour baseline and is not mixed into the new pair.

## Execution

- Source snapshot: `/srv/proofgraph/source/20260924-concurrent-v2`.
- Plan: `/srv/proofgraph/runs/total-coloring-aws-concurrent-20260924-v2-plan`.
- Experiment: `/srv/proofgraph/runs/total-coloring-aws-concurrent-20260924-v2`.
- Service: `proofgraph-totalcoloring-aws-concurrent-20260924-v2.service`.
- Research slices: `proofgraph-awsbaseline.slice`, `proofgraph-awsadaptive.slice`.
- Runner: `tools/run_concurrent_proof_experiment.py`.
- Frozen experiment digest:
  `sha256:140a1bdda9d7fa056f82ece2ef6405ce5e22f3a060c387ef59a2676d4c7aec2a`.
- Source archive SHA-256:
  `65919de1d2a8de7caaa0da891ef106c9ef6186472f016a9bab41d4489bdcec9c`.
  The archive is kept in `/srv/proofgraph/setup/source-20260924-concurrent-v2.tar.gz`
  and on Hetzner at `/root/proofgraph-runs/aws-concurrent-source-20260924-v2.tar.gz`.

The concurrent runner holds the experiment lock and starts exactly two trial
subprocesses. Each owns its original twelve-hour search and fifteen-minute
evaluation allowance. It does not retry started trials. An operational failure
stops the sibling for inspection; mathematical non-success is a normal result.
This operator runner replaces, rather than races with, the sequential runner.

The service has a thirteen-hour safety ceiling. A separate guest backup stop
is scheduled for September 24 at **18:37:50 UTC**, fourteen hours after launch.
A small Hetzner-side collection
service observes completion, copies compact run evidence (excluding bulk scratch),
and requests VM shutdown after verifying no research scope remains active.
If collection fails, the backup stop still applies. All scratch remains on the
preserved EBS research volume. Stopping EC2 does not stop EBS storage charges.

## Status

Both trials started at **04:37:51 UTC on September 24, 2026**. The baseline has
one active root session; the adaptive root is active with capacity for four
workers as runnable branches are discovered. Expected full-budget completion
is around **16:38–16:55 UTC**, followed by compact evidence collection and VM stop.
Both arms were checked running with empty diagnostics. The actual worker scopes
were verified inside the correct CPU/memory slices. Targeted AWS validation ran
89 tests successfully, with one platform-specific skip.

Private live explorers are forwarded through Hetzner:

```sh
ssh -N -L 8786:127.0.0.1:8786 -L 8787:127.0.0.1:8787 <user>@<vm-host>
```

- Baseline: `http://localhost:8786` (AWS loopback port 42493).
- Adaptive: `http://localhost:8787` (AWS loopback port 37469).

The forward is `proofgraph-aws-concurrent-ui-20260924.service` on Hetzner.
Collection is `proofgraph-aws-concurrent-collector-20260924.service` there;
its script is in the ignored private connection directory. Collected evidence
lands at `/root/proofgraph-runs/total-coloring-aws-concurrent-20260924-v2` and its
`-plan` sibling. The live UIs stop when their campaigns end; preserved artifacts
remain available for later inspection.
