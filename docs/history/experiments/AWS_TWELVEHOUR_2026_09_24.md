# AWS twelve-hour-per-method total-coloring comparison

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

Historical experiment record: launch commands and any "live" status below
describe the run at the time, not current services. See
[the runbook](../../RUNNING_PROOFGRAPH.md) for current campaign instructions.

One fresh sequential pair on the user's existing Ohio `m8a.8xlarge`, not a
multi-instance sweep. The mathematical target is the degree-six total-coloring
extension/repair problem from the September 22 comparison. Prior mathematical
outputs and checkpoints are not given to either method.

## Allocation and interpretation

| Method | Concurrent researchers | Maximum research RAM | Search cap |
| --- | --- | --- | --- |
| Single stream | 1 | 96 GiB | 12 hours |
| Adaptive ProofGraph | 4 | 24 GiB each | 12 hours |

Both methods can use all 32 host CPUs, the same source-pinned model/reasoning,
and normal research internet. The reserved worker-time allowance is 172,800,000
ms, so four workers do not inadvertently reduce the adaptive wall allowance.
Node count and causal depth remain unlimited within the campaign deadline;
individual research sessions retain their 90-minute cap.

The admission reserve is 24 GiB (the OS reports about 123 GiB usable RAM).
Both methods receive 64 GiB scratch, 8,000,000 scratch entries, and 512 MiB
retained evidence. Independent evaluation has up to 15 minutes per method.
This matches elapsed time and available machine capacity, not model tokens.
One pair is a case study, not a statistical superiority claim.

The public/held-out finite configurations and mathematical checker are unchanged.
Both prompts explicitly clarify that a submitted procedure receives the raw
problem JSON, not a scope wrapper. This interface clarification is disclosed
because the earlier adaptive submission confused these shapes. The 48 finite
obligations remain distinct from the manually reviewed general-lemma objective.

## Deployment

- Ubuntu 24.04, native systemd/cgroup v2, x86-64.
- Python 3.14.4 built under `/usr/local` without replacing system Python.
- Codex 0.155.1 and its matching static outer Bubblewrap, matching the earlier
  twelve-hour run's executable digests.
- Lean 4.32.2 in `/root/.elan/toolchains/leanprover--lean4---v4.32.2`.
- Native GCC 13.3.0, distro Bubblewrap 0.9.0, CaDiCaL 1.7.3.
- Encrypted 450-GiB gp3 research volume mounted at `/srv/proofgraph`, retained
  on termination; separate encrypted 50-GiB boot volume.
- SSH is IP-restricted; explorer ports remain loopback-only. AWS account
  credentials are not copied to the research host or model workers.

The Linux launcher now chooses its already identity-bound native compiler for
the Lean wrapper on x86-64 as well as ARM64, rather than requiring GCC 15.
Use the narrow `--runtime-root /usr/local/lib/python3.14` for the locally built
Python: mounting all `/usr/local/lib` overlaps the separate Codex mount.
The exact nested sandbox was checked with Python standard-library imports,
C/C++ compilation, a Lean arithmetic theorem, Lake, and CaDiCaL. A separate
one-node live calibration checks account availability and packet submission;
its simple graph problem and results are not benchmark inputs.

This host's OS/compiler/SAT versions differ from Hetzner's. Within the AWS pair
both methods use the same fixed environment; cross-host comparisons do not
isolate CPU/RAM improvements from those other differences.

## Paths and operation

- Source: `/srv/proofgraph/source/20260924` (private snapshot including local
  benchmark changes; a plain checkout of the base commit is insufficient).
- Base commit: `454da285a7eb29515f5a5a69aa93ca472a69ff47`.
- Frozen plan: `/srv/proofgraph/runs/total-coloring-aws-twelvehour-20260924-v1-plan`.
- Experiment: `/srv/proofgraph/runs/total-coloring-aws-twelvehour-20260924-v1`.
- Scripts and installation logs: `/srv/proofgraph/setup` and systemd journal.
- Service: `proofgraph-totalcoloring-aws-twelvehour-20260924-v1.service`.
- Frozen experiment digest:
  `sha256:abf6f9b2072914202a4df44c9a5379bf35a9e410dd15a6fb3c771c113239997f`.
- Source archive: `/srv/proofgraph/setup/source-20260924.tar.gz`, SHA-256
  `4ba278036f9664542c1546cc89e4a588ec9b78e400a3984f8d38c15653762339`.

The preparation invocation uses:

```sh
--hours 12 --adaptive-workers 4 --research-memory-gib 96 \
--host-reserve-gib 24 --scratch-gib 64 --scratch-entries 8000000 \
--runtime-root /usr/local/lib/python3.14
```

Read the active trial's `artifacts/000/process.log` for its explorer port.
The port may change between arms. Do not modify frozen source or runtimes after
launch. A service ceiling of 25 hours covers the pair and checking/cleanup;
the separately configured guest backup stop is September 25 at 08:27 UTC.
Inspect that timer before starting any later campaign. Stopping the VM does
not stop EBS storage charges.

The baseline explorer is on AWS loopback port `38997`, privately forwarded to
the Hetzner host's loopback port `8786`. Forward that port from your workstation:

```sh
ssh -N -L 8786:127.0.0.1:8786 <user>@<vm-host>
```

Then open `http://localhost:8786`. This forward serves the **baseline only**;
the adaptive arm receives a new explorer port and requires updating the forward.
The forwarding service is `proofgraph-aws-baseline-ui-20260924.service` on
Hetzner. No public AWS explorer ingress was opened.

The AWS host's `apt-daily.timer` and `apt-daily-upgrade.timer` were stopped
(not disabled) to avoid runtime changes during this frozen comparison. Re-enable
their scheduling with `sudo systemctl start apt-daily.timer apt-daily-upgrade.timer`
after the pair, or reboot before preparing a later experiment.

## Status

**Superseded:** intentionally stopped September 24 at 04:30:25 UTC after the
user approved a [fresh concurrent comparison](AWS_CONCURRENT_2026_09_24.md).
Three research packets had completed; the fourth session was active. Original
artifacts and a Hetzner backup are retained. No adaptive trial started. Treat
this as an interrupted pilot, not a completed twelve-hour baseline. The prior
live UI forwarding service has been stopped.

Original launch plan (no longer active):

Started September 24, 2026 at **03:09:28 UTC**. The single-stream trial is running;
the four-worker adaptive trial follows automatically. If both consume their full
allowances, expect the pair to finish around September 25 at 03:10–03:40 UTC,
subject to startup and cleanup overhead. The service ceiling is September 25
at 04:09 UTC, before the separate 08:27 UTC backup stop.

The preliminary one-node calibration settled successfully: its submitted packet
received `adaptive-research-packet-valid`, with no worker diagnostic. It exercised
Python, Lean, and HTTPS access. This is a worker-readiness result, not mathematical
certification of a benchmark claim. The targeted evaluator tests and native
launcher regression tests passed before the benchmark was launched.

The frozen spec retains the historical task name `total-coloring-twelvehour-2026-09-22`;
the experiment path, source archive, digest, and timestamps above identify this
fresh September 24 AWS comparison.
