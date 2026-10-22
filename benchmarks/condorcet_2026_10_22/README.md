# Condorcet twelve hour continuations

The user authorized twelve additional hours for each method on October 22,
starting when the shared Codex account has usable allowance again. All arms
retain Sol 6.1 / xhigh, open research internet, the same mathematical target,
and hourly passive checkpoints. These are method-local continuations of the
interrupted October 21 runs, with separate clocks and historical results.

The frozen runtime source is `a4d78f2174e3318959d7cf712f5b34189358e765`.
The two UpCloud hosts remain 16-vCPU / 64-GiB / 400-GiB machines. ProofGraph
runs on the research VM with eight slots, ten CPUs and 44 GiB for its fleet.
The other VM runs eight shared-notebook researchers on ten CPUs and a serial
researcher on four CPUs concurrently. Two CPUs remain for each host.

The baselines share a 56-GiB hard memory ceiling. Soft reclaim thresholds are
40 GiB for the team and 16 GiB for serial, and either may borrow idle space
within the combined cap. Both use `OOMPolicy=continue`. A killed baseline
process is recovered in its existing native conversation and original
continuation deadline. Model-capacity and usage-limit failures wait and retry
without changing model, account, conversation or clock.

Each baseline inherits its own full workspace through a copy-on-write overlay.
The source workspace is read-only inside its service. All nine native threads
are retained. New `--continue-from` launches create explicit twelve-hour
allocations without modifying source status or resetting an existing clock.
Normal `--resume` still retains the current phase's original deadline.

ProofGraph starts a seeded research exploration using its own saved snapshot,
proof dossier, graph frontier and read-only object stores. No baseline work or
operator-assisted synthesis is included. Original graphs and deadlines remain
intact. The ninety-minute checking and reporting reserve is inside each
twelve-hour allowance.

The original token audit has a known gap. The team reported 524,378,439 input
tokens, including 514,526,592 cached input, and 4,156,691 output tokens, using
the last cumulative reading of each of eight native threads. ProofGraph's
complete recorded counters cover 35 of 50 observations and sum to at least
227,763,323 input, including 221,009,152 cached, and 2,503,238 output tokens.
The incomplete proofGraph total cannot establish a precise savings ratio.
Pooled proofGraph workers now retain private native per-response histories,
while each node still starts a fresh conversation. Baseline token offsets are
recorded before continuation so historical cumulative counts are not counted
again. Credentials and native histories stay outside the public run artifacts.

`supervise.py` polls the account every five minutes. It requires ordinary
usage to be allowed, at most ten percent of the reported primary window used,
and passing validation at the frozen source before starting all three arms.
It records launch receipts and refuses to silently reset an existing clock.
The local status lives at
`~/.config/upcloud/condorcet-continuation-20261022/status.json`.

Remote preparation and receipts live under
`/var/lib/proofgraph-preparation/condorcet-continuation-20261022` on each VM.
The authoritative launch manifests and status files determine actual start
times, deadlines, failures and checkpoint coverage. A prepared or active
supervisor alone does not mean that a research arm has started.
