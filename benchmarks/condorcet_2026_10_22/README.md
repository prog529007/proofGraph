# Condorcet twelve hour continuations

The user clarified on October 22 that twelve hours is the total cap for each
method, including the original phase. The earlier additional-twelve-hour
preparation was superseded before any continuation started. All arms
retain Sol 6.1 / xhigh, open research internet, the same mathematical target,
and hourly passive checkpoints. These are method-local continuations of the
interrupted October 21 runs. Each new clock receives only the remaining time.

The debit is the original method's start-to-terminal elapsed time, including
synthesis and retries. The stopped interval between phases is excluded.

| Method | Original elapsed time | Remaining allowance |
| --- | --- | --- |
| proofGraph | 8 h 23 m 00.266 s | 3 h 36 m 59.734 s |
| Shared notebook | 7 h 48 m 33 s | 4 h 11 m 27 s |
| Serial | 5 h 45 m 42.941 s | 6 h 14 m 17.059 s |

These durations exceed the roughly five-to-six-hour research window for
proofGraph and the team. The proofGraph coordinator continued synthesis and
quota retries, and one team researcher continued local work after the other
seven stopped. Counting the full elapsed windows avoids extending either
method past the requested total wall-time cap.

The frozen runtime source is recorded in `qualification.json`.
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
are retained. New `--continue-from` launches create explicit remaining-time
allocations without modifying source status or resetting an existing clock.
Normal `--resume` still retains the current phase's original deadline.

ProofGraph starts a seeded research exploration using its own saved snapshot,
proof dossier, graph frontier and read-only object stores. No baseline work or
operator-assisted synthesis is included. Original graphs and deadlines remain
intact. The ninety-minute checking and reporting reserve is inside each
remaining-time allowance.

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

The fifteen incomplete proofGraph observation records break down into five
successful nodes with interrupted pre-finalization work, three timeouts, six
quota failures and one successful capacity-retry case. CLI telemetry reads
`turn.completed.usage`. If any attempt has no final usage event, aggregation
marks the combined counters unknown. Original workers used ephemeral native
sessions, so retained checkpoint metadata cannot reconstruct those counters.
The separate API reservation ledger was not used by these device-login runs.
`native_token_accounting.py` now reconciles the private native histories for
all three methods. It runs separately from the researchers every sixty seconds
and reads only newly appended bytes. SQLite commits counters and file offsets
together. It uses the last cumulative reading per native thread, subtracts
the phase's recorded starting offsets, and sums across threads. Retries,
soft-timeout finalization, failed nodes and live work are therefore included
without adding repeated cumulative readings. Reinitializing an existing
baseline is refused. No prompts, tool output or credentials are copied.

Each run receives `accounting/native-tokens.json` and a reader health receipt.
Hourly checkpoint manifests and reports retain these small summaries,
including their age. Counters are kept as known subtotals if a failed or
unfinished turn has unreported usage. Complete totals remain null until all
tracked turns finish with reported counters and the reader has no backlog or
detected gaps. Unreported provider usage cannot be reconstructed and is never
treated as zero. Old incomplete totals remain incomplete.

The reader uses a maximum of ten percent of one CPU, CPUs zero and one,
128 MiB of memory, nice level nineteen, low I/O weight, and an eight-MiB read
allowance per poll. Its private accounting database is capped at 32 MiB.
It starts before research, restarts on failure without resetting counters,
and drains remaining counters before saving a final checkpoint after its
method ends. Baseline hourly observers follow the supervisor service lifetime
so a recoverable researcher failure does not stop their checkpoints.
A fresh adaptive run root stays empty until
the research launcher has created its manifest. Worker observations also
retain a compact `raw/token-accounting.json` with known per-attempt subtotals,
while their legacy exact-count fields remain null when incomplete.

`supervise.py` polls the account every five minutes. It requires ordinary
usage to be allowed, at most ten percent of the reported primary window used,
and passing validation at the frozen source before starting all three arms.
Validation also pins the operator script hash and each method's remaining
allocation. Original elapsed time plus the new allocation must equal twelve
hours in every launch receipt.
It records launch receipts and refuses to silently reset an existing clock.
The local status lives at
`~/.config/upcloud/condorcet-continuation-20261022/status.json`.

Remote preparation and receipts live under
`/var/lib/proofgraph-preparation/condorcet-continuation-20261022` on each VM.
The authoritative launch manifests and status files determine actual start
times, deadlines, failures and checkpoint coverage. A prepared or active
supervisor alone does not mean that a research arm has started.
