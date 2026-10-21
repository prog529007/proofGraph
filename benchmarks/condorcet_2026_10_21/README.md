# Condorcet winning sets: 24-hour comparison

The current condition is the [three-arm revised protocol](revised_protocol.json),
launched at approximately 09:40 UTC on October 21. Both UpCloud hosts now have
16 vCPUs, 64 GiB RAM and 400 GiB Standard storage. ProofGraph and the fixed
eight-researcher shared-notebook team each have a 10-CPU, 44-GiB envelope.
Serial runs concurrently with the team on its own four CPUs and 12 GiB.
All three use Sol/xhigh, the same problem/checker, open internet, 24-hour
ceilings and hourly passive checkpoints. The two-arm preparation below is
historical. Its run started around 08:37 UTC and was interrupted when the user
selected the revised condition. No findings from that pilot seed the new runs.

The revised source is `d9e7947`. Its 242 offline checks passed. A live check
stopped and recovered all nine baseline processes with their original native
threads and deadlines, verified shared notes and final reports, and retained
both exact saved draft versions. Shared checkpoints now include all eight
private workspaces under the existing 64-MiB cap. Linux capacity retries can
continue with bounded retention until the existing node/campaign allowance
runs out, and both baselines also retry this exact provider error.

Both baseline helpers now accept `--resume` with their saved arguments. It
preserves the native conversations and original deadlines. Preserve the entire
run directory and the private native conversation homes alongside hourly
snapshots. Additional work after a deadline is a separately labelled
continuation. Do not reset the original scored clock or publish credentials.

## Usage exhaustion and saved results

Account usage was exhausted during the revised run. Serial stopped at 15:26:12
UTC on October 21 after a child-process memory kill caused its baseline service
to stop. Seven shared researchers then stopped on usage-limit errors. The eighth
retained its existing session and local searches. ProofGraph entered early
deadline consolidation. These are interrupted runs, not completed 24-hour results.

The [operator-assisted synthesis](OPERATOR_SYNTHESIS.md) consolidates the saved
proofGraph findings separately from the automatic campaign output. It records no
accepted election and preserves the exact source inventory and selected proofs.
The [recovery note](RECOVERY.md) describes the verified saved state, bounded
checkpoint coverage, missing baseline OOM policy, proposed memory changes and
the difference between same-deadline recovery and further research continuation.
The machine-readable [inspection receipt](recovery_inspection.json) records the
checkpoint integrity checks and a passing isolated child-OOM survival test.

## Original two-arm preparation

Prepare eight adaptive ProofGraph researchers on the 16-vCPU / 96-GiB UpCloud
VM and one ordinary continuing Codex conversation on the 4-vCPU / 16-GiB VM.
Both use `gpt-6.1-sol/xhigh`, open research internet, identical starting inputs
and a 24-hour ceiling including 90 minutes for final checking and writing.
The procedure follows [the mainline runbook](../../docs/BENCHMARKS.md).
See [protocol.json](protocol.json) for exact allocations and launch gates.

This replaces the previously discussed chordless-graph reconstruction campaign
for the present run. Closed research networking is not the selected condition.
The collaborator's main update landed at `d728fb1`. Both VMs have the same
deployment commit, `297e772`, whose framework and tool sources match that main
revision exactly. No benchmark campaign has started yet.

Prelaunch validation on these VMs passed 178 benchmark tests, five independent
Condorcet checker tests and the native adaptive preflight. The serial control
passed Python, C++, SAT, Lean, HTTPS and hosted-search checks, then resumed the
same native conversation. Its passive observer retained both exact draft
versions and a final checkpoint.

The 07:42 UTC eight-worker qualification passed parallel leases, campaign
memory, cross-branch evidence reuse, joins and claim annotation checks. Its
eight accumulators and editor timed out in approximately seven-minute and
four-minute windows, so the overall receipt remains failed. A separate known-
answer pipeline qualification started at 08:15 UTC with a seven-minute research
window and 23-minute reporting reserve. This is staged validation on unchanged
source, not a clean pass of the first convergence trial. Both use Sol/xhigh.

An independent one-shot launch supervisor is armed. It requires the original
mechanism checks, a passing second pipeline receipt, final passive checkpoints,
the verified serial control and matching frozen inputs before starting either
24-hour clock. It preserves failed receipts and refuses to restart a campaign.
These are engineering checks on unrelated known answers, with no Condorcet
research time counted.

The [Epoch task](https://epoch.ai/frontiermath/open-problems/condorcet-winning-sets)
asks for a finite election with no size-three Condorcet winning set. Follow the
formal Prompt's tie convention: **at least half** the voters suffice to overthrow
a committee. The introductory prose has a different treatment of equality.
The common [problem.txt](problem.txt) and integer checker preserve the formal
convention. This is an open public research target with web access.

```sh
python3 benchmarks/condorcet_2026_10_21/check_submission.py rankings.txt
python3 -B -m unittest tests.test_condorcet_benchmark
```

The checker runs no submitted code. It exhaustively checks committees with
exact vote counts, returning an actual winning committee if a proposed witness
fails. A bounded bitset cache keeps pairwise preference storage bounded.
Tests cross-check it against direct vote enumeration and cover even-voter ties.
The checker is our independent reproduction of the public specification, not
an authenticated private Epoch verifier.

Both arms retain hourly evidence for validation after the run. A claimed
solution must remain available as an exact, separately named matrix, with
its checker output and reproduction commands. A progress narrative or a large
research graph does not substitute for a valid election.
