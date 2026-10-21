# Condorcet winning sets: 24-hour comparison

Prepare eight adaptive ProofGraph researchers on the 16-vCPU / 96-GiB UpCloud
VM and one ordinary continuing Codex conversation on the 4-vCPU / 16-GiB VM.
Both use `gpt-6.1-sol/xhigh`, open research internet, identical starting inputs
and a 24-hour ceiling including 90 minutes for final checking and writing.
The procedure follows [the mainline runbook](../../docs/BENCHMARKS.md).
See [protocol.json](protocol.json) for exact allocations and launch gates.

This replaces the previously discussed chordless-graph reconstruction campaign
for the present run. Closed research networking is not the selected condition.
Wait for the collaborator's incoming main changes, then freeze the exact source
before qualification and launch. No benchmark campaign has started yet.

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
