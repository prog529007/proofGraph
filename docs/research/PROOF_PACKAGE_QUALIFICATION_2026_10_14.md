# Proof-package improvements: qualification, 14 October 2026

This is an engineering qualification of the working-tree upgrade, not a rerun
or rescore of the Leech benchmark. No new model calls were made, the original
campaign evidence was not changed, and the vanilla control was not modified.
The [implementation guide](../PROOF_PACKAGES.md) describes the feature and its
authority boundaries.

## Run-backed failure and fix

The completed adaptive Leech run had retained useful original proofs, but its
bounded consolidation snapshot omitted 358 artifact excerpts. The old reporter
could not retrieve those original files; its separate one-node campaign memory
did not supply the research campaign's history. Final synthesis could therefore
receive a chain of summaries without the arguments needed to assemble a proof.

The fix separates the bounded reading preview from exact artifact transport.
Accumulators and the editor receive a snapshot-bound index, archive and retrieval
helper. Claim versions, explicit dependency contracts, gaps and reported disputes
remain visible. Finalization exports a portable exact-evidence dossier separately
from any LLM report.

The first realistic replay caught an additional selection problem: implicitly
associating all of a legacy node's outputs with its claims let calculation data
crowd out proof prose. That iteration delivered only 75 of 113 Markdown artifacts
to the editor and omitted all three specifically investigated proof files. The
final selection order prioritizes original proof prose and counterarguments
before bulk data. A regression test retains this failure case.

## Actual retained-evidence replay

The [machine-readable receipt](../../benchmarks/leech_trees_2026_10_14/proof_package_replay_20261014.json)
records the exact source exploration, snapshot and implementation-file digests.
Replay used the Vultr campaign's full journal and CAS, a consistent private copy
of the journal, and a separate store for newly derived artifacts.

| Check | Outcome |
| --- | --- |
| Accepted source packets indexed | 93 of 93 |
| Source claim versions indexed | 413 |
| Source Markdown artifacts available to the editor | 113 of 113 |
| Three specifically identified omitted proofs | All retrieved byte-for-byte |
| Reporter bundles | Eight accumulators plus one editor; each at most 8 MiB |
| Portable exported blobs | 1,170 |
| Missing blobs in portable export | 0 |
| Model calls during replay | 0 |

The three proof files are 25,674, 20,161 and 19,460 bytes. Their full digests are
in the receipt. One was also retrieved from the downloaded portable dossier
without the campaign CAS, with its digest and byte length independently checked.

Bounded worker transport still does not contain all calculation data: the final
editor's bundle contains 479 blobs, with 662 source blobs explicitly omitted by
its limit. The unrestricted portable export retains the available submitted
source and editorial files. All proof-text artifacts fitting this particular run
is an observed result, not a promise that every future proof fits 8 MiB.

The derived ledger flags 11 versions for reconciliation. This is recorded
supersession/refutation metadata, not a fresh independent mathematical verdict.
It reports zero complete **declared dependency contracts** for these legacy
claims: the old workers were not asked to provide the new `depends_on` contract.
Replay deliberately does not invent those declarations. This does not mean the
run produced no valid mathematical arguments.

## Automated coverage

The targeted checks include:

- A 1,200-claim chain, including iterative dependency traversal.
- Conflicting support/refutation reports in either arrival order.
- Superseded premises with unrepaired downstream clients.
- Conflicting legacy declarations, missing premises, cycles and unknown contracts.
- Method-exact review reuse without demoting disputed claims as redundant reviews.
- Finite claims without reproduction instructions.
- Large proof excerpts removed from the preview but transported exactly to both
  reporting phases and the final export.
- Small archive/index limits, explicit omissions, and counterevidence retained
  in claim state even when its source row does not fit the index.
- Immutable activation snapshots, restart, cross-branch dependencies and the
  normal deadline campaign with actual journal/checker/factory wiring.
- Portable retrieval and source-path materialization, without overwriting an
  existing directory or accepting path traversal.
- Network report retention in independently reconstructible objects of at most
  8 MiB; this test does not require PostgreSQL.

The final focused package/deadline/portable-network-export group passed all
31 tests. The final broader research suite ran 996 tests: 926 passed and 70
platform/service-dependent tests were skipped. Benchmark/control regressions
were also checked separately. Integration skips are not live qualification of
those environments: no native macOS run or new PostgreSQL/mTLS campaign was
performed for this update. The retained replay's seven implementation-file
digests were checked against the final working tree and all matched.

## What this establishes—and what it does not

The previously inaccessible proof files now reach reporting agents, downstream
claims cannot silently shed recorded premise problems, and readers can inspect
the exact source evidence outside the original VM. This removes a demonstrated
obstacle to producing usable theorem packages.

No fresh model-driven research or editorial run was performed here. Whether
workers use these mechanisms to close stronger mathematical arguments remains a
prospective benchmark question. The old benchmark's mathematical comparison is
unchanged. For the next run, evaluate the strongest self-contained result,
independent review/reproduction, unresolved premise count and time to a usable
proof package—not the number of generated claims or a structural completeness
label. These changes do not establish ProofGraph superiority on their own.
