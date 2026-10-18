# From discoveries to a usable proof package

ProofGraph distinguishes three things: a reported mathematical result, the
availability of its exact supporting files, and a checked mathematical proof.
Neither a packet-schema check nor a completed editorial report establishes the
third. The proof-package layer makes the first two inspectable and gives workers
the material needed to assemble a complete argument.

## During exploration

Campaign memory includes claim statements, hypotheses, exact proof versions,
submitted evidence, reported reviews and gaps. Important claims can declare two
additional fields in the existing optional discovery notebook:

```json
{
  "depends_on": ["sha256:<exact earlier claim version>"],
  "reproduction": ["python3 outputs/check.py outputs/instance.json; requires Python 3.14"]
}
```

These belong inside a notebook claim, not inside the research packet. The other
claim fields remain `claim_id`, `assumptions`, `evidence_digests`, `importance`,
`status`, `open_gaps`, and `supersedes`. The worker instructions contain a complete
example. Routine observations do not need a bookkeeping exercise.

`depends_on: []` explicitly declares a self-contained submitted argument, apart
from its stated standard background and cited literature. Omitting the field
means the dependencies are **unspecified**, not empty. Dependencies must be exact
claim versions present in the worker's immutable activation snapshot or an exact
live update delivered by the runner (described below). Include
within-node lemmas in the submitted proof itself; publish reusable lemmas first
if another node should reference their indexed versions.

A changed dependency contract produces a new proof version. Superseding a lemma
does not retroactively repair arguments that depended on its old version.
Supporting and refuting reviews are both retained; neither recency nor majority
vote resolves a dispute. Recorded refutations, supersession, missing dependencies
and incomplete support propagate to downstream claims. Unchanged, supported
reviews can still be reused by method, but disputed derivations are not demoted
as “already reviewed.” Gap-closing tasks affecting dependent claims receive a
priority bonus within the existing work-conserving research lanes.

The memory helper supports `claims` for a compact overview and `claim <version>`
for a claim's transitive dependencies and recorded limitations. Search and exact
artifact retrieval remain available. Rolling integration asks workers to select
a root-relevant result, read its actual premises, and write a coherent argument
or propose precise repairs. It does not require every small lemma to receive an
independent review.

## Earlier collaboration and an active proof plan

New adaptive campaigns with more than one slot ask the initial researcher to
publish substantive scoping findings and 3–5 actionable branches in roughly
5–10 minutes. This is a prompt-level planning target, not a forced timeout or a
measured latency guarantee. The root retains the full model, tools, network and
node allowance; unfinished deep work can continue in a checkpointed successor.
Single-stream, single-node and deadline-reporting jobs do not get this instruction.

Root and integration notebooks may select at most two `focus_claims`, using a
local packet claim ID or an exact known claim version. The derived memory `plan`
lists their reported gaps, including transitive premise conflicts. Each gap has
an ID bound to an exact claim version and obligation text. A task can add
`addresses: ["sha256:<gap-id>"]`; for a just-published claim it can use
`targets: ["local:<claim-id>"]` with the exact gap text in `closes_gaps`.

The scheduler gives these tasks additional priority and prefers complementary
research when another worker already addresses the same gap. Independent attacks
and reviews remain available, the alternative lane stays open, and empty lanes
do not idle workers. Only root/join/synthesis nodes select shared focus; ordinary
workers cannot redirect the whole campaign through their own focus annotation.
This plan is advice: task completion does not close a mathematical gap, and a
version repair does not repair old clients. Integration must publish the changed
proof and dependency contract. Complete partial results remain useful alongside
unfinished larger arguments.

## Live findings inbox

New local Linux/macOS campaigns and the network coordinator use an authenticated,
lease-scoped update channel over the existing worker connection. No broker
credentials enter the researcher's workspace. The host polls about once a minute
and places bounded immutable updates in `campaign-updates/`; the researcher is
asked to consult them at natural milestones, approximately every 5–10 minutes.
There is no forced interruption or guarantee that a model reads a notification.
Vanilla controls and final consolidation retain their existing behavior.

The helper path is already printed in the worker prompt:

```sh
python3 <memory-helper> inbox                     # unread notifications only
python3 <memory-helper> inbox all                 # previous deliveries too
python3 <memory-helper> inbox plan
python3 <memory-helper> inbox claim 'sha256:<claim-version>'
python3 <memory-helper> inbox get 'sha256:<artifact>' work/new-proof.md
```

Updates prefer counterevidence, changed proof focus, root-relevant results and
work related to the node's objective. They include exact available proof files,
not only summaries. Selection is bounded to six notifications per refresh,
1 MiB each for the index and archive, and 24 MiB/64 deliveries per node; selection
and evidence omissions are explicit. An unavailable channel leaves the original
memory usable. The inbox is not a complete real-time copy of the campaign.

The original activation/action remains immutable. Runner observations retain
the delivered index/archive digests and a delivery receipt, **not a read receipt**.
The coordinator stores exact update objects before transmitting them. Notebook
dependencies and reviews can reference delivered claim versions; final dossiers
retain those contracts. New updates do not expand the action's allowed node
dependencies, change packet context digests, certify claims, or import another
benchmark arm's findings. A fresh successor still receives its own pinned memory.

These changes are enabled for newly launched adaptive campaigns using campaign
memory. Do not update a frozen live campaign's source in place. Their engineering
tests exercise delivery, isolation, proof-plan scheduling, and final evidence
handoff; improved mathematical benchmark performance requires prospective runs.

## At the deadline

The math-first dossier and `inputs/target.bin` are bounded reading aids. They are
**not** the complete source evidence. Accumulators and the final editor also
receive three source-snapshot-bound contexts:

| Context | Contents |
| --- | --- |
| `proof_package_index` | Source records, exact claim versions, dependency state, file identities and transfer coverage |
| `proof_package_archive` | Exact selected proof, counterexample, program and data bytes |
| `proof_package_tool` | Standard-library helper to search, inspect dependencies, retrieve files and restore a source's output paths |

The reporter's own one-node campaign memory is not used as a substitute for the
original campaign's evidence. The final editor can retrieve original proofs
directly, not just summaries written by accumulators. Exact accumulator outputs
are also included even when their inline previews do not fit.

Reporting archives stay within 8 MiB per job, including on network workers.
Proof text and counterarguments precede bulk logs and calculations. Explicit
dependencies guide selection, but bounded transport can still omit artifacts.
The index records missing bytes and unindexed dependencies. A reporter cannot
request another research successor during wrap-up; it must label a finding
conditional or unsupported when necessary evidence is unavailable.

The editor is asked to prioritize a few complete, useful results over an
exhaustive list: exact hypotheses, a connected argument, original proof-file
references, reproduction instructions for finite claims, contradictions and
remaining obligations. It must distinguish self-contained arguments, conditional
arguments, finite evidence, disputed results and missing evidence. These are
editorial assessments, not new proof-checker verdicts.

## The exported dossier

Alongside `synthesis/report.md` and `findings.json`, every finalization exports:

```text
synthesis/proof-package/
  README.md
  manifest.json
  evidence.zip
  inspect_evidence.py
```

Unlike a worker's bounded transfer archive, this export retains all available
submitted artifacts from schema-checked source packets and editorial outputs. It works without the original
campaign database. The manifest explicitly records missing blobs; it does not
claim that unsubmitted workspace files, external dependencies or missing data
have been recovered. No source program is executed during packaging.

From that directory:

```sh
python3 inspect_evidence.py manifest.json evidence.zip claims
python3 inspect_evidence.py manifest.json evidence.zip search primitive
python3 inspect_evidence.py manifest.json evidence.zip claim 'sha256:<claim-version>'
python3 inspect_evidence.py manifest.json evidence.zip get 'sha256:<artifact>' proof.md
python3 inspect_evidence.py manifest.json evidence.zip materialize 'sha256:<source-node>' restored-source
```

Retrieval verifies bytes against their digests. Materialization requires a new
directory, preserves submitted paths, and refuses traversal or overwrite. Read
the source's requirements before executing its reproduction commands.

Two independent fields are especially important:

- `closure_status: declared_support_complete`: explicit contracts and evidence
  were supplied, with no recorded gap, disputed premise, missing dependency or
  obsolete version. Finite/formal claims also need reproduction instructions.
  This is **not** an assertion that the argument is correct or novel.
- `support_transport_complete`: the referenced proof and review evidence was
  actually transported, including transitive dependencies. This can be false
  even for an otherwise complete declared contract.

The network coordinator retains the dossier files in shared CAS, chunking large
exports into objects of at most 8 MiB, as it does for large reports. Source and
execution identities pin these changes; do not change implementation files
under a running campaign. Linux and macOS use the same packaging code.

## Replay and evaluation

Replay retained evidence without modifying the original benchmark or making
model calls:

```sh
PYTHONPATH=src python3 tools/replay_proof_package.py \
  --run-root /absolute/completed-run \
  --output /absolute/new-replay-directory \
  --expect-digest 'sha256:<important-proof-artifact>'
```

The tool copies the journal consistently, writes derived objects separately,
builds bounded reporting inputs, checks exact retrieval, and produces a portable
dossier and `receipt.json`. This is a post-hoc engineering test, not an improved
benchmark result. It does not retroactively infer dependency contracts for
legacy results or resolve unannotated mathematical contradictions.

For the next prospective benchmark, measure independent mathematical quality,
scope and usable proof packages, not just node or claim counts. Record missing
proof dependencies, unresolved disputes, exact-evidence coverage and successful
independent reproductions separately. Keep the vanilla control unchanged by
these framework mechanisms. A passing packaging test establishes neither
mathematical superiority nor that a language model will successfully close the
remaining proof gaps.

See the [Leech evidence-replay qualification](research/PROOF_PACKAGE_QUALIFICATION_2026_10_14.md)
for the concrete omission failure, the corrected transport results and test scope.
