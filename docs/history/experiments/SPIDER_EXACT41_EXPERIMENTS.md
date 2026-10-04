# Exact-41 graceful-spider live experiments

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

Experiment date: 2026-08-24

Live-campaign repository checkpoint:
`e12d8b6d4af5a175f9afc8cdf6a74c67a3d83654`

Status: both post-causal live campaigns are terminal, were independently
replayed at their pinned live checkpoint, and are honestly inconclusive at the
three-leaf root. Batch 1 nevertheless discovered and kernel-checked a graceful
labeling for one selected leaf. Batch 2 found six near-labelings but no exact
certificate. The important framework result is that both campaigns exercised
every reachable finite leaf, made the intended causal handoffs, and terminated
through an explicit authority-inert root inventory rather than silently losing
the remaining work. Their terminal ledgers remain readable and replayable as
persisted history under current code. Reproducing their old derivation is
pinned to `e12d8b6`; the new identity would reject completion of any old open
decision (these two terminal ledgers have none).

This report separates mathematical progress from framework evidence. Neither
campaign proves that every spider is graceful, proves the exact three-instance
root conjunction, or creates ProofGraph proof authority.

## Exact mathematical scope

A six-arm spider in these campaigns has one hub followed by six paths whose
positive arm lengths sum to 41. It therefore has 42 vertices and 41 edges. An
exact graceful-labeling certificate is a permutation of `0..41` on the
vertices whose 41 absolute edge differences are exactly `1..41`.

Each campaign root is only the conjunction of three selected exact instances.
The manifests and root reports explicitly set `universal_claim_created` to
false, and no record creates a universal claim. A near-labeling is a complete
permutation with repeated and missing edge differences. It is search guidance,
not a certificate and not negative evidence.

## Shared execution contract

Both campaigns used the same clean repository commit, model, authority policy,
runtime closure, and aggregate limits. Their instantiated boundary manifests
differ only in the run-specific `scratch_root`:

| Setting | Value |
| --- | --- |
| Repository commit | `e12d8b6d4af5a175f9afc8cdf6a74c67a3d83654` |
| Model | `gpt-5.6-sol` |
| Model network | enabled: hosted live web search and unrestricted networked commands |
| DFS node limit | 10,000,000 per deterministic attempt |
| Campaign step limit | 32 |
| Campaign inconclusive/failure budget | 16 |
| Campaign charged-wall limit | 86,400,000 ms |
| Campaign output limit | 268,435,456 bytes |
| Codex per-node limits | 3,600,000 ms, 256 tool calls, 256 hosted web-search events |
| Declared DFS wall limit | 21,600,000 ms |
| DFS per-node peak-memory budget | 4,294,967,296 bytes (4 GiB) |

The DFS node limit is an enforced algorithmic bound. The current synchronous
in-process DFS is not preemptively killed at its declared wall-time or memory
limit; those budgets are validated from telemetry after the call returns.
Per-action memory telemetry is the increase in the process-lifetime high-water
mark, not an isolated worker RSS cap. For Codex actions, the one-hour wall cap
and channel/event caps are enforced while the CLI runs; the tool-call and
hosted-search ceilings are post-run acceptance checks rather than live
interrupts at the Nth call. Networked commands are permitted, and their
individual requests are not counted by the hosted-search field. Codex actions
are charged their full one-hour declared allowance at the campaign boundary
even when retained CLI telemetry records a shorter measured run. The charged
totals below are therefore accounting totals, not elapsed wall-clock
durations.

The common finite route was:

```text
live exploration
    -> exact candidate promotion, if dual checked
    -> otherwise guided DFS at 10,000,000 nodes
    -> one causal live refinement after an honest node limit
    -> one second DFS only for a checked, route-key-distinct hint
    -> Lean for each exact candidate
    -> three-leaf assembly only if all three Lean receipts exist
    -> otherwise exact root inconclusive inventory after all leaves terminate
```

The refinement request carries exactly the prior memo, checked hint, and typed
DFS observation in addition to its manifest, workflow, and instance. It does
not receive a serialized DFS frontier. The second search therefore starts a
new deterministic traversal; it is not represented as a resume.

## Why the two campaigns are different evidence

Batch 1 reused the prospectively frozen targets from the earlier pristine
Spider v1 launch, but ran them in a new ledger after that launch had exposed
the leaf-suppression and content-free handoff gaps. It is a non-pristine,
post-hoc recovery test, not a blind replication and not a resume of the old
ledger.

Batch 2 was frozen after the recovery implementation but before its live run.
Its hash-selection domain is separate, and its three profiles are disjoint
from batch 1. It is the prospective test of the completed finite route. The
selection used no known labeling, solver timing, or measured hardness.

Both selections come from the same committed population of 1,057
nondecreasing six-tuples with entries at least two and sum 41. The package
READMEs document the prospective selection algorithms in
[`spider_graceful_exact41_fresh_batch1`](../../../problems/spider_graceful_exact41_fresh_batch1/README.md)
and
[`spider_graceful_exact41_fresh_batch2`](../../../problems/spider_graceful_exact41_fresh_batch2/README.md).
The repository-snapshot record includes the selected frozen package directory,
so the two package-scoped snapshot digests below correctly differ even though
both campaigns used the same repository commit.

## Batch 1: non-pristine causal recovery

### Frozen configuration

| Field | Value |
| --- | --- |
| Classification | `full-exact-spider-causal-recovery-exact41-batch1-v2` |
| Profiles, in leaf order | `(2,3,4,5,6,21)`; `(2,6,6,7,7,13)`; `(2,6,6,8,9,10)` |
| Campaign | `sha256:463a23acdf6b1c377949a4d3d6648964c6c93f4d241a55ecbcc45b83b00edf32` |
| Selection pool | `sha256:b613eddf7f75942caef17f368f5fdab10246b695db9aa39295b82581e0f71f92` |
| Selection | `sha256:73aaaf3f63967d717ec41ae2970b53076f9e07b762f0505b1470e2aacf590186` |
| Manifest | `sha256:620c055a5d3c34edbacb6c37da4219c3c57a90d888a0c14023e26cb5e441a293` |
| Workflow | `sha256:d3029abd8e20df138a0d91ffd556f2d04f5629383af61d50a22dead5da49f108` |
| Package-scoped repository snapshot | `sha256:67066942ba63e8a215497afd052061ccf8c4ee3af59e8eb71b3dbc28bcd51ecd` |
| Prepared locator | `sha256:4586553e3ec4ea9727caa6ca57b070d1ab928dde65ab8dba666522fdf50fc869` |
| Run directory | `/root/proofgraph-runs/spider-graceful-exact41-batch1-causal-v2-20260823` |
| Preserved UI | `http://127.0.0.1:8777/` |
| Independent audit | **PASS** |

### Causal chronology

Ledger ordinals, rather than the digest-sorted `completed_action_kinds` field
in the terminal summary, give the chronological sequence:

1. Ordinal 0 retained leaf 0's initial memo and one-collision hint.
2. Ordinal 1 consumed that memo and hint and stopped honestly at 10,000,000
   DFS nodes.
3. Ordinal 2 consumed the prior memo, hint, and typed node-limit observation
   and retained a different one-collision hint.
4. Ordinal 3 took the route-distinct second DFS and again stopped at exactly
   10,000,000 nodes.
5. Ordinals 4--7 repeated the same initial DFS, causal refinement, and
   route-distinct second DFS sequence for leaf 1.
6. Ordinal 8 explored leaf 2 and emitted an exact certificate.
7. Ordinal 9 promoted the byte-identical certificate after both executable
   graceful-labeling verifiers passed.
8. Ordinals 10 and 11 prepared the exact Lean goal and obtained a passing
   kernel observation and checked leaf receipt.
9. Ordinal 12 emitted the root inconclusive report because leaves 0 and 1
   remained blocked while leaf 2 was Lean checked.

The two blocked leaves retained the following checked guidance and DFS facts:

| Leaf | Pass | Hint digest | Collision telemetry | Normalized early key | DFS observation |
| --- | --- | --- | --- | --- | --- |
| 0 | initial | `sha256:b3070909959079c21ca7d7ba1886e6fb592e2ab10709b9042e6f2d35c718b25d` | missing `[41]`, repeated `[7]` | `(7,26)` | `sha256:ecc17e45b2d130096e438f0744158a4fae6210293ad37d137106c4f724c78cd8` |
| 0 | refined | `sha256:40897c2499999513cb000da0220d76f491edb1b59dcc02e2db25d77d07c44c8b` | missing `[41]`, repeated `[6]` | `(2,36)` | `sha256:8ced326102da0d55f1ec7434fdd2e463fdb4d486fc09c23104baab58edf147b8` |
| 1 | initial | `sha256:77050ca37a7ccb9614e56199e6252a99dea7c838cb125c2b9ee102431e58c187` | missing `[39,41]`, repeated `[4,14]` | `(1,16)` | `sha256:a3d41b275d342f64764b28adf61602c4ae5ca0e4debc57a7188892f2a6c20219` |
| 1 | refined | `sha256:3127e7535efeccc58f87fe3735c37ec517a4f742dd6dcfa92d6b4c5bafb82487` | missing `[39]`, repeated `[19]` | `(1,30)` | `sha256:d6f6a4e37d8f318034f452a55a975ce0dea5bd6e59ef678e9a7410208d783bce` |

Every observation above says `configured_dfs_node_limit=10000000`,
`dfs_nodes_visited=10000000`, and `status=node_limit`. Independent replay
reproduced those results. In particular, the leaf 1 refinement improved the
near-labeling collision count from two to one, but neither hint became a
certificate.

### Exact leaf-2 result

Leaf 2 produced certificate
`sha256:fea875a9baecee5515865c139dd21c0c4fd18bfd504c61d83ec56e7ac527b332`
with deterministic vertex-order labels:

```text
[0,41,5,35,19,23,4,30,28,40,12,29,18,32,17,37,8,31,10,7,16,
 6,24,38,11,36,2,26,21,15,27,20,39,9,22,14,13,33,1,34,3,25]
```

Independent recomputation confirmed that these labels are exactly `0..41`
and that the 41 edge differences are exactly `1..41`. The promotion records
are:

- dual-check receipt:
  `sha256:81770756e6762f2a07e07f915fef95101f7a7c6295afcb7c7ebe63f4917329ad`;
- candidate route:
  `sha256:8a575dae41f13b7be565aeae7a355f58e84cf2edc482e4d40a1f014873dbf3d4`;
- Lean goal:
  `sha256:4aed11f81b778c62a348aa3d3cb07ce8c8ef43af8b9c0279e1b6f37ef9030090`;
- Lean observation:
  `sha256:b6154485fae75ec298307ab5f019d39b2066ab5bf332275d8171ca61ed6ed26a`;
- checked Lean receipt:
  `sha256:87c3388c2ac4554950b2f10117b470cbc86f79c331bd4307c6c7a1b516ad5aa2`.

The dual-check receipt binds the exact candidate bytes with
`primary_verified=true`, `independent_verified=true`,
`route=promoted-live-candidate`, and `dfs_nodes_visited=0`.

Lean exited zero and reported theorem
`ProofGraphSpiderExactBatch.leaf2Graceful` with the expected type:

```text
∃ certificate : ProofGraphSpiders.GracefulCertificate,
  ProofGraphSpiders.IsGraceful ProofGraphSpiderExactBatch.leaf2Spider certificate
```

Its axiom surface was empty and the forbidden escape-hatch scan found none.
The generated module paths retain the historical `GeneratedFourTwosFamily`
name, but the goal, theorem type, certificate, instance, and route bind the
correct leaf; the name is cosmetic.

### Terminal interpretation and resources

The exact root request
`sha256:e8b0da67b61428688197849700354a4ce6d3e5ff1506fbfe13492bba55b132bf`
and report
`sha256:e2bd4c2f8ce24d9d205419ddc99f5798df212269cb88e9145993beb85b798904`
contain the ordered inventory `blocked`, `blocked`, `lean-checked`, with
`terminal_inventory_complete=true`, `formal_chain_complete=false`, and
`result=inconclusive`.

| Terminal fact | Value |
| --- | --- |
| Campaign terminal | `sha256:9544c9031391991ef3781fec2164581f7d9b87afb39a578e5c71281720cbadc7` |
| Final frontier | `sha256:17f28b12462c6bf82b69d0779ccdf9f0247e09f0ec7a02f2542de1b7718c2448` |
| Root assessment | `sha256:05c045e5549359079a6e7a45529e71560c2a436ad43048d179becbec5d0a0e5c` |
| Terminal dossier | `sha256:8f269d210cd3271770156ff3ffcc7283663f86e9a617a305d035a7944b8db623` |
| Terminal-summary body | `sha256:265c9f721bff091c3a2b88be389fa33066ebbbd48df20ce483126bc8252c2c2c` |
| Stop reason | `no_actions` |
| Steps | 13 total: 8 completed, 5 inconclusive, 0 failed outcomes |
| Charged output | 161,467 bytes |
| Charged wall time | 18,049,726 ms |
| Actual service usage | 33m 17.147s wall, 41m 11.542s CPU, 4.8 GiB peak memory |

The five Codex observations retain 1,795,866 ms of measured CLI wall time, 64
tool calls, one recorded hosted web-search event, and 2,911,627 input tokens of
which 2,634,496 were cached. The four DFS actions took 44,469 ms measured in total.
The journal's `failed_steps=5` is the campaign's budget counter for the five
inconclusive outcomes; the terminal dossier separately and correctly reports
`failed_outcomes=0`.

## Batch 2: prospective disjoint campaign

### Frozen configuration

| Field | Value |
| --- | --- |
| Classification | `full-exact-spider-discovery-poc-exact41-batch2-v1` |
| Profiles, in leaf order | `(2,3,4,6,12,14)`; `(2,2,2,3,4,28)`; `(2,2,5,8,8,16)` |
| Campaign | `sha256:ba8761305ee86da80627562235bccb70304589d30ab9b5d749fc74d168ec26b6` |
| Selection pool | `sha256:b613eddf7f75942caef17f368f5fdab10246b695db9aa39295b82581e0f71f92` |
| Selection | `sha256:1cfc608129e75432d950ef83bb0555da452b021bca2b3dccb619c45ed9028ae9` |
| Manifest | `sha256:0cf55c06063604f4c8ba18a41c408918f41c69dd78a6c81aff6ddbf33debfd94` |
| Workflow | `sha256:85df53a709ab90477b37983d6ec4ab998ab90f154880b87111e2f04b3fbb5c3a` |
| Package-scoped repository snapshot | `sha256:94180bf3d1cd99ee007f23c6f3b2412baedb3ae29726f3585d66eed7423ace2d` |
| Prepared locator | `sha256:4cde704691d1e6e80e339684b8eecbba8093beb9a31c5f6707eef75e55f015c4` |
| Run directory | `/root/proofgraph-runs/spider-graceful-exact41-batch2-v1-20260823` |
| Preserved UI | `http://127.0.0.1:8778/` |
| Independent audit | **PASS** |

### Causal chronology and mathematical result

Ordinals 0--3 were leaf 0's initial exploration, first DFS, causal
refinement, and second DFS. Ordinals 4--7 did the same for leaf 1, and
ordinals 8--11 did the same for leaf 2. Ordinal 12 emitted the exact root
inconclusive report. Thus local failure did not suppress any later leaf.

All six hints are complete permutations of `0..41`, but none is graceful:

| Leaf | Pass | Hint digest | Collision telemetry | Normalized early key | DFS observation |
| --- | --- | --- | --- | --- | --- |
| 0 | initial | `sha256:761475989cfed9708ed94731612fbbbdb4d88a00df34f2b35c2f84f6769b424f` | missing `[40]`, repeated `[4]` | `(0,41)` | `sha256:ec30bfedb356cd76e7b89eefcd4a58feec1acb230b5f7d8f125e1c430679c628` |
| 0 | refined | `sha256:6ef5c008b72a19f3c92b574cd125843a4c1eed44bb9598b9ba852c8d45bba44b` | missing `[14,37,41]`, repeated `[7,9,16]` | `(0,39)` | `sha256:492794eb59d8a25f60744d608bc5d2e13ee0ad575a78e2c7c723a152fedf7a97` |
| 1 | initial | `sha256:3d0ff05802fb27533b8271eb58c234b23ee354b4c2353e76f1ecbe9709e8c462` | missing `[40]`, repeated `[15]` | `(3,34)` | `sha256:a4ce16de3d48616853626f3408acaefd8d0dc9765d156e7e5d8451d681dbd50f` |
| 1 | refined | `sha256:00e9a84cd411d1d9c71ffb45e34a8f5dcc747622bda14953da404aa9e2eb4943` | missing `[39]`, repeated `[11]` | `(0,41)` | `sha256:1bd36b7fb581678df7ffebaabe436413b7c00e8812bdc1ce1b21dc2beb7934e2` |
| 2 | initial | `sha256:8fb083952b053bacb08ab969c0dfa5b1a23a5cb03b0fc434f92bf652463bd916` | missing `[41]`, repeated `[2]` | `(0,34)` | `sha256:6649a34911c750c7474706e4992475d868a3cb31cc09754bd13bb54db3146f7a` |
| 2 | refined | `sha256:0f53817c9f22af73f13f72ae3482972a5afe8e10df80c665359cc035954f3e6f` | missing `[41]`, repeated `[2]` | `(0,35)` | `sha256:6d399c1a2d92dc8df1c61cdd34dc11dd56b4c8ea945197859b97808db998a11d` |

A separately written replay reconstructed all three graphs, recomputed every
hint's permutation and edge-difference multiplicities, and reran all six DFS
traversals. Every run reproduced `status=node_limit` after exactly 10,000,000
nodes with no candidate. The campaign therefore performed 60,000,000 bounded
DFS visits without claiming exhaustion or nonexistence.

No candidate-certificate, promotion, candidate-route, Lean-goal,
Lean-observation, Lean-receipt, assembly, skeptic, or final-proof-audit action
or payload exists in this campaign. That absence is the correct fail-closed
behavior: the Lean and assembly route was unreachable because no leaf had an
exact certificate.

### Symmetry and guidance-quality finding

The causal machinery worked, but batch 2 exposed that the present novelty
criterion is weaker than mathematical novelty:

- Leaf 0's refinement deliberately worsened from one collision to three in
  order to change the early route key.
- Leaf 1 retained one collision while changing both the missing/repeated
  difference and early key.
- Leaf 2's refinement swapped the complete vertex-label blocks of two equal
  length-2 arms. This graph automorphism preserved the exact difference
  multiset while changing the key from `(0,34)` to `(0,35)`, so it qualified
  for another 10,000,000-node search.

These are honest and route-distinct under the frozen rule, so they are not
campaign-integrity defects. They are strong evidence that a future search
policy should compare guidance modulo instance automorphisms or bind a richer
traversal-prefix identity. The current two-entry `(hub, first arm-0 vertex)`
key proves that an early choice changes; it does not prove that the new route
is mathematically non-isomorphic or higher quality.

### Terminal interpretation and resources

The exact root request
`sha256:9f446c4a7e746b4877517f78c4d72a8dd2e112086a71f317eb308b36d9be0018`
and report
`sha256:ca34e08f517d72d67fcc1eaf3333cdcde38d31cfe742b9409ed8c21079bd5e89`
replay to the ordered inventory `blocked`, `blocked`, `blocked`, with
`terminal_inventory_complete=true`, `formal_chain_complete=false`, and
`result=inconclusive`.

| Terminal fact | Value |
| --- | --- |
| Campaign terminal | `sha256:cdaf0cd33b934b27e870c102c48312568ba58cc5ddc314eb8818d667c664e17a` |
| Final frontier | `sha256:177191d80f7fbf9a6f060943ed3c07bb80ae5aed542c2cdcea64e1e7a8f73f9c` |
| Root assessment | `sha256:d024a5a42807b1cd5281824f15c4dd16a3c1c8773cfd250fdb366ec9ae4b4c53` |
| Terminal dossier | `sha256:df90cf44eacb825c16a0093212995834edf2bb8c5d608ba0df455dd1df2d66cf` |
| Terminal-summary body | `sha256:11fd8bae0d97366b770f28c17a3aebaee78e3ed153187539805ba39bc7b4b525` |
| Stop reason | `no_actions` |
| Steps | 13 total: 6 completed, 7 inconclusive, 0 failed outcomes |
| Charged output | 158,155 bytes |
| Charged wall time | 21,665,252 ms |
| Actual service usage | 30m 22.861s wall, 26m 56.624s CPU, 1.4 GiB peak memory |

The campaign service exited successfully with zero restarts; the retained
operational evidence shows no out-of-memory event.

The six Codex observations retain 1,601,574 ms of measured CLI wall time, 62
tool calls, zero recorded hosted web-search events, and 1,962,821 input tokens
of which 1,721,600 were cached. The six DFS actions took 65,241 ms measured in
total. As in batch 1, `failed_steps=7` counts the seven inconclusive outcomes;
the dossier reports zero actual failed outcomes.

## Network and telemetry interpretation

Internet access was enabled for every live model node. The retained invocation
records bind both `permissions.proofgraph_worker.network.enabled=true` and
`web_search=live`.

The nested Codex CLI telemetry counts hosted web-search events. Batch 1
leaf 1 initial exploration recorded one request and cited the Ball State thesis
[*New classes of graceful spiders and related computational
results*](https://cardinalscholar.bsu.edu/items/62190c34-7f30-460a-b193-795ecd9af5e5).
It did not import an external labeling.

The count is not a complete egress meter. Batch 1 leaf 1 and batch 2 leaf 2
both downloaded the public PyPI `z3-solver` wheel through shell commands while
their hosted-search counts did not reflect those transfers. Both first hit the
same missing-`libstdc++` import error. Batch 1 downloaded and unpacked a Debian
C++ runtime inside its disposable workspace, imported Z3 successfully, and
ran bounded solver attempts that ended inconclusively. Batch 2 left the import
gap unresolved and retained no solver-derived claim. The honest conclusions
are therefore:

- zero means no hosted-search event observed by the current counter, not
  proof that the process made no outbound connection;
- the outer `ResearchNodeTelemetry` deliberately imports Codex runs with null
  wall/tool/network fields and `measurement_state=unmeasured_external_import`;
  the detailed measured counters live in the retained
  `CodexRunObservation`; and
- a distributed worker should meter egress at the sandbox or network-proxy
  boundary if complete network accounting is required.

After the campaign was terminal, a no-model runtime diagnostic in the repaired
production nested sandbox made a fresh download from the same PyPI URL and
filename,
`z3_solver-5.1.0.0-py3-none-manylinux_2_27_x86_64.whl`. The batch-2 download
bytes were not retained, so this is not a byte-for-byte replay claim. The
diagnostic exited zero in 850 ms, printed
`proofgraph-z3-wheel-import:5.1.0`, and had empty stderr. The exact stdout
digest was
`sha256:f5ba07c8a61c692ff9cf3d4ab607d27991c64afa416a63978ad41fae5eee0cac`.
This diagnostic ran no model or solver search and changed no campaign state;
it establishes only that the subsequent sandbox runtime repair closes the
observed native-library import gap. It does not retroactively add solver work
or a candidate to batch 2.

The campaigns' correctness does not depend on the missing count. Worker
outputs and cited-source claims remain retained and digest-bound; every
promoted mathematical object remains independently checked.

## Replay and integrity evidence

Both ledgers contain 107 canonical records: two seed records, eight component
records for each of 13 steps, and one campaign terminal. Each observation
append index contains exactly the 107 records from its corresponding ledger;
both SQLite integrity checks pass and their foreign-key checks are empty.

The later pre-transport review found that the exact-spider preparation delta
had incorrectly expected a newly returned source archive to exist in
coordinator ordinary CAS before completion acceptance persisted it. A previous
distinct-store component test manually preloaded the returned source and goal,
so it established self-contained transport bytes but masked this ordering seam.
The adapter now derives from the checked submission payload and its
digest-bound `LeanGoal`; the normal acceptance path then quarantines and
materializes those exact bytes. A new distinct-store regression begins with
both worker outputs absent from both coordinator namespaces, accepts the
completion, checks quarantine and ordinary-CAS materialization, and proves the
successor Lean action resolves the source. This deterministic post-campaign fix
changes coordinator-derivation identity but does not alter persisted replay of
the terminal live results. Reproducing the old derivation remains pinned to
`e12d8b6`, and old open work could only be completed with that identity. The
post-repair checkpoint `c4c94b6` passed the full repository gate: 1,776 tests
in 4,394.719 seconds, `OK`, with two deliberate opt-in skips.

The `Prepared locator` and `Terminal-summary body` digests above hash the
canonical JSON body, excluding the files' single trailing newline.

Batch 1 retained 60 ordinary and 59 quarantine blobs. Batch 2 retained 59
ordinary and 64 quarantine blobs. Independent audits checked content hashes,
component bindings, journal order, deterministic proposal/check/delta replay,
and the authority constants. Batch 1's 13 selections and deltas reproduced
byte for byte, and its mathematical certificate and Lean receipt were checked
independently. Batch 2 likewise reproduced all 13 proposals, decisions,
retained check outcomes, derived deltas, charged step terminals, and the final
`no_actions` terminal exactly. Its six hint/DFS pairs and root report were also
independently recomputed from raw bytes.

Every campaign, journal, root-report, assessment, candidate-route, Lean, and
observer record remained authority-inert. The terminal dossiers say
`certification_status=not_certified` and
`mathematical_status=not_determined`.

## Terminology that must not overstate the result

The generic research checker verdict `valid_candidate` means that the output
is an accepted, checker-valid research result for its action. It is not
synonymous with “valid graceful-labeling certificate.” In batch 2 all six live
memo-and-hint bundles receive that generic verdict even though all six hints
have collisions and the campaign contains zero certificates. Consequently the
generic terminal counter `valid_candidate_checks=6` must be displayed as six
checker-accepted steps, not as six mathematical candidates or a count of
individual output blobs.

Likewise:

- `node_limit` means only that one ordered prefix of the finite search tree was
  explored;
- `failed_steps` in the aggregate budget includes inconclusive steps and is
  not the count of crashed workers;
- a passing batch-1 Lean leaf proves only that exact selected leaf;
- `no_actions` means the adapter had no remaining action after constructing
  the complete terminal inventory, not that the universal graceful-tree
  problem was exhausted; and
- absence of assembly, skeptic, and final-audit records is expected whenever
  fewer than three leaf receipts exist.

## What the experiments establish

The campaigns establish the intended single-machine POC behavior:

- all selected leaves remain schedulable after local node limits;
- model memos, hints, DFS observations, refinements, and successor actions are
  causally and semantically bound;
- a refined route cannot silently replay the same frozen early key;
- exact candidates cross a byte-identical dual-check boundary and can reach a
  source-transported Lean check;
- partial mathematical success does not trigger an invalid assembly; and
- a complete selected-leaf terminal inventory with blocked routes produces one
  authority-inert root inconclusive report whose persisted history remains
  replayable; reproducing its derivation remains pinned to the live identity.

They do not exercise a remote queue, leases, message redelivery, remote CAS,
worker authentication, or coordinator fencing. They therefore close the
planned local live-campaign gate, not the distributed implementation itself.
The next distributed POC should preserve this exact single-writer evidence
boundary while moving only authority-inert worker execution across the
transport, as described in
[`DISTRIBUTED_READINESS.md`](../design/DISTRIBUTED_READINESS.md).
