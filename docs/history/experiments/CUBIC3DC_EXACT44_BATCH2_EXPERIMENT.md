# Cubic 3DC exact order-44 batch-2 experiment

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

This note records the first two runs over the frozen order-44 batch-2
Hoffmann--Ostenhof cubic 3-decomposition package.  V1 exposed two run-blocking
handoff defects and stopped before assembly.  The narrowly corrected V2 run
completed the full live-discovery-to-audit chain without a finder fallback.

This is a research POC result for three exact finite labeled graphs.  It is not
a proof of the universal conjecture, a completeness claim about the House of
Graphs selection, or a core certification record.

## Result-free problem freeze

The exact objective is the conjunction that each of HoG 25159, 31145, and
31147 has a decomposition into a spanning tree, a matching, and a 2-regular
subgraph.  Each graph has 44 vertices and 66 edges.  The IDs were the first
three entries under the frozen objective rule in a 31-ID official House of
Graphs query result; no certificate finder was run before the package was
committed.

- Problem ID:
  `hoffmann-ostenhof-3-decomposition-exact-hog-44-batch2-v1`
- Freeze commit: `beb58879d3f2af6fbfe15667aa262bd8539c5059`
- Exact manifest payload:
  `sha256:978e9031076568b9132c1c442be6e43c5149134b4577e45fbe67b63ccb93e4eb`
- Selection query:
  `sha256:c8862e7f241138d33062dab7574e3ab028b67582fbc9a6f1cc841843b82e3033`
- Selection pool:
  `sha256:b8651d7043e41e0bfae15af334752a7c0268b1d40229cbcfc4cf0f021e0f6630`

The live House of Graphs records and a fresh official query were checked
against the frozen bytes before discovery.  The result-free gate passed its
full pre-run test and Lean-build surface.

## V1 diagnostic run

### Frozen launch

- Date: `2026-08-22`
- Repository commit: `beb58879d3f2af6fbfe15667aa262bd8539c5059`
- Campaign:
  `sha256:b0f97c1be3cc7cfc5ba62b7a80ad73e9fe92458ed534cf00413abcbde8c3c8c3`
- Repository snapshot:
  `sha256:1b54afd791cb468df034ac048317825679460ed0dc3cab62798d1988daa0ddf0`
- Live boundary manifest:
  `sha256:690d4e06fcbe3eb93d16537c4b187b0346a423948bf967a46398c4743db3dbd0`
- Clean Lean base:
  `sha256:ff2ceef959c204aea8d5c5eb48f5cefc3e7304900a163a2ba104fe3528e3fdf5`
- Model: `gpt-5.6-sol`
- Model command network: enabled and unrestricted; hosted web search: live

The retained run is
`/root/proofgraph-runs/cubic3dc-exact-hog44-batch2-v1-20260822`.

### What V1 found

All three live nodes found semantically valid certificate bytes:

- HoG 25159 emitted a valid memo and candidate.  The candidate payload
  `sha256:8684effe88b723b5bcb1cf27590af7ac3ca9dafe611a29ee67333094055f793a`
  was promoted byte-identically.
- HoG 31145 emitted a dual-valid candidate with payload prefix `d25e7a`, but
  encoded the memo's `body` as a JSON object rather than a string.
- HoG 31147 likewise emitted a dual-valid candidate with payload prefix
  `5de0e8` and an object-valued memo body.

The latter two submissions were correctly rejected as whole live-stage
outputs.  Their candidates were quarantined rather than silently detached
from malformed memos.  ProofGraph then recorded the explicit null-candidate
memo and MILP finder fallback routes for those two graphs.  Manual unchanged
replay confirmed that both quarantined live certificates pass the primary and
independent Python semantics; the failure was solely at the causal wire
boundary.

HoG 31145's fallback certificate completed Lean replay.  The promoted HoG
25159 certificate and the HoG 31147 fallback certificate both reached the
generated `decide` proof and failed at Lean's default maximum recursion depth.
Each failure occurred after about 12 seconds with a normal memory envelope;
this was not VM compute exhaustion or an out-of-memory event.

V1 therefore stopped fail-closed with `stop_reason=no_actions`, 11 completed
steps, four failed steps, and no assembly, skeptic, final audit, or root
readiness assessment.  It retained four claims, 19 artifacts, 11 assessments,
five edges, and 16 observations.  The driver wrote the exact terminal summary
and then deliberately returned failure because the final audit was absent.

### V1 live telemetry

| Scope | Result | Worker-reported wall time | Tools | Network | Input / cached tokens | Output tokens |
|---|---|---:|---:|---:|---:|---:|
| HoG 25159 | valid live handoff | 205,930 ms | 16 | 0 | 352,994 / 282,880 | 8,695 |
| HoG 31145 | invalid memo shape | 306,691 ms | 20 | 1 | 499,096 / 449,280 | 9,303 |
| HoG 31147 | invalid memo shape | 181,649 ms | 18 | 1 | 387,612 / 323,328 | 7,475 |

The three live nodes reported 694,270 ms of retained worker wall time, 54 tool
calls, two network requests, 1,239,702 input tokens (1,055,488 cached), and
25,473 output tokens.  The terminal campaign charged 10,854,993 ms because
each external call conservatively carries its complete one-hour envelope.

## Run-driven corrections

Commit `12fb77e2721f94d16bebf30f4358a1b1b63b0a79` made only the two
changes justified by V1:

1. The live exploration and skeptic contracts now require `body` to be one
   nonempty JSON string, explicitly forbid an object or array, and instruct
   the worker to parse the final output back and check the type before hashing.
   The strict decoder and fallback behavior were not relaxed.  The live
   prompt, implementation, and source-closure identities moved to `@5`.
2. The generated certificate-acceptance theorem scopes
   `set_option maxRecDepth 10000 in` directly around its finite `decide`
   tactic.  Time, memory, audit, and assembly limits remain unchanged.  The
   Lean profile moved to `exact-hog-44-batch2-lean-poc@2`, changing both the
   executor and checker identities.

A read-only retained-certificate probe made the bound empirical: 500 failed
for both V1 certificates, 560 passed both, and 10,000 passed them in about 8.7
seconds with only `propext` in the axiom report.  The larger finite ceiling
leaves margin for a different valid certificate's reduction shape while
remaining theorem-local.  No order-44 certificate bytes were added to the
repository.

The complete cubic regression gate passed 64/64 tests in 313.840 seconds,
including real sealed Lean compilation, the composed causal campaign, both
semantic checkers, and the new malformed-body and bounded-renderer tests.

## Corrected V2 launch

- Date: `2026-08-23`
- Repository commit: `12fb77e2721f94d16bebf30f4358a1b1b63b0a79`
- Campaign:
  `sha256:c40b3aa5c4668398c0edd0fe4ca2321095df2b08bbae1a90652c6516a3c4c597`
- Repository snapshot:
  `sha256:5b81274a73bab94019948f8d5699acc362b5ada2d96bb207e5dcdc22444d3579`
- Live boundary manifest:
  `sha256:82d07b5314b70579c52f22f09444c86d8592f4e2c0e1db8ea32fc3ef5d660293`
- Plan payload:
  `sha256:ade2edf18c226b7fa42419e0ce5836acc4fdcfac977e6cb3678cd4597806dcfb`
- Initial state:
  `sha256:3feeee953af8be2d9ebdfa618baf37de759c22471cff950ca14b3dbf1b171d4d`
- Clean Lean base:
  `sha256:ff2ceef959c204aea8d5c5eb48f5cefc3e7304900a163a2ba104fe3528e3fdf5`
- Model: `gpt-5.6-sol`
- Model command network: enabled and unrestricted; hosted web search: live

The retained run is
`/root/proofgraph-runs/cubic3dc-exact-hog44-batch2-v2-20260823`.  Its
wrapper driver has SHA-256
`c220101705717ba59795641a54e0775ab404787cb6a98fcfc75167bb87a7a254`
and verifies the retained V1 base driver before loading it.

## V2 outcome

V2 sealed with `stop_reason=no_actions` after the intended 12 selected steps:

```text
3 live explorations -> 3 byte-identical promotions -> 3 Lean leaves
                    -> Lean assembly -> live skeptic -> final audit
```

All 12 checks were valid.  There were zero failed steps, zero invalid or
unchecked attempts, three promotions, and no finder fallback action, including
among unselected proposals.  The terminal graph contains four claims, 34
artifacts, 12 assessments, nine research edges, and 20 observations.

### Live discovery and causal promotion

| Graph | Live strategy | G / R / B | Memo payload | Candidate payload |
|---|---|---:|---|---|
| HoG 25159 | incident-pattern CSP with rollback union-find | 43 / 16 / 7 | `sha256:08385ec97a7394cd129c3159908a3af9f047e29b381172bba17e579b8d2d5882` | `sha256:5db7472467fe2b947ee74ec44a37fa43aeded453c48fc51ac99e87ab169bc9ab` |
| HoG 31145 | red-cycle enumeration, forced matching size, residual green-tree check | 43 / 17 / 6 | `sha256:b1e8887d134c997791463d8540120ca46ce4655e222842444c8e44b21646bb2d` | `sha256:05c70dd57fd7e0256a3c9ea171a00e6cebeb9d608b290f8daf2853c2c19f3807` |
| HoG 31147 | cycle enumeration plus randomized fixed-size matching search | 43 / 7 / 16 | `sha256:20f1425fcea00b2120231d03a9ace7e409156bc1fe6d0152f2b89b9be841d2f0` | `sha256:cb1409fd51ccfd4c2d054e77a5c14d4242dbdbbb10fcc8cab3249acec18cd1ee` |

Every memo parsed with a string body and exactly bound its candidate payload.
The primary and independent Python semantic checkers accepted all three
candidates.  Each certificate artifact has the corresponding candidate as its
sole parent and retains the same payload digest and exact bytes.  Thus the
mathematical work performed by each live node is the work consumed downstream;
no static result was substituted behind the memo.

### Formal chain and skeptic

All four Lean executions passed under the pinned toolchain
`sha256:41756b25fd49f6c2163465447794b117539406bff8af2737ea2f9e8b0a65692c`.
Their independent audit reports contain no escape-hatch tokens and list only
`propext`:

| Goal | Raw Lean time | Full checked step |
|---|---:|---:|
| HoG 25159 leaf | 8,895 ms | 30,295 ms |
| HoG 31145 leaf | 8,791 ms | 30,072 ms |
| HoG 31147 leaf | 8,892 ms | 30,153 ms |
| Three-leaf assembly | 16,398 ms | 57,032 ms |

The assembly theorem
`ProofGraphCubic3DC.Experiment.exactHog44Batch2_hasThreeDecompositions`
uses all three leaf receipts exactly once and in frozen order.

The live skeptic received 26 digest-bound inputs and returned a 5,742-byte
string body, `disposition=clear`, and `blocking_issues=[]`.  The retained
report records that it decoded the three graphs, checked certificate semantics
and ranked green-tree witnesses, matched the generated Lean statements and
assembly, and found no cross-splice or omitted leaf.  Its report payload is
`sha256:c304b0c6e5a1d57411c2122d15d5cbb4892d609b3d9a1b97eea6a18b110c9c0f`.

The deterministic final audit binds the assembly and skeptic artifacts.  It
records `formal_proof_checked=true`, `structurally_complete=true`, and
`ready_for_certification=true`; its artifact digest is
`sha256:fe38e46b04e90b5299cb6612ffefa8fcd5ad3f61e91415decad5ccc10a7340de`.
The corresponding root assessment is
`sha256:9d4e32e984a6e503ff3f6d3fb47756b64b8426991479beaccc77793b9f098562`.

### V2 live telemetry

| Stage | Scope | Worker-reported wall time | Tools | Network | Input / cached tokens | Output tokens |
|---|---|---:|---:|---:|---:|---:|
| exploration | HoG 25159 | 883,095 ms | 33 | 1 | 1,272,632 / 1,202,688 | 14,814 |
| exploration | HoG 31145 | 180,981 ms | 16 | 1 | 439,559 / 368,640 | 7,863 |
| exploration | HoG 31147 | 314,432 ms | 18 | 1 | 361,710 / 300,032 | 8,120 |
| skeptic | campaign | 108,849 ms | 8 | 0 | 350,002 / 263,680 | 5,362 |

Retained worker telemetry totals 1,487,357 ms (24m47.357s), 75 tool calls,
three network requests, 2,423,903 input tokens (2,135,040 cached), and 36,159
output tokens.  Adding measured deterministic stages gives 1,651,425 ms
(27m31.425s).

The campaign's charged total is 14,564,068 ms: four complete 3,600,000 ms
external envelopes plus 164,068 ms of deterministic work.  This conservative
accounting is not actual elapsed time and does not indicate VM pressure.

## Observer and retained-state validation

The UI at launch time was `http://127.0.0.1:8773/`.  It contains 21 proposed
action nodes and distinguishes them from the 12 selected executions.  All 39
artifact-parent references resolve across 34 artifacts, and the artifact graph
is acyclic.  All 112 retained CAS blobs, including 48 quarantine blobs, hash
to their content addresses.

The raw campaign terminal, canonical terminal summary, locator, and UI replay
agree on:

- terminal:
  `sha256:8a78293afc3f324b1e5709a81b00da25498f1e837be3374163aeabb58f4d0305`;
- head step:
  `sha256:7a1c1044980e3c7b85912c617752f003fc6d55841fcac79202c034ad2dd496c2`;
- final frontier:
  `sha256:794641176dc5456dc954b517c5d0d39cf6739f920e81f3d116ab49db4fee5540`;
- terminal summary payload:
  `sha256:4db521d44155e4a191106825ce421a8af7ab9ccf873e27e844ea62ec1d1e9412`.

Running the pinned driver again produced no actions and reproduced the locator
and terminal-summary bytes exactly.

## Interpretation and next feedback

This run establishes the complete POC path for a new frozen exact batch:
internet-enabled live research can publish candidate bytes, strict independent
checks can preserve their causal identity, generated Lean can replay the
finite claims, and an independent live skeptic plus deterministic audit can
complete the research workflow without manufacturing proof authority.

The terminal dossier deliberately remains
`certification_status=not_certified`, `mathematical_status=not_determined`,
`authority=observational_non_authoritative`, and `authority_effect=none`.
Neither the live nodes nor the final audit create universal closure.  The root
claim is only the finite three-instance conjunction.

The main run-driven improvements to carry forward are experimental rather than
production hardening:

1. Surface in-flight worker/tool progress in the UI.  The 14-minute first
   exploration was active, but the durable ledger necessarily showed only a
   selected, not-yet-committed action until its atomic result arrived.
2. Promote reusable search-method memos (cycle-system plus matching, or the
   incident-pattern CSP) as explicit strategy inputs for later nodes without
   treating them as certificate authority.  This is also the natural bridge
   to a distributed shared pool.
3. Preserve the exact causal promotion, independent replay, skeptic, and
   authority-inert audit topology when moving from one VM to coordinated
   workers.  V2 supplies a successful single-VM reference trace against which
   distributed scheduling and reuse can be compared.
