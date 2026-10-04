# Six-arm graceful-spider preparation

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

Status: the exact `S(2,2,2,2,2,2)` production-infrastructure calibration is
technically complete and remains PREAPPROVAL. The universal target is still
unresolved, but twelve durable authority-inert structured research rounds have
now been retained. Later isolated report and Lean checkpoints extend through
round 35 without becoming campaign authority. None is semantically approved or
activated, and this is not preregistration or a claim that the open problem has
been solved.

Checked: 2026-08-15.

## Provisional target

For integers

```text
2 <= l_1 <= l_2 <= ... <= l_6,
```

let `S(l_1,...,l_6)` be the tree with one hub and exactly six arms. Arm `i`
is a path of `l_i` edges from the hub. With

```text
M = l_1 + ... + l_6,
```

the provisional universal target says that every such spider has a bijection
from its `M + 1` vertices to `{0,...,M}` whose edge differences are exactly
`{1,...,M}`.

Its exact negation is the existence of one sorted six-tuple with every arm
length at least two for which no such labeling exists. Failure of a heuristic,
timeout, node limit, or exhaustion of a restricted normal form is not that
negation. A negative result would require a complete encoding of all labelings
and an independently replayable UNSAT certificate.

This wording deliberately means six total arms, all nontrivial. It does not
mean six nontrivial arms together with an arbitrary number of pendant leaves.
The eventual universal campaign package must freeze that distinction in its sourced
statement, executable model, Lean signature, scope, and counterexample schema.

## Literature boundary

The current primary sources still treat the universal six-arm case as open:

- Panpa, Imnang, and Wasuanankul prove gracefulness for spiders with at most
  five total legs in
  [*Graceful Labeling of Spider Graphs With at Most Five Legs*](https://doi.org/10.1155/jama/5826777)
  (2025). Their theorem does not provide the stronger hub-pinned statement
  needed by the reduction below.
- Bahls, Lake, and Wertheim prove several families with equal or nearly equal
  arm lengths in
  [*Gracefulness of families of spiders*](https://doi.org/10.2140/involve.2010.3.241)
  (2010). Consequently many six-arm profiles are already known even though
  the universal class is not.
- Shan and Zhong prove fast-growing-arm and short-arm families in
  [*Graceful Labeling of Two Families of Spiders*](https://arxiv.org/abs/2605.14295v2)
  (2026). These cover additional six-arm subregions, not every sorted
  six-tuple with entries at least two.
- Dumitru and Nacu explicitly identify six arms as the first uncovered
  arm-count case in
  [*Alternating Extremes in Graceful Labelings of Full Binary Trees and Spider Trees*](https://arxiv.org/abs/2607.12597v2)
  (2026). Section 3 reports checked positive labelings for every six-arm
  profile with total length at most 34 and gives the reduction target used
  below. Those computations are finite evidence, not a universal proof.

There are broad preprints claiming the full Graceful Tree Conjecture, including
[arXiv:2202.03178](https://arxiv.org/abs/2202.03178). Later 2025--2026 primary
sources continue to describe the tree and all-spider problems as open. An
eventual frozen literature review must record and adjudicate that conflict; it
must not silently omit the claimed proofs or silently treat them as accepted.

This section is a live literature audit, not an archived snapshot. Before any
campaign activation, exact source versions and licenses must be archived,
hashed, and reviewed again for intervening results.

## Reduction target

Dumitru--Nacu Proposition 3.8 proves the conditional statement:

> If every five-arm spider admits a graceful labeling with hub label zero,
> then every six-arm spider is graceful.

Ordinary five-arm gracefulness is insufficient because it does not pin the
hub. Their safe-zone construction places a longest arm using the largest edge
differences and leaves a contiguous interval of vertex labels for the other
five arms. The more precise residual problem asks for an offset hub-zero
labeling: the hub has normalized label zero, the non-hub labels are
`{c+1,...,c+s}`, and the five arms collectively realize differences
`{1,...,s}`. This is a useful typed auxiliary target, but it remains a
conditional reduction rather than the root theorem.

The first research use of that reduction was falsification-first: it tested
the hub-zero and offset auxiliary statements on small profiles before
investing in a universal proof architecture. A counterexample to an auxiliary
statement refutes only that proof route, not graceful six-arm spiders.

## Phase boundary and implementation path

ProofGraph is presently in Phase 2. The roadmap permits graph-family
representations, exact predicates, witness formats, canonical generators, and
independent validators now. A prospective campaign on an open target belongs
to Phase 6, after the architecture, benchmark corpus, acceptance policy,
knowledge snapshot, and evaluation protocol are frozen.

The safe progression, with the current development status, is:

1. **Done locally:** implement a strict canonical six-arm instance model and
   deterministic graph encoding;
2. **Done locally:** implement a digest-bound graceful-labeling certificate
   plus genuinely independent checkers;
3. **Done locally:** add a bounded positive search whose outcomes distinguish `found`, reported
   `exhausted`, and `node_limit`; only `found` carries a locally checkable
   candidate, while exhaustion remains untrusted producer telemetry;
4. **Done as an exact technical calibration:** run repository-withheld
   `S(2,2,2,2,2,2)` discovery under the bound production executor through
   primary, independent, and candidate-specific Lean validation, complete
   reproduction, eligible closure, deterministic resume, and durable reopen.
   Its package remains PREAPPROVAL and the result is singleton-only;
5. **Partial:** reproduce known small positive cases, then separately model the
   hub-zero and offset-five-arm auxiliary predicates. The exact pinned
   CaDiCaL `S(2^6)` positive chain now replays through two executable routes
   and a solver-witness-specific Lean theorem. A source-only PREAPPROVAL
   singleton package now fixes that exact ground proposition while remaining
   loader-ineligible. The restricted five-arm hub-zero predicate and exact
   Safe Zone assembly obligation are modeled in Lean. The assembly obligation
   is now proved there, but the five-arm predicate remains open and neither
   has ProofGraph promotion or status authority;
6. **Partial, authority-inert:** add a complete proof-producing SAT/UNSAT path
   before accepting any finite negative conclusion. Exact encoding, solver,
   normalization, Python/C/Lean replay, formal composition, compound candidate,
   and streaming primitives exist. A source-only PHP(5,4) calibration fixes the
   future compound receipt surface and runs the local C route, but its generated
   exact-byte Lean theorem remains unexecuted after the bounded probe; executor
   receipts, production resource integration, and root-scoped authority do not
   exist;
7. **Done as authority-inert planning:** create a source-only universal
   frontier that keeps literature regions, conditional reductions, bounded
   observations, candidate scopes, and LLM strategy actions distinct. It has
   no package policy, locks, authority, core records, or `ClaimStatus`;
8. **Started as an authority-inert research pilot:** retain open-ended LLM
   outputs at an opaque byte/provenance boundary and attach them to an
   unresolved proof graph. Three initial nodes expose the conditional
   hub-zero/Safe Zone route; three round-two nodes sharpen that frontier into
   seven exact downstream routes; and two round-three nodes prove the Safe-Zone
   formal obligation in Lean and the `Q(q)` mathematical slice on paper;
   seven round-four nodes develop and formalize the endpoint and residual
   constructions; and five round-five nodes close the researched `C(p,q)`
   subfrontier and isolate the exact `TopFivePathCover` core; and five
   round-six nodes identify the rooted strong-beta form, prove one
   research-level branching family, formalize one of its rays, and reduce the
   interior-endpoint premise to a central band; and four round-seven nodes
   formalize every raw finite zipper word and five simple sorted rays, add the
   all-even and complement-refresh families, and synthesize a typed
   positive-witness frontier; and five round-eight nodes formalize generic
   sorting for every generated `F` word, generic complement refresh and the
   `G` and `H` rays, discover `H` at paper level, and revise the typed
   positive-witness frontier; and four round-nine nodes retain K discovery and
   formalization, the complement-refresh obstruction and J discovery, and J
   formalization without creating a revised typed frontier; seven round-ten
   nodes retain the reviewed long-tail, terminal-J forest, inverse, and
   complete-c3 paper/Lean outputs; and six round-eleven nodes retain the
   fixed-endpoint, `c>=4`, finite-carrier, `U`-ray, and balanced-orbit outputs.
   All eleven rounds create no validation, closure, or status records;
9. **Not started:** only at the Phase 6 gate, refresh and freeze the literature
   and semantic triangle, preregister the campaign, obtain digest-bound human
   approval, and activate the open target.

Work done before that freeze is a development pilot. Because the target has
already been selected and has shaped framework development, it must not later
be presented as an untouched prospective evaluation or counted in the primary
Phase 6 cohort. It may still become a separately disclosed, preregistered
mathematical campaign after the gates are met.

The proposed negative SAT/UNSAT evidence schemas, independent LRAT replay
boundary, streaming-storage prerequisite, and graph-to-CNF theorem obligation
are spelled out in [`SAT_LRAT_ADAPTER_DESIGN.md`](../../reference/SAT_LRAT_ADAPTER_DESIGN.md).
Small strict DIMACS/model and Python LRAT conformance components now exist,
and a third clean-room C11 implementation locally replays the same LRAT
profile. An isolated Lean 4.32.2 exact-byte/kernel intersection now derives
small fixture UNSAT theorems. A pinned CaDiCaL 3.0.1 producer profile and
deletion-only LRAT normalizer pass local PHP and R33/K6 conformance. Full
materialized-source/toolchain verification and the exact offline rebuild also
pass. Executor-issued solver build/run receipts, C/Lean receipt
integration, validator/receipt integration for the new descriptor-pinned
streaming CAS, concrete per-instance parser/LRAT proof discharge,
root-scoped compound receipt binding, and the negative-authority path remain
implementation work rather than an existing negative campaign capability. An
isolated Lean bridge now provides the generic conditional composition from exact
strict-and-kernel LRAT acceptance to nongracefulness of one exact spider and
the consequent negation of the explicit universal target.

A separate source-only PHP(5,4) receipt foundation exercises one exact
problem-specific compound locally. Its C route executes without issuing a
receipt; its generated dynamic Lean theorem remains unexecuted because the
bounded kernel probe did not finish. Neither local route is policy-authorized.

## Exact production-calibration checkpoint

The locked `proofgraph.spiders.discovery.calibration.s2x6` package covers one
existential proposition only: the exact deterministic
`S(2,2,2,2,2,2)` instance has a graceful labeling. Its bounded producer is
repository-withheld: it receives no artifact inputs, and the production
sandbox gives it no published-package or ProofGraph-repository read path.
Ambient runtime bytes remain readable, so the isolation receipt explicitly
sets `ambient_runtime_content_frozen=false` and `originality_claimed=false`.
Search exhaustion, node limits, and failures remain inconclusive. The exact
taxonomy is in [`CALIBRATION_INTEGRITY.md`](../../reference/CALIBRATION_INTEGRITY.md).

The discovered candidate passes the locked primary checker, an independently
implemented checker, and a candidate-specific Lean render/build/audit/binder
workflow. The campaign records the full typed validator-execution trace,
passes result verification and Lean-build reproduction, obtains genuine
`ClosureRepository` eligibility, resumes deterministically without rerunning
completed work, and survives durable close/reopen with `proved` rederived.
The focused package/end-to-end suite passes 12/12; its offline verifier also
rejects a fully rebound approval-to-rejection lifecycle downgrade.

This is production-mode technical evidence, not an approved campaign. The
package contains no approval, preflight, or activation record and remains
PREAPPROVAL. The retained `/tmp` run supplied explicitly test-only external
gate records; those records are not semantic approval. Nothing in this
singleton run establishes another instance, a finite family, or the universal
six-arm theorem.

## Universal source seed

`problems/spider_six_arm_universal/frontier.seed.json` is now a source-only
PREAPPROVAL, UNRESOLVED, and INELIGIBLE discovery seed. Its exact bytes are
modeled by `src/proofgraph_spiders/universal_frontier.py` under profile
`proofgraph.spiders.universal.frontier/1`. The canonical authority-inert model
separates the universal root from literature subregions, a conditional
hub-zero reduction, planning dependencies, exact singleton-candidate scopes,
bounded observations, the future exact CNF/LRAT negative compound shape, and
five budgeted LLM-facing strategy actions. That separation is the intended
proof-discovery structure: an LLM may propose lemmas, constructions,
counterexample candidates, or literature boundaries without any proposal
being mistaken for validated evidence.

The seed has no `problem.yaml`, acceptance policy, validator registry,
generated package locks, approval, preflight, activation, runtime receipt,
core claim, evidence edge, closure, theorem result, or `ClaimStatus`. Its local
finite sweep and literature-reported finite range are observations only and
cannot prove the universal root. No counterexample candidate is present. The
universal six-arm problem remains unresolved.

## First structured research workspace

The source-only foundation is extended by
`problems/spider_six_arm_universal_campaign/` and
`src/proofgraph_spider_universal/`. Their blueprint remains ineligible and
authority-free. `src/proofgraph/research.py` deliberately structures only the
worker boundary: exact context/target identities, declared
resource/tool/network envelopes, opaque returned bytes, provenance, routing
hints, and honest telemetry. It does not prescribe how an LLM reasons or
require the worker to classify its own result. This retained pass consists of
`unmeasured_external_import` records: no executor-issued enforcement receipt
or complete reconstruction of the workers' actual tool/network activity is
claimed.

The first retained run lives under the ignored local workspace
`runtime/spider_universal_first_campaign/`. Its graph contains:

```text
FiveArmHubZeroPremise (open) ----\
                                  +-- conditional formalization --> universal root (open)
SafeZoneAssemblyObligation (open)-/
```

At the first-round checkpoint, the formalization route had an axiom-free Lean
theorem but could not close: both child claims were unresolved, and the
research artifacts had no accepted validation or coverage/assembly
acceptance. Two `tests` edges
retain follow-up research without status effect. There are three claims,
three evidence edges, three opaque research submissions, and zero closure or
activation records. Snapshot SHA-256 is
`2a505279125bcadf4a5e4565d09e94b1be4c82d871cd77cb19b9d86ab2f8739e`.

The first mathematical pass found useful structure rather than a solution.
For the Safe Zone obligation it derived exact parity-split candidates and a
five-layer Lean proof plan, with no missing hypothesis found in finite checks.
For the hub-zero premise it retained an untrusted Markdown report that a
transient search found and post-checked witnesses for every one of 5,326
scoped profiles through 40 edges, identified two literature-derived infinite
subregions for formal review, and gave a hand sum argument obstructing the
stronger consecutive-top hub-edge normal form on `S(2,2,2,2,2)`. The witness
corpus, search binary, and execution receipt were not retained. That obstruction
prunes only the stronger route; it is not a counterexample to the hub-zero
premise. All three outputs are untrusted research material. That first round
identified the Safe Zone `ExactRange`/layout lemmas, formal replay of the two
positive families, and the residual `S(2,2,2,p,q)` construction problem as
its exact successors.

## Second structured research workspace

The ignored local `runtime/spider_universal_second_campaign/` workspace is an
additive successor: it imports the exact first run and retains three new
free-form submissions. Its cumulative ledger has 63 records and zero
attempts. The exact 6,655-byte snapshot has SHA-256
`sha256:82e4819bf8a979b9d7c4dce6702247a29b4f4a3049f5e2c34fe6f63f5996ac8d`.
All worker outputs are `unmeasured_external_import`; every authority flag is
false, and there is no activation, validation, closure, or claim-status
authority.

At the round-two checkpoint, the Safe-Zone node added a kernel-checked
representation and assembly layer.
It proved that a valid canonical candidate transports across an arbitrary
hub-zero residual-label permutation and assembles a graceful six-arm
labeling. It did not construct a valid candidate for every spider and hence
did not prove `SafeZoneAssemblyObligation`. The remaining work was exactly:

1. even-branch complementary-label `ExactRange`;
2. even-branch primary-difference `ExactRange`;
3. odd-branch complementary-label `ExactRange`; and
4. odd-branch primary-difference `ExactRange`.

The literature node rechecked primary sources for two hub-zero-positive
subregions: sorted five-arm profiles with `a4 <= a0 + 1`, and profiles
`(2,2,2,2,L)` for `L >= 2`. Their exact complement within the sorted
minimum-two five-arm scope is

```text
a4 >= a0 + 2 and a3 >= 3.
```

That conclusion is retained as an untrusted routing interpretation; the
source-to-project constructors and representation bridges have not been
formally promoted or validated.

At that checkpoint, the residual node isolated the sufficient two-block
completion problem `C(p,q)` for `S(2,2,2,p,q)`, and the one-outlier path
problem `Q(q)` for the `p=3` slice. A transient exact search reported `Q(q)`
positive for every `7 <= q <= 5000`, while a separate search reported
post-checked hub-zero witnesses for all 841 sorted profiles with
`p + q <= 60`. These were bounded, unvalidated research observations; no
witness corpus was retained, and no infinite family followed from them alone.

The separate 9,565-byte `frontier.routing.json`, SHA-256
`sha256:5708d4593a1957e16232681e3df1cae5710b1973c50f048baafac88b58feec1f`,
canonically records seven downstream routes: the four Safe-Zone obligations,
the exact literature complement, `C(p,q)`, and `Q(q)`. It constrains
orchestration rather than worker reasoning or output, and is explicitly
execution-ineligible.

## Third structured research workspace

The ignored local `runtime/spider_universal_third_campaign/` workspace is an
additive successor selected directly from the round-two machine plan. It
targets route indices `0,1,2,3,6`, adds two
`unmeasured_external_import` nodes, and cumulatively retains 84 records, 33
CAS objects, and zero attempts. Its exact 7,969-byte snapshot has SHA-256
`sha256:1d4e75a8d764938acb94d559f8668bf5511a842476e7d5d2b88b9a8dc10a6e13`.
The replay input is
`sha256:61453d8b77411ac5de0ddfb03f767697525bc889d35aab777dfa206891d26d45`,
and the cumulative ledger record set is
`sha256:2d15e67681ff40c114f19a9c8f8aece4193da999f812e80cc5226614e6cac262`.
All authority fields are false, and there is no activation, validation,
closure, or claim-status record.

The Safe-Zone node kernel-checks the four routed `ExactRange` obligations and
thereby proves `SafeZoneAssemblyObligation`. It exposes the reduced theorem

```text
universal_of_hubZeroFive : FiveArmHubZeroPremise -> UniversalSixArmGraceful
```

whose direct audit reports exactly `[propext, Classical.choice, Quot.sound]`.
A separate hostile review passed. This is a formal Lean result, but it has not
been validated or promoted by ProofGraph and therefore changes no graph
status.

The other node supplies an independently reviewed paper-level proof of
`Q(q)` for every `q >= 7`: seventeen explicit certificates cover
`7 <= q <= 23`, and a uniform symbolic construction for `q >= 24` invokes
Gvozdjak's endpoint lemma. The exact 12,047-byte report has SHA-256
`sha256:9a639a0febf9eb7769322333b2a39e786ebea513d53f65969450619e402b97a8`.
Together with the previously retained and checked alternate spider
certificates for `3 <= q <= 6`, this removes the `S(2,2,2,3,q)` slice
mathematically. These mathematical materials remain unvalidated and
unpromoted in the authority graph.

The round-three results do not themselves carry ProofGraph validation,
promotion, or status authority.

## Fourth structured research workspace

The ignored local `runtime/spider_universal_fourth_campaign/` workspace is an
additive successor with seven `unmeasured_external_import` nodes at route
indices `[6,6,5,5,5,4,4]`. Its cumulative ledger has 140 records, 58 CAS
objects, and zero attempts. The exact 24,826-byte snapshot has SHA-256
`sha256:80290c44ee3b6f753e4902ae0f8b189be3a2e80a726d1d23d65aaff9933ebf69`;
the replay input is
`sha256:e6cc4bc64c9902c4f73cdcce786ea2a64278aca6be927882c24687df319e0710`,
and the cumulative record-set digest is
`sha256:35884285bd0c528e317e22a999736acaafe9d6d0877db2f40af60339d902fd34`.

The reviewed outputs formalize the one-outlier construction and close the
complete `S(2,2,2,3,q)` ray in Lean. They also define the exact two-block
predicate `ResidualCPQ`, prove its generic bridge to hub-zero labelings of
`S(2,2,2,p,q)`, close `C(4,q)` for every `q >= 4`, and formalize a general
Walecki invariant-cut route with five sparse infinite families A--E. These are
research and kernel-checked artifacts, not promoted ProofGraph evidence.

## Fifth structured research workspace

The ignored local `runtime/spider_universal_fifth_campaign/` workspace adds
five `unmeasured_external_import` nodes at route indices `[5,5,5,5,4]`. Its
cumulative ledger has 182 records, 75 CAS objects, and zero attempts. The exact
24,391-byte snapshot has SHA-256
`sha256:8c391b97cb885bd0e88ca92d3c5d69dddff859e755081ddeefd688fbc71182f2`;
the replay input is
`sha256:19c5d9c8d085957606de54437bc6f73f282b7c3a7dcdc29536bfbaf90f0c348a`,
and the cumulative record-set digest is
`sha256:5926ab48dc39a588482fabf2e2b333e23e6643bc5ca4bd12bf2aa3b67c111c08`.

At the round-five checkpoint, hostile-reviewed mathematical reports for the
exceptional fixed-`p` constructions and the fourteen-step large-`p`
construction, together with the round-four predecessors, prove `C(p,q)` for
every `4 <= p <= q`. The exact
then-unconditional Lean coverage was narrower: it covered every `q >= p` for

```text
p in {4,5,6,7,8,10,11,12,13}.
```

Lean separately proves the auxiliary `T(p)` construction for all `p >= 14`.
Its lift to `C(p,q)` takes the explicit ordinary theorem parameter
`InteriorEndpointGracefulPathFamily`, which is neither declared as an axiom
nor proved in this pack. Thus the mathematical `C` closure must not be reported
as an unconditional Lean theorem.

The core node then subtracts the reviewed literature regions, the complete
triple-two route, and the Lean-closed Walecki families A--E. Its exact symbolic
remainder is

```text
R = {2 <= a0 <= a1 <= a2 <= a3 <= a4,
     a2 >= 3, a4 >= a0+2} minus Walecki A--E.
```

`TopFivePathCover` is a stronger rooted path-cover target on this region: the
five arm heads are the five largest labels, and the internal path edges use
every remaining difference exactly once. The hostile-reviewed Lean module
proves `TopFivePathCover` implies a hub-zero graceful certificate. It also
proves a converse only after the five blocks, lengths, nonzero-label
permutation, and top-five-head permutation are fixed; it is not a converse for
arbitrary hub-zero certificates. Complete exact search found a cover for all
982 profiles in `R` with total edge count at most 30, but no bounded sweep can
supply the missing quantified existence theorem.

Every round-four and round-five import remains unmeasured and authority-inert,
with no executor enforcement receipt and no activation, validation, closure,
claim-status, or other authority record.

## Sixth structured research workspace

The ignored local `runtime/spider_universal_sixth_campaign/` workspace adds
five `unmeasured_external_import` nodes at route indices `[4,4,4,4,5]`. Its
cumulative ledger has 224 records, 92 CAS objects, and zero attempts. The exact
19,931-byte snapshot has SHA-256
`sha256:dc01d0b14328b14eb12283b8926c06a02e8acd9d173f0209ae4b5d4bbb0ccca0`;
the replay input is
`sha256:7b47a3768448db3cacc863072ec621c78528abaea3c72335aa7fa54d257fe19f`,
and the cumulative record-set digest is
`sha256:7b0b6aac68234109a700b99f32d76fef5272312ed1e07c231d7277f285b7a1f9`.

The reviewed literature audit proves the exact mathematical equivalence

```text
TopFivePathCover(a)
  iff the five-path linear forest for a has a rooted optimal strong-beta labeling.
```

The root condition requires one chosen endpoint of each path to carry exactly
the five largest labels. It is stronger than the optimal strong-beta number
alone, and the audit found no published theorem closing this condition on
`R`.

The reviewed recurrence report defines a branching family `F` from the alpha
base `(2,4,6,8,11)` and seam vector `(15,13,12,14,11)`. Any of five
generators can extend its corresponding block, updating the other seams. At
research-report level the construction proves `TopFivePathCover` for every
state in `F` and proves `F` is a proper subset of `R`. The exact research
successor is therefore

```text
R \ F.
```

The hostile-reviewed `TopFiveZipper` Lean module formalizes only the
high-seam generator on block four. Iteration closes exactly

```text
(2,4,6,8,11+22t),  t >= 0.
```

It does not promote the other four generators, arbitrary generator words,
all of `F`, the containment `F` in `R`, `R`, `FiveArmHubZeroPremise`, or the
universal root.

The reviewed `InteriorEndpointFamily` Lean module proves reflection and the
constructive recurrence needed to establish

```text
InteriorEndpointGracefulPathFamily
  iff  every 1 <= e, 2e < n <= 3e+2 has the required permutation.
```

This normalized central band remains open. The module does prove endpoint one
for every `n >= 3`, and it reuses the fixed endpoint-ten and endpoint-twelve
families to make `C(p,q)` and the corresponding hub-zero spider rays
unconditional for `p` in `{14,15,18,19}`. Current unconditional Lean `C`
coverage is therefore exactly

```text
p in {4,5,6,7,8,10,11,12,13,14,15,18,19},  q >= p.
```

The mathematical reports still cover every `4 <= p <= q`, but that broader
statement remains authority-inert research rather than an unconditional Lean
closure.

Through round six, every retained round was unmeasured and authority-inert and
the current research successor was `R \ F`. At that checkpoint the normalized
endpoint band and the other four sorted pure rays remained open in Lean.

## Seventh structured research workspace

The ignored local `runtime/spider_universal_seventh_campaign/` workspace adds
four `unmeasured_external_import` nodes at route indices `[4,4,4,4]`. The
first three independently retain the all-generator Lean formalization, the
all-even alpha report, and the complement-refresh report. The fourth reads all
three formalization outputs and the two reports to synthesize the canonical
typed frontier and its isolated implementation/test attachments. The output
groups have sizes `[3,1,1,4]`. There are eight inherited round-six dependency
groups, three current-round predecessor groups into that fourth node, and four
new `tests` edges; each edge has one evidence artifact and no child claim, so
none can close anything.

The cumulative ledger has 259 records, 106 CAS objects, and zero attempts. The
exact 17,362-byte snapshot has SHA-256
`sha256:6aa4378d38be631145e9fcb01a35bdedb0fd3757ad4fd95e2cb7b1b1e66bec8f`;
the live 3,805,184-byte `research.sqlite3` ledger has SHA-256
`sha256:5af593d0cd1ca85379fcfeb38a87d508d79a543612613beb0cb6066c3e584a65`;
the replay input is
`sha256:51de232923115325bc37f7d4acbc6feb7f61a295ee86a2bf95a5cbb2c55d964a`;
the cumulative record-set digest is
`sha256:bd9a4bfb892cdbc44480d910dda71f9cb6ad8f3a2936a6261c8f3c1bfa81447a`;
and the exact 106-object CAS inventory is
`sha256:358bfa8629dab97176e899edb1b7385523c51881a960541621965ce1605d97f9`.
The durable replay reproduced the snapshot bytes exactly, and the round-six
parent's 224 records remain a strict subset.

Write `R0` for the sorted minimum-two region with `a2 >= 3` and
`a4 >= a0+2`, and `R` for `R0` minus Walecki A--E. The inherited alpha family
`F` starts from arms `(2,4,6,8,11)`, cut `15`, and seams
`(15,13,12,14,11)`. The new all-even family `E` (distinct from Walecki
family E) starts from
`(2,4,6,8,10)`, cut `15`, and seams `(13,11,15,14,12)`. Both use finite
words in the five updates

```text
a_i' = a_i + 2h_i,
h_i' = h_i,
h_j' = h_j + h_i  for j != i,
c'   = c + h_i.
```

The reviewed paper construction proves `E subset R` and
`E intersection F = empty`. A separate reviewed complement-refresh
construction proves `TopFivePathCover` for

```text
G_t = sort(2+2t,4+2t,6+2t,8+2t,11+t),  t >= 0,
```

with `G subset R` and `G intersection F = {G_0}`. Because the `t=0` member
overlaps the base of `F`, the exact chosen successor for this stronger
TopFive sufficient route is the union subtraction

```text
R \ (F ∪ E ∪ G).
```

It is not the full hub-zero complement and is not proved.

The hostile-reviewed `TopFiveZipperAll` Lean module kernel-checks every finite
five-generator word as an exact raw ordered-block alpha-cover state. It also
provides explicit whole-block sorting witnesses and sorted
`TopFivePathCover` theorems for all five pure one-generator rays: four new
rays plus the inherited fifth. It deliberately does not supply the generic
sorting witness for arbitrary mixed words. Thus, at the round-seven
checkpoint, that module alone did not prove sorted `TopFivePathCover` for
every generated `F` profile. Round eight closes that sorting layer below, but
does not prove formal `F subset R`, the chosen successor,
`FiveArmHubZeroPremise`, or the root.

The 5,759-byte canonical typed-frontier scope has SHA-256
`sha256:ef8b694cb3220332d361c11f87ffff2a3a6bd6767d532e25ddf832f6f00f2a58`.
Its source-only model is positive-witness-only: it accepts exact `F`, `E`, or
`G` witnesses, rederives every witness and dependent field, binds the target
profile, and canonicalizes family order and deduplication. Outside `R`, or
with a valid positive removal witness, successor membership is false. An
in-`R` profile without such a witness remains `None`/unresolved; that is
neither proof of successor membership nor proof of nonmembership in any
family. This model does not constrain worker reasoning or output and is not an
LLM worker contract.

At the round-seven checkpoint, all 29 cumulative telemetry records, including
all four new ones, were `unmeasured_external_import`; their declared envelopes
have no enforcement
receipt. Every authority, routing-selection, activation, attempt,
claim-status, closure, successor-classification, validation, and
measurement-completeness flag is false. There is no `AttemptRecord`,
activation, validation, `ProofReceipt`, closure, successor-classification, or
`ClaimStatus` record, and no result is promoted.
`FiveArmHubZeroPremise` is still the sole formal premise of
`universal_of_hubZeroFive`, the chosen successor remains open, and the
universal root remains unresolved.

## Eighth structured research workspace

The ignored local `runtime/spider_universal_eighth_campaign/` workspace adds
five `unmeasured_external_import` nodes, all at route indices
`[4,4,4,4,4]`. They retain generic `F` sorting, the generic complement-refresh
and `G` formalization, paper-level `H` discovery, the `H` formalization, and
the revised typed frontier. Output-group sizes are `[3,3,1,3,4]`. The graph
has six inherited parent dependency groups, five current-round predecessor
groups, and five new `tests` edges; each remains non-closing.

The cumulative ledger has 301 records, 126 CAS objects, and zero attempts. The
exact 20,870-byte snapshot has SHA-256
`sha256:ac237bf051314ea9a96d232a066d2da0f1251002a50099ef35991e3deb0ca569`;
the replay input is
`sha256:38cc2f3870c70f4af41aba5d7f53a34eb2ff34857a93af38e4d9ef700d611595`;
the cumulative record-set digest is
`sha256:ead45bdcce26f942ea3fbfa9bac44412ea0c9a79fb1aace467a014f1272bb322`;
and the exact 126-object CAS inventory is
`sha256:3fd0831b98039a2dda9654ae732749c9e2494f003d660f4c18bbf674d6f0eaf3`.
The durable replay reproduced the snapshot bytes exactly.

The hostile-reviewed `TopFiveZipperSortedAll` Lean module supplies the
generic sorting interpretation missing at the previous checkpoint. For every
finite word over the five `F` generators, it proves a sorted
`TopFivePathCover` and a hub-zero graceful certificate. This is a theorem for
generated alpha states; it does not formalize `F subset R`, exhaust `R`, or
close the root.

The hostile-reviewed complement-refresh Lean modules prove
`TopFivePathCover` and hub-zero gracefulness for every natural parameter in
both families

```text
G_t = sort(2+2t,4+2t,6+2t,8+2t,11+t),  t >= 0,
H_t = sort(2+2t,4+t,6+2t,8+2t,10+2t),  t >= 0.
```

The reviewed paper-level `H` discovery separately establishes

```text
H subset R,
H intersection F = empty,
H intersection E = {H_0},
H intersection G = empty.
```

Here `H_0=(2,4,6,8,10)` is exactly the `E` base, so the genuinely new
contribution begins at `t=1`. Those set-theoretic relations are not themselves
theorems of the family-specific Lean file. The exact chosen sufficient-route
successor is now

```text
R \ (F ∪ E ∪ G ∪ H).
```

The 11,397-byte canonical typed-frontier scope has SHA-256
`sha256:6db7c8959a7ca3a659d94e036a8cd3e1d5046078be4a0e73d9023325724eb782`.
Its source-only model accepts exact positive `F`, `E`, `G`, or `H` removal
witnesses and rederives all dependent fields. `H_0` normalizes identically to
the `E` base observation. An in-`R` profile without a valid supplied witness
remains unresolved; absence is not a negative family result or positive
successor membership.

## Ninth structured research workspace

The ignored local `runtime/spider_universal_ninth_campaign/` workspace adds
four `unmeasured_external_import` nodes at route indices `[4,4,4,4]`. They
retain paper-level K discovery, the K formalization, the complement-refresh
obstruction together with paper-level J discovery, and the J formalization.
Output-group sizes are `[1,3,1,3]`. The graph has seven inherited parent
dependency groups, four current-round predecessor groups, and four new
`tests` edges; each remains non-closing.

The cumulative ledger has 336 records, 139 CAS objects, and zero attempts. The
exact 17,660-byte snapshot has SHA-256
`sha256:3ca1b40e3c525fb05f1b8795b4ae05286feced4333efd0538f5add4371454303`;
the replay input is
`sha256:be345131889857bc12ca0e42ff1c1dcdd47e14e47ccc7d3717cda8e440b4f1d7`;
the cumulative record-set digest is
`sha256:e70d02cb564547084d4b33bb93cf31079289e18dc84516f70eccd3c74b17f872`;
and the exact 139-object CAS inventory is
`sha256:0bf723bfaf95c1168a86149cd155297a8f805709dd0dd779ab3c47fb8cbf9e9e`.
The durable replay reproduced the snapshot bytes exactly.

This round retains exact research outputs; it does not revise the typed
frontier. The latest retained typed-frontier artifact remains the round-eight
positive-witness model naming `R \ (F ∪ E ∪ G ∪ H)`. The paper-level K/J
separations, census, and exploratory successors do not acquire ProofGraph
authority, and neither the five-arm premise nor the root is closed.

The retained round-nine K-discovery report gives the further paper-level
family

```text
K_t = sort(2+2t,2+2t,4+2t,4+2t,18+t),  t >= 0.
```

It proves on paper that `K subset R` and that `K` is disjoint from `F`, `E`,
`G`, and `H`, making
`R \ (F ∪ E ∪ G ∪ H ∪ K)` the next exploratory successor. The exact
22,880-byte report has SHA-256
`sha256:bc1bf5a79da54be30d72efa798a1481635f21359ca8b2763bdd4388059ed1e84`.
An independently reviewed Lean instantiation of the generic complement
refresh now proves `topFivePathCover_complementRefreshK` and
`complementRefreshK_hubZeroGraceful` for every natural `t`. Its explicit
whole-block interpretation uses exactly the regimes `t <= 14`,
`15 <= t <= 16`, and `t >= 17`. The frozen outputs are the 10,009-byte
`TopFiveComplementRefreshK.lean`, SHA-256
`sha256:26d07951ae9be189c50eaca7824f6c710db9226632649c4faf9b612421647086`;
the 5,586-byte `TopFiveComplementRefreshKAudit.lean`, SHA-256
`sha256:00d84bf3f620edc97cad981a9c996f9963f0e65b25c522df3acd0331b6eda719`;
and the 8,372-byte formalization report, SHA-256
`sha256:1fa65a1d7081fadabe872a146b2f14da910ceca3b297134f3804b37872dcc319`.
This Lean result does not formalize `K subset R`, any separation from `F`,
`E`, `G`, or `H`, or exhaustion of the residual. These exact artifacts are
retained as round-nine authority-inert research outputs, not promoted
ProofGraph evidence. The retained typed-frontier artifact remains
`R \ (F ∪ E ∪ G ∪ H)`; the exploratory mathematical successor alone adds `K`.

The third round-nine node retains the independently reviewed authority-inert
report
[`topfive_refresh_exhaustion.md`](../../../runtime/spider_universal_round10/topfive_refresh_exhaustion.md).
It is a paper-level exhaustion analysis of that recurrence, not an exhaustion
of the frontier. Its exact 18,069 bytes have SHA-256
`sha256:072fe4d8113dee5edd7b83981473005060f45a63fa773ceaee0a1e50eb1fe48c`.
A sorted length profile is the image of one complement refresh if and only if
`a0 >= 3` and `a1 >= 4`, so the arithmetic terminal boundary is the infinite
set `a0=2` or `a0=a1=3`. The exact certificate inverse additionally requires
four oriented blocks of length at least four ending in `1,2,3,4`, a remaining
block of length at least three, a second label `N+5-h` after each head `h`, and
a penultimate label `N-4-z` before each low leaf `z`; removing those endpoints
and applying `x |-> N-4-x` reconstructs the precursor.

The report identifies

```text
J_t = (2,2,3,3,24+32t),  t >= 0.
```

and proves at paper level that this ray lies after `K`, is disjoint from `F`,
`E`, `G`, `H`, and `K`, and is never a refresh image. Its exact base has three
low and two high leaves, so the older four-low/one-high
`AlphaTopFivePathCoverData` orientation was too strong. The fourth round-nine
node retains an independently reviewed Lean formalization that introduces the
minimal `AlphaFixedLowPathCoverData`, carrying only the designated block-four
low seam, and proves `topFivePathCover_J` and `J_hubZeroGraceful` for every
natural `t`.
The exact frozen outputs are the 28,276-byte `TopFiveZipperJ.lean`, SHA-256
`sha256:4e010f2c6f2b2353efbd035ace32890d809c7baa4cbe728d53a1898c2654c798`;
the 4,468-byte `TopFiveZipperJAudit.lean`, SHA-256
`sha256:cf66846137235159bbfd903c3b47f8240158e51a6a6b6169b5baa0ae50a6d685`;
and the 8,722-byte
[`topfive_zipper_j_formalization.md`](../../../runtime/spider_universal_round11/topfive_zipper_j_formalization.md),
SHA-256
`sha256:a0ea2471b60d0ab9bbbfdef29393ee004ae4e98e4a27f1ebdfb0f64387e3244e`.
The paper-level J containment, family separations, refresh obstruction, and
census do not follow from those Lean theorems. The complete exact post-`K`
census in `R` with `M <= 30` has 980 profiles: 759 arithmetic inverse-UNSAT,
189 refresh SAT, and 32 exact-solver UNSAT, with zero cutoffs and 378,127,223
entered states. Thus refresh is useful only as an interior move; at the
round-nine checkpoint the next construction target was uniform coverage of
`a0=2` or `a0=a1=3` plus a compatible lift. These outputs are retained in
round nine as authority-inert research nodes; retention creates no promotion,
changes no root status, and
leaves the retained typed-frontier artifact `R \ (F ∪ E ∪ G ∪ H)` unchanged.
K and J subtractions remain exploratory mathematics.

The independently reviewed post-round-nine long-tail result now proves
hub-zero gracefulness for every `L_n=(2,2,3,3,n)` with `n>=4`. The exact
12,268-byte discovery report is
[`topfive_terminal_boundary_long_tail.md`](../../../runtime/spider_universal_round11/topfive_terminal_boundary_long_tail.md),
SHA-256
`sha256:5588a075450ab3a794d9acb3a67365491af18eeced33be72a804f4aa6854e6ba`.
It checks fifteen finite certificates for `4<=n<=18`; for `n>=19`, it uses a
fixed finite crack and the endpoint-seven graceful-path family. The reviewed
Lean outputs are
[`TerminalBoundaryLongTail.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TerminalBoundaryLongTail.lean)
(23,789 bytes, SHA-256
`sha256:71eeb2feeedb5fd02dc1578e32b6665906c9e7c53bd834ae137d6dab1f294094`),
[`TerminalBoundaryLongTailAudit.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TerminalBoundaryLongTailAudit.lean)
(4,512 bytes, SHA-256
`sha256:83d998c85091e3ac64d191cf98e9c26655a0258f415813d6a7b4b5cae376c232`),
and the 5,844-byte
[`terminal_boundary_long_tail_formalization.md`](../../../runtime/spider_universal_round12/terminal_boundary_long_tail_formalization.md),
SHA-256
`sha256:ce19977b72eb8f36fb29cb363594d51246ac8d99af32fc25498a650a48b32c29`.
The `n>=19` theorem is hub-zero but is not claimed as `TopFivePathCover`.
The paper-level `L` separation and mixed-frontier proposal remain
research-only. These artifacts are retained by the first two authority-inert
nodes of durable round ten; they create no authority, updated typed frontier,
whole-boundary theorem, `FiveArmHubZeroPremise`, or universal-root closure.
Three additional independently reviewed results are retained in the same
round.

The 17,934-byte paper report
[`topfive_terminal_j_alpha_forest.md`](../../../runtime/spider_universal_round12/topfive_terminal_j_alpha_forest.md),
SHA-256
`sha256:abe797ec5258ef644730670900d5d72577f3a366cc73e73da4c0a233eabb6687`,
uses the exact `LLHHL` `J_0` carrier to prove that every finite raw-selector
word over `{1,2,3,4}` has a sorted `TopFivePathCover`. The corrected,
hostile-reviewed Lean formalization proves the same quantified TopFive result
and hence hub-zero gracefulness. Its frozen outputs are
[`TopFiveTerminalJAlphaForest.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveTerminalJAlphaForest.lean)
(68,300 bytes, SHA-256
`sha256:a20e9af11f79ef6f554621a34c45b53c8f955b2eacf06fb7b675cab5761cbef8`),
[`TopFiveTerminalJAlphaForestAudit.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveTerminalJAlphaForestAudit.lean)
(8,548 bytes, SHA-256
`sha256:1919dfcaad9358d7b2e151095668dd6067f83c4b1bdddfb24a0dc8bac29e35e1`),
and
[`topfive_terminal_j_alpha_forest_formalization.md`](../../../runtime/spider_universal_round13/topfive_terminal_j_alpha_forest_formalization.md)
(8,403 bytes, SHA-256
`sha256:895b6a48bc8eccfacd70a8893c84552091e90c58ef5f055837dd8c1f29e490f9`).

The 20,800-byte paper report
[`terminal_a0_inverse_and_threshold_bases.md`](../../../runtime/spider_universal_round13/terminal_a0_inverse_and_threshold_bases.md),
SHA-256
`sha256:df6f68077ab300c6f7a6e5ec9118bb8ff7bf0a403bde0ee989e733da23fb000e`,
proves the deterministic unique-minimum-seam inverse, with at most 120 raw
assignments needed after sorting. Its infinite
`U_n=(2,2,3,4,n)`, `n>=4`, is outside the exact current forest union, but that
means only that those forests do not exhaust `a0=2`; it is not a
nongracefulness theorem. The paper also supplies threshold bases
`B_0=(2,2,4,6,16)`, `B_3=(2,3,3,3,28)`, and
`B_4=(2,3,3,3,35)` and their four-generator forests. The complete bounded
classification at `a0=2`, `M<=100` has 142,044 residual profiles, 117 old
members, 25 new hits, and 141,902 remaining, so its exact conclusion is
nonexhaustion rather than closure.

The 19,493-byte authority-inert report
[`terminal_a0a1a2_three_complete.md`](../../../runtime/spider_universal_round13/terminal_a0a1a2_three_complete.md),
SHA-256
`sha256:919af479b07d5154c6daa8350dfbdd0c293b1863caf240e4c49a4e5159ed04ec`,
proves at paper level that every `S(3,3,3,d,n)` with `3<=d<=n` is hub-zero
graceful, using 71 finite certificates and four quantified cracks. This is
exactly the complete `c=3` subface and not the whole `a0=a1=3` stratum. The
reviewed Lean outputs are `TerminalA0A1A2ThreeComplete.lean` (119,959 bytes,
`sha256:3d4fba7be379af6f28bc1cf8d3c8b88112a79427ca3c86864b1f530ebe8c3377`),
`TerminalA0A1A2ThreeCompleteAudit.lean` (14,407 bytes,
`sha256:aa696f87c2f9f59aa798148f2e171be3d08cd5f43b9349b26b996f3a78035d69`),
and the 7,459-byte formalization report,
`sha256:4887fc0e56a1cc9e368d9107d64ecb6dafd1d2684079354aba857c80bd127068`.
The entire `d=3,4,5,6` surface, all 71 finite rows, the ten seam-five cores
and recurrence, and the local witness bridge are unconditional. The Lean
aggregate for every `3<=d<=n` remains conditional on
`InteriorEndpointGracefulPathFamily`.

### Exact durable round-ten through round-twelve state

Round ten has seven route-index-4 nodes with arities `[1,3,1,3,1,1,3]`, seven
inherited groups selecting eight outputs, eight predecessor groups, and 21
static contexts. Its exact snapshot is 29,503 bytes,
`sha256:c4e56b3991bb958d1b844a675ea1753cecdb10713381a1ad2cd73ac29226b623`;
input 31,680 bytes,
`sha256:6c7c7c35240a3ba748e25d8ed25cf592f772b2e28144cbb401571ad3cc89e6a5`;
ledger 6,082,560 bytes,
`sha256:f671a5ebd3938c194640c0e9b2a4f9ab4f8973ab0d5aa396a6e93797e8f7687e`;
392-record set
`sha256:2b2e5146fab488a98d884b12348875d2eba70e7cb293edd82e2c8a4da1d6b63a`;
and 160-object CAS inventory
`sha256:47b944de973eb888cc8816ecdc16a466be245ced9d29085c3c29eae4fef1204b`.

Round eleven has six route-index-4 nodes with arities `[1,1,1,1,3,1]`, nine
inherited groups selecting eleven outputs, four predecessor groups, and
eleven static contexts. Its exact snapshot is 24,291 bytes,
`sha256:51e92f0171100f7b9658b2521065cd03721ff5c9d94fed52703eb47e22f55122`;
input 26,282 bytes,
`sha256:a7518773ba7a5393cfcf9eca8b04f2b06ad191aabd67a5977db374977d8dbf3a`;
ledger 6,565,888 bytes,
`sha256:0fdf577525cb40bd5cad13cd07ec4f03f22019455b7cc0dffc549bea2a8c6559`;
441-record set
`sha256:93719c25057e5bccece1e651ea2abcbf51a25f6ec154fb718252fc31a64b0a6e`;
175-object CAS inventory
`sha256:55ff29f0e8a1840880273020103c7a35859e9e04e7e8fb3ecf8ac1a6a3cb6a96`;
and relative-file manifest
`sha256:5afc93befd68581d2bfcbc68708cd3cd2c7614e93f6e3bc0e3aac4502a268430`.

Round twelve is frozen by the 78,258-byte
[`run_spider_universal_research_round12.py`](../../../tools/run_spider_universal_research_round12.py),
`sha256:71c827cacfca6143bf65140656b9a4b63117d75d3ee998532daed2cd863597a1`,
and its 52,929-byte exact test
[`test_spider_universal_research_round12.py`](../../../tests/test_spider_universal_research_round12.py),
`sha256:b0ddee4ff7e12f60d5288fbd985d72f379f621a39a1b77845158a9369622b173`.
The durable snapshot is 5,629 bytes,
`sha256:b21c62dfae2ec70029d2eadefa3c9e964cb0e62a06e046ce400f5ccf66006a50`;
the replay input is
`sha256:42980b1012d9e09db3f17ab11df71ba828f6f95d55f5589968231515d4c5d1f6`;
the ledger is 6,680,576 bytes,
`sha256:72056f31a3609d4c04cd59d95433f6babb53ce37f67c66d98ad063d65072770a`;
the 455-record set is
`sha256:e379be6dc74daa0aa65213e08e3a594c5addef3426601afc5484e90f81043a5b`;
and the 178-object CAS inventory is
`sha256:92ca5257b768fd5c7269f658ab0fca7e3f41e1b159aece6bf49f52f46a79a615`
over 13,173 canonical bytes.

The six round-eleven nodes retain these exact scopes:

- corrected fixed-endpoint seam-five obstruction, 13,135 bytes,
  [`terminal_c3_seam5_fixed_endpoint_obstruction.md`](../../../runtime/spider_universal_round14/terminal_c3_seam5_fixed_endpoint_obstruction.md),
  `sha256:5f6529a1ac456e975bf55f63e7b9fce889d6b41f39cbc035eecef8476f4ba938`;
  fixed endpoints `7/10/12` fail from `d=18/24/28`, without excluding
  varying endpoints or different bridges;
- four sparse `c>=4` forests and all 237 TopFive rows through `M=35`, 21,491
  bytes,
  [`terminal_a0a1_three_cge4_alpha_forests.md`](../../../runtime/spider_universal_round14/terminal_a0a1_three_cge4_alpha_forests.md),
  `sha256:3f2d6e6b87040cbf5b71fde08070478f3f991d39bf718ca1bb8c909c06ff7aef`;
- finite fixed-base forests are noncofinite, and the four reviewed forests
  satisfy the sharp `e>=c+d+6`; nine former `M=36` timeouts have hub-zero but
  not known TopFive certificates. The 14,010-byte report is
  [`terminal_cge4_finite_carrier_obstruction.md`](../../../runtime/spider_universal_round15/terminal_cge4_finite_carrier_obstruction.md),
  `sha256:fdd0dbf2edf35d294c610286e4f7d6500b84b44360592cb4475cdfccacb453f3`;
- every `U_n=(2,2,3,4,n)`, `n>=4`, is unconditionally hub-zero graceful.
  The paper report is 13,330 bytes,
  `sha256:2faf5052424e06d77cd161a09f90e82a5a5c58181891c783fd83143a67c08d8c`;
  formal report 8,707 bytes,
  `sha256:4b0c203286367658554beac88837debd06ce7712551149451281917a8316592b`;
  `TerminalURay.lean` 21,825 bytes,
  `sha256:1cf23addd235c0a5c23c2aa6415155caf62540b88bcbc4bfd251d9f204e7ff06`;
  and `TerminalURayAudit.lean` 4,021 bytes,
  `sha256:a0249f4da52234ee7bc2acf13e136aea3d5adc9682b5e41bef26932e45cfe87c`;
  the large branch is hub-zero, not TopFive; and
- the final corrected 17,940-byte
  [`terminal_balanced_cross_cone_obstructions.md`](../../../runtime/spider_universal_round16/terminal_balanced_cross_cone_obstructions.md),
  `sha256:7bfede42885e88c1550943b1791ddfe9f84d605f4239c5fe1b918fb7e0932455`,
  delimits only the stated direct alpha-gap and retained-tail reflection
  classes; `p=4` is the unique repeatable reflection template.

The independently reviewed 24,808-byte recenter report is now round twelve's
single retained authority-inert output:
[`hub_zero_recenter_transformations.md`](../../../runtime/spider_universal_round17/hub_zero_recenter_transformations.md),
`sha256:7b9a8afe43578210da4069d644dc8c91b8002512c85f1888dd65d61514a3568a`.
It proves the flexible-root forest iff, exact cyclic crossing-spectrum iff,
and unit-multiplier paired-wrap iff. For the exact HKR amalgamation, positive
rotation works iff `P=2` and reflected rotation iff `Q=3`; both are unit-leg
cases outside the all-arms-at-least-two scope (`P>=4`, `Q>=6`). Its checker is
13,554 bytes,
`sha256:14165b562c491776192c7519823620c238da8dcb976d3117d5b7913bea75e14f`,
with result
`sha256:b3212572829234b46b58abc6d83efdc0d7a475097762b8601e1bce71087bbce8`.
It narrows methods but makes no premise/root progress.

Round twelve has exactly one route-index-4 node/output, seven static contexts,
no inherited-parent dependencies, and no predecessor dependencies. Its one
new telemetry row is `unmeasured_external_import`; its one new zero-child
`tests` edge is structurally nonclosing; and all 52 cumulative telemetry rows
are unmeasured. No attempt, activation, validation, status, closure, successor
classification, proof receipt, or authority record exists. Every authority
flag is false and the root observational status remains `unresolved`.
ProofGraph retained exact provenance and bytes without validating or promoting
the report. The latest retained typed frontier remains
`R \ (F ∪ E ∪ G ∪ H)`.

### Reviewed post-round-twelve mathematics

The newer reviewed paper and Lean artifacts remain authority-inert and are not
round-twelve ProofGraph outputs. The 11,678-byte
[`shifted_equal_spider_amalgamation.md`](../../../runtime/spider_universal_round18/shifted_equal_spider_amalgamation.md),
`sha256:40f2111588d564b1dd2734f361306535dc238e8b36c04696094612d28aaa0708`,
proves an arbitrary-`r` shifted/gapped equal-arm block conditional on the
published arbitrary-endpoint path theorem and an alpha-gap splice conditional
on a hub-zero alpha carrier. At paper level this gives every sorted
`S(a,b,n,n,n)`, `2<=a<=b<=n`; neither the published inputs nor that whole
family are Lean theorems here.

The exact Lean specialization is the 38,589-byte
[`ShiftedThreeEqualAmalgamation.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeEqualAmalgamation.lean),
`sha256:93c8aeb2429e8f63438f4d929af036711f71d034043f1b4e890930a2a52666c5`;
the 3,632-byte
[`ShiftedThreeEqualAmalgamationAudit.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeEqualAmalgamationAudit.lean),
`sha256:059679a3f5d5612498e402b0df3ecd9184f6c94a6761beea867dc0d581a7d19d`;
and the 6,341-byte
[`shifted_three_equal_lean_formalization.md`](../../../runtime/spider_universal_round18/shifted_three_equal_lean_formalization.md),
`sha256:30a2bfe6d3afaf30e4a987261a5800ae212a38d6b1b44c26549ed718d8b2ab91`.
It kernel-checks the generic three-equal block from a supplied endpoint
witness, the explicit two-arm alpha-carrier bridge, and every
`S(3,3,n,n,n)` for `n>=3`. It does not prove arbitrary `r`, the external
endpoint/alpha inputs, every `S(a,b,n,n,n)`, or the universal premise.

The 10,754-byte
[`three_arm_alpha_cone.md`](../../../runtime/spider_universal_round19/three_arm_alpha_cone.md),
`sha256:35eb8bc608b1c1fb9a982f7249c261c917946fb4a51efb809de64c8a68f3a36b`,
proves at paper level the sorted `S(a,b,c,N,N)` cone. If
`k=floor(a/2)+floor(b/2)`, its exact alternatives are `(a,b)!=(2,2)`,
`c>2*k`, `c!=4*k+1`, or `(a,b)=(2,2)` with `c=5` or `c>=7`; then every
`N>=c` is covered. It does not characterize all hub-zero-alpha three-arm
spiders or prove the complementary five-arm region.

The 11,751-byte
[`iterated_alpha_outer_cone.md`](../../../runtime/spider_universal_round20/iterated_alpha_outer_cone.md),
`sha256:505246f773dc10aef50ab9fb57bd90fea0ab72b91d66614b770d72eb27d672c5`,
proves the first genuinely full-dimensional five-arm cone in this line, in
the sorted scope `2<=a<=b<=c<=d<=e`. With
`K2=floor(a/2)+floor(b/2)` and `K3=K2+floor(c/2)`, the regular branch has
`(a,b)!=(2,2)`, `c>2*K2`, `c!=4*K2+1`, `d>2*K3`, and
`d!=4*K3+1`; the exceptional branch has `(a,b)=(2,2)`, `c=5` or `c>=7`,
and the same second-stage conditions. The final arm needs only sortedness
`e>=d`. The reviewed Shan--Zhong comparison says only that the two sufficient
cones are incomparable; it proves neither containment nor nonexistence for
excluded profiles.

The independently reviewed 10,486-byte round-21 paper report
[`balanced_walecki_signed_splice_strip.md`](../../../runtime/spider_universal_round21/balanced_walecki_signed_splice_strip.md),
`sha256:c5933cd1421e20fa24d9685696bb9d8cf23d94a51be4261bb0da7ab82a5b4e2a`,
proves that `S(a,b,c,c,c+t)` is hub-zero graceful when
`2<=a<=b<=c`, `(a,b)!=(2,2)`,
`floor(a/2)+floor(b/2)=c-1`, and
`0<=t<=ceil(c/2)-1`, except for `t=s` when `c=4s+1`. Its transient
10,990-byte checker
`/tmp/proofgraph_balanced_signed_splice_strip_audit.py`, SHA-256
`sha256:c2237434582ff0e5704d57e986a779f2c6315b931e6dcf374a2c443df7907cc5`,
replayed 124 complete constructions, 192 interval rows, all three tested
endpoint exceptions, and three seam mutations. Both files are authority-inert
and unretained. This is a paper theorem rather than a Lean or durable
ProofGraph result; it changes no typed frontier and does not cover arbitrary
`d>c`, the remaining balanced region, or the exceptional endpoint.

Rounds 22 and 23 add the paper-level six-block route. The 11,461-byte
[`shifted_three_arm_six_block_packing.md`](../../../runtime/spider_universal_round22/shifted_three_arm_six_block_packing.md),
`sha256:7907d2b12cd0e992afbaab0879c69434000ef259466e56f298e7b578bfe2202c`,
is a generic conditional shifted-three-arm packing theorem with exact LOW/HIGH
label and difference bands. Its corrected five-arm corollary is the
10,323-byte
[`alpha_gap_six_block_five_arm_corollary.md`](../../../runtime/spider_universal_round23/alpha_gap_six_block_five_arm_corollary.md),
`sha256:58d32150734833f30b9f6cce522adfc8ba16d0a59b94915f85f3ea64012450de`.
These are sufficient constructions, not endpoint-witness existence theorems,
universal characterizations, or Lean results.

Round 24 kernel-checks only the supplied-witness packing step. Its exact set is
the 17,003-byte
[`ShiftedThreeArmSixBlockPacking.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeArmSixBlockPacking.lean),
`sha256:b786edd7fd068c31d6c8a991cf5fba7df49dfadebff32e5eafbc1246702a56c4`;
the 6,300-byte
[`ShiftedThreeArmSixBlockPackingAudit.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeArmSixBlockPackingAudit.lean),
`sha256:fd8d65505c44f6b001b55d8f6e97b75f179f3a2f3fdb09f00ff2870738c73d51`;
and the 8,808-byte
[`shifted_three_arm_six_block_lean_formalization.md`](../../../runtime/spider_universal_round24/shifted_three_arm_six_block_lean_formalization.md),
`sha256:c5d17680fd8ab8f999cb378087c0ff0e7bc78114b7e78b1987efd3d60a13a6be`.
Lean constructs `ShiftedThreeArmBlock` from three `EndpointAlphaPathWitness`
values plus the two packing hypotheses. It does not prove those witnesses or
the LOW/HIGH bands exist, nor any five-arm or universal theorem.

The 12,585-byte round-25 report
[`shifted_three_arm_long_tail_cone.md`](../../../runtime/spider_universal_round25/shifted_three_arm_long_tail_cone.md),
`sha256:d52559429a245ca1f4fec0d7cb535e394b2b45f9ba119c525dd69d5357679764`,
proves a shifted-alpha long-tail recurrence. Under its canonical five-arm
split, its coverage is contained in the round-20 outer cone, so it adds no new
five-arm profile. The 10,628-byte round-26 paper
[`shifted_22e_start_two_three_completion.md`](../../../runtime/spider_universal_round26/shifted_22e_start_two_three_completion.md),
`sha256:ffec9f69b2c9a0042967e823a5e99aa4ab9dea810ac349cfbefd9d8a7e2ce4dc`,
proves the shifted `S(2,2,e)` block at starts 2 and 3 for every `e>=2`.

Round 27 formalizes generic LOW/HIGH tail extension and that `(2,2,e)`
completion. The 34,193-byte
[`ShiftedTwoTwoCompletion.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoTwoCompletion.lean),
`sha256:3ac98126b1827f1a0380f68fa0f7cecef9d6e8d285d02c7cd4caf2069fd76f13`;
7,399-byte
[`ShiftedTwoTwoCompletionAudit.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoTwoCompletionAudit.lean),
`sha256:4a18c8c41159b5f0af9fbf4048d087d7319e61de07c7a2ba765242f45cfe8b89`;
and corrected 9,569-byte
[`shifted_22e_lean_formalization.md`](../../../runtime/spider_universal_round27/shifted_22e_lean_formalization.md),
`sha256:5d5298797bb563e083e2e2426363abe702b73fab238304266586138f4bafa06d`,
prove start 2 unconditionally; start 3 still assumes
`EndpointNineGracefulPathFamily` (or the stronger interior-endpoint family).

Round 28 closes exactly that dependency. The 14,651-byte
[`EndpointNineFamily.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointNineFamily.lean),
`sha256:2d42e730630e38dac31f52d862e8359cf609ecaff99daca7eb83c88e223e8643`;
3,330-byte
[`EndpointNineFamilyAudit.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointNineFamilyAudit.lean),
`sha256:0f52d5ef00dba129208a449441697c36659687e5ffc3e70e19c061ad8d48afa7`;
and corrected 7,257-byte
[`endpoint_nine_lean_formalization.md`](../../../runtime/spider_universal_round28/endpoint_nine_lean_formalization.md),
`sha256:bf3a5481709d84320183dff5f5f7ce0220a1c55378d1a1cdc16789dd3efb97a0`,
prove `endpointNineGracefulPathFamily_closed` and hence unconditional start 3.
This is dependency closure for the round-26 family; rounds 26 and 28 add no
new five-arm profile theorem.

Rounds 29 and 30 add two new unconditional hub-zero rays. The round-29 set is
the 16,748-byte
[`ShiftedThreeThreeCompletion.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeThreeCompletion.lean),
`sha256:61ddd91581f04c69b1a6a6e1c47edf6f1e78858fc8fedd63c384e11e52f5bb0a`;
5,658-byte
[`ShiftedThreeThreeCompletionAudit.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeThreeCompletionAudit.lean),
`sha256:d7d90eaf164d5e028fa31e9c6711ba80cd84dd1f7a10610ad324122e3a9e54de`;
and 10,191-byte
[`shifted_333_start_three_completion.md`](../../../runtime/spider_universal_round29/shifted_333_start_three_completion.md),
`sha256:1ff2b54e54b320a83081cabd884c140c5917d2272a2ab641631c86a756f3ab02`.
It proves `shiftedThreeThree_startThree_all` and
`twoThreeThreeThree_hubZero_all`, closing `S(2,3,3,3,e)` for every `e>=3`.
The round-30 set is the 8,455-byte
[`ShiftedThreeFourCompletion.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeFourCompletion.lean),
`sha256:198bc50f08726b5946a74939ddf2804e3b174faa23f6d8764957321fa82ad4db`;
5,477-byte
[`ShiftedThreeFourCompletionAudit.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeFourCompletionAudit.lean),
`sha256:0ca683b3d30d10ff12f226a300504581e4d3df1038f173eb7468e495374aaa9b`;
and 11,633-byte
[`shifted_34e_start_three_completion.md`](../../../runtime/spider_universal_round30/shifted_34e_start_three_completion.md),
`sha256:7b1a951f86b9f17c6baecde2364579b928f4aaf295052b353218061294d27d71`.
It proves `shiftedThreeFour_startThree_all` and
`twoThreeThreeFour_hubZero_all`, closing `S(2,3,3,4,e)` for every `e>=4`.

Round 31 adds a generic interleaved alpha-gap bridge and a third new ray. Its
exact artifacts are the 20,132-byte
[`ShiftedTwoTwoThreeFiveCompletion.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoTwoThreeFiveCompletion.lean),
`sha256:517f0a768743a02ad76cecfef3b6e54139ce8585e79c3b785ac2793e2ea0bb9b`;
the 6,672-byte
[`ShiftedTwoTwoThreeFiveCompletionAudit.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoTwoThreeFiveCompletionAudit.lean),
`sha256:0354e22c765a412c367c6044aab7190b46b2f430acadd09bc8e7ddf47a42a00b`;
and the 12,111-byte
[`shifted_2235e_start_four_completion.md`](../../../runtime/spider_universal_round31/shifted_2235e_start_four_completion.md),
`sha256:dd5ff471c588af88903a607d165f75e186e21c5e685cf7d86358d12b73c887e4`.
The proof combines 29 finite blocks for `5<=e<=33` with a seam-13,
endpoint-12 tail for `e>=34`; `shiftedTwoTwo_startFour_all` and
`twoTwoThreeFive_hubZero_all` close `S(2,2,3,5,e)` for every `e>=5`. The
transient 8,831-byte checker `/tmp/proofgraph_shifted_2235e_audit.py`,
`sha256:2235bebb2d026faf3c32f9e2ce86c97f56b5046af8b9b6b65f7d45ef974b9326`,
replayed the construction. It proves no broader minimality, all-start,
five-arm-premise, or universal claim.

Rounds 32–35 add the final frozen spider batch before the framework-testing
pivot. Round 32 is bound to the 18,130-byte
[`EndpointSixteenFamily.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointSixteenFamily.lean),
`sha256:630d767ebafa30aab6dd7bcc563426b6d884ba969cdb442773c8222146dff084`;
2,842-byte
[`EndpointSixteenFamilyAudit.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointSixteenFamilyAudit.lean),
`sha256:7950b152f081c9564d8c71bc03a8dfc01ed91d21dbf1e0604e61c60f877c2146`;
18,487-byte
[`ShiftedTwoTwoStartFiveCompletion.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoTwoStartFiveCompletion.lean),
`sha256:5136bb13638518a8f56542afa509f39f091281d9f055cf4c116e4c6e33974d15`;
8,911-byte
[`ShiftedTwoTwoStartFiveCompletionAudit.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoTwoStartFiveCompletionAudit.lean),
`sha256:5b886aefdb529b7a3147abad42cea55f8e73c1a5d0a1deaa9c08819bfb55d0b3`;
and 12,850-byte
[`shifted_22ab_e_start_five_completion.md`](../../../runtime/spider_universal_round32/shifted_22ab_e_start_five_completion.md),
`sha256:82ae6fc301528499ef8d4d8ca1291d10048336a6c334e3e1d9331414ed3f9bd1`.
It closes the endpoint-sixteen family for `n>=17`, shifted `(2,2,e)` at start
five for `e>=5`, and exactly the hub-zero rays `S(2,2,3,6,e)` for `e>=6`,
`S(2,2,3,7,e)` for `e>=7`, and `S(2,2,4,4,e)`, `S(2,2,4,5,e)`, and
`S(2,2,5,5,e)` for `e>=5`.

Round 33 is bound to the 6,453-byte
[`ShiftedThreeFiveCompletion.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeFiveCompletion.lean),
`sha256:401d0cff54a2b70dfbce602ce97e44426d2f7aedc06b37d31970d4adacf89ea0`;
4,667-byte
[`ShiftedThreeFiveCompletionAudit.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeFiveCompletionAudit.lean),
`sha256:60f7bc8ef53d604ccf2e0fd871147bc89dbc9c9cf3e12179bb78237442c7948d`;
7,226-byte
[`ShiftedFourFourCompletion.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedFourFourCompletion.lean),
`sha256:cae77087792fd9c3baf0b90617e7d814a070869467daca03833208275379a87c`;
4,574-byte
[`ShiftedFourFourCompletionAudit.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedFourFourCompletionAudit.lean),
`sha256:7af9b1c62aa5f8a8b172afb5926b4587341813804db1bf5bb3f00134e20e1b1b`;
and 11,441-byte
[`shifted_35_44_start_three_completion.md`](../../../runtime/spider_universal_round33/shifted_35_44_start_three_completion.md),
`sha256:369c70e62b04f12f26f1c9c807864b95c524e9cf5b606d05a29dcc98d8f4fc97`.
It proves shifted `(3,5,e)` for `e>=5` and `(4,4,e)` for `e>=4` at start
three, giving exactly `S(2,3,3,5,e)` and `S(2,3,4,4,e)` on those domains.

Round 34 is bound to the 14,123-byte
[`ShiftedThreeSixFourFiveCompletion.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeSixFourFiveCompletion.lean),
`sha256:7e34558a53d55cc28b817ad2088a0141ee76018004ab02c641fa1e00ffc22eb8`;
12,021-byte
[`ShiftedThreeSixFourFiveCompletionAudit.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeSixFourFiveCompletionAudit.lean),
`sha256:699650d12596d34836115264fb56c0a9ae307536ebe385b9a9a29ebdd739ca3e`;
and 11,789-byte
[`shifted_36_45_start_three_completion.md`](../../../runtime/spider_universal_round34/shifted_36_45_start_three_completion.md),
`sha256:43c926a2c5efae9f1565e869f8fc8402c1a34ec69f1ce94c5001783d1a456b6c`.
It proves shifted `(3,6,e)` for `e>=6` and `(4,5,e)` for `e>=5` at start
three, giving exactly `S(2,3,3,6,e)` for `e>=6` and the nonredundant rays
`S(2,3,4,5,e)` and `S(3,3,4,5,e)` for `e>=5`. It intentionally adds no
duplicate `S(3,3,3,6,e)` API.

Round 35 is bound to the 10,380-byte
[`ShiftedFourFiveStartFourCompletion.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedFourFiveStartFourCompletion.lean),
`sha256:1a307ce37c0fd210bd65f38ad7e585292058e5cbb8b4a863d1f0a89758d1c6f5`;
6,249-byte
[`ShiftedFourFiveStartFourCompletionAudit.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedFourFiveStartFourCompletionAudit.lean),
`sha256:feea55dc417df8a7a13404459f1a0642fc3537d04af97e75015e621ae2a66a60`;
9,861-byte
[`ShiftedFourFourStartFourCompletion.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedFourFourStartFourCompletion.lean),
`sha256:df70f43a75b560429577b709d664b40c8a138753634efb0a21d1eb2e63d3d373`;
5,595-byte
[`ShiftedFourFourStartFourCompletionAudit.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedFourFourStartFourCompletionAudit.lean),
`sha256:e60cc18bf222b4d4deebf4963dc03ce504ef40952740fde38947f05351266ae8`;
18,052-byte
[`ShiftedTwoSixAlternatingCompletion.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoSixAlternatingCompletion.lean),
`sha256:e089e9b762d6a6f472a6c47c709cb172e3727c1fda01a60f4be2ee8178ad5419`;
5,442-byte
[`ShiftedTwoSixAlternatingCompletionAudit.lean`](../../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoSixAlternatingCompletionAudit.lean),
`sha256:7435585f5860507963f21be7f1a887c5c98b9496dbd06b041668be0679723117`;
and 18,802-byte
[`shifted_start_four_residual_completion.md`](../../../runtime/spider_universal_round35/shifted_start_four_residual_completion.md),
`sha256:f63afb03fe2cbf64e235b2d7a1e48cb7485459fd7b857f2e8159967be8fc10ed`.
It proves shifted `(4,5,e)` for `e>=5`, `(4,4,e)` for `e>=4`, and `(2,6,e)`
for `e>=6` at start four. The bridges give exactly `S(2,4,4,5,e)` and
`S(3,4,4,5,e)` for `e>=5`; `S(2,4,4,4,e)` and `S(3,4,4,4,e)` for `e>=4`;
and `S(2,2,4,6,e)` for `e>=6`. The alternating certificate orders lifted
core arm zero, block arm zero, lifted core arm one, block arm one, and block
arm two, and its theorem assumes exactly `2<=a<=n0<=b<=n1<=n2`.

These results are unconditional only on their displayed arithmetic domains.
They do not establish arbitrary shifted triples, classify carrier orderings,
prove `FiveArmHubZeroPremise`, or exhaust either bounded classifier universe.
The four reports and their transient checkers are replay evidence, not
ProofGraph authority. Durable round twelve remains the latest retained
campaign checkpoint, and the universal root remains open.
Rounds 34 and 35 are the final spider checkpoint for now. This is a
project-priority boundary, not mathematical exhaustion.
Active development pivots to known-answer framework calibrations. This lets
complete proposal, verification, authority, reproduction, and closure flows
be tested without requiring another open problem to fall. The exact Lean
source gate covers the frozen batch and passes
`4/4` with the 99,227-byte
[`tests/test_spider_universal_lean.py`](../../../tests/test_spider_universal_lean.py),
`sha256:a1b47c85b9d270f54c151d6dd65388bb8ee70c5e7190c6c5ef8aa083dac38040`.

Arbitrary shifted triples, start one and starts beyond the displayed fixed
starts, and an all-start recurrence remain open. No exploratory all-start
statement is a theorem. The coherent balanced remainder is frozen as a
possible future mathematical target rather than treated as the active
framework-development campaign.

## Current incubator checkpoint

The current infrastructure slices now exist in new modules, without ProofGraph
core registration or campaign activation; the exact-positive source adapter
has only a local proposed one-kind registry:

- a strict, canonical `SixArmSpiderInstance` with six sorted arm lengths and a
  fixed hub/arm vertex encoding;
- a `GracefulLabelingCertificate` bound to both the instance bytes and its
  deterministic simple-graph bytes;
- primary and separately implemented validators that recompute the vertex
  bijection and exact edge-difference set;
- a deterministic bounded DFS with typed `found`, reported `exhausted`, and
  inconclusive `node_limit` outcomes; exhaustion is explicitly not negative
  evidence;
- a standalone Lean checker/soundness project for positive certificates and
  the known `S(2,2,2,2,2,2)` sanity fixture; and
- a deterministic pairwise one-hot DIMACS encoding with exact vertex-label
  and edge-difference variable maps, an independently regenerated byte
  identity, and executable translations between doubly checked graceful
  labelings and complete SAT models; and
- an isolated Lean `spider_sat_pack` proving generically that `IsGraceful`
  constructs a satisfying Boolean valuation of the exact clause list, plus
  the semantic contrapositive from encoding UNSAT to nongracefulness; and
- an isolated `spider_lrat_bridge_pack` composing exact canonical parser
  identity and strict-plus-kernel LRAT acceptance into nongracefulness of one
  exact spider, with a guard forbidding fake UNSAT evidence for the known
  graceful fixture; and
- a five-role authority-inert compound candidate envelope with primary and
  independent regeneration/replay, explicit singleton-versus-universal scope,
  and permanently false local authority/root-result flags; and
- a separate seven-role exact-positive envelope for the pinned CaDiCaL
  `S(2^6)` exit-10 result, complete SAT model, and decoded graceful labeling,
  replayed by two executable routes and an exact solver-witness Lean package;
  and
- a source-only PREAPPROVAL `S(2^6)` singleton package binding that exact
  seven-role manifest and scope, with no runtime manifest, policy, validator
  registry, locks, receipts, approval, activation, claim, edge, or closure.

The Python calibration checks the explicit labeling

```text
(0, 12, 1, 10, 2, 9, 7, 4, 11, 6, 5, 3, 8)
```

under the deterministic vertex order. Bounded search outputs are development
and conformance evidence only. They are not a preregistered recovery result and
do not alter the universal target's unresolved status.

The pinned solver control independently decodes the different exact labeling

```text
(0, 1, 4, 11, 3, 9, 5, 7, 2, 10, 8, 12, 6)
```

and binds it to the exact instance, formula, result, and model bytes. It is a
singleton positive calibration candidate, not a substitute for the older
fixture and not evidence for the universal target.

For the calibration instance, the encoding has 313 variables, 5,690 clauses,
13,778 literal occurrences, and formula digest
`sha256:a6aeb037697304fc2f8b1dd9d6893b2cfb969366d35ca1498dae2eeaa4b5b88c`.
The two executable generators and sampled model/predicate comparisons agree.
The isolated Lean renderer also matches all 71,534 Python DIMACS bytes for the
fixture, and the generic theorem establishes
`GracefulLabeling(instance) -> Satisfies(exact CNF)`. The theorem is still
unreceipt-bound and unregistered with ProofGraph core. Its conditional LRAT
composition theorem is now present, but no
concrete spider proof discharges that theorem, no runtime receipt binds the
inputs, and no ProofGraph route binds its universal conclusion to a root-scoped
compound artifact. It therefore does not authorize negative evidence or a
campaign conclusion.

## Approved C5 compatibility

The approved C5 calibration locks the byte identities of the existing
`proofgraph.graphs@1` modules and remains byte-frozen. `runtime.py` therefore
stays at its approved v1 ordering. Spider preparation begins in new modules
and packages without changing those files, and S2x6 v1 avoids the ordering
issue through canonically chosen package fan-in role names. Applying the rule
generically would change historical runtime bytes, so the framework-wide
migration is deferred to an explicit runtime-v2 change. Promotion into the
public graph artifact registry or domain-pack metadata likewise requires an
explicit successor version; it must not invalidate or rewrite the historical
C5 approval.
