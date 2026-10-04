# Historical implementation README (archived 2026-09-04)

This is the former root README from commit `9f1bc26`. It is retained as a
historical implementation and experiment record. It is not the current
operator entry point; see [`../../README.md`](../../README.md) and
[`../RUNNING_PROOFGRAPH.md`](../RUNNING_PROOFGRAPH.md).

Links have been rebased from the former repository-root location. References
under `runtime/` describe retained VM-local experiment artifacts; those ignored
workspaces are not necessarily present in a clone of the upstream repository.

---

# ProofGraph

ProofGraph is a deterministic evidence engine for proving or disproving
computationally structured mathematical conjectures. Generators may propose
witnesses, certificates, and formal sources; only validators frozen by an
acceptance policy can make those artifacts eligible to close a claim.

## Current implementation

The repository now contains two deliberately distinct but connected systems:

- An authority-bearing evidence kernel retains canonical mathematical,
  execution, policy, validation, reproduction, and closure records in an
  append-only SQLite ledger and content-addressed store. Claim status is always
  derived for an exact claim, scope, and acceptance policy.
- An authority-inert adaptive research runtime turns checked intermediate
  states into a durable exploration DAG. Full-strength Codex nodes can branch,
  criticize, repair, continue, search for counterexamples, formalize Lean, and
  join exact dependencies. The coordinator records every proposal, scheduling
  decision, child campaign, checkpoint, terminal, failure, and deduplication;
  the live UI renders the same retained graph and resource window.

The adaptive runtime currently operates on one managed Linux host. It uses the
distributed broker, fencing, child-campaign, and control abstractions over
loopback, with identity-bound Python, Lean, CaDiCaL, and C/C++ tooling, live web
access, finite per-node containment, and an immutable campaign deadline. A
separate fixed-portfolio four-worker single-VM path is implemented for the
Total Coloring campaign design. Neither path is yet an operator-ready
multi-host platform.

Adaptive packet acceptance makes a result reusable as research evidence; it
does not by itself prove a theorem. Promotion into the certification graph still
requires the frozen validation, scope-coverage, reproduction, and closure
route described below.

## Quick start

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -e .
make doctor
make check-portable
# On a compatible, currently idle Linux campaign host:
make check-adaptive
```

See [`docs/RUNNING_PROOFGRAPH.md`](../RUNNING_PROOFGRAPH.md) for live Linux
prerequisites, a complete adaptive launch command, the UI/SSH tunnel, safe
stop/resume semantics, continuation campaigns, and the exact distributed
boundary. Development and platform-specific test lanes are catalogued in
[`docs/DEVELOPMENT_CHECKS.md`](../DEVELOPMENT_CHECKS.md).

The authority-bearing roadmap follows the Phase 0/1 foundation and Phase 2
work described by [`plan.md`](design/ORIGINAL_DESIGN.md), which remains the immutable design
source of truth. The exact Phase 1 roadmap exit has been demonstrated, and the
first approved Phase
2 graph-domain calibration has completed. A second `R(3,3)=6` calibration is
locked and replay-ready but deliberately remains PREAPPROVAL and ineligible
for search. The exact `S(2,2,2,2,2,2)` repository-withheld production
calibration is also locked and technically green, but has no semantic approval
or activation in its package and remains PREAPPROVAL. The generated GF(2)
positive/negative pair and PHP(5,4) external-solver calibration are likewise
locked technical PREAPPROVAL packages with no external semantic approval,
production preflight, activation, or durable campaign authority. Historical
Phase 0 and broader provenance/release gates remain open; graph-specific code
still does not belong in the domain-neutral core runtime.

## Current milestone

The reusable campaign path now has an explicit, profile-driven front door:

```text
supported source problem
  -> canonical CampaignPlan + complete PackageLockRoot
  -> external semantic review -> exact preflight -> activation
  -> explicit domain/artifact registration
  -> bounded generic discovery scheduling
  -> quarantined candidate import
  -> policy-relative proof-graph closure or honest unresolved result
  -> cursor-stable observation/export
```

Building or publishing a campaign package never creates approval, preflight,
or activation records. `CampaignRunner.prepare` accepts only an exactly
reverified `LoadedCampaignPackage` for which all three external gates match,
while retaining the existing runtime activation as a compatibility bridge.
Imported outputs close a claim only when an exact `ClosureRepository` accepts
the route; a persisted closure-shaped record alone has no authority.

The runner's protocol-typed `Executor` remains an application trust boundary:
the runner checks the reviewed request and returned trace, but cannot prove
that an arbitrary implementation enforced its reported isolation or resource
use. Production mode therefore requires the built-in bounded sandboxed
executor, its exact implementation identity, caps on every output channel,
and a durable execution receipt. Those requirements are now implemented and
exercised by the exact spider calibration below; arbitrary protocol
implementations still carry no production authority.

The read-only `CampaignObserver` exposes deterministic snapshots, typed
relationships, grouped evidence hyperedges, attempt states, and a global
cursor feed backed by a separate append-only observation sidecar; canonical
ledger bytes and schema remain unchanged. These views are explicitly
non-authoritative. The CLI exposes
`problem build-campaign`, `problem campaign-check`, `workspace snapshot`,
`workspace events`, `workspace get`, and `workspace dossier` over the same
contracts.

The locked repository-withheld `S(2,2,2,2,2,2)` production calibration now
exercises this generic path end to end. The bounded producer receives the
canonical singleton instance and node budget, but not a labeling and no read
access to package witness material. Its discovered candidate passes primary,
independently implemented, and candidate-specific Lean validation through a
fully typed validator-execution trace. Result verification and Lean-build
reproduction pass; an exact `ClosureRepository` genuinely admits the route;
resume is deterministic; and close/reopen preserves and rederives `proved`.
Its isolation receipt records empty artifact inputs, kernel-enforced network
denial, and withheld repository/package roots while explicitly recording that
ambient runtime content is not frozen and originality is not claimed.
The focused package and end-to-end suite passes 12/12, including rejection of
a fully rebound lifecycle downgrade. A zero-node run remains `unresolved` and
cannot create negative evidence.

This is an infrastructure calibration for one exact singleton only. The
package contains no approval, preflight, or activation record and remains
PREAPPROVAL. The retained `/tmp` rehearsal supplied explicitly test-only
external gate records; those records are not semantic approval, do not make
the package eligible for search on its own, and say nothing about the
universal six-arm conjecture.

A separate source-only universal seed gives the unresolved research target a
structured planning frontier. The exact
`problems/spider_six_arm_universal/frontier.seed.json` bytes are modeled by
`src/proofgraph_spiders/universal_frontier.py` under profile
`proofgraph.spiders.universal.frontier/1`: the universal root, literature and
conditional reduction regions, exact singleton-candidate scopes, bounded
observations, a future negative compound shape, and LLM-facing strategy
actions remain distinct objects. It has no `problem.yaml`, policy, registry,
generated locks, authority, core records, or `ClaimStatus`. Its finite
observations are non-authoritative and the universal problem remains
unresolved; see
[`problems/spider_six_arm_universal/README.md`](../../problems/spider_six_arm_universal/README.md).

The first authority-inert structured research pass has now been retained on
that frontier. `proofgraph.research` gives an LLM an opaque
instruction/context and declared resource/tool/network envelope, but does not
constrain its reasoning or force it to emit a proposal taxonomy: a worker may
return arbitrary bytes and files, which the framework snapshots with exact
provenance and permanently false authority/status fields. All three retained
nodes are marked `unmeasured_external_import`; the local policy record says
that no enforcement receipt exists and does not claim those declarations were
the workers' actual execution boundary. The codec-only
`proofgraph_spider_universal` source package freezes the universal, hub-zero
five-arm, safe-zone, family, literature, and singleton scopes plus an open
`DiscoverySubmission` retention envelope; it has no policy allowlist or
activation.

Three real research nodes are retained in the ignored local workspace
`runtime/spider_universal_first_campaign/`: a primary-source/Lean reduction
node, an independent Safe Zone assembly attack, and a five-arm hub-zero
premise exploration. The durable graph has one universal root, two explicit
open dependencies, a non-closing formalization route, and two non-closing
`tests` edges. At that first-pass checkpoint, the Lean route proved only
`FiveArmHubZeroPremise -> SafeZoneAssemblyObligation -> UniversalSixArmGraceful`;
both premises were open. The nodes sharpened the frontier with parity
formulas for the assembly, an untrusted report that a transient search found
and post-checked hub-zero witnesses for all 5,326 scoped profiles through 40
edges, two reported published infinite positive subregions, and a hand sum
argument obstructing one overstrong offset normal form. The witness corpus,
search binary, and executor receipt were not retained. These are untrusted
research outputs, not validated evidence. Snapshot
`sha256:2a505279125bcadf4a5e4565d09e94b1be4c82d871cd77cb19b9d86ab2f8739e`
is explicitly PREAPPROVAL/unresolved and contains no activation, validation,
closure, or claim-status authority.

An additive round-two successor is retained in the ignored local workspace
`runtime/spider_universal_second_campaign/`. It imports the first workspace
exactly and adds three more free-form research submissions, for a cumulative
63 records and zero attempts. Its 6,655-byte snapshot has SHA-256
`sha256:82e4819bf8a979b9d7c4dce6702247a29b4f4a3049f5e2c34fe6f63f5996ac8d`.
Every research import remains `unmeasured_external_import`, every authority
flag remains false, and the successor creates no activation, validation,
closure, or claim-status authority.

At the round-two checkpoint, the successor sharpened the route without proving
either open premise. Its Safe-Zone files kernel-check the general
representation and assembly layer but
leave four exact obligations: the complementary-label and primary-difference
`ExactRange` lemmas in each of the even and odd branches. A primary-source
audit supports hub-zero constructions for the near-uniform region
`a4 <= a0 + 1` and the `(2,2,2,2,L)` region; within the sorted minimum-two
scope, interpreting those reports as routing information leaves exactly
`a4 >= a0 + 2 and a3 >= 3`. The residual-family report isolates the
sufficient completion problem `C(p,q)` and, for `p=3`, the one-outlier path
problem `Q(q)`. Its transient search reports positive `Q(q)` instances for
`7 <= q <= 5000` and checked witnesses for all 841 profiles with
`p + q <= 60`, but retained no witness corpus. Those round-two literature and
bounded results remained unvalidated research submissions.

The separate 9,565-byte `frontier.routing.json`, SHA-256
`sha256:5708d4593a1957e16232681e3df1cae5710b1973c50f048baafac88b58feec1f`,
canonically records seven downstream routes: the four Safe-Zone obligations,
the exact literature complement, `C(p,q)`, and `Q(q)`. It constrains
orchestration, not worker output, and is explicitly ineligible for execution.

An additive round-three successor has now targeted route indices
`0,1,2,3,6` directly from that machine plan. The ignored local workspace
`runtime/spider_universal_third_campaign/` cumulatively retains 84 records,
33 CAS objects, zero attempts, and two new `unmeasured_external_import`
research nodes. Its 7,969-byte snapshot has SHA-256
`sha256:1d4e75a8d764938acb94d559f8668bf5511a842476e7d5d2b88b9a8dc10a6e13`;
the replay input is
`sha256:61453d8b77411ac5de0ddfb03f767697525bc889d35aab777dfa206891d26d45`,
and the exact cumulative ledger record set is
`sha256:2d15e67681ff40c114f19a9c8f8aece4193da999f812e80cc5226614e6cac262`.
Every authority flag remains false, and the workspace contains no activation,
validation, closure, or claim-status record.

The Safe-Zone result kernel-checks all four routed `ExactRange` obligations,
proves `SafeZoneAssemblyObligation`, and exposes
`universal_of_hubZeroFive : FiveArmHubZeroPremise -> UniversalSixArmGraceful`.
Its direct audit reports exactly `[propext, Classical.choice, Quot.sound]`, and
a separate hostile review passed. The `Q(q)` result is an independently
reviewed paper-level proof for every `q >= 7`: explicit certificates cover
`7 <= q <= 23`, and a uniform construction for `q >= 24` uses Gvozdjak's
endpoint lemma. The exact 12,047-byte report has SHA-256
`sha256:9a639a0febf9eb7769322333b2a39e786ebea513d53f65969450619e402b97a8`.
Together with the previously retained and checked alternate spider
certificates for `3 <= q <= 6`, this removes the `S(2,2,2,3,q)` slice
mathematically. None of these results has been validated or promoted by
ProofGraph.

Round four is retained in
`runtime/spider_universal_fourth_campaign/`. Its seven nodes select routing
indices `[6,6,5,5,5,4,4]`; all are `unmeasured_external_import` records and
all remain authority-inert. The cumulative workspace has 140 ledger records,
58 CAS objects, and zero attempts. Its 24,826-byte snapshot is
`sha256:80290c44ee3b6f753e4902ae0f8b189be3a2e80a726d1d23d65aaff9933ebf69`,
its exact replay input is
`sha256:e6cc4bc64c9902c4f73cdcce786ea2a64278aca6be927882c24687df319e0710`,
and its cumulative record-set digest is
`sha256:35884285bd0c528e317e22a999736acaafe9d6d0877db2f40af60339d902fd34`.
The retained work formalizes the complete one-outlier ray, defines and
bridges the exact `C(p,q)` predicate, closes the `p=4` ray, and proves a
general invariant-cut Walecki construction plus five sparse families A--E.

Round five is retained in
`runtime/spider_universal_fifth_campaign/`. Its five nodes select routing
indices `[5,5,5,5,4]`, again solely as unmeasured external imports with no
authority. The cumulative workspace has 182 ledger records, 75 CAS objects,
and zero attempts. Its 24,391-byte snapshot is
`sha256:8c391b97cb885bd0e88ca92d3c5d69dddff859e755081ddeefd688fbc71182f2`,
its exact replay input is
`sha256:19c5d9c8d085957606de54437bc6f73f282b7c3a7dcdc29536bfbaf90f0c348a`,
and its cumulative record-set digest is
`sha256:5926ab48dc39a588482fabf2e2b333e23e6643bc5ca4bd12bf2aa3b67c111c08`.
At the round-five checkpoint, the reviewed mathematical reports covered every
`4 <= p <= q`. The then-unconditional Lean surface covered exactly
`p in {4,5,6,7,8,10,11,12,13}` for every `q >= p`; Lean proves the auxiliary
`T(p)` construction for every `p >= 14`, but its `C` lift still takes the
explicit ordinary premise `InteriorEndpointGracefulPathFamily`.

After subtracting the reviewed literature regions, the complete triple-two
route, and Walecki A--E, the exact round-five research frontier was
`R = {2 <= a0 <= a1 <= a2 <= a3 <= a4, a2 >= 3, a4 >= a0+2}` minus A--E.
The reviewed `TopFivePathCover` Lean module proves that its stronger rooted
five-path cover implies a hub-zero graceful labeling, plus a converse only
inside the fixed five-block representation. Complete search found covers for
all 982 profiles in `R` with at most 30 edges, but this bounded result is not
an existence theorem over `R`. The universal root therefore remains
unresolved: `FiveArmHubZeroPremise` is still its sole formal premise.

Round six is retained in
`runtime/spider_universal_sixth_campaign/`. Its five nodes select routing
indices `[4,4,4,4,5]`, all as `unmeasured_external_import` records. The
cumulative workspace has 224 ledger records, 92 CAS objects, and zero
attempts. Its 19,931-byte snapshot is
`sha256:dc01d0b14328b14eb12283b8926c06a02e8acd9d173f0209ae4b5d4bbb0ccca0`,
its exact replay input is
`sha256:7b47a3768448db3cacc863072ec621c78528abaea3c72335aa7fa54d257fe19f`,
and its cumulative record-set digest is
`sha256:7b0b6aac68234109a700b99f32d76fef5272312ed1e07c231d7277f285b7a1f9`.

The reviewed literature audit identifies `TopFivePathCover` exactly with a
rooted optimal strong-beta labeling of the corresponding five-path linear
forest, but finds no published theorem closing that rooted condition. At
research-report level, a five-generator alpha recurrence proves
`TopFivePathCover` on a branching family `F`, proves `F` is a subset of `R`,
and leaves the exact successor `R \ F`. The reviewed `TopFiveZipper` Lean
slice promotes only the one-generator ray `(2,4,6,8,11+22t)`; it proves
nothing about the other generators, all of `F`, `R`, or the root.

The reviewed interior-endpoint Lean work proves the full
`InteriorEndpointGracefulPathFamily` equivalent to the still-open normalized
central band `1 <= e` and `2e < n <= 3e+2`. It closes endpoint one for every
`n >= 3` and makes the `C(p,q)` rays for `p in {14,15,18,19}` unconditional.
Thus the current unconditional Lean `C` set is exactly
`p in {4,5,6,7,8,10,11,12,13,14,15,18,19}`; the report-level proof of every
`4 <= p <= q` remains broader than the Lean surface.

Round seven is retained in
`runtime/spider_universal_seventh_campaign/`. Its four nodes all select route
index `4`; the first three independently import an all-generator Lean
formalization, an all-even alpha family, and a complement-refresh family, and
the fourth reads all three formalization outputs plus the two reports to
synthesize a typed frontier.
The cumulative workspace has 259 ledger records, 106 CAS objects, and zero
attempts. Its exact 17,362-byte snapshot is
`sha256:6aa4378d38be631145e9fcb01a35bdedb0fd3757ad4fd95e2cb7b1b1e66bec8f`,
its 3,805,184-byte ledger is
`sha256:5af593d0cd1ca85379fcfeb38a87d508d79a543612613beb0cb6066c3e584a65`,
its replay input is
`sha256:51de232923115325bc37f7d4acbc6feb7f61a295ee86a2bf95a5cbb2c55d964a`,
its cumulative record-set digest is
`sha256:bd9a4bfb892cdbc44480d910dda71f9cb6ad8f3a2936a6261c8f3c1bfa81447a`,
and its exact 106-object CAS inventory is
`sha256:358bfa8629dab97176e899edb1b7385523c51881a960541621965ce1605d97f9`.
Independent replay reproduced the snapshot bytes exactly. The four output
groups have sizes `[3,1,1,4]`; the graph retains eight inherited round-six
dependency groups, three current-round predecessor groups into the synthesis
node, and four non-closing `tests` edges.

For the old alpha family `F`, Lean now kernel-checks an exact raw ordered-block
cover state after every finite word over all five zipper generators. The new
module supplies explicit sorting witnesses for the first four pure rays and
combines them with the inherited fifth ray, so all five sorted infinite rays
have unconditional `TopFivePathCover` theorems. At the round-seven checkpoint,
the generic whole-block sorting witness for an arbitrary mixed word was still
missing, so that module alone did not prove every sorted profile generated in
`F`. At reviewed research-report level, the new all-even alpha family `E`
(distinct from Walecki family E)
starts at `(2,4,6,8,10)` with seams `(13,11,15,14,12)`; it lies in `R` and is
disjoint from `F`. The complement-refresh construction gives
`G_t = sort(2+2t,4+2t,6+2t,8+2t,11+t)` for every `t >= 0`, proves `G` lies in
`R`, and has `G intersection F = {G_0}`. The chosen stronger sufficient-route
successor is therefore

```text
R \ (F ∪ E ∪ G).
```

The source-only typed frontier accepts only exact positive `F`, `E`, or `G`
removal witnesses, rederives each witness and all dependent fields, and uses
canonical family ordering and deduplication. A profile in `R` without such a
witness remains unresolved: absence is neither membership in the chosen
successor nor proof of nonmembership in a family. The model creates no worker
contract, execution eligibility, or authority.

Round eight is retained in
`runtime/spider_universal_eighth_campaign/`. Its five nodes all select route
index `4` and retain output groups of sizes `[3,3,1,3,4]`: generic sorting for
the generated `F` words, a Lean complement-refresh theorem and the `G` family,
paper-level discovery of `H`, a Lean formalization of `H`, and the revised
typed frontier. The cumulative workspace has 301 ledger records, 126 CAS
objects, and zero attempts. Its exact 20,870-byte snapshot is
`sha256:ac237bf051314ea9a96d232a066d2da0f1251002a50099ef35991e3deb0ca569`,
its replay input is
`sha256:38cc2f3870c70f4af41aba5d7f53a34eb2ff34857a93af38e4d9ef700d611595`,
its cumulative record-set digest is
`sha256:ead45bdcce26f942ea3fbfa9bac44412ea0c9a79fb1aace467a014f1272bb322`,
and its exact 126-object CAS inventory is
`sha256:3fd0831b98039a2dda9654ae732749c9e2494f003d660f4c18bbf674d6f0eaf3`.
Independent replay reproduced the snapshot bytes exactly. The graph retains
six inherited parent dependency groups, five current-round predecessor
groups, and five new non-closing `tests` edges.

Lean now proves a sorted `TopFivePathCover` and a hub-zero graceful
certificate after every finite generator word of `F`. It also proves those
conclusions for every member of

```text
G_t = sort(2+2t,4+2t,6+2t,8+2t,11+t),  t >= 0,
H_t = sort(2+2t,4+t,6+2t,8+2t,10+2t),  t >= 0.
```

The separately reviewed set-theoretic argument for `H` remains paper-level:
`H` is contained in `R`, is disjoint from `F` and `G`, and intersects `E`
only at `H_0`, the `E` base. The exact typed chosen successor is now

```text
R \ (F ∪ E ∪ G ∪ H).
```

It remains positive-witness-only: supplied removal witnesses are checked,
while a missing witness leaves membership unresolved. Neither the family
separations nor the remaining successor is thereby a Lean or ProofGraph
closure.

Round nine is retained in
`runtime/spider_universal_ninth_campaign/`. Its four nodes all select route
index `4` and retain output groups of sizes `[1,3,1,3]`: paper-level discovery
of `K`, Lean formalization of `K`, the complement-refresh obstruction together
with paper-level discovery of `J`, and Lean formalization of `J`. The
cumulative workspace has 336 ledger records, 139 CAS objects, and zero
attempts. Its exact 17,660-byte snapshot is
`sha256:3ca1b40e3c525fb05f1b8795b4ae05286feced4333efd0538f5add4371454303`,
its replay input is
`sha256:be345131889857bc12ca0e42ff1c1dcdd47e14e47ccc7d3717cda8e440b4f1d7`,
its cumulative record-set digest is
`sha256:e70d02cb564547084d4b33bb93cf31079289e18dc84516f70eccd3c74b17f872`,
and its exact 139-object CAS inventory is
`sha256:0bf723bfaf95c1168a86149cd155297a8f805709dd0dd779ab3c47fb8cbf9e9e`.
Byte-identical replay passed. The graph retains seven inherited parent
dependency groups, four current-round predecessor groups, and four new
non-closing `tests` edges.

Round nine did not create a revised typed frontier. Its K and J nodes retain
exact research outputs, but the latest retained typed-frontier artifact is
still the round-eight positive-witness model naming
`R \ (F ∪ E ∪ G ∪ H)`. Retention does not promote the paper-level
set separations, census, or exploratory successor to ProofGraph authority.

The retained round-nine K-discovery report identifies the further paper-level
family

```text
K_t = sort(2+2t,2+2t,4+2t,4+2t,18+t),  t >= 0,
```

with `K subset R` and empty intersections with `F`, `E`, `G`, and `H`. Its
exact 22,880-byte report has SHA-256
`sha256:bc1bf5a79da54be30d72efa798a1481635f21359ca8b2763bdd4388059ed1e84`,
and suggests the next exploratory successor
`R \ (F ∪ E ∪ G ∪ H ∪ K)`. Separately, an independently reviewed
Lean instantiation of the generic complement refresh proves
`topFivePathCover_complementRefreshK` and
`complementRefreshK_hubZeroGraceful` for every natural `t`, using explicit
whole-block sorting regimes `t <= 14`, `15 <= t <= 16`, and `t >= 17`. Its
exact outputs are the 10,009-byte `TopFiveComplementRefreshK.lean`, SHA-256
`sha256:26d07951ae9be189c50eaca7824f6c710db9226632649c4faf9b612421647086`;
the 5,586-byte `TopFiveComplementRefreshKAudit.lean`, SHA-256
`sha256:00d84bf3f620edc97cad981a9c996f9963f0e65b25c522df3acd0331b6eda719`;
and the 8,372-byte formalization report, SHA-256
`sha256:1fa65a1d7081fadabe872a146b2f14da910ceca3b297134f3804b37872dcc319`.
The Lean files do not formalize `K subset R`, the four separation claims, or
residual exhaustion. These artifacts are now retained as authority-inert
round-nine research outputs, but no revised typed frontier was created: the
retained typed-frontier artifact therefore remains
`R \ (F ∪ E ∪ G ∪ H)`, while the exploratory mathematical successor includes
`K`. Neither successor, the five-arm premise, nor the root is closed.

The third round-nine node retains the independently reviewed 18,069-byte
authority-inert report
[`topfive_refresh_exhaustion.md`](../../runtime/spider_universal_round10/topfive_refresh_exhaustion.md),
SHA-256
`sha256:072fe4d8113dee5edd7b83981473005060f45a63fa773ceaee0a1e50eb1fe48c`.
It shows that complement refresh cannot be the sole induction. A sorted profile
is the length image of one refresh exactly when `a0 >= 3` and `a1 >= 4`, so
the infinite arithmetic terminal boundary is exactly `a0=2` or `a0=a1=3`.
At certificate level the report gives the exact inverse signature: four
oriented blocks of length at least four end in `1,2,3,4`, the remaining block
has length at least three, a head `h` is followed by `N+5-h`, and the
penultimate label before a low leaf `z` is `N-4-z`. Removing the five heads and
four low leaves and reflecting the rest by `x |-> N-4-x` recovers the
predecessor cover.

The same report identifies the post-`K` family

```text
J_t = (2,2,3,3,24+32t),  t >= 0.
```

At paper level it proves that `J` lies in `R`, is disjoint from `F`, `E`, `G`,
`H`, and `K`, and is never a refresh image. The old
`AlphaTopFivePathCoverData` carrier could not represent the exact base because
it fixes four low leaves and one high leaf, whereas the J base has three low
and two high leaves. The fourth round-nine node retains an independently
reviewed Lean formalization that introduces the minimal
`AlphaFixedLowPathCoverData`, which
records only the designated block-four low seam and imposes no hidden
four-low/one-high premise. It proves, for every natural `t`,
`topFivePathCover_J` and `J_hubZeroGraceful` for exactly the displayed `J_t`.
The frozen outputs are the 28,276-byte `TopFiveZipperJ.lean`, SHA-256
`sha256:4e010f2c6f2b2353efbd035ace32890d809c7baa4cbe728d53a1898c2654c798`;
the 4,468-byte `TopFiveZipperJAudit.lean`, SHA-256
`sha256:cf66846137235159bbfd903c3b47f8240158e51a6a6b6169b5baa0ae50a6d685`;
and the 8,722-byte
[`topfive_zipper_j_formalization.md`](../../runtime/spider_universal_round11/topfive_zipper_j_formalization.md),
SHA-256
`sha256:a0ea2471b60d0ab9bbbfdef29393ee004ae4e98e4a27f1ebdfb0f64387e3244e`.
The containment, separation, non-refresh, and census claims remain
paper-level results of the retained report, not Lean theorems. That census
splits all 980 post-`K` profiles in `R` with `M <= 30` as 759 arithmetic
inverse-UNSAT, 189 refresh SAT, and 32 exact-solver UNSAT, with zero cutoffs
after 378,127,223 entered states. At the round-nine checkpoint, the next
mathematical target was a uniform construction on the terminal boundary
together with a compatible lift. The report and J formalization are retained
in round nine as
authority-inert research nodes; that retention creates no promotion and does
not change root status. In particular, the retained typed-frontier artifact
stays `R \ (F ∪ E ∪ G ∪ H)`; the post-`K` and post-`J` successors are
exploratory mathematics only.

Subsequent independently reviewed, post-round-nine work closes one complete
terminal-boundary ray:

```text
L_n = (2,2,3,3,n),  n >= 4.
```

The 12,268-byte paper report
[`topfive_terminal_boundary_long_tail.md`](../../runtime/spider_universal_round11/topfive_terminal_boundary_long_tail.md),
SHA-256
`sha256:5588a075450ab3a794d9acb3a67365491af18eeced33be72a804f4aa6854e6ba`,
uses fifteen finite certificates for `4 <= n <= 18` and an endpoint-seven
finite crack for every `n >= 19`. The independently reviewed Lean theorem
`terminalBoundaryLongTail_hubZero` therefore gives every `L_n` an
unconditional hub-zero graceful certificate. Its exact outputs are the
23,789-byte
[`TerminalBoundaryLongTail.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TerminalBoundaryLongTail.lean),
SHA-256
`sha256:71eeb2feeedb5fd02dc1578e32b6665906c9e7c53bd834ae137d6dab1f294094`;
the 4,512-byte
[`TerminalBoundaryLongTailAudit.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TerminalBoundaryLongTailAudit.lean),
SHA-256
`sha256:83d998c85091e3ac64d191cf98e9c26655a0258f415813d6a7b4b5cae376c232`;
and the 5,844-byte
[`terminal_boundary_long_tail_formalization.md`](../../runtime/spider_universal_round12/terminal_boundary_long_tail_formalization.md),
SHA-256
`sha256:ce19977b72eb8f36fb29cb363594d51246ac8d99af32fc25498a650a48b32c29`.
The symbolic `n >= 19` branch is hub-zero but is not asserted to be
`TopFivePathCover`. The discovery report's `L` containment, family
separations, and mixed-normal-form successor are research-only. These exact
artifacts are retained by the first two authority-inert nodes of durable round
ten; retention creates no authority or updated typed frontier and does not
close the whole terminal boundary, `FiveArmHubZeroPremise`, or the universal
root. The same round retains the following reviewed results.

First, the 17,934-byte authority-inert paper report
[`topfive_terminal_j_alpha_forest.md`](../../runtime/spider_universal_round12/topfive_terminal_j_alpha_forest.md),
SHA-256
`sha256:abe797ec5258ef644730670900d5d72577f3a366cc73e73da4c0a233eabb6687`,
exposes the `LLHHL` seams of the exact `J_0` base and proves on paper that
every finite word over raw selectors `{1,2,3,4}` has a sorted
`TopFivePathCover`. The corrected, independently hostile-reviewed Lean
formalization proves that same all-word TopFive statement and the resulting
hub-zero theorem. Its exact outputs are the 68,300-byte
[`TopFiveTerminalJAlphaForest.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveTerminalJAlphaForest.lean),
SHA-256
`sha256:a20e9af11f79ef6f554621a34c45b53c8f955b2eacf06fb7b675cab5761cbef8`;
the 8,548-byte
[`TopFiveTerminalJAlphaForestAudit.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveTerminalJAlphaForestAudit.lean),
SHA-256
`sha256:1919dfcaad9358d7b2e151095668dd6067f83c4b1bdddfb24a0dc8bac29e35e1`;
and the 8,403-byte
[`topfive_terminal_j_alpha_forest_formalization.md`](../../runtime/spider_universal_round13/topfive_terminal_j_alpha_forest_formalization.md),
SHA-256
`sha256:895b6a48bc8eccfacd70a8893c84552091e90c58ef5f055837dd8c1f29e490f9`.

Second, the 20,800-byte paper report
[`terminal_a0_inverse_and_threshold_bases.md`](../../runtime/spider_universal_round13/terminal_a0_inverse_and_threshold_bases.md),
SHA-256
`sha256:df6f68077ab300c6f7a6e5ec9118bb8ff7bf0a403bde0ee989e733da23fb000e`,
gives an exact deterministic inverse for any fixed mixed-orientation forest:
the last selector is the unique minimum seam, and sorted-profile recognition
tries at most `5!=120` raw assignments. It proves only forest nonmembership,
not nongracefulness. In particular,
`U_n=(2,2,3,4,n)`, `n>=4`, is an exact obstruction to exhaustion by the
current forests, not a counterexample to graceful labeling. The same report
provides the paper-level threshold bases
`B_0=(2,2,4,6,16)`, `B_3=(2,3,3,3,28)`, and
`B_4=(2,3,3,3,35)` and their four-generator forests. Its complete
`a0=2`, `M<=100` census has 142,044 residual profiles, 117 in the old union,
25 new-forest hits, and 141,902 still remaining; it demonstrates
nonexhaustion and is not a finite-search proof of the terminal stratum.

Third, the 19,493-byte paper-level report
[`terminal_a0a1a2_three_complete.md`](../../runtime/spider_universal_round13/terminal_a0a1a2_three_complete.md),
SHA-256
`sha256:919af479b07d5154c6daa8350dfbdd0c293b1863caf240e4c49a4e5159ed04ec`,
proves hub-zero gracefulness of `S(3,3,3,d,n)` for every `3<=d<=n`, using
71 explicit finite certificates and four quantified cracks. This closes only
the `c=3` subface; it is not a theorem for the whole `a0=a1=3` stratum.
The reviewed Lean formalization is frozen as the 119,959-byte
[`TerminalA0A1A2ThreeComplete.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TerminalA0A1A2ThreeComplete.lean),
SHA-256
`sha256:3d4fba7be379af6f28bc1cf8d3c8b88112a79427ca3c86864b1f530ebe8c3377`;
the 14,407-byte
[`TerminalA0A1A2ThreeCompleteAudit.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TerminalA0A1A2ThreeCompleteAudit.lean),
SHA-256
`sha256:aa696f87c2f9f59aa798148f2e171be3d08cd5f43b9349b26b996f3a78035d69`;
and the 7,459-byte
[`terminal_a0a1a2_three_complete_formalization.md`](../../runtime/spider_universal_round13/terminal_a0a1a2_three_complete_formalization.md),
SHA-256
`sha256:4887fc0e56a1cc9e368d9107d64ecb6dafd1d2684079354aba857c80bd127068`.
Lean proves the complete `d=3,4,5,6` surface unconditionally, together with
all 71 finite rows, ten seam-five cores and their recurrence, and the local
witness bridge. Its theorem for every `3<=d<=n` is explicitly conditional on
`InteriorEndpointGracefulPathFamily`; that premise is not closed.

### Durable rounds ten through twelve

Durable round ten is
[`runtime/spider_universal_tenth_campaign/`](../../runtime/spider_universal_tenth_campaign).
Its seven route-index-4 nodes retain output arities `[1,3,1,3,1,1,3]` for the
long-tail paper and Lean proof, the terminal-J forest paper and Lean proof,
the inverse/threshold report, and the complete `c=3` paper and Lean
formalization. The topology has seven inherited-parent dependency groups
selecting eight outputs, eight current-round predecessor groups, and 21
static-context occurrences. Its exact identities are: 29,503-byte snapshot
`sha256:c4e56b3991bb958d1b844a675ea1753cecdb10713381a1ad2cd73ac29226b623`;
31,680-byte replay input
`sha256:6c7c7c35240a3ba748e25d8ed25cf592f772b2e28144cbb401571ad3cc89e6a5`;
6,082,560-byte ledger
`sha256:f671a5ebd3938c194640c0e9b2a4f9ab4f8973ab0d5aa396a6e93797e8f7687e`;
392-record set
`sha256:2b2e5146fab488a98d884b12348875d2eba70e7cb293edd82e2c8a4da1d6b63a`;
and 160-object CAS inventory
`sha256:47b944de973eb888cc8816ecdc16a466be245ced9d29085c3c29eae4fef1204b`.

Durable round eleven is
[`runtime/spider_universal_eleventh_campaign/`](../../runtime/spider_universal_eleventh_campaign).
Its six route-index-4 nodes have output arities `[1,1,1,1,3,1]`, nine
inherited-parent groups selecting eleven outputs, four predecessor groups,
and eleven static-context occurrences. They retain, in order, the corrected
fixed-endpoint obstruction, corrected `c>=4` alpha forests, finite-carrier
obstruction, unconditional `U`-ray paper proof, unconditional `U`-ray Lean
proof, and balanced cross-cone obstruction. Exact durable identities are:
24,291-byte snapshot
`sha256:51e92f0171100f7b9658b2521065cd03721ff5c9d94fed52703eb47e22f55122`;
26,282-byte replay input
`sha256:a7518773ba7a5393cfcf9eca8b04f2b06ad191aabd67a5977db374977d8dbf3a`;
6,565,888-byte ledger
`sha256:0fdf577525cb40bd5cad13cd07ec4f03f22019455b7cc0dffc549bea2a8c6559`;
441-record set
`sha256:93719c25057e5bccece1e651ea2abcbf51a25f6ec154fb718252fc31a64b0a6e`;
and 175-object CAS inventory
`sha256:55ff29f0e8a1840880273020103c7a35859e9e04e7e8fb3ecf8ac1a6a3cb6a96`.
Its sorted relative-file SHA-256 manifest has digest
`sha256:5afc93befd68581d2bfcbc68708cd3cd2c7614e93f6e3bc0e3aac4502a268430`.

Durable round twelve is
[`runtime/spider_universal_twelfth_campaign/`](../../runtime/spider_universal_twelfth_campaign).
Its frozen materializer is the 78,258-byte
[`run_spider_universal_research_round12.py`](../../tools/run_spider_universal_research_round12.py),
SHA-256
`sha256:71c827cacfca6143bf65140656b9a4b63117d75d3ee998532daed2cd863597a1`;
its 52,929-byte exact test is
[`test_spider_universal_research_round12.py`](../../tests/test_spider_universal_research_round12.py),
SHA-256
`sha256:b0ddee4ff7e12f60d5288fbd985d72f379f621a39a1b77845158a9369622b173`.
The exact durable identities are a 5,629-byte
[`campaign.snapshot.json`](../../runtime/spider_universal_twelfth_campaign/campaign.snapshot.json),
`sha256:b21c62dfae2ec70029d2eadefa3c9e964cb0e62a06e046ce400f5ccf66006a50`;
replay input
`sha256:42980b1012d9e09db3f17ab11df71ba828f6f95d55f5589968231515d4c5d1f6`;
a 6,680,576-byte
[`research.sqlite3`](../../runtime/spider_universal_twelfth_campaign/research.sqlite3),
`sha256:72056f31a3609d4c04cd59d95433f6babb53ce37f67c66d98ad063d65072770a`;
a 455-record canonical set
`sha256:e379be6dc74daa0aa65213e08e3a594c5addef3426601afc5484e90f81043a5b`;
and a 178-object CAS whose 13,173-byte canonical sorted inventory is
`sha256:92ca5257b768fd5c7269f658ab0fca7e3f41e1b159aece6bf49f52f46a79a615`.

The round-eleven mathematical scope is sharp:

- The 13,135-byte corrected fixed-endpoint report
  [`terminal_c3_seam5_fixed_endpoint_obstruction.md`](../../runtime/spider_universal_round14/terminal_c3_seam5_fixed_endpoint_obstruction.md),
  SHA-256
  `sha256:5f6529a1ac456e975bf55f63e7b9fce889d6b41f39cbc035eecef8476f4ba938`,
  rules out a fixed endpoint in the reviewed seam-five carrier; endpoints
  `7`, `10`, and `12` fail uniformly from `d=18`, `24`, and `28`. It does not
  rule out varying endpoints or other bridges.
- The 21,491-byte corrected `c>=4` report
  [`terminal_a0a1_three_cge4_alpha_forests.md`](../../runtime/spider_universal_round14/terminal_a0a1_three_cge4_alpha_forests.md),
  SHA-256
  `sha256:3f2d6e6b87040cbf5b71fde08070478f3f991d39bf718ca1bb8c909c06ff7aef`,
  gives four sparse three-generator forests and TopFive certificates for all
  237 profiles through `M=35`; it is not cofinite.
- The 14,010-byte
  [`terminal_cge4_finite_carrier_obstruction.md`](../../runtime/spider_universal_round15/terminal_cge4_finite_carrier_obstruction.md),
  SHA-256
  `sha256:fdd0dbf2edf35d294c610286e4f7d6500b84b44360592cb4475cdfccacb453f3`,
  proves that every finite union of fixed-base mixed-alpha forests misses
  sufficiently balanced diagonals. For the four reviewed forests the sharp
  inequality is `e>=c+d+6`; nine former `M=36` timeouts now have explicit
  hub-zero certificates, while their TopFive status remains unknown.
- The `U_n=(2,2,3,4,n)` ray is unconditionally hub-zero graceful for every
  `n>=4`. Its paper report is 13,330 bytes,
  [`terminal_u_ray_hubzero.md`](../../runtime/spider_universal_round15/terminal_u_ray_hubzero.md),
  SHA-256
  `sha256:2faf5052424e06d77cd161a09f90e82a5a5c58181891c783fd83143a67c08d8c`.
  The reviewed Lean outputs are the 8,707-byte
  [`terminal_u_ray_formalization.md`](../../runtime/spider_universal_round15/terminal_u_ray_formalization.md),
  SHA-256
  `sha256:4b0c203286367658554beac88837debd06ce7712551149451281917a8316592b`;
  21,825-byte
  [`TerminalURay.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TerminalURay.lean),
  SHA-256
  `sha256:1cf23addd235c0a5c23c2aa6415155caf62540b88bcbc4bfd251d9f204e7ff06`;
  and 4,021-byte
  [`TerminalURayAudit.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TerminalURayAudit.lean),
  SHA-256
  `sha256:a0249f4da52234ee7bc2acf13e136aea3d5adc9682b5e41bef26932e45cfe87c`.
  The large branch is hub-zero, not TopFive.
- The final corrected 17,940-byte
  [`terminal_balanced_cross_cone_obstructions.md`](../../runtime/spider_universal_round16/terminal_balanced_cross_cone_obstructions.md),
  SHA-256
  `sha256:7bfede42885e88c1550943b1791ddfe9f84d605f4239c5fe1b918fb7e0932455`,
  rules out only the defined direct diagonal alpha-gap orbit with bounded
  widths and the defined retained-tail reflection retargeting; in the latter
  template `p=4` is the unique repeatable case. It is not a nongracefulness
  result or a general recurrence obstruction.

The independently reviewed 24,808-byte recenter report
[`hub_zero_recenter_transformations.md`](../../runtime/spider_universal_round17/hub_zero_recenter_transformations.md),
SHA-256
`sha256:7b9a8afe43578210da4069d644dc8c91b8002512c85f1888dd65d61514a3568a`,
is now the single authority-inert output retained by durable round twelve. It
proves the exact flexible-root forest
equivalence for hub-zero gracefulness, with TopFive as a strict special case;
the cyclic criterion that the crossing spectrum be closed under
`d |-> M+1-d`; and the unit-multiplier paired-wrap criterion. On the exact HKR
amalgamation, positive rotation succeeds iff `P=2` and reflected rotation iff
`Q=3`. Both successes require unit legs and lie outside the current
all-arms-at-least-two scope (`P>=4`, `Q>=6`). Its 13,554-byte checker has
SHA-256
`sha256:14165b562c491776192c7519823620c238da8dcb976d3117d5b7913bea75e14f`
and result digest
`sha256:b3212572829234b46b58abc6d83efdc0d7a475097762b8601e1bce71087bbce8`.
This narrows transformation strategies but advances neither the premise nor
the root.

Round twelve has exactly one route-index-4 node and one output, seven static
contexts, zero inherited-parent dependencies, and zero current-round
predecessor dependencies. Its one new telemetry row is
`unmeasured_external_import`, and its one new zero-child `tests` edge is
structurally nonclosing; all 52 cumulative telemetry rows are unmeasured.
There are zero attempts, activation, validation, claim-status, closure,
successor-classification, proof-receipt, or other authority records. Every
authority flag remains false and the root observational status is
`unresolved`. ProofGraph retained the reviewed bytes and exact provenance; it
did not validate or promote the mathematics. The latest retained typed
frontier is still exactly `R \ (F ∪ E ∪ G ∪ H)`.

### Reviewed post-round-twelve advances

The independently reviewed advances below are newer than durable round twelve
and remain authority-inert; none is a retained ProofGraph node.

The 11,678-byte paper report
[`shifted_equal_spider_amalgamation.md`](../../runtime/spider_universal_round18/shifted_equal_spider_amalgamation.md),
SHA-256
`sha256:40f2111588d564b1dd2734f361306535dc238e8b36c04696094612d28aaa0708`,
proves a shifted/gapped difference-complete `S(n^r)` block, conditional on the
published arbitrary-endpoint path theorem, and an alpha-gap splice conditional
on a hub-zero alpha carrier. At paper level those inputs yield every sorted
`S(a,b,n,n,n)` with `2<=a<=b<=n`; this is not a Lean or ProofGraph theorem.
The reviewed Lean specialization consists of the 38,589-byte
[`ShiftedThreeEqualAmalgamation.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeEqualAmalgamation.lean),
`sha256:93c8aeb2429e8f63438f4d929af036711f71d034043f1b4e890930a2a52666c5`;
the 3,632-byte
[`ShiftedThreeEqualAmalgamationAudit.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeEqualAmalgamationAudit.lean),
`sha256:059679a3f5d5612498e402b0df3ecd9184f6c94a6761beea867dc0d581a7d19d`;
and the 6,341-byte
[`shifted_three_equal_lean_formalization.md`](../../runtime/spider_universal_round18/shifted_three_equal_lean_formalization.md),
`sha256:30a2bfe6d3afaf30e4a987261a5800ae212a38d6b1b44c26549ed718d8b2ab91`.
Lean proves the generic three-equal-arm block from a supplied endpoint witness,
the explicit two-arm alpha-carrier splice, and unconditionally
`S(3,3,n,n,n)` for every `n>=3`. It does not formalize arbitrary `r`, the
external endpoint or alpha theorems, every `S(a,b,n,n,n)`, or the universal
premise.

The 10,754-byte paper report
[`three_arm_alpha_cone.md`](../../runtime/spider_universal_round19/three_arm_alpha_cone.md),
SHA-256
`sha256:35eb8bc608b1c1fb9a982f7249c261c917946fb4a51efb809de64c8a68f3a36b`,
puts `k=floor(a/2)+floor(b/2)` and proves hub-zero gracefulness of
`S(a,b,c,N,N)` for sorted `2<=a<=b<=c<=N` when either `(a,b)!=(2,2)`,
`c>2*k`, and `c!=4*k+1`, or `(a,b)=(2,2)` and `c=5` or `c>=7`. This is a
source-backed paper cone, not a characterization, Lean theorem, or result for
profiles outside its stated region.

The 11,751-byte
[`iterated_alpha_outer_cone.md`](../../runtime/spider_universal_round20/iterated_alpha_outer_cone.md),
SHA-256
`sha256:505246f773dc10aef50ab9fb57bd90fea0ab72b91d66614b770d72eb27d672c5`,
proves a genuinely full-dimensional, paper-level cone. With
`K2=floor(a/2)+floor(b/2)` and `K3=K2+floor(c/2)`, every
`S(a,b,c,d,e)` with `2<=a<=b<=c<=d<=e` is covered when
`(a,b)!=(2,2)`, `c>2*K2`,
`c!=4*K2+1`, `d>2*K3`, and `d!=4*K3+1`; the exceptional branch replaces
the first-stage conditions by `(a,b)=(2,2)` and `c=5` or `c>=7`, retaining
the same second-stage conditions. The final arm needs only `e>=d`. Its
Shan--Zhong discussion is a reviewed comparison of sufficient hypotheses:
neither cone contains the other, and no excluded profile is a nonexistence
claim. The balanced interior generally remains outside this new cone.

The independently reviewed 10,486-byte round-21 paper report
[`balanced_walecki_signed_splice_strip.md`](../../runtime/spider_universal_round21/balanced_walecki_signed_splice_strip.md),
SHA-256
`sha256:c5933cd1421e20fa24d9685696bb9d8cf23d94a51be4261bb0da7ab82a5b4e2a`,
proves a hub-zero graceful boundary strip. Its exact hypotheses are
`2<=a<=b<=c`, `(a,b)!=(2,2)`, and
`floor(a/2)+floor(b/2)=c-1`. Putting `h=ceil(c/2)`, it covers
`S(a,b,c,c,c+t)` for `0<=t<=h-1`, except that `t=s` is excluded when
`c=4s+1`. The transient 10,990-byte checker
`/tmp/proofgraph_balanced_signed_splice_strip_audit.py`, SHA-256
`sha256:c2237434582ff0e5704d57e986a779f2c6315b931e6dcf374a2c443df7907cc5`,
replayed 124 complete constructions, 192 interval rows, three exact endpoint
exceptions, and three rejected seam mutations. The report and checker are
paper-level, authority-inert, and unretained: they create no Lean theorem,
durable campaign node, or revised typed frontier, and cover neither arbitrary
`d>c` nor profiles outside the stated strip or at the excluded endpoint.

Rounds 22 and 23 add the paper-level six-block route. The 11,461-byte
[`shifted_three_arm_six_block_packing.md`](../../runtime/spider_universal_round22/shifted_three_arm_six_block_packing.md),
`sha256:7907d2b12cd0e992afbaab0879c69434000ef259466e56f298e7b578bfe2202c`,
is a generic conditional shifted-three-arm packing theorem with exact LOW/HIGH
label and difference bands. Its corrected five-arm corollary is the
10,323-byte
[`alpha_gap_six_block_five_arm_corollary.md`](../../runtime/spider_universal_round23/alpha_gap_six_block_five_arm_corollary.md),
`sha256:58d32150734833f30b9f6cce522adfc8ba16d0a59b94915f85f3ea64012450de`.
These are sufficient constructions, not endpoint-witness existence theorems,
universal characterizations, or Lean results.

Round 24 kernel-checks only the supplied-witness packing step. Its exact set is
the 17,003-byte
[`ShiftedThreeArmSixBlockPacking.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeArmSixBlockPacking.lean),
`sha256:b786edd7fd068c31d6c8a991cf5fba7df49dfadebff32e5eafbc1246702a56c4`;
the 6,300-byte
[`ShiftedThreeArmSixBlockPackingAudit.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeArmSixBlockPackingAudit.lean),
`sha256:fd8d65505c44f6b001b55d8f6e97b75f179f3a2f3fdb09f00ff2870738c73d51`;
and the 8,808-byte
[`shifted_three_arm_six_block_lean_formalization.md`](../../runtime/spider_universal_round24/shifted_three_arm_six_block_lean_formalization.md),
`sha256:c5d17680fd8ab8f999cb378087c0ff0e7bc78114b7e78b1987efd3d60a13a6be`.
Lean constructs `ShiftedThreeArmBlock` from three `EndpointAlphaPathWitness`
values plus the two packing hypotheses. It does not prove those witnesses or
the LOW/HIGH bands exist, nor any five-arm or universal theorem.

The 12,585-byte round-25 report
[`shifted_three_arm_long_tail_cone.md`](../../runtime/spider_universal_round25/shifted_three_arm_long_tail_cone.md),
`sha256:d52559429a245ca1f4fec0d7cb535e394b2b45f9ba119c525dd69d5357679764`,
proves a shifted-alpha long-tail recurrence. Under its canonical five-arm
split, its coverage is contained in the round-20 outer cone, so it adds no new
five-arm profile. The 10,628-byte round-26 paper
[`shifted_22e_start_two_three_completion.md`](../../runtime/spider_universal_round26/shifted_22e_start_two_three_completion.md),
`sha256:ffec9f69b2c9a0042967e823a5e99aa4ab9dea810ac349cfbefd9d8a7e2ce4dc`,
proves the shifted `S(2,2,e)` block at starts 2 and 3 for every `e>=2`.

Round 27 formalizes generic LOW/HIGH tail extension and that `(2,2,e)`
completion. The 34,193-byte
[`ShiftedTwoTwoCompletion.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoTwoCompletion.lean),
`sha256:3ac98126b1827f1a0380f68fa0f7cecef9d6e8d285d02c7cd4caf2069fd76f13`;
7,399-byte
[`ShiftedTwoTwoCompletionAudit.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoTwoCompletionAudit.lean),
`sha256:4a18c8c41159b5f0af9fbf4048d087d7319e61de07c7a2ba765242f45cfe8b89`;
and corrected 9,569-byte
[`shifted_22e_lean_formalization.md`](../../runtime/spider_universal_round27/shifted_22e_lean_formalization.md),
`sha256:5d5298797bb563e083e2e2426363abe702b73fab238304266586138f4bafa06d`,
prove start 2 unconditionally; start 3 still assumes
`EndpointNineGracefulPathFamily` (or the stronger interior-endpoint family).

Round 28 closes exactly that dependency. The 14,651-byte
[`EndpointNineFamily.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointNineFamily.lean),
`sha256:2d42e730630e38dac31f52d862e8359cf609ecaff99daca7eb83c88e223e8643`;
3,330-byte
[`EndpointNineFamilyAudit.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointNineFamilyAudit.lean),
`sha256:0f52d5ef00dba129208a449441697c36659687e5ffc3e70e19c061ad8d48afa7`;
and corrected 7,257-byte
[`endpoint_nine_lean_formalization.md`](../../runtime/spider_universal_round28/endpoint_nine_lean_formalization.md),
`sha256:bf3a5481709d84320183dff5f5f7ce0220a1c55378d1a1cdc16789dd3efb97a0`,
prove `endpointNineGracefulPathFamily_closed` and hence unconditional start 3.
This is dependency closure for the round-26 family; rounds 26 and 28 add no
new five-arm profile theorem.

Rounds 29 and 30 add two new unconditional hub-zero rays. The round-29 set is
the 16,748-byte
[`ShiftedThreeThreeCompletion.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeThreeCompletion.lean),
`sha256:61ddd91581f04c69b1a6a6e1c47edf6f1e78858fc8fedd63c384e11e52f5bb0a`;
5,658-byte
[`ShiftedThreeThreeCompletionAudit.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeThreeCompletionAudit.lean),
`sha256:d7d90eaf164d5e028fa31e9c6711ba80cd84dd1f7a10610ad324122e3a9e54de`;
and 10,191-byte
[`shifted_333_start_three_completion.md`](../../runtime/spider_universal_round29/shifted_333_start_three_completion.md),
`sha256:1ff2b54e54b320a83081cabd884c140c5917d2272a2ab641631c86a756f3ab02`.
It proves `shiftedThreeThree_startThree_all` and
`twoThreeThreeThree_hubZero_all`, closing `S(2,3,3,3,e)` for every `e>=3`.
The round-30 set is the 8,455-byte
[`ShiftedThreeFourCompletion.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeFourCompletion.lean),
`sha256:198bc50f08726b5946a74939ddf2804e3b174faa23f6d8764957321fa82ad4db`;
5,477-byte
[`ShiftedThreeFourCompletionAudit.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeFourCompletionAudit.lean),
`sha256:0ca683b3d30d10ff12f226a300504581e4d3df1038f173eb7468e495374aaa9b`;
and 11,633-byte
[`shifted_34e_start_three_completion.md`](../../runtime/spider_universal_round30/shifted_34e_start_three_completion.md),
`sha256:7b1a951f86b9f17c6baecde2364579b928f4aaf295052b353218061294d27d71`.
It proves `shiftedThreeFour_startThree_all` and
`twoThreeThreeFour_hubZero_all`, closing `S(2,3,3,4,e)` for every `e>=4`.

Round 31 adds a generic interleaved alpha-gap bridge and a third new ray. Its
exact artifacts are the 20,132-byte
[`ShiftedTwoTwoThreeFiveCompletion.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoTwoThreeFiveCompletion.lean),
`sha256:517f0a768743a02ad76cecfef3b6e54139ce8585e79c3b785ac2793e2ea0bb9b`;
the 6,672-byte
[`ShiftedTwoTwoThreeFiveCompletionAudit.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoTwoThreeFiveCompletionAudit.lean),
`sha256:0354e22c765a412c367c6044aab7190b46b2f430acadd09bc8e7ddf47a42a00b`;
and the 12,111-byte
[`shifted_2235e_start_four_completion.md`](../../runtime/spider_universal_round31/shifted_2235e_start_four_completion.md),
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
[`EndpointSixteenFamily.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointSixteenFamily.lean),
`sha256:630d767ebafa30aab6dd7bcc563426b6d884ba969cdb442773c8222146dff084`;
2,842-byte
[`EndpointSixteenFamilyAudit.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointSixteenFamilyAudit.lean),
`sha256:7950b152f081c9564d8c71bc03a8dfc01ed91d21dbf1e0604e61c60f877c2146`;
18,487-byte
[`ShiftedTwoTwoStartFiveCompletion.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoTwoStartFiveCompletion.lean),
`sha256:5136bb13638518a8f56542afa509f39f091281d9f055cf4c116e4c6e33974d15`;
8,911-byte
[`ShiftedTwoTwoStartFiveCompletionAudit.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoTwoStartFiveCompletionAudit.lean),
`sha256:5b886aefdb529b7a3147abad42cea55f8e73c1a5d0a1deaa9c08819bfb55d0b3`;
and 12,850-byte
[`shifted_22ab_e_start_five_completion.md`](../../runtime/spider_universal_round32/shifted_22ab_e_start_five_completion.md),
`sha256:82ae6fc301528499ef8d4d8ca1291d10048336a6c334e3e1d9331414ed3f9bd1`.
It closes the endpoint-sixteen family for `n>=17`, shifted `(2,2,e)` at start
five for `e>=5`, and exactly the hub-zero rays `S(2,2,3,6,e)` for `e>=6`,
`S(2,2,3,7,e)` for `e>=7`, and `S(2,2,4,4,e)`, `S(2,2,4,5,e)`, and
`S(2,2,5,5,e)` for `e>=5`.

Round 33 is bound to the 6,453-byte
[`ShiftedThreeFiveCompletion.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeFiveCompletion.lean),
`sha256:401d0cff54a2b70dfbce602ce97e44426d2f7aedc06b37d31970d4adacf89ea0`;
4,667-byte
[`ShiftedThreeFiveCompletionAudit.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeFiveCompletionAudit.lean),
`sha256:60f7bc8ef53d604ccf2e0fd871147bc89dbc9c9cf3e12179bb78237442c7948d`;
7,226-byte
[`ShiftedFourFourCompletion.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedFourFourCompletion.lean),
`sha256:cae77087792fd9c3baf0b90617e7d814a070869467daca03833208275379a87c`;
4,574-byte
[`ShiftedFourFourCompletionAudit.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedFourFourCompletionAudit.lean),
`sha256:7af9b1c62aa5f8a8b172afb5926b4587341813804db1bf5bb3f00134e20e1b1b`;
and 11,441-byte
[`shifted_35_44_start_three_completion.md`](../../runtime/spider_universal_round33/shifted_35_44_start_three_completion.md),
`sha256:369c70e62b04f12f26f1c9c807864b95c524e9cf5b606d05a29dcc98d8f4fc97`.
It proves shifted `(3,5,e)` for `e>=5` and `(4,4,e)` for `e>=4` at start
three, giving exactly `S(2,3,3,5,e)` and `S(2,3,4,4,e)` on those domains.

Round 34 is bound to the 14,123-byte
[`ShiftedThreeSixFourFiveCompletion.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeSixFourFiveCompletion.lean),
`sha256:7e34558a53d55cc28b817ad2088a0141ee76018004ab02c641fa1e00ffc22eb8`;
12,021-byte
[`ShiftedThreeSixFourFiveCompletionAudit.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeSixFourFiveCompletionAudit.lean),
`sha256:699650d12596d34836115264fb56c0a9ae307536ebe385b9a9a29ebdd739ca3e`;
and 11,789-byte
[`shifted_36_45_start_three_completion.md`](../../runtime/spider_universal_round34/shifted_36_45_start_three_completion.md),
`sha256:43c926a2c5efae9f1565e869f8fc8402c1a34ec69f1ce94c5001783d1a456b6c`.
It proves shifted `(3,6,e)` for `e>=6` and `(4,5,e)` for `e>=5` at start
three, giving exactly `S(2,3,3,6,e)` for `e>=6` and the nonredundant rays
`S(2,3,4,5,e)` and `S(3,3,4,5,e)` for `e>=5`. It intentionally adds no
duplicate `S(3,3,3,6,e)` API.

Round 35 is bound to the 10,380-byte
[`ShiftedFourFiveStartFourCompletion.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedFourFiveStartFourCompletion.lean),
`sha256:1a307ce37c0fd210bd65f38ad7e585292058e5cbb8b4a863d1f0a89758d1c6f5`;
6,249-byte
[`ShiftedFourFiveStartFourCompletionAudit.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedFourFiveStartFourCompletionAudit.lean),
`sha256:feea55dc417df8a7a13404459f1a0642fc3537d04af97e75015e621ae2a66a60`;
9,861-byte
[`ShiftedFourFourStartFourCompletion.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedFourFourStartFourCompletion.lean),
`sha256:df70f43a75b560429577b709d664b40c8a138753634efb0a21d1eb2e63d3d373`;
5,595-byte
[`ShiftedFourFourStartFourCompletionAudit.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedFourFourStartFourCompletionAudit.lean),
`sha256:e60cc18bf222b4d4deebf4963dc03ce504ef40952740fde38947f05351266ae8`;
18,052-byte
[`ShiftedTwoSixAlternatingCompletion.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoSixAlternatingCompletion.lean),
`sha256:e089e9b762d6a6f472a6c47c709cb172e3727c1fda01a60f4be2ee8178ad5419`;
5,442-byte
[`ShiftedTwoSixAlternatingCompletionAudit.lean`](../../spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoSixAlternatingCompletionAudit.lean),
`sha256:7435585f5860507963f21be7f1a887c5c98b9496dbd06b041668be0679723117`;
and 18,802-byte
[`shifted_start_four_residual_completion.md`](../../runtime/spider_universal_round35/shifted_start_four_residual_completion.md),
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
be tested without requiring another open problem to fall. The calibration
levels and their nonclaims are defined in
[`docs/CALIBRATION_INTEGRITY.md`](../reference/CALIBRATION_INTEGRITY.md).

The resulting matrix now includes a golden compound replay, a
repository-withheld singleton discovery, generated GF(2) positive and negative
instances, and a repository-withheld PHP(5,4) SAT refutation produced by an
exact sealed external solver. In the repository-withheld rows, the producer
receives only its declared public instance and reviewed command context;
kernel-enforced filesystem, network, and process boundaries keep package
proofs, validators, and retained oracles unavailable. The golden Ramsey replay
does not have that discovery-isolation property. Validator access is separate.
Repository-withheld receipts intentionally record
`ambient_runtime_content_frozen=false` and
`originality_claimed=false`: this tests discovery isolation and authority flow,
not whether a model or program had never encountered the underlying theorem.
Timeout, resource exhaustion, malformed output, and validator disagreement
remain unresolved or quarantined rather than becoming negative evidence.

The exact Lean source gate covers the frozen spider batch and passes
`4/4` with the 99,227-byte
[`tests/test_spider_universal_lean.py`](../../tests/test_spider_universal_lean.py),
`sha256:a1b47c85b9d270f54c151d6dd65388bb8ee70c5e7190c6c5ef8aa083dac38040`.

Arbitrary shifted triples, start one and starts beyond the displayed fixed
starts, and an all-start recurrence remain open. No exploratory all-start
statement is a theorem; these directions are deferred, not closed.

The earlier authority-bearing executable loop is intentionally narrow:

```text
locked synthetic problem
  -> exact campaign activation
  -> immutable artifacts and attempt events
  -> untrusted candidate generation
  -> Runtime-issued validation execution DAGs
  -> audit and LocalExecutor-issued offline reproductions
  -> policy-relative claim closure
```

Two synthetic packages exercise the loop: one known-true target and one
known-false target. The graph pack now also exercises the architecture on the
known-false C5 calibration: “every finite simple triangle-free graph is
bipartite.” Historical trace scaffolds for the Ramsey and Seymour projects are
tracked separately and do not count as graph-domain support.

The Phase 1 harness exercises both packages from semantic preflight through a
reopened durable closure, both in regression tests and in an explicitly
approved production rehearsal. Before any attempt can be scheduled, a
[`CampaignActivationRecord`](../../src/proofgraph/models.py) must resolve the exact
campaign, problem manifest, semantic approval, acceptance policies, validator
registry, and a recomputed equal-or-stronger policy comparison. Discovery
output remains quarantined until explicit import.

The approved C5 campaign adds graph-domain wire formats, exact logical scope,
canonical relabeling, independent witness checking, minimality evidence, and a
standalone axiom-free Lean bridge. It derived `disproved` for the elementary
calibration and passed durable reopen plus both offline reproductions. This is
framework evidence, not a novelty claim; see
[`docs/C5_APPROVED_REPLAY.md`](calibration/C5_APPROVED_REPLAY.md).

The locked Ramsey calibration exercises a two-child claim graph: a checked K5
coloring supplies the lower bound, a complete independently replayed K6
branching-tree refutation supplies the upper bound, and exact coverage plus an
axiom-free Lean bridge assemble the conventional theorem `R(3,3)=6`. Its
test-only rehearsal passed all 16 validator workflows and all six result/build
reproductions, but no human semantic approval or durable campaign result has
been issued. See
[`docs/RAMSEY_R33_CALIBRATION.md`](calibration/RAMSEY_R33_CALIBRATION.md).

An isolated `proofgraph_sat` incubator now supplies strict canonical DIMACS,
complete-model checking, and two local strict Python LRAT replayers for small
conformance traces. It is intentionally unregistered and exposes no UNSAT or
claim-closing authority. A separately implemented, build-locked C11
conformance executable now agrees with both Python paths, but it remains a
local authority-inert checker rather than an executor receipt or validator
route. An isolated Lean 4.32.2 package also conjoins its own exact-byte/profile
replay with a pinned verified kernel checker and derives closed UNSAT theorems
for small fixtures. It likewise has no runtime receipt or policy authority.
A bounded graceful-spider slice now generates the exact one-hot CNF twice,
round-trips graceful labelings through complete SAT models, and formally
proves that every graceful certificate satisfies those exact clauses. A
separate Lean bridge now composes exact canonical spider bytes with strict and
verified-kernel LRAT acceptance to rule out gracefulness for that exact
instance and transports any such exact counterexample to the negation of the
universal target. It deliberately supplies no spider UNSAT proof or concrete
universal outcome.
An authority-inert five-role negative candidate separately binds the exact
singleton instance, graph, encoding manifest, DIMACS, and normalized LRAT
while distinguishing singleton and universal scopes. Both local routes
regenerate and replay it, but no concrete spider UNSAT proof exists and its
authority/root-result flags remain false. A descriptor-pinned streaming CAS
also supplies prebound ingestion and sealed consumer snapshots, but no
validator or execution receipt consumes it.
A source-tree/toolchain-verified build now reproduces the selected
proof-producing solver offline, and a bounded launcher passes the known-SAT
spider control under the local sandbox. An authority-inert seven-role envelope
then binds the exact singleton instance, graph, encoding, DIMACS, solver
result, complete model, and decoded graceful labeling; primary and independent
routes replay the entire positive chain. A separate Lean package proves the
exact solver-derived labeling graceful and satisfying, and locks that it is
not the older hand-authored fixture. This is a singleton calibration candidate,
not a universal result or an approved ProofGraph artifact. Separately from the
production discovery calibration above, the earlier solver-positive
`proofgraph.spiders.positive.s2x6@1` source package gives that exact ground
proposition a proposed one-kind domain and singleton scope; it intentionally
lacks `problem.yaml`, runtime locks, receipts, approval, activation, and
closure, so the package loader rejects it as ineligible.

A second source-only PREAPPROVAL calibration fixes a problem-specific
PHP(5,4) compound with formula, solver result, native LRAT, and normalized LRAT
as internal roles. Its exact C route runs locally but issues no execution
receipt. Its generated exact-byte Lean theorem and audit binder are protocol
source only: the bounded compilation probe did not finish, and no compiler or
audit output is retained. These local candidate registries are not ProofGraph
core registrations.

A separate successor package,
[`php54_sat_lrat_campaign_calibration`](../../problems/php54_sat_lrat_campaign_calibration),
now exercises the production boundary without retaining those known proof
bytes in the package. An exact sealed CaDiCaL executable receives only the
437-byte public CNF and writes one quarantined raw LRAT candidate. ProofGraph
preserves the solver's native `failed/20` process fact while interpreting exit
20 as the command's declared semantic success code. Primary and independently
implemented native-LRAT normalization plus semantic replay routes must both
accept before the `refutes` edge can derive `DISPROVED`. The technical rehearsal
also passes result replay, durable reopen, stable `ClaimResultIdentity`, and a
separate exact-output Reproduction V2 check that is deliberately not
closure-authorizing. The package remains PREAPPROVAL and claims neither
originality nor a fully frozen ambient runtime.

For a future negative spider route, executor-issued solver build/run receipts,
C and Lean validator receipts, validator-integrated streaming/CAS proof
handling, promotion of the typed negative candidates into a registered
root-scoped receipt-bound evidence role, concrete per-instance proof
discharge, and receipt-bound use of the proved counterexample-to-universal
transport remain prerequisites; see
[`docs/SAT_LRAT_ADAPTER_DESIGN.md`](../reference/SAT_LRAT_ADAPTER_DESIGN.md).

A positive `ValidationRecord` is not sufficient evidence by itself.
[`RuntimeWorkspace`](../../src/proofgraph/runtime.py) executes every frozen validator
stage with the built-in local executor and issues an immutable
`ValidatorExecutionRecord`. Eligibility revalidates the exact command DAG,
attempt/event chain, input and result channels, executable identity,
configuration, environment, activation, policy, registry, and toolchain.

Lean-kernel validation uses three pinned stages: the exact `Spec.lean` is built
to `Spec.olean`; a trusted package `Audit.lean` imports that compiled module and
emits the theorem-type and axiom reports; and the final artifact binder ties
that report to the exact `Artifact` envelope and payload. The source under test
therefore cannot establish its own audit result by merely printing audit-like
text.

Offline acceptance likewise requires more than a successful-looking
`ReproductionRecord`. An actually verified bundle is bound to the exact
problem manifest, policy, graph route, and proof/disproof polarity. The exact
declared executable is run by `LocalExecutor`, which issues a
`ReproductionExecutionRecord` binding exit status, stdout, stderr, outputs,
environment, command, runner, and toolchain. Durable reopening reruns the
bundle and requires the stored record and receipt to match exactly.

The unit test suite uses conspicuously unauthenticated approval fixtures to
exercise these mechanisms. Those in-memory fixtures are distinct from the
conversation-approved, exact-package records used by the production rehearsal;
neither kind by itself makes a result publication-ready.

## Development

The runtime kernel has no third-party dependency, so its trust-sensitive
tests run in the offline bootstrap environment:

```sh
make check
PYTHONPATH=src python3 tools/lock_synthetic_packages.py --check
PYTHONPATH=src python3 tools/lock_graph_c5_package.py --check
PYTHONPATH=src:. python3 tools/lock_ramsey_r33_package.py --check
PYTHONPATH=src:. python3 tools/lock_spider_s2x6_package.py --check
```

Lean is pinned through `lean-toolchain`. Reproduction commands are stored in
the synthetic problem packages and are invoked by the runtime rather than by
the discovery process. Command and executable identities are checked exactly;
the complete installed Lean sysroot, imported standard-library objects, and
dynamic runtime dependencies remain part of the trusted host boundary.

Runtime state is written under an explicitly selected workspace. Content
blobs and immutable record envelopes are addressed by SHA-256; SQLite tables
are append-only and their derived indexes can be rebuilt. Every ledger record,
including runtime configuration and environment envelopes, carries the exact
supported integer `schema_version`.

## Semantic approval gate

Before an authority-bearing, policy-activated campaign can run, a human must
review the exact source,
executable predicate, sanity cases, negation shape, and Lean signature. The
synthetic review is in [`docs/SEMANTIC_REVIEW.md`](../verification/SEMANTIC_REVIEW.md),
and the C5 binding is recorded in
[`docs/C5_APPROVED_REPLAY.md`](calibration/C5_APPROVED_REPLAY.md). Reviewer `abhi` has
approved both current synthetic semantic locks and the exact C5 calibration
lock. The resulting canonical records are kept outside package inventories in
[`approvals/v1/sha256/`](../../approvals/v1/sha256). Because approval selection is
always explicit, package inspection without `--approval` still reports that
search is ineligible:

```sh
PYTHONPATH=src python3 -m proofgraph.cli problem check problems/synthetic_true
PYTHONPATH=src python3 -m proofgraph.cli problem check problems/synthetic_false
PYTHONPATH=src python3 -m proofgraph.cli problem check problems/graph_c5_calibration
PYTHONPATH=src python3 -m proofgraph.cli problem check problems/ramsey_r33_calibration
PYTHONPATH=src python3 -m proofgraph.cli problem check problems/spider_s2x6_discovery_calibration
```

The Ramsey and spider commands report `eligible_for_search: false`; unlike the
three approved packages above, neither has a semantic approval record.

Supplying the reviewed records makes the exact packages eligible:

```sh
PYTHONPATH=src python3 -m proofgraph.cli problem check problems/synthetic_true \
  --approval approvals/v1/sha256/ca8154c19cbc9d3a1ae90fb0dbb38ac92433b723a6de08faffc7b9d39f93dea1.json
PYTHONPATH=src python3 -m proofgraph.cli problem check problems/synthetic_false \
  --approval approvals/v1/sha256/db0d3d2ea5363b6352ac20053143d33969ba12f300254c43819897eafa267a9a.json
PYTHONPATH=src python3 -m proofgraph.cli problem check problems/graph_c5_calibration \
  --approval approvals/v1/sha256/60ca6209f959aefafcafbf8d899d0bb4f9a819b3c224d6a66d5be77dc3e97416.json
```

All three commands report `eligible_for_search: true`. These are unsigned bootstrap
records: they preserve the conversation-supplied reviewer identifier and exact
bindings, but do not cryptographically authenticate identity. The production
rehearsal consumes the same records explicitly and never manufactures them:

```sh
PYTHONPATH=src python3 tools/run_synthetic_campaign.py \
  --workspace /path/to/workspace \
  --approval synthetic_true=approvals/v1/sha256/ca8154c19cbc9d3a1ae90fb0dbb38ac92433b723a6de08faffc7b9d39f93dea1.json \
  --approval synthetic_false=approvals/v1/sha256/db0d3d2ea5363b6352ac20053143d33969ba12f300254c43819897eafa267a9a.json
```

The first real invocation rejected activation before search because the fixed
fixture timestamp preceded the human approval. The timestamp chain was then
repaired and relocked, and the current records above were explicitly issued as
successors for the corrected identities. The successor-approved campaigns
subsequently completed:

- `synthetic_true` derived `proved`, with closure
  `sha256:03386c4e71d0d5aa62e005b47140c5cac62337f31eb3bcbcf4b51d73d01cf568`
  and campaign trace
  `sha256:94dd1ac3c468d1a477f43065df8e9b9167ad03137bcf1c11279092e5f49beb73`;
- `synthetic_false` derived `disproved`, with closure
  `sha256:b79af1b7efdf1fe30c5eb85580b294dbcd8257178538ebc3b77549ebfbb7beb6`
  and campaign trace
  `sha256:7ae61022cbede7224ee2e0c930e2b6df80bc670433ffa4d75872d85fa3740f29`.

Both workspaces passed close/reopen, fresh offline result/build replay, and the
standalone CLI integrity audit. The complete claim and bundle identities and
the audit boundary are recorded in
[`benchmarks/synthetic/APPROVED_REPLAY.md`](../../benchmarks/synthetic/APPROVED_REPLAY.md).

The C5 campaign separately derived `disproved`, with claim
`sha256:ecb2ee0cd27bb22c6288d2c5f962c4a55618f68d97cf4401bf5f979b01beb089`,
closure
`sha256:4695de9326b9eccbc4e13af9cfde20a1ae486800c026bd4a180d728298ee8e07`,
bundle
`sha256:4eee1fa72174f09d49672c9ce6aadb88c40d44cd92ff4c09b8c87cfa7a85dd6f`,
dossier
`sha256:ad1cc03c8d8addaafcc1a012e6abdfefcbf11b871c6f9de312ff95f6c6b25f23`,
and trace
`sha256:8e6fa5d2c51a3d0e453af3c503f2a300a6b5af62d9ccd6fb8629d10d12268e09`.
Its local ignored workspace audit passed with 117 records, 11 attempts, 23
events, 96 unique blobs, and 117 envelope mirrors.

Each successful run persists a typed campaign trace index, all mathematical
and policy records, validator and reproduction execution receipts, exact
package inputs, raw diagnostics, and reproduction bytes. The harness closes
and reopens the workspace, rebuilds its derived indexes, resolves every
reference, reruns the stored reproductions, and derives the fixture status
again.

## Distributed research checkpoint

ProofGraph now has a locally integration-tested private-fleet POC: a canonical
static topology, replaceable broker/object-service seams, leaf-pinned mTLS,
lease-bound worker activity and collaboration UI, fenced dynamic join/drain,
pause/resume/priority steering, and explicit child-campaign portfolio joins.
The mathematical journal remains single-writer and none of those operational
records can close a claim. Durable control state and atomic claim arbitration
now survive a fenced coordinator restart on the single-VM SQLite boundary. A
physical multi-host canary, concrete shared network backends, and managed
elastic enrollment remain next; see
[`docs/DISTRIBUTED_CONTROL_PLANE.md`](design/DISTRIBUTED_CONTROL_PLANE.md) and
[`docs/DISTRIBUTED_READINESS.md`](design/DISTRIBUTED_READINESS.md).

A replayable evidence tournament ranks 18 candidate open graph problems for a
bounded ProofGraph pilot. Total coloring at maximum degree six and Tuza at
maximum degree eight form the top tier; the report recommends measuring both
in an onboarding bake-off before selecting a full discovery run. See
[`docs/PROBLEM_TOURNAMENT_2026_08_29.md`](../research/PROBLEM_TOURNAMENT_2026_08_29.md).

## Trust boundary

Search programs, LLMs, and external solvers are proposal mechanisms. A
successful process exit is not mathematical evidence. Claim status is always
derived for an exact `(claim, scope, acceptance policy)` triple from eligible
closure, validation, audit, and reproduction records.

The exact Phase 1 roadmap exit demonstration is satisfied: one known-true and
one known-false campaign ran end to end, and their result verification and
pinned builds reproduced offline without an LLM. This is not a blanket claim
that Phase 1, either mathematical result, or the release is complete. Phase 0
historical inventories and withholding manifests remain drafts; fuller Section
10 Git/import/toolchain provenance and any release-grade reviewer
authentication required by policy also remain open.
Lifecycle workflows, a central artifact namespace, typed knowledge snapshots,
and a referee-ready publication layer also remain incomplete.

See [`IMPLEMENTATION_STATUS.md`](https://github.com/prog529007/proofGraph/blob/benchmark-freeze-2026-10-03/IMPLEMENTATION_STATUS.md) for the current
handoff tracker—implemented surfaces, active boundary, and open gates—and
[`docs/PHASE1_TRACEABILITY.md`](calibration/PHASE1_TRACEABILITY.md) for the Phase 0/1
requirement audit. Campaign status and sequencing are recorded in
[`docs/NEXT_CAMPAIGNS.md`](https://github.com/prog529007/proofGraph/blob/benchmark-freeze-2026-10-03/docs/NEXT_CAMPAIGNS.md); future entries remain
planning material rather than semantic approval. Its C5 entry is the completed
approved replay, while R33 remains PREAPPROVAL.
