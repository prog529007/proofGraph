# Universal six-arm hub-zero Lean research pack

Status: **authority-inert research node; Safe-Zone reduction kernel-checked,
several five-arm families closed, full five-arm hub-zero premise open**.

This isolated Lean 4.32.2 pack fixes the first formal route toward the
universal graceful-spider campaign. It imports the established concrete
six-arm semantics from `spider_pack` without modifying that package.

## Source and exact scope

The primary source is Bogdan Dumitru and Mihai Nacu, *Alternating Extremes in
Graceful Labelings of Full Binary Trees and Spider Trees*,
[arXiv:2607.12597v2, Section 3.5, Proposition 3.8](https://arxiv.org/html/2607.12597v2#S3.SS5),
dated 15 July 2026. The proposition says that if every five-arm spider has a
graceful labeling whose hub is labeled zero, then every six-arm spider is
graceful. Arm lengths count edges; the paper writes them in sorted order.
Ordinary five-arm gracefulness is not the required premise.

The ProofGraph campaign root is narrower than the paper's wording: it has six
sorted arms and every arm has at least two edges. Deleting the longest arm
therefore leaves the `FiveArmSpider` scope in this pack: five sorted arms, each
of length at least two. `FiveArmHubZeroPremise` quantifies exactly over that
restricted residual class.

## Kernel-checked root reduction

`SafeZoneParityCompletion.lean` closes
`SafeZoneAssemblyObligation` for every scoped six-arm spider. The promoted
conditional theorem is:

```lean
theorem universal_of_hubZeroFive
    (fiveArm : FiveArmHubZeroPremise) : UniversalSixArmGraceful
```

Its dependency graph is therefore now:

```text
restricted hub-zero five-arm premise
                  |
                  v
existing concrete universal six-arm semantics
```

The completed proof constructs even and odd alternating-extremes candidates,
proves their label and primary-difference `ExactRange` obligations, and uses
the already checked transport theorem to show that the only permitted assembly
(`transportResidualLabel` followed by the longest-arm labels) converts every
valid hub-zero residual certificate into an existing
`ProofGraphSpiders.IsGraceful` certificate.  The four routed parity theorems,
`safeZoneAssemblyObligation_closed`, and `universal_of_hubZeroFive` have the
audited Lean foundation set `[propext, Classical.choice, Quot.sound]` and no
project-defined axiom or proof placeholder.

`UniformTwoRoute.lean` separately checks the entire construction on the one
exact profile `S(2,2,2,2,2,2)`: a hub-zero residual certificate for
`S(2,2,2,2,2)` is translated above hub label `1`, and the final arm receives
labels `12,0`. The resulting 13-label certificate passes the established
kernel-checked graceful predicate. This confirms representation alignment for
one ground case only; it does not discharge the quantified obligation.

The published proof chooses a longest arm of length `L` from a spider with
`M` edges. Its zigzag spends differences `M-L+1,...,M`; the unused labels form
an interval of size `s=M-L` adjacent to hub label `H`. Residual labels
`1,...,s` are sent to that interval by `x |-> H+x` when the hub is below it,
or by `x |-> H-x` when the hub is above it. The five residual arms retain
differences `1,...,s`.

## Kernel-checked five-arm progress

The open premise has not been treated as a black box. The following
kernel-checked constructions and subfamilies now reach the exact
`FiveArmSpider.edges` and `IsHubZeroGraceful` semantics:

- `EndpointTenFamily.lean` proves `endpointTenGracefulFamily_closed` and then
  `endpointTen_all_s2223q_hubZero`: every `S(2,2,2,3,q)` with `q >= 3` has a
  hub-zero graceful certificate. The intermediate one-outlier result is
  `endpointTen_oneOutlierQ_all` for `q >= 7`.

- `ResidualCPQ.lean` defines the exact sparse two-block predicate
  `ResidualCPQ p q` and proves the general bridge
  `residualCPQ_implies_exists_s222pq_hubZero` from `C(p,q)` witnesses to
  hub-zero certificates for `S(2,2,2,p,q)` whenever `2 <= p <= q`.

- `EndpointTwelveFamily.lean` proves
  `endpointTwelveGracefulFamily_closed`,
  `endpointTwelve_residualCPQ_four_all`, and
  `endpointTwelve_all_s2224q_hubZero`. Thus `ResidualCPQ 4 q` and the full
  `S(2,2,2,4,q)` family are closed for every `q >= 4`.

- `EndpointSevenFamily.lean` constructively proves
  `endpointSevenGracefulFamily_closed` for every admissible length `n >= 8`.
  Together with the already closed endpoint-ten family, this supplies the two
  fixed endpoints used by the exceptional odd and even `C(p,q)` constructors.

- `ResidualCPQExceptional.lean` proves `residualCPQ_exceptional_all` and
  `residualCPQ_exceptional_all_s222pq_hubZero`. These are unconditional for
  every `q >= p` when
  `p` is in `{5,6,7,8,10,11,12,13}`. The aggregate theorem has that exact
  eight-way hypothesis and no fallback branch.

- `ResidualCPQAll.lean` kernel-checks the exact `ResidualT` predicate,
  fourteen bases for `p=14,...,27`, the constructive recurrence
  `residualTInvariant_step_fourteen`, and
  `residualT_all_atLeastFourteen` for every `p >= 14`. Its lift to `C(p,q)`
  is deliberately conditional:

  ```lean
  residualCPQ_all_atLeastFourteen_of_interiorEndpointFamily
      (family : InteriorEndpointGracefulPathFamily) ...

  all_s222pq_hubZero_atLeastFourteen_of_interiorEndpointFamily
      (family : InteriorEndpointGracefulPathFamily) ...
  ```

  `InteriorEndpointGracefulPathFamily` is a named ordinary theorem parameter,
  not an axiom or a closed theorem in this pack. Consequently neither the
  all-`p>=14` `C` result nor its all-`p>=14` spider corollary is unconditional
  in Lean.

- `InteriorEndpointFamily.lean` formalizes the exact uniform part of that
  endpoint premise. Reflection sends endpoint `e` at length `n` to
  `n-1-e` while preserving labels and differences. The constructive recurrence

  ```text
  E(r,e) -> E(r+2e+1,e),  provided 1<=e and e+1<r,
  ```

  reflects the old row, translates it by `e+1`, and appends it to a
  `2e+1`-label reversed Walecki prefix. Together, reflection and this recurrence
  prove
  `interiorEndpointFamily_iff_normalizedCentralEndpointFamily`: the full
  `InteriorEndpointGracefulPathFamily` is equivalent to its normalized central
  band

  ```text
  1 <= e,  2e < n <= 3e+2.
  ```

  The central band remains open. The module does prove
  `endpointOneGraceful_all` for every `n >= 3`. Reusing the already closed
  endpoint-ten and endpoint-twelve families also makes the `C(p,q)` and
  hub-zero `S(2,2,2,p,q)` rays unconditional for
  `p` in `{14,15,18,19}`, via `residualCPQ_fixedEndpoint_largeRays` and
  `fixedEndpoint_largeRays_s222pq_hubZero`.

- `WaleckiCuts.lean` proves the invariant-cut transport theorem
  `waleckiInvariantCuts_hubZeroGraceful`. Four strict internal cuts of a
  Walecki path suffice when their cut indices are invariant under
  `waleckiCutMap` and the five reset blocks match the target arm lengths.
  Concrete cut constructions prove these five sparse infinite families,
  where `d` is odd:

  - A: `((d+1)/2,d,d,d,d)` for `d >= 5`;
  - B: `((d+1)/2,d,d,2d,3d)` for `d >= 3`;
  - C: `(d,d,(3d+1)/2,2d,3d)` for `d >= 3`;
  - D: `((d+1)/2,d,d,2d,4d)` for `d >= 3`;
  - E: `(d,(3d+1)/2,2d,3d,3d)` for `d >= 3`.

- `TopFivePathCover.lean` formalizes the stronger rooted path-cover normal
  form from the core report. Its forward theorem has the exact surface

  ```lean
  theorem topFivePathCover_implies_hubZeroGraceful
      {spider : FiveArmSpider} (cover : TopFivePathCover spider) :
      ∃ certificate : GracefulCertificate,
        IsHubZeroGraceful spider certificate
  ```

  The theorem `fiveBlock_internalDifferences_perm_iff_hubZeroGraceful` proves
  the converse only inside the fixed five-block representation: the five
  blocks, their exact arm lengths, their permutation of all nonzero labels,
  and their top-five-head permutation are supplied as hypotheses. Under those
  hypotheses, the internal-difference permutation is equivalent to hub-zero
  gracefulness of that deterministic certificate. It is not a converse from
  an arbitrary hub-zero certificate to `TopFivePathCover`.

  Three exact report rows are also checked through the generic implication:

  - `(2,2,3,3,4)`, `M=14`, by `topFiveCoreCover14_hubZeroGraceful`;
  - `(3,4,5,6,7)`, `M=25`, by `topFiveCoreCover25_hubZeroGraceful`;
  - `(5,6,6,6,7)`, `M=30`, by `topFiveCoreCover30_hubZeroGraceful`.

- `TopFiveZipper.lean` formalizes the low/high alpha-zipper arithmetic and a
  strengthened base at profile `(2,4,6,8,11)`, cut `15`, with seam vector
  `(15,13,12,14,11)`. Only the high seam on block four is assembled into a
  five-block recurrence: `alphaTopFive_step4` adds `2h4` to arm four, adds
  `h4` to the cut and to every unselected seam, and preserves `h4` itself.
  Iterating the base promotes exactly the sorted infinite ray

  ```text
  (2,4,6,8,11+22t),  t >= 0,
  ```

  through `topFivePathCover_alphaRay4` and
  `alphaRay4_hubZeroGraceful`. The other four block generators, the full
  branching family, all of `R`, `FiveArmHubZeroPremise`, and the universal
  root are not formalized by this slice.

- `TopFiveZipperAll.lean` closes the four missing low-seam constructors and
  kernel-checks the exact recurrence for every finite word over all five
  generators at the raw ordered-block level. It supplies explicit whole-block
  sorting witnesses for the four new single-generator rays; together with the
  inherited ray four, all five are closed. For `t > 0`, their sorted profiles
  are

  ```text
  (4,6,8,11,2+30t), (2,6,8,11,4+26t),
  (2,4,8,11,6+24t), (2,4,6,11,8+28t),
  (2,4,6,8,11+22t).
  ```

  `AlphaZipperSortedInterpretation` soundly transports any separately
  supplied whole-block ordering witness to `TopFivePathCover` and hub-zero
  gracefulness. The module deliberately does not construct such a sorting
  witness for every mixed word, so it proves neither a general sorted
  `topFivePathCover_alphaWord` theorem nor all of the research family `F`.

- `TopFiveZipperSortedAll.lean` supplies the missing generic sorting layer.
  It merge-sorts the five decorated `(length, block)` arms of every raw
  `AlphaZipperState`, proves that the sorted arms are a permutation with
  nondecreasing lengths, and transports each block with its length. Hence
  `topFivePathCover_alphaWord` and `alphaWord_hubZeroGraceful` hold for every
  finite word over the five alpha generators. This closes the canonical
  sorted spider produced by every word used to define research family `F`;
  it does not separately formalize a set predicate characterizing `F`, and it
  is not an exhaustion theorem for `R` or for the successor outside `F`.

- `TopFiveComplementRefresh.lean` proves a repeatable complement-refresh
  construction and its concrete sorted interpretation for

  ```text
  G_t = sort(2+2t,4+2t,6+2t,8+2t,11+t).
  ```

  The unconditional theorems `topFivePathCover_complementRefreshG` and
  `complementRefreshG_hubZeroGraceful` hold for every natural `t`.

- `TopFiveComplementRefreshEven.lean` instantiates the same construction at
  the all-even base and proves, for every natural `t`,

  ```text
  H_t = sort(2+2t,4+t,6+2t,8+2t,10+2t)
  ```

  through `topFivePathCover_complementRefreshH` and
  `complementRefreshH_hubZeroGraceful`. This is an infinite family theorem,
  not a general residual theorem.

- `TopFiveComplementRefreshK.lean` applies the generic construction to the
  exact `(2,2,4,4,18)` base and proves, for every natural `t`,

  ```text
  K_t = sort(2+2t,2+2t,4+2t,4+2t,18+t)
  ```

  through `topFivePathCover_complementRefreshK` and
  `complementRefreshK_hubZeroGraceful`. Its whole-block interpretation uses
  the exact regimes `t <= 14`, `15 <= t <= 16`, and `t >= 17`. It proves the
  positive family theorem only, not `K subset R`, separation from another
  family, or residual exhaustion.

- `TopFiveZipperJ.lean` introduces the minimal
  `AlphaFixedLowPathCoverData` carrier for the exact terminal-boundary ray

  ```text
  J_t = (2,2,3,3,24+32t).
  ```

  Unlike the inherited four-low/one-high `AlphaTopFivePathCoverData`, this
  carrier records only the designated block-four low seam and imposes no leaf
  orientation on the other four blocks. Iterating the exact total-34 base
  proves `topFivePathCover_J` and `J_hubZeroGraceful` for every natural `t`.
  This is the positive family theorem only, not J containment in `R`, family
  separation, a complement-refresh obstruction, or residual exhaustion.

- `TopFiveTerminalJAlphaForest.lean` retains all five low/high seam equations
  of the same exact `J_0` base in an `LLHHL` carrier. Its generic `Fin 5`
  zipper step preserves the mixed orientations; the exported word alphabet
  selects raw blocks `{1,2,3,4}` and leaves block zero fixed. After sorting
  whole decorated arms, `topFivePathCover_terminalJAlphaWord` and
  `terminalJAlphaWord_hubZeroGraceful` hold for every finite word. These are
  positive construction theorems, not terminal-stratum exhaustion or family
  nonmembership theorems.

- `ShiftedThreeEqualAmalgamation.lean` kernel-checks a shifted three-equal-arm
  block from a supplied prescribed-endpoint graceful path, an explicit
  two-arm root-zero alpha-carrier splice, and the unconditional diagonal
  family `S(3,3,n,n,n)` for every `n>=3`. It does not prove the arbitrary-arm
  shifted formula, the external endpoint or alpha inputs, every
  `S(a,b,n,n,n)`, or the universal premise.

`UniformTwoRoute.lean` also checks the single residual profile
`S(2,2,2,2,2)` and its assembly into `S(2,2,2,2,2,2)`. This remains one
ground case only.

The direct audit modules expose these theorem surfaces and their foundational
axioms. The promoted results use only `[propext, Classical.choice,
Quot.sound]`; the pack contains no project-defined axiom, `sorry`, or
`admit`.

## Reviewed research results beyond the unconditional Lean surface

Two hostile-reviewed, authority-inert mathematical reports complete the
routed `C` construction at proof-report level:

- `cpq_exceptional_small_p.md`, SHA-256
  `69a5380bea41e55867d961247d0988cee33de222bacc7a75dacd46981e7029e9`;
- `cpq_p_ge_26.md`, SHA-256
  `932ff239879cddbaf0dfba5d477a950c3b429fd70463703fab743c70d8d8f250`.

Together with their reviewed predecessors, they prove mathematically that
`C(p,q)` holds for every `4 <= p <= q`. The lift uses the published strictly
interior endpoint graceful-path theorem. That theorem's role is explicit in
the reports and in the conditional Lean type above; the report-level result
must not be read as an unconditional theorem already present in this pack.

The hostile-reviewed interior-endpoint reduction is frozen at:

```text
InteriorEndpointFamily.lean
  sha256 ae514e32250eed39eec86867c0cd015668d784ab725a1006d062a58193784b62
InteriorEndpointFamilyAudit.lean
  sha256 be7d8a55bc20934e2eb0955a56c91ca05875cec5620da11210244a6d1a7c07a5
interior_endpoint_family_formalization.md
  sha256 45c9ed9a10546fca29c7a9cd5be86293313d9b9d5dd7d5ae2f2c12d18a8471e7
```

This reduces the still-unproved published endpoint input exactly to the
central band above; it does not turn the authority-inert report-level use of
that input into an unconditional Lean theorem.

The hostile-reviewed core report `five_arm_core_frontier.md`, SHA-256
`f4c50273b8ef125fcadb39002a312a94cdfdf482d35d5a09d1608e7fae49d50e`,
is also authority-inert research. After the reviewed literature regions, the
complete triple-two route, and Walecki A--E are removed, it derives the exact
residual region

```text
R = {2 <= a0 <= a1 <= a2 <= a3 <= a4,
     a2 >= 3, a4 >= a0+2} minus Walecki A--E.
```

The report proposes the stronger `TopFivePathCover` normal form: the five hub
neighbors are the five largest labels and the remaining differences partition
five rooted paths of the prescribed lengths. Complete search found witnesses
for all `982/982` profiles in `R` with total edge count `M <= 30`. This is
strong bounded evidence, not a quantified existence proof for `R`. The Lean
slice formalizes the predicate and soundness bridge, but it does not import the
982-case search as a theorem.

The hostile-reviewed formalization is frozen at these identities:

```text
TopFivePathCover.lean
  sha256 6351f068b77dd4daa7b808862c50103268fa4ee717e9f4e024bd582d53bac224
TopFivePathCoverAudit.lean
  sha256 cb9200178f2d34b882b436fa2a0d9a273f54012294fd694856b4eb6c11f37e20
top_five_path_cover_formalization.md
  sha256 2f19042913f2ffc9c81f20f502c7f900aa4f10a1f7452031fc6d8afa80e4e82e
```

There is no theorem asserting `TopFivePathCover spider` for every spider, for
every profile in `R`, or even for all profiles through `M <= 30`. Only the
three named ground covers above are represented individually in Lean.

The reviewed literature audit `topfive_literature.md`, SHA-256
`1a80f19e882d5bfab79d8fadc2c33ebf0548745df60c8382f7e19e2c7659eec8`,
gives a reversible mathematical identification. For
the five-component linear forest
`P_a0 ⊔ P_a1 ⊔ P_a2 ⊔ P_a3 ⊔ P_a4`, where each path has `a_i`
vertices, `TopFivePathCover(a)` is equivalent to a rooted optimal strong-beta
labeling: labels are `0,...,M-1`, internal differences are `1,...,M-5`, and
one selected endpoint of each component receives exactly the five labels
`M-5,...,M-1`. The endpoint condition is essential; the numerical equality
`beta_s=M-1` alone is weaker. The audit found no published theorem closing
this rooted condition on `R`.

The authority-inert recurrence report `topfive_recurrence.md`, SHA-256
`a7a281f2f7ff94538049cdf2bfecc241e9545e334515c907a0be49eb3bc740c7`,
defines a paper-level branching family `F` from the alpha base
`(2,4,6,8,11)` with seams `(15,13,12,14,11)`. Any one of five generators may
update

```text
a_i' = a_i + 2h_i,
h_i' = h_i,
h_j' = h_j + h_i  for j != i,
```

with whole blocks sorted only when interpreting the resulting spider. The
report proves `TopFivePathCover` throughout this five-generator family and
`F ⊂ R`, so its round-six research-level successor was `R \ F`. This is not
a theorem established by that report itself. The reviewed round-seven
formalization closes every raw finite generator word and directly promotes the
four missing rays; together with the inherited fifth ray, all five are closed.
The independently reviewed round-eight sorting layer now supplies the formerly
missing dependent whole-block ordering and promotes every finite generator
word to a sorted TopFive/hub-zero theorem.

That hostile-reviewed zipper formalization is frozen at:

```text
TopFiveZipper.lean
  sha256 8e5fc0b217b32122fc8e7cbad58f1330004521fa06e75eb2024cc62737126067
TopFiveZipperAudit.lean
  sha256 3cd2f186c0934ea8be8e8e9d4733127f9ee3b83c9330899f673ef7dea4a87ef3
topfive_zipper_formalization.md
  sha256 ad6fdd20f42029d5e6127a22258b67b282d6925a572b2595cd8b1005eed2c966
```

The hostile-reviewed round-seven extension is frozen at:

```text
TopFiveZipperAll.lean
  sha256 6c8386a707cd646452ffff4e861eed3fc9bca58f8fe112e0988865f12d9d99b3
TopFiveZipperAllAudit.lean
  sha256 43e568666e2190f3c68d9b72d2310205f3a0b2b42c327f0c418cb7d480327c1d
topfive_zipper_all_formalization.md
  sha256 6f7fc50621152f75b1c901373377578e08549e9533e739b910d0924618b84256
```

The independently reviewed generic sorting layer is frozen at:

```text
TopFiveZipperSortedAll.lean
  sha256 c5fef57b4cac9b86c85b6a6737e16831203a398706c9c6e8b0036d1715a02200
TopFiveZipperSortedAllAudit.lean
  sha256 f4ce2c4a3658b696065b8badfcb9ebfe157b951fffc739ffc2fd3b4e9ab73a5a
topfive_zipper_sorted_all_formalization.md
  sha256 d3aff57347f224369e938adf76cb68662bd02f54617a17ba345300aa9657bac6
```

Two further authority-inert round-seven reports add sufficient subfamilies
on the same TopFive route. `topfive_successor_search.md`, SHA-256
`56240e2d3e9e347332ea637459d35880af6268f5ca20c0f12bd5d643429238c2`,
constructs an all-even alpha family `E` from `(2,4,6,8,10)` and proves
`E ⊂ R` and `E ∩ F = empty`. `topfive_structural_attack.md`, SHA-256
`803b6e0f071b4ac1127f8be0a47924f147f561d615b7bceaa7cbbd40bd0f06f3`,
constructs the complement-refresh ray
`G_t = sort(2+2t,4+2t,6+2t,8+2t,11+t)`, proves `G ⊂ R`, and proves
`G ∩ F = {G_0}`. Those two files are mathematical reports, not Lean
theorems. Round eight separately promotes every `G_t` through the
kernel-checked TopFive bridge. Its independently reviewed files are frozen at:

```text
TopFiveComplementRefresh.lean
  sha256 9a4bb9afdfb7b922c3b7c94c41b444a2001fd755cb5348961235191ee24831c6
TopFiveComplementRefreshAudit.lean
  sha256 a1403d83c1bb83e60f8e95a49a4c604f07c1c5d949a0d2f607e9284800945256
topfive_complement_refresh_formalization.md
  sha256 da177afc9d8355274b7270d5a63f001d504a441ae61b893bab0e3dadc446fa38
```

The independently reviewed round-eight discovery report introduces
`H_t = sort(2+2t,4+t,6+2t,8+2t,10+2t)`. At paper level it proves
`H ⊂ R`, `H ∩ F = empty`, `H ∩ E = {H_0}`, and `H ∩ G = empty`, so
only `t >= 1` is new relative to `F ∪ E ∪ G`. Those subset and separation
claims remain report-level; they are not set-theoretic Lean theorems. The
report is frozen at:

```text
topfive_successor_discovery.md
  sha256 8f95e04e2837adb30e042e1c4d1bb86042ede2b060da82ee05ee6edddb185d42
```

The TopFive and hub-zero claims for every `H_t` are instead established by an
independently reviewed Lean instantiation, frozen at:

```text
TopFiveComplementRefreshEven.lean
  sha256 745c82355db93297c6884db64cfa59c24c82e91a2e5d34c4d426e022cc9b561e
TopFiveComplementRefreshEvenAudit.lean
  sha256 be9df8f3655145411b9b0dd4a5ecae7adadc339d5e2d249ca822fc14075a64ed
topfive_complement_refresh_even_formalization.md
  sha256 16c338bcb94711597260c88927c48103a5dae4f2df93d45e56173a7ffb098ce2
```

The durable ninth structured research workspace is
`../runtime/spider_universal_ninth_campaign/`. Its four route-index-4 nodes
retain output groups of sizes `[1,3,1,3]`: K discovery, K formalization, the
complement-refresh obstruction together with J discovery, and J
formalization. The cumulative workspace has 336 ledger records, 139 verified
CAS objects, zero attempts, seven inherited parent dependency groups, four
current-round predecessor groups, and four non-closing `tests` edges. Its
exact identities are:

```text
campaign.snapshot.json
  bytes 17660
  sha256 3ca1b40e3c525fb05f1b8795b4ae05286feced4333efd0538f5add4371454303
replay input
  sha256 be345131889857bc12ca0e42ff1c1dcdd47e14e47ccc7d3717cda8e440b4f1d7
cumulative record set
  sha256 e70d02cb564547084d4b33bb93cf31079289e18dc84516f70eccd3c74b17f872
139-object CAS inventory
  sha256 0bf723bfaf95c1168a86149cd155297a8f805709dd0dd779ab3c47fb8cbf9e9e
```

At the round-nine checkpoint, all 38 cumulative telemetry records were
`unmeasured_external_import` and the workspace was authority-inert. Round nine
created no revised typed frontier:
the latest retained typed-frontier artifact is still the round-eight
positive-witness model naming `R \ (F ∪ E ∪ G ∪ H)`. Retention does not promote
the paper-level set separations, census, or exploratory successors and does
not close the root.

The retained round-nine K-discovery report introduces

```text
K_t = sort(2+2t,2+2t,4+2t,4+2t,18+t).
```

At paper level it proves `K subset R` and empty intersections with `F`, `E`,
`G`, and `H`. The report is frozen at:

```text
topfive_successor_discovery.md
  sha256 bc1bf5a79da54be30d72efa798a1481635f21359ca8b2763bdd4388059ed1e84
```

An independently reviewed Lean instantiation separately proves the TopFive
and hub-zero claims for every `K_t`, frozen at:

```text
TopFiveComplementRefreshK.lean
  sha256 26d07951ae9be189c50eaca7824f6c710db9226632649c4faf9b612421647086
TopFiveComplementRefreshKAudit.lean
  sha256 00d84bf3f620edc97cad981a9c996f9963f0e65b25c522df3acd0331b6eda719
topfive_complement_refresh_k_formalization.md
  sha256 1fa65a1d7081fadabe872a146b2f14da910ceca3b297134f3804b37872dcc319
```

The Lean files do not formalize the report's containment or separation
claims. These exact K artifacts are retained as authority-inert round-nine
research outputs, not promoted ProofGraph evidence.

The latest retained typed-frontier artifact is the round-eight successor
`R \ (F ∪ E ∪ G ∪ H)`. Its membership discipline is positive-witness-only: a
profile is removed only by an exact supplied family witness, while a missing
witness leaves membership unresolved. The paper-level K result instead
suggests the exploratory mathematical successor
`R \ (F ∪ E ∪ G ∪ H ∪ K)`; no revised typed frontier for that successor was
created in round nine.

The third round-nine node retains the independently reviewed authority-inert
report
[`topfive_refresh_exhaustion.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round10/topfive_refresh_exhaustion.md).
It is frozen at 18,069 bytes with SHA-256
`sha256:072fe4d8113dee5edd7b83981473005060f45a63fa773ceaee0a1e50eb1fe48c`.
It proves at paper level that a sorted profile is the length image of one
complement refresh exactly when `a0 >= 3` and `a1 >= 4`; the infinite terminal
boundary is therefore `a0=2` or `a0=a1=3`. Its certificate-level converse is
also exact: four oriented blocks of length at least four end in `1,2,3,4`, the
remaining block has length at least three, every head `h` is followed by
`N+5-h`, and every low leaf `z` is preceded by `N-4-z`; deleting those nine
endpoints and reflecting by `x |-> N-4-x` recovers the precursor.

The same report identifies the post-`K` ray

```text
J_t = (2,2,3,3,24+32t),  t >= 0.
```

and proves at paper level `J subset R`, empty intersections with `F`, `E`,
`G`, `H`, and `K`, and impossibility of a refresh inverse for every `J_t`.
The exact base has three low and two high leaves, so it cannot inhabit the
older carrier's four-low/one-high orientation. The fourth round-nine node
retains the independently reviewed J formalization, which uses the minimal
single-low-seam carrier described above and kernel-checks the exact positive
TopFive/hub-zero conclusion for every `J_t`.
It is frozen at:

```text
TopFiveZipperJ.lean
  sha256 4e010f2c6f2b2353efbd035ace32890d809c7baa4cbe728d53a1898c2654c798
TopFiveZipperJAudit.lean
  sha256 cf66846137235159bbfd903c3b47f8240158e51a6a6b6169b5baa0ae50a6d685
topfive_zipper_j_formalization.md
  sha256 a0ea2471b60d0ab9bbbfdef29393ee004ae4e98e4a27f1ebdfb0f64387e3244e
```

The files are respectively 28,276, 4,468, and 8,722 bytes; the report is
[`topfive_zipper_j_formalization.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round11/topfive_zipper_j_formalization.md).
The Lean theorem does not formalize the retained report's J containment,
separations, non-refresh result, or census. That paper-level census partitions
the 980 post-`K` profiles in `R` with `M <= 30` into 759 arithmetic
inverse-UNSAT, 189 refresh SAT, and 32 exact-solver UNSAT, with zero cutoffs
and 378,127,223 entered states. Complement refresh therefore cannot be the
sole induction; at the round-nine checkpoint the next paper target was a
uniform construction on the terminal boundary plus a compatible lift. These
artifacts are retained in
round nine as authority-inert research outputs; their retention creates no
promotion and changes no root status. The retained typed-frontier artifact
remains `R \ (F ∪ E ∪ G ∪ H)`; the post-`K` and post-`J` successors remain
exploratory mathematics only.

An independently reviewed post-round-nine module now closes the complete
long-tail family

```text
L_n = (2,2,3,3,n),  n >= 4.
```

The 12,268-byte paper report
[`topfive_terminal_boundary_long_tail.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round11/topfive_terminal_boundary_long_tail.md),
SHA-256
`sha256:5588a075450ab3a794d9acb3a67365491af18eeced33be72a804f4aa6854e6ba`,
supplies fifteen finite certificates for `4<=n<=18` and a fixed
endpoint-seven crack for `n>=19`. `terminalBoundaryLongTail_hubZero` proves
the exact hub-zero conclusion for every `n>=4`. The reviewed outputs are
[`TerminalBoundaryLongTail.lean`](lean/ProofGraphSpiderUniversal/TerminalBoundaryLongTail.lean)
(23,789 bytes, SHA-256
`sha256:71eeb2feeedb5fd02dc1578e32b6665906c9e7c53bd834ae137d6dab1f294094`),
[`TerminalBoundaryLongTailAudit.lean`](lean/ProofGraphSpiderUniversal/TerminalBoundaryLongTailAudit.lean)
(4,512 bytes, SHA-256
`sha256:83d998c85091e3ac64d191cf98e9c26655a0258f415813d6a7b4b5cae376c232`),
and
[`terminal_boundary_long_tail_formalization.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round12/terminal_boundary_long_tail_formalization.md)
(5,844 bytes, SHA-256
`sha256:ce19977b72eb8f36fb29cb363594d51246ac8d99af32fc25498a650a48b32c29`).
The symbolic large branch is intentionally only hub-zero, not a
`TopFivePathCover` result. The discovery report's `L` separations and proposed
mixed-normal-form successor are paper-level research. The artifacts are
retained by the first two authority-inert nodes of durable round ten: they
create no ProofGraph authority or revised typed frontier and do not exhaust
the whole terminal boundary, prove `FiveArmHubZeroPremise`, or close the
universal root. The same round retains the following reviewed results.

The 17,934-byte paper report
[`topfive_terminal_j_alpha_forest.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round12/topfive_terminal_j_alpha_forest.md),
SHA-256
`sha256:abe797ec5258ef644730670900d5d72577f3a366cc73e73da4c0a233eabb6687`,
extracts the exact `LLHHL` mixed carrier at `J_0`. Every finite word over raw
selectors `{1,2,3,4}` has a sorted `TopFivePathCover`. That quantified result
and its hub-zero consequence are kernel-checked by the corrected,
independently hostile-reviewed
[`TopFiveTerminalJAlphaForest.lean`](lean/ProofGraphSpiderUniversal/TopFiveTerminalJAlphaForest.lean)
(68,300 bytes, SHA-256
`sha256:a20e9af11f79ef6f554621a34c45b53c8f955b2eacf06fb7b675cab5761cbef8`)
and
[`TopFiveTerminalJAlphaForestAudit.lean`](lean/ProofGraphSpiderUniversal/TopFiveTerminalJAlphaForestAudit.lean)
(8,548 bytes, SHA-256
`sha256:1919dfcaad9358d7b2e151095668dd6067f83c4b1bdddfb24a0dc8bac29e35e1`).
The 8,403-byte
[`topfive_terminal_j_alpha_forest_formalization.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round13/topfive_terminal_j_alpha_forest_formalization.md)
has SHA-256
`sha256:895b6a48bc8eccfacd70a8893c84552091e90c58ef5f055837dd8c1f29e490f9`.

The 20,800-byte paper report
[`terminal_a0_inverse_and_threshold_bases.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round13/terminal_a0_inverse_and_threshold_bases.md),
SHA-256
`sha256:df6f68077ab300c6f7a6e5ec9118bb8ff7bf0a403bde0ee989e733da23fb000e`,
gives the exact unique-minimum-seam inverse and sorted recognizer for a fixed
mixed forest. Its `U_n=(2,2,3,4,n)`, `n>=4`, is a rigorous obstruction to
exhaustion by the current forest union, not a nongracefulness result. The new
paper-level four-generator threshold bases are
`B_0=(2,2,4,6,16)`, `B_3=(2,3,3,3,28)`, and
`B_4=(2,3,3,3,35)`. Its exhaustive `a0=2`, `M<=100` census counts 142,044
residual profiles, 117 in the old union, 25 new hits, and 141,902 remaining;
neither those bases nor the bounded census close the stratum.

The 19,493-byte paper report
[`terminal_a0a1a2_three_complete.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round13/terminal_a0a1a2_three_complete.md),
SHA-256
`sha256:919af479b07d5154c6daa8350dfbdd0c293b1863caf240e4c49a4e5159ed04ec`,
proves hub-zero gracefulness for all `S(3,3,3,d,n)` with `3<=d<=n` using 71
finite certificates and four quantified cracks. It closes only the `c=3`
subface, not the whole `a0=a1=3` stratum. This pack now contains the reviewed
119,959-byte
[`TerminalA0A1A2ThreeComplete.lean`](lean/ProofGraphSpiderUniversal/TerminalA0A1A2ThreeComplete.lean),
`sha256:3d4fba7be379af6f28bc1cf8d3c8b88112a79427ca3c86864b1f530ebe8c3377`,
and 14,407-byte
[`TerminalA0A1A2ThreeCompleteAudit.lean`](lean/ProofGraphSpiderUniversal/TerminalA0A1A2ThreeCompleteAudit.lean),
`sha256:aa696f87c2f9f59aa798148f2e171be3d08cd5f43b9349b26b996f3a78035d69`.
The 7,459-byte formalization report has SHA-256
`sha256:4887fc0e56a1cc9e368d9107d64ecb6dafd1d2684079354aba857c80bd127068`.
All `d=3,4,5,6` rows, the 71 finite rows, ten seam-five cores and recurrence,
and the local endpoint-witness bridge are unconditional. The aggregate Lean
theorem for every `3<=d<=n` explicitly assumes
`InteriorEndpointGracefulPathFamily`.

## Durable round-ten through round-twelve retention

Round ten has seven route-index-4 nodes with output arities
`[1,3,1,3,1,1,3]`, seven inherited dependency groups selecting eight outputs,
eight predecessor groups, and 21 static contexts. Its exact identities are:
29,503-byte snapshot
`sha256:c4e56b3991bb958d1b844a675ea1753cecdb10713381a1ad2cd73ac29226b623`;
31,680-byte input
`sha256:6c7c7c35240a3ba748e25d8ed25cf592f772b2e28144cbb401571ad3cc89e6a5`;
6,082,560-byte ledger
`sha256:f671a5ebd3938c194640c0e9b2a4f9ab4f8973ab0d5aa396a6e93797e8f7687e`;
392-record set
`sha256:2b2e5146fab488a98d884b12348875d2eba70e7cb293edd82e2c8a4da1d6b63a`;
and 160-object CAS inventory
`sha256:47b944de973eb888cc8816ecdc16a466be245ced9d29085c3c29eae4fef1204b`.

Round eleven has six route-index-4 nodes with arities `[1,1,1,1,3,1]`, nine
inherited groups selecting eleven outputs, four predecessor groups, and
eleven static contexts. Its exact identities are: 24,291-byte snapshot
`sha256:51e92f0171100f7b9658b2521065cd03721ff5c9d94fed52703eb47e22f55122`;
26,282-byte input
`sha256:a7518773ba7a5393cfcf9eca8b04f2b06ad191aabd67a5977db374977d8dbf3a`;
6,565,888-byte ledger
`sha256:0fdf577525cb40bd5cad13cd07ec4f03f22019455b7cc0dffc549bea2a8c6559`;
441-record set
`sha256:93719c25057e5bccece1e651ea2abcbf51a25f6ec154fb718252fc31a64b0a6e`;
175-object CAS inventory
`sha256:55ff29f0e8a1840880273020103c7a35859e9e04e7e8fb3ecf8ac1a6a3cb6a96`;
and file manifest
`sha256:5afc93befd68581d2bfcbc68708cd3cd2c7614e93f6e3bc0e3aac4502a268430`.

Round twelve is frozen by the 78,258-byte
[`run_spider_universal_research_round12.py`](../tools/run_spider_universal_research_round12.py),
`sha256:71c827cacfca6143bf65140656b9a4b63117d75d3ee998532daed2cd863597a1`,
and 52,929-byte
[`test_spider_universal_research_round12.py`](../tests/test_spider_universal_research_round12.py),
`sha256:b0ddee4ff7e12f60d5288fbd985d72f379f621a39a1b77845158a9369622b173`.
Its exact identities are a 5,629-byte snapshot
`sha256:b21c62dfae2ec70029d2eadefa3c9e964cb0e62a06e046ce400f5ccf66006a50`,
replay input
`sha256:42980b1012d9e09db3f17ab11df71ba828f6f95d55f5589968231515d4c5d1f6`,
6,680,576-byte ledger
`sha256:72056f31a3609d4c04cd59d95433f6babb53ce37f67c66d98ad063d65072770a`,
455-record set
`sha256:e379be6dc74daa0aa65213e08e3a594c5addef3426601afc5484e90f81043a5b`,
and 178-object CAS inventory
`sha256:92ca5257b768fd5c7269f658ab0fca7e3f41e1b159aece6bf49f52f46a79a615`
over 13,173 canonical bytes.

Round eleven retains the corrected fixed-endpoint report (13,135 bytes,
`sha256:5f6529a1ac456e975bf55f63e7b9fce889d6b41f39cbc035eecef8476f4ba938`),
which rules out only fixed endpoints in the seam-five bridge; the corrected
four-forest `c>=4` report (21,491 bytes,
`sha256:3f2d6e6b87040cbf5b71fde08070478f3f991d39bf718ca1bb8c909c06ff7aef`),
which covers all 237 profiles through `M=35` but is sparse; the finite-carrier
obstruction (14,010 bytes,
`sha256:fdd0dbf2edf35d294c610286e4f7d6500b84b44360592cb4475cdfccacb453f3`),
which proves noncofiniteness and the sharp `e>=c+d+6` for the four forests;
and the final corrected balanced-orbit report (17,940 bytes,
`sha256:7bfede42885e88c1550943b1791ddfe9f84d605f4239c5fe1b918fb7e0932455`),
which obstructs only its two explicitly modeled recurrence classes. The nine
old `M=36` timeouts now have hub-zero certificates, but their TopFive status
is still unknown.

The same round retains the unconditional `U_n=(2,2,3,4,n)`, `n>=4`, theorem.
The paper report is 13,330 bytes,
`sha256:2faf5052424e06d77cd161a09f90e82a5a5c58181891c783fd83143a67c08d8c`;
the formal report is 8,707 bytes,
`sha256:4b0c203286367658554beac88837debd06ce7712551149451281917a8316592b`;
[`TerminalURay.lean`](lean/ProofGraphSpiderUniversal/TerminalURay.lean) is
21,825 bytes,
`sha256:1cf23addd235c0a5c23c2aa6415155caf62540b88bcbc4bfd251d9f204e7ff06`;
and
[`TerminalURayAudit.lean`](lean/ProofGraphSpiderUniversal/TerminalURayAudit.lean)
is 4,021 bytes,
`sha256:a0249f4da52234ee7bc2acf13e136aea3d5adc9682b5e41bef26932e45cfe87c`.
The symbolic large branch proves hub-zero gracefulness, not TopFive.

The independently reviewed 24,808-byte recenter report is now round twelve's
single retained authority-inert output:
[`hub_zero_recenter_transformations.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round17/hub_zero_recenter_transformations.md),
`sha256:7b9a8afe43578210da4069d644dc8c91b8002512c85f1888dd65d61514a3568a`.
It proves the flexible-root forest iff, cyclic crossing-spectrum iff, and
unit-multiplier paired-wrap iff. In the exact HKR amalgamation, positive
rotation succeeds iff `P=2` and reflected rotation iff `Q=3`; both unit-leg
successes lie outside the present minimum-two scope. Its 13,554-byte checker
is
`sha256:14165b562c491776192c7519823620c238da8dcb976d3117d5b7913bea75e14f`
with result
`sha256:b3212572829234b46b58abc6d83efdc0d7a475097762b8601e1bce71087bbce8`.

Round twelve has one route-index-4 node/output, seven static contexts, zero
inherited-parent dependencies, and zero predecessor dependencies. Its one new
telemetry row is `unmeasured_external_import`, and its one new zero-child
`tests` edge is structurally nonclosing; all 52 cumulative telemetry rows are
unmeasured. There are zero attempts, activation, validation, status, closure,
successor-classification, proof receipts, or other authority records, all
authority flags are false, and the root observational status is `unresolved`.
ProofGraph retained exact bytes and provenance without validating or promoting
the report. The retained typed frontier remains `R \ (F ∪ E ∪ G ∪ H)`.

## Reviewed post-round-twelve artifacts

These newer results remain authority-inert and are not round-twelve
ProofGraph outputs. The 11,678-byte paper report
[`shifted_equal_spider_amalgamation.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round18/shifted_equal_spider_amalgamation.md),
`sha256:40f2111588d564b1dd2734f361306535dc238e8b36c04696094612d28aaa0708`,
proves the arbitrary-`r` shifted/gapped block from the published endpoint-path
theorem and the alpha-gap splice from a hub-zero alpha carrier. Its paper
corollary covers every sorted `S(a,b,n,n,n)`, `2<=a<=b<=n`, but that full
family and its external inputs are not Lean theorems here.

The exact reviewed Lean set is the 38,589-byte
[`ShiftedThreeEqualAmalgamation.lean`](lean/ProofGraphSpiderUniversal/ShiftedThreeEqualAmalgamation.lean),
`sha256:93c8aeb2429e8f63438f4d929af036711f71d034043f1b4e890930a2a52666c5`;
the 3,632-byte
[`ShiftedThreeEqualAmalgamationAudit.lean`](lean/ProofGraphSpiderUniversal/ShiftedThreeEqualAmalgamationAudit.lean),
`sha256:059679a3f5d5612498e402b0df3ecd9184f6c94a6761beea867dc0d581a7d19d`;
and the 6,341-byte
[`shifted_three_equal_lean_formalization.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round18/shifted_three_equal_lean_formalization.md),
`sha256:30a2bfe6d3afaf30e4a987261a5800ae212a38d6b1b44c26549ed718d8b2ab91`.
Lean proves the generic three-equal block from a supplied endpoint witness,
the two-arm alpha-carrier splice, and every `S(3,3,n,n,n)` for `n>=3`. It
does not formalize arbitrary `r`, the source endpoint/alpha theorems, every
`S(a,b,n,n,n)`, or `FiveArmHubZeroPremise`.

The 10,754-byte
[`three_arm_alpha_cone.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round19/three_arm_alpha_cone.md),
`sha256:35eb8bc608b1c1fb9a982f7249c261c917946fb4a51efb809de64c8a68f3a36b`,
proves the paper-level sorted `S(a,b,c,N,N)` cone. With
`k=floor(a/2)+floor(b/2)`, its alternatives are `(a,b)!=(2,2)`, `c>2*k`,
`c!=4*k+1`, or `(a,b)=(2,2)` with `c=5` or `c>=7`; every `N>=c` is then
covered. It is not a characterization or a Lean theorem for the complement.

The 11,751-byte
[`iterated_alpha_outer_cone.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round20/iterated_alpha_outer_cone.md),
`sha256:505246f773dc10aef50ab9fb57bd90fea0ab72b91d66614b770d72eb27d672c5`,
proves a genuinely full-dimensional paper cone for sorted
`2<=a<=b<=c<=d<=e`. Let
`K2=floor(a/2)+floor(b/2)` and `K3=K2+floor(c/2)`. The regular branch has
`(a,b)!=(2,2)`, `c>2*K2`, `c!=4*K2+1`, `d>2*K3`, and
`d!=4*K3+1`; the exceptional branch has `(a,b)=(2,2)`, `c=5` or `c>=7`,
and the same conditions on `d`. The last arm needs only `e>=d`. Its reviewed
Shan--Zhong comparison asserts no containment: the sufficient cones are
incomparable, and their exclusions are not nonexistence results.

The independently reviewed 10,486-byte round-21 paper report
[`balanced_walecki_signed_splice_strip.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round21/balanced_walecki_signed_splice_strip.md),
`sha256:c5933cd1421e20fa24d9685696bb9d8cf23d94a51be4261bb0da7ab82a5b4e2a`,
proves the hub-zero graceful strip `S(a,b,c,c,c+t)` for
`2<=a<=b<=c`, `(a,b)!=(2,2)`,
`floor(a/2)+floor(b/2)=c-1`, and
`0<=t<=ceil(c/2)-1`, excluding `t=s` when `c=4s+1`. Its transient
10,990-byte checker
`/tmp/proofgraph_balanced_signed_splice_strip_audit.py`, SHA-256
`sha256:c2237434582ff0e5704d57e986a779f2c6315b931e6dcf374a2c443df7907cc5`,
replayed `PASS construction_instances=124 interval_rows=192
exception_rejections=3 mutation_rejections=3`. The report and checker remain
authority-inert and unretained; this is not a Lean theorem or durable campaign
node, revises no typed frontier, and covers neither arbitrary `d>c`, the
remaining balanced profiles, nor the excluded endpoint.

Rounds 22 and 23 add the paper-level six-block route. The 11,461-byte
[`shifted_three_arm_six_block_packing.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round22/shifted_three_arm_six_block_packing.md),
`sha256:7907d2b12cd0e992afbaab0879c69434000ef259466e56f298e7b578bfe2202c`,
is a generic conditional shifted-three-arm packing theorem with exact LOW/HIGH
label and difference bands. Its corrected five-arm corollary is the
10,323-byte
[`alpha_gap_six_block_five_arm_corollary.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round23/alpha_gap_six_block_five_arm_corollary.md),
`sha256:58d32150734833f30b9f6cce522adfc8ba16d0a59b94915f85f3ea64012450de`.
These are sufficient constructions, not endpoint-witness existence theorems,
universal characterizations, or Lean results.

Round 24 kernel-checks only the supplied-witness packing step. Its exact set is
the 17,003-byte
[`ShiftedThreeArmSixBlockPacking.lean`](lean/ProofGraphSpiderUniversal/ShiftedThreeArmSixBlockPacking.lean),
`sha256:b786edd7fd068c31d6c8a991cf5fba7df49dfadebff32e5eafbc1246702a56c4`;
the 6,300-byte
[`ShiftedThreeArmSixBlockPackingAudit.lean`](lean/ProofGraphSpiderUniversal/ShiftedThreeArmSixBlockPackingAudit.lean),
`sha256:fd8d65505c44f6b001b55d8f6e97b75f179f3a2f3fdb09f00ff2870738c73d51`;
and the 8,808-byte
[`shifted_three_arm_six_block_lean_formalization.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round24/shifted_three_arm_six_block_lean_formalization.md),
`sha256:c5d17680fd8ab8f999cb378087c0ff0e7bc78114b7e78b1987efd3d60a13a6be`.
Lean constructs `ShiftedThreeArmBlock` from three `EndpointAlphaPathWitness`
values plus the two packing hypotheses. It does not prove those witnesses or
the LOW/HIGH bands exist, nor any five-arm or universal theorem.

The 12,585-byte round-25 report
[`shifted_three_arm_long_tail_cone.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round25/shifted_three_arm_long_tail_cone.md),
`sha256:d52559429a245ca1f4fec0d7cb535e394b2b45f9ba119c525dd69d5357679764`,
proves a shifted-alpha long-tail recurrence. Under its canonical five-arm
split, its coverage is contained in the round-20 outer cone, so it adds no new
five-arm profile. The 10,628-byte round-26 paper
[`shifted_22e_start_two_three_completion.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round26/shifted_22e_start_two_three_completion.md),
`sha256:ffec9f69b2c9a0042967e823a5e99aa4ab9dea810ac349cfbefd9d8a7e2ce4dc`,
proves the shifted `S(2,2,e)` block at starts 2 and 3 for every `e>=2`.

Round 27 formalizes generic LOW/HIGH tail extension and that `(2,2,e)`
completion. The 34,193-byte
[`ShiftedTwoTwoCompletion.lean`](lean/ProofGraphSpiderUniversal/ShiftedTwoTwoCompletion.lean),
`sha256:3ac98126b1827f1a0380f68fa0f7cecef9d6e8d285d02c7cd4caf2069fd76f13`;
7,399-byte
[`ShiftedTwoTwoCompletionAudit.lean`](lean/ProofGraphSpiderUniversal/ShiftedTwoTwoCompletionAudit.lean),
`sha256:4a18c8c41159b5f0af9fbf4048d087d7319e61de07c7a2ba765242f45cfe8b89`;
and corrected 9,569-byte
[`shifted_22e_lean_formalization.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round27/shifted_22e_lean_formalization.md),
`sha256:5d5298797bb563e083e2e2426363abe702b73fab238304266586138f4bafa06d`,
prove start 2 unconditionally; start 3 still assumes
`EndpointNineGracefulPathFamily` (or the stronger interior-endpoint family).

Round 28 closes exactly that dependency. The 14,651-byte
[`EndpointNineFamily.lean`](lean/ProofGraphSpiderUniversal/EndpointNineFamily.lean),
`sha256:2d42e730630e38dac31f52d862e8359cf609ecaff99daca7eb83c88e223e8643`;
3,330-byte
[`EndpointNineFamilyAudit.lean`](lean/ProofGraphSpiderUniversal/EndpointNineFamilyAudit.lean),
`sha256:0f52d5ef00dba129208a449441697c36659687e5ffc3e70e19c061ad8d48afa7`;
and corrected 7,257-byte
[`endpoint_nine_lean_formalization.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round28/endpoint_nine_lean_formalization.md),
`sha256:bf3a5481709d84320183dff5f5f7ce0220a1c55378d1a1cdc16789dd3efb97a0`,
prove `endpointNineGracefulPathFamily_closed` and hence unconditional start 3.
This is dependency closure for the round-26 family; rounds 26 and 28 add no
new five-arm profile theorem.

Rounds 29 and 30 add two new unconditional hub-zero rays. The round-29 set is
the 16,748-byte
[`ShiftedThreeThreeCompletion.lean`](lean/ProofGraphSpiderUniversal/ShiftedThreeThreeCompletion.lean),
`sha256:61ddd91581f04c69b1a6a6e1c47edf6f1e78858fc8fedd63c384e11e52f5bb0a`;
5,658-byte
[`ShiftedThreeThreeCompletionAudit.lean`](lean/ProofGraphSpiderUniversal/ShiftedThreeThreeCompletionAudit.lean),
`sha256:d7d90eaf164d5e028fa31e9c6711ba80cd84dd1f7a10610ad324122e3a9e54de`;
and 10,191-byte
[`shifted_333_start_three_completion.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round29/shifted_333_start_three_completion.md),
`sha256:1ff2b54e54b320a83081cabd884c140c5917d2272a2ab641631c86a756f3ab02`.
It proves `shiftedThreeThree_startThree_all` and
`twoThreeThreeThree_hubZero_all`, closing `S(2,3,3,3,e)` for every `e>=3`.
The round-30 set is the 8,455-byte
[`ShiftedThreeFourCompletion.lean`](lean/ProofGraphSpiderUniversal/ShiftedThreeFourCompletion.lean),
`sha256:198bc50f08726b5946a74939ddf2804e3b174faa23f6d8764957321fa82ad4db`;
5,477-byte
[`ShiftedThreeFourCompletionAudit.lean`](lean/ProofGraphSpiderUniversal/ShiftedThreeFourCompletionAudit.lean),
`sha256:0ca683b3d30d10ff12f226a300504581e4d3df1038f173eb7468e495374aaa9b`;
and 11,633-byte
[`shifted_34e_start_three_completion.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round30/shifted_34e_start_three_completion.md),
`sha256:7b1a951f86b9f17c6baecde2364579b928f4aaf295052b353218061294d27d71`.
It proves `shiftedThreeFour_startThree_all` and
`twoThreeThreeFour_hubZero_all`, closing `S(2,3,3,4,e)` for every `e>=4`.

Round 31 adds a generic interleaved alpha-gap bridge and a third new ray. Its
exact artifacts are the 20,132-byte
[`ShiftedTwoTwoThreeFiveCompletion.lean`](lean/ProofGraphSpiderUniversal/ShiftedTwoTwoThreeFiveCompletion.lean),
`sha256:517f0a768743a02ad76cecfef3b6e54139ce8585e79c3b785ac2793e2ea0bb9b`;
the 6,672-byte
[`ShiftedTwoTwoThreeFiveCompletionAudit.lean`](lean/ProofGraphSpiderUniversal/ShiftedTwoTwoThreeFiveCompletionAudit.lean),
`sha256:0354e22c765a412c367c6044aab7190b46b2f430acadd09bc8e7ddf47a42a00b`;
and the 12,111-byte
[`shifted_2235e_start_four_completion.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round31/shifted_2235e_start_four_completion.md),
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
[`EndpointSixteenFamily.lean`](lean/ProofGraphSpiderUniversal/EndpointSixteenFamily.lean),
`sha256:630d767ebafa30aab6dd7bcc563426b6d884ba969cdb442773c8222146dff084`;
2,842-byte
[`EndpointSixteenFamilyAudit.lean`](lean/ProofGraphSpiderUniversal/EndpointSixteenFamilyAudit.lean),
`sha256:7950b152f081c9564d8c71bc03a8dfc01ed91d21dbf1e0604e61c60f877c2146`;
18,487-byte
[`ShiftedTwoTwoStartFiveCompletion.lean`](lean/ProofGraphSpiderUniversal/ShiftedTwoTwoStartFiveCompletion.lean),
`sha256:5136bb13638518a8f56542afa509f39f091281d9f055cf4c116e4c6e33974d15`;
8,911-byte
[`ShiftedTwoTwoStartFiveCompletionAudit.lean`](lean/ProofGraphSpiderUniversal/ShiftedTwoTwoStartFiveCompletionAudit.lean),
`sha256:5b886aefdb529b7a3147abad42cea55f8e73c1a5d0a1deaa9c08819bfb55d0b3`;
and 12,850-byte
[`shifted_22ab_e_start_five_completion.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round32/shifted_22ab_e_start_five_completion.md),
`sha256:82ae6fc301528499ef8d4d8ca1291d10048336a6c334e3e1d9331414ed3f9bd1`.
It closes the endpoint-sixteen family for `n>=17`, shifted `(2,2,e)` at start
five for `e>=5`, and exactly the hub-zero rays `S(2,2,3,6,e)` for `e>=6`,
`S(2,2,3,7,e)` for `e>=7`, and `S(2,2,4,4,e)`, `S(2,2,4,5,e)`, and
`S(2,2,5,5,e)` for `e>=5`.

Round 33 is bound to the 6,453-byte
[`ShiftedThreeFiveCompletion.lean`](lean/ProofGraphSpiderUniversal/ShiftedThreeFiveCompletion.lean),
`sha256:401d0cff54a2b70dfbce602ce97e44426d2f7aedc06b37d31970d4adacf89ea0`;
4,667-byte
[`ShiftedThreeFiveCompletionAudit.lean`](lean/ProofGraphSpiderUniversal/ShiftedThreeFiveCompletionAudit.lean),
`sha256:60f7bc8ef53d604ccf2e0fd871147bc89dbc9c9cf3e12179bb78237442c7948d`;
7,226-byte
[`ShiftedFourFourCompletion.lean`](lean/ProofGraphSpiderUniversal/ShiftedFourFourCompletion.lean),
`sha256:cae77087792fd9c3baf0b90617e7d814a070869467daca03833208275379a87c`;
4,574-byte
[`ShiftedFourFourCompletionAudit.lean`](lean/ProofGraphSpiderUniversal/ShiftedFourFourCompletionAudit.lean),
`sha256:7af9b1c62aa5f8a8b172afb5926b4587341813804db1bf5bb3f00134e20e1b1b`;
and 11,441-byte
[`shifted_35_44_start_three_completion.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round33/shifted_35_44_start_three_completion.md),
`sha256:369c70e62b04f12f26f1c9c807864b95c524e9cf5b606d05a29dcc98d8f4fc97`.
It proves shifted `(3,5,e)` for `e>=5` and `(4,4,e)` for `e>=4` at start
three, giving exactly `S(2,3,3,5,e)` and `S(2,3,4,4,e)` on those domains.

Round 34 is bound to the 14,123-byte
[`ShiftedThreeSixFourFiveCompletion.lean`](lean/ProofGraphSpiderUniversal/ShiftedThreeSixFourFiveCompletion.lean),
`sha256:7e34558a53d55cc28b817ad2088a0141ee76018004ab02c641fa1e00ffc22eb8`;
12,021-byte
[`ShiftedThreeSixFourFiveCompletionAudit.lean`](lean/ProofGraphSpiderUniversal/ShiftedThreeSixFourFiveCompletionAudit.lean),
`sha256:699650d12596d34836115264fb56c0a9ae307536ebe385b9a9a29ebdd739ca3e`;
and 11,789-byte
[`shifted_36_45_start_three_completion.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round34/shifted_36_45_start_three_completion.md),
`sha256:43c926a2c5efae9f1565e869f8fc8402c1a34ec69f1ce94c5001783d1a456b6c`.
It proves shifted `(3,6,e)` for `e>=6` and `(4,5,e)` for `e>=5` at start
three, giving exactly `S(2,3,3,6,e)` for `e>=6` and the nonredundant rays
`S(2,3,4,5,e)` and `S(3,3,4,5,e)` for `e>=5`. It intentionally adds no
duplicate `S(3,3,3,6,e)` API.

Round 35 is bound to the 10,380-byte
[`ShiftedFourFiveStartFourCompletion.lean`](lean/ProofGraphSpiderUniversal/ShiftedFourFiveStartFourCompletion.lean),
`sha256:1a307ce37c0fd210bd65f38ad7e585292058e5cbb8b4a863d1f0a89758d1c6f5`;
6,249-byte
[`ShiftedFourFiveStartFourCompletionAudit.lean`](lean/ProofGraphSpiderUniversal/ShiftedFourFiveStartFourCompletionAudit.lean),
`sha256:feea55dc417df8a7a13404459f1a0642fc3537d04af97e75015e621ae2a66a60`;
9,861-byte
[`ShiftedFourFourStartFourCompletion.lean`](lean/ProofGraphSpiderUniversal/ShiftedFourFourStartFourCompletion.lean),
`sha256:df70f43a75b560429577b709d664b40c8a138753634efb0a21d1eb2e63d3d373`;
5,595-byte
[`ShiftedFourFourStartFourCompletionAudit.lean`](lean/ProofGraphSpiderUniversal/ShiftedFourFourStartFourCompletionAudit.lean),
`sha256:e60cc18bf222b4d4deebf4963dc03ce504ef40952740fde38947f05351266ae8`;
18,052-byte
[`ShiftedTwoSixAlternatingCompletion.lean`](lean/ProofGraphSpiderUniversal/ShiftedTwoSixAlternatingCompletion.lean),
`sha256:e089e9b762d6a6f472a6c47c709cb172e3727c1fda01a60f4be2ee8178ad5419`;
5,442-byte
[`ShiftedTwoSixAlternatingCompletionAudit.lean`](lean/ProofGraphSpiderUniversal/ShiftedTwoSixAlternatingCompletionAudit.lean),
`sha256:7435585f5860507963f21be7f1a887c5c98b9496dbd06b041668be0679723117`;
and 18,802-byte
[`shifted_start_four_residual_completion.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round35/shifted_start_four_residual_completion.md),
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
[`tests/test_spider_universal_lean.py`](../tests/test_spider_universal_lean.py),
`sha256:a1b47c85b9d270f54c151d6dd65388bb8ee70c5e7190c6c5ef8aa083dac38040`.

Arbitrary shifted triples, start one and starts beyond the displayed fixed
starts, and an all-start recurrence remain open. No exploratory all-start
statement is a theorem; these directions are deferred, not closed.

## Exact remaining formal frontier

The sole premise of the universal route is still exactly
`FiveArmHubZeroPremise`. Among sorted five-arm profiles with every arm at
least two, this repository currently has unconditional profile theorems for
the ground profile `S(2,2,2,2,2)`, the complete `S(2,2,2,3,q)` ray, the
`S(2,2,2,p,q)` rays for
`p` in `{4,5,6,7,8,10,11,12,13,14,15,18,19}`, Walecki families A--E, every
`L_n=(2,2,3,3,n)` and `U_n=(2,2,3,4,n)` for `n>=4`, every
`S(3,3,3,d,n)` with `d` in `{3,4,5,6}` and `n>=d`, every
`S(3,3,n,n,n)` with `n>=3`, every `S(2,3,3,3,e)` with `e>=3`, every
`S(2,3,3,4,e)` with `e>=4`, every `S(2,2,3,5,e)` with `e>=5`, and the
round-32--35 rays
`S(2,2,3,6,e)` for `e>=6`, `S(2,2,3,7,e)` for `e>=7`,
`S(2,2,4,4,e)` for `e>=5`, `S(2,2,4,5,e)` and `S(2,2,5,5,e)` for
`e>=5`, `S(2,3,3,5,e)` for `e>=5`, `S(2,3,4,4,e)` for `e>=4`,
`S(2,3,3,6,e)` for `e>=6`, `S(2,3,4,5,e)` and `S(3,3,4,5,e)` for
`e>=5`, `S(2,4,4,5,e)` and `S(3,4,4,5,e)` for `e>=5`,
`S(2,4,4,4,e)` and `S(3,4,4,4,e)` for `e>=4`, and `S(2,2,4,6,e)` for
`e>=6`, plus the two other top-five ground profiles
`(3,4,5,6,7)` and `(5,6,6,6,7)`, the canonical sorted profile produced by
every finite alpha word, the canonical sorted profile produced by every
finite terminal-J alpha-forest word, and every member of the `G`, `H`, `K`,
and `J` rays displayed above. This
list does not assert a separate Lean equivalence with the report's set
predicate `F`. The set-theoretic complement of those explicitly closed
profiles is still open in this pack. The full `S(3,3,3,d,n)` aggregate is a
conditional theorem, not another unconditional entry in this list.

Within the routed `C(p,q)` layer, the exact unconditional result currently in
Lean covers exactly `p` in
`{4,5,6,7,8,10,11,12,13,14,15,18,19}` for every `q >= p`. The `p=9` ray,
`p` in `{16,17}`, and every `p >= 20` have no unconditional theorem here.
Their general lift still needs `InteriorEndpointGracefulPathFamily`, which is
now kernel-checked to be equivalent to the unresolved normalized central band.
The generic `C(p,q)`-to-spider bridge does not prove its own premise.
`S(2,2,2,3,q)` is closed by its separate one-outlier route, not by claiming a
`C(3,q)` theorem. The mathematical reports close the remaining `C` cases only
at the explicitly authority-inert research level.

Beyond the triple-two route, the round-five region is `R`. The latest retained
typed-frontier artifact is the round-eight successor
`R \ (F ∪ E ∪ G ∪ H)`, while the paper results retained as round-nine research
nodes suggest exploratory mathematical successors after subtracting `K` and
then `J`. Lean closes the sorted interpretation of every
finite word in `F`, every finite terminal-J alpha-forest word, every member of
`G`, `H`, `K`, and `J`, every `L_n`, every `U_n`, and the unconditional
`d=3,4,5,6` part of the c3 face, and every diagonal `S(3,3,n,n,n)`;
the all-even branching family `E`
remains report-level. The paper-level
inclusions and
separations do not become Lean set theorems merely because the corresponding
TopFive constructions are formalized. The `982/982` bounded result closes
neither successor symbolically. Neither the literature audit, the general
Walecki criterion, nor the kernel-checked rooted-path, zipper, and refresh
implications supplies a general `TopFivePathCover` existence proof.

Consequently the unconditional `UniversalSixArmGraceful` theorem has not been
proved. This pack creates no ProofGraph claim, edge, status, receipt,
activation, approval, or closure; every result here remains authority-inert
until separately validated and promoted.
