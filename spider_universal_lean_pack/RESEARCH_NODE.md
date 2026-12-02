# Hub-zero safe-zone reduction node

Target: derive graceful labelings for every sorted six-arm spider with all arm
lengths at least two from hub-zero graceful labelings of every sorted
five-arm residual profile with all arm lengths at least two.

Source assumptions: Dumitru--Nacu arXiv:2607.12597v2, Proposition 3.8 and Safe
Zone Lemma 3.1; arm lengths count edges, a longest arm is removed, and the
five-arm input pins the common hub to label zero. This campaign node uses only
the residual sub-scope forced by the narrower universal root.

Proof idea: label the longest arm by alternating extremes, so it consumes the
largest differences and leaves one interval next to the hub. Translate or
reflect the non-hub labels of a hub-zero five-arm labeling into that interval.
The two edge-difference blocks should then be exactly complementary.

Kernel checked: the residual five-arm scope, its exact hub-zero semantics, the
source-prescribed candidate assembly, all four even/odd Safe-Zone exact-range
obligations, `safeZoneAssemblyObligation_closed`, and
`universal_of_hubZeroFive`. A complete ground instance of the assembly is also
checked for `S(2,2,2,2,2,2)`, using a hub-zero `S(2,2,2,2,2)` residual
certificate.

Kernel-checked progress on `FiveArmHubZeroPremise`:

- `endpointTen_all_s2223q_hubZero` closes `S(2,2,2,3,q)` for every `q >= 3`;
- `ResidualCPQ` is the exact `C(p,q)` predicate, and
  `residualCPQ_implies_exists_s222pq_hubZero` is its general bridge to
  `S(2,2,2,p,q)`;
- `endpointTwelve_residualCPQ_four_all` and
  `endpointTwelve_all_s2224q_hubZero` close `C(4,q)` and
  `S(2,2,2,4,q)` for every `q >= 4`;
- `endpointSevenGracefulFamily_closed` supplies every fixed endpoint-seven
  permutation needed by the odd exceptional constructors;
- `residualCPQ_exceptional_all` and
  `residualCPQ_exceptional_all_s222pq_hubZero` unconditionally close the
  `C(p,q)` and `S(2,2,2,p,q)` rays for
  `p` in `{5,6,7,8,10,11,12,13}` and every `q >= p`;
- `residualT_all_atLeastFourteen` follows from fourteen exact bases and the
  kernel-checked `residualTInvariant_step_fourteen` recurrence for every
  `p >= 14`;
- `interiorEndpointGraceful_step` proves the exact recurrence
  `E(r,e) -> E(r+2e+1,e)` when `1<=e` and `e+1<r`, while
  `interiorEndpointReflect_isGraceful` replaces `e` by `n-1-e` without
  changing labels or differences;
- `interiorEndpointFamily_iff_normalizedCentralEndpointFamily` reduces the
  full interior-endpoint family exactly to `1<=e, 2e<n<=3e+2`;
- `endpointOneGraceful_all` closes endpoint one for every `n>=3`, and
  `residualCPQ_fixedEndpoint_largeRays` plus
  `fixedEndpoint_largeRays_s222pq_hubZero` unconditionally close
  `p` in `{14,15,18,19}` for every `q>=p`;
- `waleckiInvariantCuts_hubZeroGraceful` proves the general invariant-cut
  construction, with explicit unconditional families
  `waleckiFamilyA_hubZero` through `waleckiFamilyE_hubZero`;
- `topFivePathCover_implies_hubZeroGraceful` proves that any
  `TopFivePathCover spider` yields an existing `IsHubZeroGraceful`
  certificate;
- `topFivePathCover_alphaRay4` and `alphaRay4_hubZeroGraceful` close exactly
  the infinite alpha-zipper ray `(2,4,6,8,11+22t)`;
- `TopFiveZipperAll.lean` supplies the four missing low-seam generators,
  closes the raw alpha recurrence for every finite generator word, and proves
  sorted TopFive/hub-zero theorems for the four missing single-generator rays;
  together with the inherited ray four, all five are closed.
- `TopFiveZipperSortedAll.lean` merge-sorts decorated `(length, block)` arms
  and proves `topFivePathCover_alphaWord` and
  `alphaWord_hubZeroGraceful` for every finite alpha-generator word, thereby
  closing the canonical sorted interpretation produced by every word used to
  define `F`, but not an independent set-predicate characterization of `F`;
- `TopFiveComplementRefresh.lean` proves the repeatable refresh construction
  and `topFivePathCover_complementRefreshG` plus
  `complementRefreshG_hubZeroGraceful` for every
  `G_t = sort(2+2t,4+2t,6+2t,8+2t,11+t)`;
- `TopFiveComplementRefreshEven.lean` proves
  `topFivePathCover_complementRefreshH` and
  `complementRefreshH_hubZeroGraceful` for every
  `H_t = sort(2+2t,4+t,6+2t,8+2t,10+2t)`;
- `TopFiveComplementRefreshK.lean` proves
  `topFivePathCover_complementRefreshK` and
  `complementRefreshK_hubZeroGraceful` for every
  `K_t = sort(2+2t,2+2t,4+2t,4+2t,18+t)`, using exact sorted whole-block
  regimes `t <= 14`, `15 <= t <= 16`, and `t >= 17`;
- `TopFiveZipperJ.lean` introduces `AlphaFixedLowPathCoverData`, which records
  only the designated block-four low seam and imposes no hidden
  four-low/one-high orientation, then proves `topFivePathCover_J` and
  `J_hubZeroGraceful` for every exact
  `J_t = (2,2,3,3,24+32t)`;
- `TopFiveTerminalJAlphaForest.lean` packages the exact `LLHHL` `J_0`
  carrier, applies its orientation-correct zipper at any raw `Fin 5` block,
  and proves sorted TopFive/hub-zero theorems for every finite word over
  selectors `{1,2,3,4}` while keeping raw block zero fixed.

The Walecki profiles are, for odd `d`,
`((d+1)/2,d,d,d,d)` (`d >= 5`),
`((d+1)/2,d,d,2d,3d)`, `(d,d,(3d+1)/2,2d,3d)`,
`((d+1)/2,d,d,2d,4d)`, and `(d,(3d+1)/2,2d,3d,3d)` (the latter four for
`d >= 3`). They are sparse families, not a universal classification.

The all-`p>=14` lift is not unconditional in Lean.
`residualCPQ_all_atLeastFourteen_of_interiorEndpointFamily` and
`all_s222pq_hubZero_atLeastFourteen_of_interiorEndpointFamily` both retain the
ordinary parameter `InteriorEndpointGracefulPathFamily`. The formalization
does not declare that published strictly-interior endpoint result as an axiom.
Reflection and the variable-width recurrence prove it equivalent to the
normalized central band `1<=e, 2e<n<=3e+2`, but that band remains open.

The hostile-reviewed interior-endpoint files are frozen at:

```text
InteriorEndpointFamily.lean
  sha256 ae514e32250eed39eec86867c0cd015668d784ab725a1006d062a58193784b62
InteriorEndpointFamilyAudit.lean
  sha256 be7d8a55bc20934e2eb0955a56c91ca05875cec5620da11210244a6d1a7c07a5
interior_endpoint_family_formalization.md
  sha256 45c9ed9a10546fca29c7a9cd5be86293313d9b9d5dd7d5ae2f2c12d18a8471e7
```

At hostile-reviewed mathematical-report level, the reports with SHA-256
`69a5380bea41e55867d961247d0988cee33de222bacc7a75dacd46981e7029e9` and
`932ff239879cddbaf0dfba5d477a950c3b429fd70463703fab743c70d8d8f250`
jointly complete `C(p,q)` for all `4 <= p <= q`, using the published strictly
interior endpoint theorem. This is authority-inert research, not an
unconditional Lean closure.

The reviewed core report with SHA-256
`f4c50273b8ef125fcadb39002a312a94cdfdf482d35d5a09d1608e7fae49d50e`
derives the exact remaining research region

```text
R = {sorted profiles with a2 >= 3 and a4 >= a0+2} minus Walecki A--E.
```

Its stronger `TopFivePathCover` normal form has checked witnesses for all
`982/982` profiles in `R` through total edge count `M <= 30`. The report gives
no universal existence proof, so that finite result does not close `R`.

The hostile-reviewed Lean slice defines that exact normal form and proves its
soundness. Its restricted converse,
`fiveBlock_internalDifferences_perm_iff_hubZeroGraceful`, assumes five supplied
blocks with the exact arm lengths, nonzero-label permutation, and top-five-head
permutation; only within that representation does it equate the internal
difference condition with hub-zero gracefulness. It does not derive a
top-five cover from an arbitrary graceful certificate.

Three ground covers are kernel checked:

- `(2,2,3,3,4)`, `M=14`, via `topFiveCoreCover14_hubZeroGraceful`;
- `(3,4,5,6,7)`, `M=25`, via `topFiveCoreCover25_hubZeroGraceful`;
- `(5,6,6,6,7)`, `M=30`, via `topFiveCoreCover30_hubZeroGraceful`.

The frozen identities are:

```text
TopFivePathCover.lean
  sha256 6351f068b77dd4daa7b808862c50103268fa4ee717e9f4e024bd582d53bac224
TopFivePathCoverAudit.lean
  sha256 cb9200178f2d34b882b436fa2a0d9a273f54012294fd694856b4eb6c11f37e20
top_five_path_cover_formalization.md
  sha256 2f19042913f2ffc9c81f20f502c7f900aa4f10a1f7452031fc6d8afa80e4e82e
```

The reviewed literature audit, SHA-256
`1a80f19e882d5bfab79d8fadc2c33ebf0548745df60c8382f7e19e2c7659eec8`,
identifies `TopFivePathCover(a)` exactly with a rooted optimal strong-beta
labeling of `P_a0 ⊔ ... ⊔ P_a4`: the internal differences are
`1,...,M-5`, and one selected endpoint of each component receives the five
largest labels. The endpoint requirement is stronger than the numerical
condition `beta_s=M-1`. No published theorem found by the audit closes this
rooted condition on `R`.

The authority-inert recurrence report, SHA-256
`a7a281f2f7ff94538049cdf2bfecc241e9545e334515c907a0be49eb3bc740c7`,
defines a five-generator branching family `F` from base `(2,4,6,8,11)` and
seams `(15,13,12,14,11)`. A generator chosen at `i` applies

```text
a_i' = a_i + 2h_i,
h_i' = h_i,
h_j' = h_j + h_i  for j != i.
```

The report proves at research level that every generated state has a top-five
cover and that `F ⊂ R`. The round-seven Lean extension checks all five
generators and arbitrary branching words at the raw ordered-block level. It
directly promotes the four missing single-generator rays; together with the
inherited fifth ray, all five have sorted TopFive/hub-zero theorems. The
independently reviewed round-eight sorting module supplies the formerly
missing dependent whole-block ordering, so every finite generator word now
has a sorted TopFive/hub-zero theorem. This still does not exhaust `R`.

The zipper files are frozen at:

```text
TopFiveZipper.lean
  sha256 8e5fc0b217b32122fc8e7cbad58f1330004521fa06e75eb2024cc62737126067
TopFiveZipperAudit.lean
  sha256 3cd2f186c0934ea8be8e8e9d4733127f9ee3b83c9330899f673ef7dea4a87ef3
topfive_zipper_formalization.md
  sha256 ad6fdd20f42029d5e6127a22258b67b282d6925a572b2595cd8b1005eed2c966
```

The all-generator extension is frozen at:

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

Round seven also retains two hostile-reviewed, authority-inert mathematical
families. The all-even alpha family `E` in `topfive_successor_search.md`
(`56240e2d3e9e347332ea637459d35880af6268f5ca20c0f12bd5d643429238c2`)
lies in `R` and is disjoint from `F`. The complement-refresh ray `G` in
`topfive_structural_attack.md`
(`803b6e0f071b4ac1127f8be0a47924f147f561d615b7bceaa7cbbd40bd0f06f3`)
lies in `R` and meets `F` only at the base. The retained round-seven typed
successor was
`R \ (F ∪ E ∪ G)`, with removal accepted only from an exact positive family
witness; missing evidence remains unresolved rather than establishing
successor membership. Those round-seven files are paper-level reports.

Round eight separately promotes every `G_t` to TopFive and hub-zero
gracefulness. The independently reviewed artifacts are frozen at:

```text
TopFiveComplementRefresh.lean
  sha256 9a4bb9afdfb7b922c3b7c94c41b444a2001fd755cb5348961235191ee24831c6
TopFiveComplementRefreshAudit.lean
  sha256 a1403d83c1bb83e60f8e95a49a4c604f07c1c5d949a0d2f607e9284800945256
topfive_complement_refresh_formalization.md
  sha256 da177afc9d8355274b7270d5a63f001d504a441ae61b893bab0e3dadc446fa38
```

The independently reviewed paper-level discovery report introduces

```text
H_t = sort(2+2t,4+t,6+2t,8+2t,10+2t).
```

It proves `H ⊂ R`, `H ∩ F = empty`, `H ∩ E = {H_0}`, and
`H ∩ G = empty`, so `H_t` is genuinely new for `t >= 1`. These are
report-level subset and separation results, not set-theoretic Lean theorems:

```text
topfive_successor_discovery.md
  sha256 8f95e04e2837adb30e042e1c4d1bb86042ede2b060da82ee05ee6edddb185d42
```

Every `H_t` does have an independently reviewed Lean TopFive/hub-zero proof,
frozen at:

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
retain K discovery, K formalization, the complement-refresh obstruction and J
discovery, and J formalization in output groups of sizes `[1,3,1,3]`. The
cumulative workspace has 336 ledger records, 139 verified CAS objects, zero
attempts, seven inherited parent dependency groups, four current-round
predecessor groups, and four non-closing `tests` edges. Its 17,660-byte
snapshot has SHA-256
`3ca1b40e3c525fb05f1b8795b4ae05286feced4333efd0538f5add4371454303`;
the replay input is
`be345131889857bc12ca0e42ff1c1dcdd47e14e47ccc7d3717cda8e440b4f1d7`;
the cumulative record-set digest is
`e70d02cb564547084d4b33bb93cf31079289e18dc84516f70eccd3c74b17f872`;
and the 139-object CAS inventory digest is
`0bf723bfaf95c1168a86149cd155297a8f805709dd0dd779ab3c47fb8cbf9e9e`.
At the round-nine checkpoint the workspace was authority-inert, and all 38
cumulative telemetry records were `unmeasured_external_import`.

Round nine created no revised typed frontier. Its exact K and J research
outputs are retained, but the latest retained typed-frontier artifact is still
the round-eight positive-witness model naming
`R \ (F ∪ E ∪ G ∪ H)`. Retention does not promote the paper-level set
separations, census, or exploratory successors and does not close the root.

The retained round-nine K-discovery report introduces

```text
K_t = sort(2+2t,2+2t,4+2t,4+2t,18+t).
```

It proves at paper level that `K subset R` and that `K` is disjoint from
`F`, `E`, `G`, and `H`. That report is frozen at:

```text
topfive_successor_discovery.md
  sha256 bc1bf5a79da54be30d72efa798a1481635f21359ca8b2763bdd4388059ed1e84
```

Every `K_t` separately has an independently reviewed Lean TopFive/hub-zero
proof, frozen at:

```text
TopFiveComplementRefreshK.lean
  sha256 26d07951ae9be189c50eaca7824f6c710db9226632649c4faf9b612421647086
TopFiveComplementRefreshKAudit.lean
  sha256 00d84bf3f620edc97cad981a9c996f9963f0e65b25c522df3acd0331b6eda719
topfive_complement_refresh_k_formalization.md
  sha256 1fa65a1d7081fadabe872a146b2f14da910ceca3b297134f3804b37872dcc319
```

The Lean theorem does not formalize `K subset R`, any family separation,
residual exhaustion, `FiveArmHubZeroPremise`, or the universal root. These
exact K artifacts are retained as authority-inert round-nine research outputs,
not promoted ProofGraph evidence.

The latest retained typed-frontier artifact is the round-eight successor
`R \ (F ∪ E ∪ G ∪ H)`. Removal is positive-witness-only; lack of a witness
leaves membership unresolved. The paper-level K result instead suggests the
exploratory mathematical successor `R \ (F ∪ E ∪ G ∪ H ∪ K)`; no revised typed
frontier for it was created in round nine.

The third round-nine node retains the independently reviewed authority-inert
report
[`topfive_refresh_exhaustion.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round10/topfive_refresh_exhaustion.md).
It is 18,069 bytes with SHA-256
`sha256:072fe4d8113dee5edd7b83981473005060f45a63fa773ceaee0a1e50eb1fe48c`.
It proves on paper that a sorted profile is the length image of one complement
refresh if and only if `a0 >= 3` and `a1 >= 4`. Thus the exact infinite
terminal boundary is `a0=2` or `a0=a1=3`. At certificate level it proves the
exact converse signature: four oriented blocks of length at least four end in
`1,2,3,4`, the remaining block has length at least three, the second label
after a head `h` is `N+5-h`, and the penultimate label before a low leaf `z`
is `N-4-z`; remove those nine endpoints and reflect by `x |-> N-4-x` to recover
the precursor.

The report also identifies

```text
J_t = (2,2,3,3,24+32t),  t >= 0.
```

At paper level every `J_t` is in the post-`K` frontier, is disjoint from `F`,
`E`, `G`, `H`, and `K`, and is never a refresh image. The exact base has three
low and two high leaves, so the inherited `AlphaTopFivePathCoverData`
four-low/one-high orientation is too strong. The fourth round-nine node
retains the independently reviewed Lean formalization, which introduces the
minimal `AlphaFixedLowPathCoverData` with only its designated block-four low
seam, and proves
`topFivePathCover_J` and `J_hubZeroGraceful` for every natural `t`. Its exact
frozen artifacts are:

```text
TopFiveZipperJ.lean
  sha256 4e010f2c6f2b2353efbd035ace32890d809c7baa4cbe728d53a1898c2654c798
TopFiveZipperJAudit.lean
  sha256 cf66846137235159bbfd903c3b47f8240158e51a6a6b6169b5baa0ae50a6d685
topfive_zipper_j_formalization.md
  sha256 a0ea2471b60d0ab9bbbfdef29393ee004ae4e98e4a27f1ebdfb0f64387e3244e
```

They are respectively 28,276, 4,468, and 8,722 bytes; the report is
[`topfive_zipper_j_formalization.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round11/topfive_zipper_j_formalization.md).
The J containment, separations, refresh obstruction, and exhaustive census
remain paper-level claims of the retained report, not Lean theorems. That
census splits all 980 post-`K` profiles in `R` with `M <= 30` into 759
arithmetic inverse-UNSAT, 189 refresh SAT, and 32 exact-solver UNSAT, with zero
cutoffs and 378,127,223 entered states. Complement refresh therefore cannot be
the sole induction; at the round-nine checkpoint the next construction target
was a uniform boundary construction plus a compatible lift. These outputs are
retained in round nine as authority-inert research nodes; retention creates no
promotion, changes no
root status, and does not alter the retained typed-frontier artifact
`R \ (F ∪ E ∪ G ∪ H)`. The post-`K` and post-`J` successors are exploratory
only.

The independently reviewed post-round-nine result closes the exact family
`L_n=(2,2,3,3,n)` for every `n>=4` with an unconditional hub-zero graceful
certificate. Its paper discovery report is
[`topfive_terminal_boundary_long_tail.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round11/topfive_terminal_boundary_long_tail.md)
(12,268 bytes, SHA-256
`sha256:5588a075450ab3a794d9acb3a67365491af18eeced33be72a804f4aa6854e6ba`).
The finite range `4<=n<=18` uses fifteen direct certificates; the symbolic
range `n>=19` uses a fixed endpoint-seven crack and is not claimed to be
`TopFivePathCover`. The independently reviewed frozen formalization comprises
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
The discovery report's `L` containment, separations, and mixed-normal-form
frontier are research-only. This work is retained by the first two
authority-inert nodes of durable round ten; it creates no authority or updated
typed frontier and proves neither the whole terminal boundary,
`FiveArmHubZeroPremise`, nor the universal root.

The later independently reviewed terminal-J forest retained in round ten starts
from the 17,934-byte paper report
[`topfive_terminal_j_alpha_forest.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round12/topfive_terminal_j_alpha_forest.md),
SHA-256
`sha256:abe797ec5258ef644730670900d5d72577f3a366cc73e73da4c0a233eabb6687`.
Every finite word over raw selectors `{1,2,3,4}` has a sorted
`TopFivePathCover` and hence a hub-zero certificate. The corrected,
independently hostile-reviewed frozen outputs are
[`TopFiveTerminalJAlphaForest.lean`](lean/ProofGraphSpiderUniversal/TopFiveTerminalJAlphaForest.lean)
(68,300 bytes, SHA-256
`sha256:a20e9af11f79ef6f554621a34c45b53c8f955b2eacf06fb7b675cab5761cbef8`),
[`TopFiveTerminalJAlphaForestAudit.lean`](lean/ProofGraphSpiderUniversal/TopFiveTerminalJAlphaForestAudit.lean)
(8,548 bytes, SHA-256
`sha256:1919dfcaad9358d7b2e151095668dd6067f83c4b1bdddfb24a0dc8bac29e35e1`),
and
[`topfive_terminal_j_alpha_forest_formalization.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round13/topfive_terminal_j_alpha_forest_formalization.md)
(8,403 bytes, SHA-256
`sha256:895b6a48bc8eccfacd70a8893c84552091e90c58ef5f055837dd8c1f29e490f9`).

The 20,800-byte paper-only
[`terminal_a0_inverse_and_threshold_bases.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round13/terminal_a0_inverse_and_threshold_bases.md),
SHA-256
`sha256:df6f68077ab300c6f7a6e5ec9118bb8ff7bf0a403bde0ee989e733da23fb000e`,
gives the exact unique-minimum-seam inverse and at-most-120-assignment sorted
recognizer. It proves `U_n=(2,2,3,4,n)`, `n>=4`, is outside the current forest
union, which is an obstruction to forest exhaustion and not nongracefulness.
It supplies the paper-level four-generator bases
`B_0=(2,2,4,6,16)`, `B_3=(2,3,3,3,28)`, and
`B_4=(2,3,3,3,35)`. Its exact `a0=2`, `M<=100` census has 142,044 residual
profiles, 117 old-union members, 25 new hits, and 141,902 remaining; this is
explicit nonexhaustion, not a terminal theorem.

The 19,493-byte authority-inert
[`terminal_a0a1a2_three_complete.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round13/terminal_a0a1a2_three_complete.md),
SHA-256
`sha256:919af479b07d5154c6daa8350dfbdd0c293b1863caf240e4c49a4e5159ed04ec`,
proves on paper that every `S(3,3,3,d,n)` with `3<=d<=n` is hub-zero
graceful, using 71 finite certificates and four quantified cracks. It is only
the complete `c=3` subface, not the whole `a0=a1=3` stratum. The reviewed
Lean source `TerminalA0A1A2ThreeComplete.lean` is 119,959 bytes,
`sha256:3d4fba7be379af6f28bc1cf8d3c8b88112a79427ca3c86864b1f530ebe8c3377`;
its 14,407-byte audit is
`sha256:aa696f87c2f9f59aa798148f2e171be3d08cd5f43b9349b26b996f3a78035d69`;
and the 7,459-byte report is
`sha256:4887fc0e56a1cc9e368d9107d64ecb6dafd1d2684079354aba857c80bd127068`.
The complete `d=3,4,5,6` surface, all 71 finite rows, ten seam-five cores and
recurrence, and the local endpoint-witness bridge are unconditional. The
aggregate Lean theorem for every `3<=d<=n` assumes the still-open
`InteriorEndpointGracefulPathFamily`.

## Round-ten through round-twelve research provenance

Durable round ten has seven route-index-4 nodes with output arities
`[1,3,1,3,1,1,3]`, seven inherited groups selecting eight outputs, eight
predecessor groups, and 21 static contexts. Its exact snapshot/input/ledger
identities are, respectively, 29,503 bytes
`sha256:c4e56b3991bb958d1b844a675ea1753cecdb10713381a1ad2cd73ac29226b623`,
31,680 bytes
`sha256:6c7c7c35240a3ba748e25d8ed25cf592f772b2e28144cbb401571ad3cc89e6a5`,
and 6,082,560 bytes
`sha256:f671a5ebd3938c194640c0e9b2a4f9ab4f8973ab0d5aa396a6e93797e8f7687e`.
Its 392-record set is
`sha256:2b2e5146fab488a98d884b12348875d2eba70e7cb293edd82e2c8a4da1d6b63a`;
its 160-object CAS inventory is
`sha256:47b944de973eb888cc8816ecdc16a466be245ced9d29085c3c29eae4fef1204b`.

Durable round eleven has six route-index-4 nodes with arities
`[1,1,1,1,3,1]`, nine inherited groups selecting eleven outputs, four
predecessor groups, and eleven static contexts. Its exact snapshot/input/ledger
identities are, respectively, 24,291 bytes
`sha256:51e92f0171100f7b9658b2521065cd03721ff5c9d94fed52703eb47e22f55122`,
26,282 bytes
`sha256:a7518773ba7a5393cfcf9eca8b04f2b06ad191aabd67a5977db374977d8dbf3a`,
and 6,565,888 bytes
`sha256:0fdf577525cb40bd5cad13cd07ec4f03f22019455b7cc0dffc549bea2a8c6559`.
Its 441-record set is
`sha256:93719c25057e5bccece1e651ea2abcbf51a25f6ec154fb718252fc31a64b0a6e`;
its 175-object CAS inventory is
`sha256:55ff29f0e8a1840880273020103c7a35859e9e04e7e8fb3ecf8ac1a6a3cb6a96`;
and its relative-file manifest is
`sha256:5afc93befd68581d2bfcbc68708cd3cd2c7614e93f6e3bc0e3aac4502a268430`.

Durable round twelve is frozen by the 78,258-byte
[`run_spider_universal_research_round12.py`](../tools/run_spider_universal_research_round12.py),
`sha256:71c827cacfca6143bf65140656b9a4b63117d75d3ee998532daed2cd863597a1`,
and its 52,929-byte exact test
[`test_spider_universal_research_round12.py`](../tests/test_spider_universal_research_round12.py),
`sha256:b0ddee4ff7e12f60d5288fbd985d72f379f621a39a1b77845158a9369622b173`.
The 5,629-byte snapshot is
`sha256:b21c62dfae2ec70029d2eadefa3c9e964cb0e62a06e046ce400f5ccf66006a50`;
the replay input is
`sha256:42980b1012d9e09db3f17ab11df71ba828f6f95d55f5589968231515d4c5d1f6`;
the 6,680,576-byte ledger is
`sha256:72056f31a3609d4c04cd59d95433f6babb53ce37f67c66d98ad063d65072770a`;
the 455-record set is
`sha256:e379be6dc74daa0aa65213e08e3a594c5addef3426601afc5484e90f81043a5b`;
and the 178-object CAS inventory is
`sha256:92ca5257b768fd5c7269f658ab0fca7e3f41e1b159aece6bf49f52f46a79a615`
over 13,173 canonical bytes.

The round-eleven retained scopes are exact. The corrected fixed-endpoint
report is 13,135 bytes,
`sha256:5f6529a1ac456e975bf55f63e7b9fce889d6b41f39cbc035eecef8476f4ba938`,
and rules out only fixed endpoints in the seam-five carrier. The corrected
`c>=4` four-forest report is 21,491 bytes,
`sha256:3f2d6e6b87040cbf5b71fde08070478f3f991d39bf718ca1bb8c909c06ff7aef`,
and covers 237 profiles through `M=35` without being cofinite. The
finite-carrier report is 14,010 bytes,
`sha256:fdd0dbf2edf35d294c610286e4f7d6500b84b44360592cb4475cdfccacb453f3`,
and proves every finite fixed-base union misses balanced diagonals; the four
reviewed forests obey the sharp `e>=c+d+6`. Nine old `M=36` timeouts have
hub-zero certificates but unknown TopFive status. The final corrected balanced-orbit report
is 17,940 bytes,
`sha256:7bfede42885e88c1550943b1791ddfe9f84d605f4239c5fe1b918fb7e0932455`,
and obstructs only its defined direct alpha-gap and retained-tail reflection
classes, with `p=4` the unique repeatable reflection template.

The positive round-eleven result is the unconditional `U_n=(2,2,3,4,n)` ray
for every `n>=4`. The paper report is 13,330 bytes,
`sha256:2faf5052424e06d77cd161a09f90e82a5a5c58181891c783fd83143a67c08d8c`;
the formal report is 8,707 bytes,
`sha256:4b0c203286367658554beac88837debd06ce7712551149451281917a8316592b`;
`TerminalURay.lean` is 21,825 bytes,
`sha256:1cf23addd235c0a5c23c2aa6415155caf62540b88bcbc4bfd251d9f204e7ff06`;
and `TerminalURayAudit.lean` is 4,021 bytes,
`sha256:a0249f4da52234ee7bc2acf13e136aea3d5adc9682b5e41bef26932e45cfe87c`.
The large construction is hub-zero, not TopFive.

The independently reviewed 24,808-byte recenter report is now round twelve's
single retained authority-inert output:
[`hub_zero_recenter_transformations.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round17/hub_zero_recenter_transformations.md),
`sha256:7b9a8afe43578210da4069d644dc8c91b8002512c85f1888dd65d61514a3568a`.
It proves the flexible-root forest iff, the cyclic crossing-spectrum iff, and
the unit-multiplier paired-wrap iff. In the exact HKR amalgamation, positive
rotation succeeds iff `P=2` and reflected rotation iff `Q=3`; both unit-leg
cases are outside the present minimum-two scope. Its 13,554-byte checker is
`sha256:14165b562c491776192c7519823620c238da8dcb976d3117d5b7913bea75e14f`
with result
`sha256:b3212572829234b46b58abc6d83efdc0d7a475097762b8601e1bce71087bbce8`.

Round twelve has one route-index-4 node/output, seven static contexts, zero
inherited-parent dependencies, and zero predecessor dependencies. The one new
telemetry record is `unmeasured_external_import`, the one new zero-child
`tests` edge is structurally nonclosing, and all 52 cumulative telemetry rows
are unmeasured. There are zero attempts, activation, validation, status,
closure, successor classification, proof receipts, or other authority records.
Every authority flag is false and the root observational status is
`unresolved`. ProofGraph retained exact provenance and bytes without
validating or promoting the report. The retained typed frontier remains
`R \ (F ∪ E ∪ G ∪ H)`.

## Reviewed post-round-twelve authority-inert results

The 11,678-byte paper report
[`shifted_equal_spider_amalgamation.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round18/shifted_equal_spider_amalgamation.md),
`sha256:40f2111588d564b1dd2734f361306535dc238e8b36c04696094612d28aaa0708`,
proves an arbitrary-`r` shifted/gapped equal-arm block conditional on the
published endpoint-path theorem and an alpha-gap splice conditional on a
hub-zero alpha carrier. Its paper consequence is every sorted
`S(a,b,n,n,n)`, `2<=a<=b<=n`; that full family and the external inputs are not
Lean or ProofGraph theorems.

The reviewed Lean subset is the 38,589-byte
[`ShiftedThreeEqualAmalgamation.lean`](lean/ProofGraphSpiderUniversal/ShiftedThreeEqualAmalgamation.lean),
`sha256:93c8aeb2429e8f63438f4d929af036711f71d034043f1b4e890930a2a52666c5`;
the 3,632-byte
[`ShiftedThreeEqualAmalgamationAudit.lean`](lean/ProofGraphSpiderUniversal/ShiftedThreeEqualAmalgamationAudit.lean),
`sha256:059679a3f5d5612498e402b0df3ecd9184f6c94a6761beea867dc0d581a7d19d`;
and the 6,341-byte
[`shifted_three_equal_lean_formalization.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round18/shifted_three_equal_lean_formalization.md),
`sha256:30a2bfe6d3afaf30e4a987261a5800ae212a38d6b1b44c26549ed718d8b2ab91`.
Lean checks the generic three-equal block from a supplied endpoint witness,
the explicit two-arm alpha-carrier bridge, and every `S(3,3,n,n,n)` for
`n>=3`. It does not prove arbitrary `r`, the source endpoint/alpha theorems,
every `S(a,b,n,n,n)`, or the universal premise.

The 10,754-byte
[`three_arm_alpha_cone.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round19/three_arm_alpha_cone.md),
`sha256:35eb8bc608b1c1fb9a982f7249c261c917946fb4a51efb809de64c8a68f3a36b`,
proves at paper level the sorted `S(a,b,c,N,N)` cone. For
`k=floor(a/2)+floor(b/2)`, its alternatives are `(a,b)!=(2,2)`, `c>2*k`,
`c!=4*k+1`, or `(a,b)=(2,2)` with `c=5` or `c>=7`; every `N>=c` is then
covered. It neither characterizes the three-arm alpha profiles nor closes its
five-arm complement.

The 11,751-byte
[`iterated_alpha_outer_cone.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round20/iterated_alpha_outer_cone.md),
`sha256:505246f773dc10aef50ab9fb57bd90fea0ab72b91d66614b770d72eb27d672c5`,
proves a genuinely full-dimensional paper cone for sorted
`2<=a<=b<=c<=d<=e`. Put
`K2=floor(a/2)+floor(b/2)` and `K3=K2+floor(c/2)`. The regular branch has
`(a,b)!=(2,2)`, `c>2*K2`, `c!=4*K2+1`, `d>2*K3`, and
`d!=4*K3+1`; the exceptional branch has `(a,b)=(2,2)`, `c=5` or `c>=7`,
and the same conditions on `d`. The last arm needs only sortedness `e>=d`.
The reviewed Shan--Zhong comparison gives no containment: the two sufficient
cones are incomparable, and exclusions from either route are not nonexistence
claims.

The independently reviewed 10,486-byte round-21 paper report
[`balanced_walecki_signed_splice_strip.md`](../problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/spider_universal_round21/balanced_walecki_signed_splice_strip.md),
`sha256:c5933cd1421e20fa24d9685696bb9d8cf23d94a51be4261bb0da7ab82a5b4e2a`,
proves hub-zero gracefulness of `S(a,b,c,c,c+t)` under the exact hypotheses
`2<=a<=b<=c`, `(a,b)!=(2,2)`,
`floor(a/2)+floor(b/2)=c-1`, and
`0<=t<=ceil(c/2)-1`, except for `t=s` when `c=4s+1`. Its transient
10,990-byte checker
`/tmp/proofgraph_balanced_signed_splice_strip_audit.py` has SHA-256
`sha256:c2237434582ff0e5704d57e986a779f2c6315b931e6dcf374a2c443df7907cc5`
and replayed `PASS construction_instances=124 interval_rows=192
exception_rejections=3 mutation_rejections=3`. Neither file is retained by a
campaign or promoted to Lean or ProofGraph authority; no typed frontier is
revised, and arbitrary `d>c`, profiles outside the strip, and the excluded
endpoint remain uncovered by this construction.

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

There is no general `TopFivePathCover` existence theorem in this pack. The
982-case search is not imported as a Lean theorem. Besides the three named
ground probes, every finite alpha word, every finite terminal-J alpha-forest
word, and every member of `G`, `H`, `K`, and `J` now has a sorted
TopFive/hub-zero theorem; every `L_n` has a hub-zero theorem, with its large
branch deliberately outside the TopFive normal form; every `U_n` has an
unconditional hub-zero theorem; and the `d=3,4,5,6` part of the c3 face is
unconditional. Every `S(3,3,n,n,n)`, `n>=3`, also has an unconditional
hub-zero theorem. Every `S(2,3,3,3,e)`, `e>=3`, and
`S(2,3,3,4,e)`, `e>=4`, now has an unconditional hub-zero theorem. The full
`S(2,2,3,5,e)` ray, `e>=5`, also has an unconditional hub-zero theorem.
Rounds 32--35 additionally close the fifteen explicitly scoped rays
`S(2,2,3,6,e)`, `S(2,2,3,7,e)`, `S(2,2,4,4,e)`, `S(2,2,4,5,e)`,
`S(2,2,5,5,e)`, `S(2,3,3,5,e)`, `S(2,3,4,4,e)`, `S(2,3,3,6,e)`,
`S(2,3,4,5,e)`, `S(3,3,4,5,e)`, `S(2,4,4,5,e)`, `S(3,4,4,5,e)`,
`S(2,4,4,4,e)`, `S(3,4,4,4,e)`, and `S(2,2,4,6,e)` on the lower-bound
domains in the frozen reports. The full c3 aggregate remains conditional.
There is still no theorem for all of the all-even branching family `E`, either
successor, or `R`.

Remaining obligation: prove `FiveArmHubZeroPremise` for every sorted five-arm
profile in the restricted scope. Exactly at the level of named unconditional
profile results in this pack, the still-uncovered set is the complement of
the `S(2,2,2,2,2)` ground case, the complete `p=3` ray, the `C`/spider rays
for `p` in `{4,5,6,7,8,10,11,12,13,14,15,18,19}`, Walecki families A--E,
every `L_n=(2,2,3,3,n)` and `U_n=(2,2,3,4,n)` for `n>=4`, every c3 profile
with `d` in `{3,4,5,6}`, every `S(3,3,n,n,n)` with `n>=3`, every
`S(2,3,3,3,e)` with `e>=3`, every `S(2,3,3,4,e)` with `e>=4`, every
`S(2,2,3,5,e)` with `e>=5`, the fifteen round-32--35 rays listed above on
their exact lower-bound domains, the two other top-five ground profiles
`(3,4,5,6,7)` and `(5,6,6,6,7)`, the canonical sorted profile produced by
every finite alpha word, the canonical sorted profile produced by every
finite terminal-J alpha-forest word, and every member of `G`, `H`, `K`, and
`J`. This does
not assert an independent Lean equivalence with the report's set predicate
`F`. In the `C(p,q)` route itself,
unconditional Lean coverage still excludes `p=9`, `p` in `{16,17}`, and every
`p>=20`. Those remaining large rays retain the central-band-equivalent endpoint
input. The general bridge does not prove its own premise, and the
authority-inert report proof of all `4<=p<=q` does not change the formal theorem
surface.

The new path-cover implication also does not discharge this obligation:
neither `TopFivePathCover` on all of `R` nor on all scoped five-arm spiders has
been proved. The latest retained typed-frontier artifact is the round-eight
successor `R \ (F ∪ E ∪ G ∪ H)`; subtraction of `K`, then `J`, and the later
mixed-normal-form subtraction of `L` describe exploratory mathematical
successors only. At Lean level every finite `F` word, every finite terminal-J
alpha-forest word, every member of `G`, `H`, `K`, and `J`, every `L_n`, every
`U_n`, the unconditional bottom four c3 rays, and every `S(3,3,n,n,n)` are
proved, while the
branching family `E` remains report-level.
The subset/separation facts and positive-witness-only typed successor are not
general Lean coverage of either successor. Thus these results create no
`FiveArmHubZeroPremise` or universal-root closure.

The Safe-Zone symbolic zigzag, label partition, edge-difference partition,
and numeric list-index transport are no longer open. This research node still
grants no ProofGraph authority and is not evidence that the full auxiliary
premise or the unconditional universal root is true until separately
validated and promoted.
