# Round 4 formal-promotion slice: one-outlier `Q(q)`

## Authority boundary

This is an additive Lean formalization report.  It creates no ProofGraph
claim, status, validation, activation, closure, or authority record.  The Lean
modules expose the remaining mathematical premise in their theorem types.

No `sorry`, `admit`, declaration of a new logical constant, `unsafe`, or
`native_decide` occurs in either new Lean source.  The finite computations use
ordinary kernel reduction through the existing proved Boolean checkers.

## Frozen inputs

The formalization read the exact routed discovery result and its exact bound
residual source:

```text
runtime/spider_universal_round3/one_outlier_q_completion.md
  12,047 bytes
  sha256 9a639a0febf9eb7769322333b2a39e786ebea513d53f65969450619e402b97a8

runtime/spider_universal_round2/residual_s222pq.md
  17,656 bytes
  sha256 705d7b26b92071a1afb0d1916d014836d5ee39f3694af4ffad7a7d96f11d6800
```

The implementation imports the existing
`ProofGraphSpiderUniversal.SafeZoneParityCompletion` module so that the
already checked path/arm-index transport lemma can be reused.  Its semantic
base remains `ProofGraphSpiders` plus the existing five-arm
`IsHubZeroGraceful` definition.

## New exact predicate

`IsOneOutlierQWitness q values` is exactly the routed predicate:

1. `values.head? = some (q - 3)`;
2. `values` is a `List.Perm` of
   `canonicalRange 0 (q - 1) ++ [q + 3]`, namely
   `{0,...,q-2} union {q+3}` with multiplicity one; and
3. its consecutive absolute differences form `ExactRange ... 1 (q - 1)`.

`OneOutlierQ q` is the existential closure of this witness predicate.

`IsEndpointTenGracefulPermutation n values` likewise fixes all three consumed
facts: first entry `10`, labels exactly `0,...,n-1`, and differences exactly
`1,...,n-1`.  The sole unformalized infinite input is named
`EndpointTenGracefulFamily`, with exact scope `n >= 12`.

## Kernel-checked theorem surface

The module proves:

* `assembleOneOutlierQ_isWitness`: for every `q >= 24`, the displayed
  thirteen-label prefix followed by the suffix translated by six satisfies
  the exact `Q(q)` predicate, conditional on an exact endpoint-10 graceful
  suffix of length `q-13`;
* `oneOutlierQ_seven_through_twentyThree`: all seventeen displayed discovery
  certificates, checked by ordinary kernel computation;
* `endpointTenElevenCertificate_isGraceful` and
  `oneOutlierQ_twentyFour`: the complemented Walecki suffix and the `q=24`
  boundary, checked directly;
* `oneOutlierQ_all_of_endpointTenFamily`: `Q(q)` for every `q >= 7`,
  conditional only on `EndpointTenGracefulFamily`;
* `oneOutlierQ_implies_s2223q_hubZero`: the exact source construction from a
  `Q(q)` witness to a hub-zero certificate for `S(2,2,2,3,q)`;
* `s22233_smallCertificate_hubZero` through
  `s22236_smallCertificate_hubZero`: the four alternate source certificates
  for `q=3,4,5,6`, each checked directly and each reported by Lean as depending
  on no foundations beyond the kernel;
* `endpointTenFamily_implies_all_s2223q_hubZero`: for every `q >= 3`, a
  hub-zero certificate for `S(2,2,2,3,q)`, conditional only on
  `EndpointTenGracefulFamily`.

The last theorem is the complete formal dependency decomposition for this
subfamily.  The false `Q(3),...,Q(6)` cases are not conflated with the positive
alternate spider certificates.

## Exact remaining gap

The module does not formalize the published arbitrary-endpoint graceful-path
lemma and does not postulate it.  Consequently it does not export an
unconditional theorem `forall q >= 7, OneOutlierQ q`, nor an unconditional
infinite `S(2,2,2,3,q)` theorem.  Supplying a Lean proof of
`EndpointTenGracefulFamily` is the sole mathematical premise remaining in the
formal theorem surface.  The broader `S(2,2,2,p,q)` family for `p >= 4` is
outside this route.

## Sources and audit

```text
spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/OneOutlierQ.lean
  34,513 bytes
  sha256 959ec5a66247253da1456eb2ab8b5d817c429b6198d36d3777e76c30a02de203

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/OneOutlierQAudit.lean
  2,698 bytes
  sha256 bdd5b98f41ead9a9661cc5798cf7d7e96fe1a950cfd7277488364e5775fa0619
```

The direct audit contains `#check` declarations for the predicate, premise,
constructor, finite block, bridge, four alternate bases, and final `q >= 3`
subfamily theorem, followed by `#print axioms` for every promoted theorem.
The explicit endpoint-length-eleven and four alternate-spider checks report no
dependencies.  The symbolic permutation theorems report only the established
Lean foundations already accepted by the round-3 Safe-Zone audit:
`propext`, `Classical.choice`, and `Quot.sound`; no `sorryAx` appears.

The following commands passed:

```text
lake clean

lake build ProofGraphSpiderUniversal.OneOutlierQ \
  ProofGraphSpiderUniversal.OneOutlierQAudit

lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/OneOutlierQ.lean

lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/OneOutlierQAudit.lean
```

The build used Lean `v4.32.2` and the repository's pinned local Lake
dependencies.
