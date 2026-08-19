# Round 4 Lean promotion: residual `C(p,q)` and the complete `p=4` ray

Date: 2026-08-14 UTC

## Authority boundary

This is an isolated, authority-inert Lean research promotion.  It creates no
ProofGraph proof receipt, validation, activation, closure, claim-status update,
or other authority.  In particular, the residual two-parameter route and the
universal five-arm premise remain open.

The Lean kernel now checks the exact implication from `C(p,q)` to a hub-zero
labeling of `S(2,2,2,p,q)`.  It also checks all 26 displayed `p=4` bases and the
symbolic `q>=30` construction, with the arbitrary-endpoint result retained as
an explicit endpoint-12 family parameter.  No axiom is declared for that
parameter.

## Frozen mathematical input

The primary reviewed input is:

```text
runtime/spider_universal_round4/residual_cpq_p_ge_4.md
  14,378 bytes
  sha256 0c1ead576f49ca27fac050717518fe1dac099aed11f3811fb2834422f450a282
```

The exact earlier residual source and the independently reviewed endpoint
context were also read:

```text
runtime/spider_universal_round2/residual_s222pq.md
  17,656 bytes
  sha256 705d7b26b92071a1afb0d1916d014836d5ee39f3694af4ffad7a7d96f11d6800

runtime/spider_universal_round3/one_outlier_q_completion.md
  12,047 bytes
  sha256 9a639a0febf9eb7769322333b2a39e786ebea513d53f65969450619e402b97a8
```

The formal representation context was:

```text
spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/HubZeroReduction.lean
  7,937 bytes
  sha256 6e310ff58011759017aae450d97c9679c821724c151d74e708295311935350d1

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/SafeZoneParityCompletion.lean
  26,333 bytes
  sha256 eba6b58b9c9dcea80b0fb7d81c7fe167ce66c58a8be600a485af90522c052c33

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/OneOutlierQ.lean
  34,513 bytes
  sha256 959ec5a66247253da1456eb2ab8b5d817c429b6198d36d3777e76c30a02de203
```

## Exact formal predicate

For `n=p+q`, `IsResidualCPQWitness p q pBlock qBlock` states exactly:

```text
pBlock.length = p
qBlock.length = q

pBlock ++ qBlock permutes
  canonicalRange 4 (p+q-1) ++ [p+q+5]

pathDifferences 0 pBlock ++ pathDifferences 0 qBlock permutes
  canonicalRange 1 (p+q-1) ++ [p+q+1].
```

Thus the two ordered blocks, their cut, the common hub label `0`, the sparse
label partition, and the sparse difference partition are all represented
directly.  `ResidualCPQ p q` is the existence form and hides no additional
condition.

## Kernel-checked graph bridge

The certificate has hub-first, contiguous-arm, outward vertex order:

```text
[0,
 n+6, 1,
 n+4, 2,
 n+3, 3] ++ pBlock ++ qBlock.
```

The first seven entries are the hub and exactly three fixed two-arms.  Lean
computes their deterministic graph-edge differences as

```text
[n+6,n+5,n+4,n+2,n+3,n].
```

The proof separately reduces the final two graph arms to
`pathDifferences 0 pBlock` and `pathDifferences 0 qBlock`; in particular it
does not accidentally join the end of the `p`-block to the start of the
`q`-block.  Symbolic permutation proofs then establish the exact full label
range `0,...,n+6` and difference range `1,...,n+6`.

The principal surfaces are:

```lean
theorem residualCPQWitness_implies_s222pq_hubZero
    (p q : Nat) (pNontrivial : 2 <= p) (ordered : p <= q)
    (witness : IsResidualCPQWitness p q pBlock qBlock) :
    IsHubZeroGraceful (s222pq p q pNontrivial ordered)
      (s222pqCertificate p q pBlock qBlock)

theorem residualCPQ_implies_exists_s222pq_hubZero
    (p q : Nat) (pNontrivial : 2 <= p) (ordered : p <= q)
    (route : ResidualCPQ p q) :
    exists certificate,
      IsHubZeroGraceful (s222pq p q pNontrivial ordered) certificate
```

## Complete `p=4` promotion

`residualCPQFourBaseBlocks` records exactly the 26 reviewed block pairs for
`4<=q<=29`.  `residualCPQ_four_through_twentyNine` checks every block length,
label permutation, and difference permutation by ordinary kernel reduction.

For `q>=30`, the module encodes the fixed block

```text
[q+5,4,q+6,6]
```

and the exact normalized prefix

```text
[q-2,0,q-6,3,q-1,2,q-3,4,q-4,6,q-5,7,q-7,8,q-8,5,q+4].
```

It proves symbolically that the prefix labels have the reviewed low/high
partition and that its 16 internal differences, together with the suffix join,
are exactly `q-17,...,q-1`.  An endpoint-12 graceful permutation of length
`q-17`, translated by 9 and appended to the normalized prefix, supplies the
remaining labels and differences.  Translating the completed normalized path
by 5 produces the `q`-block.  Lean then proves the exact `C(4,q)` label and
difference partitions.

The dependency is intentionally explicit:

```lean
def EndpointTwelveGracefulFamily : Prop :=
  forall n, 13 <= n ->
    exists values, IsEndpointTwelveGracefulPermutation n values

theorem residualCPQ_four_all_of_endpointTwelveFamily
    (family : EndpointTwelveGracefulFamily)
    (q : Nat) (atLeastFour : 4 <= q) :
    ResidualCPQ 4 q

theorem endpointTwelveFamily_implies_all_s2224q_hubZero
    (family : EndpointTwelveGracefulFamily)
    (q : Nat) (atLeastFour : 4 <= q) :
    exists certificate,
      IsHubZeroGraceful (s2224q q atLeastFour) certificate
```

Only `q>=30` consumes the endpoint family.  The 26 lower cases are
unconditional finite certificates.  `EndpointTwelveGracefulFamily` is a
defined proposition passed as a theorem argument; it is not a Lean `axiom`.

## Files and checks

```text
spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ResidualCPQ.lean
  44,051 bytes
  sha256 af86a98d1ba6f1881c9277213526ac059b34c3a8d25990a956c13af44abdb745

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ResidualCPQAudit.lean
  2,009 bytes
  sha256 3296e3f788373852a644a449ceabc118588d118e88d647918b6a796053299e23
```

The isolated checks passed with Lean 4.32.2:

```text
lake env lean lean/ProofGraphSpiderUniversal/ResidualCPQ.lean
lake build ProofGraphSpiderUniversal.ResidualCPQ
lake env lean lean/ProofGraphSpiderUniversal/ResidualCPQAudit.lean
lake build ProofGraphSpiderUniversal.ResidualCPQAudit
```

The direct audit reports the standard Lean foundation set
`[propext, Classical.choice, Quot.sound]` for the permutation-based bridge,
finite base theorem, symbolic constructor, complete conditional ray, and final
hub-zero theorem.  The displayed-prefix identity is axiom-free.  A source scan
finds no `axiom`, `sorry`, `admit`, `unsafe`, or `native_decide` in either new
module.

## Remaining boundary

This promotion closes neither the endpoint-12 family nor the full residual
route.  The current formal result for `p=4` is conditional on exactly that
named family.  The reviewed report's other infinite `T(p)` rays were not
formalized in this module, and the remaining `p` slices are untouched.  Even
after independent review, these Lean artifacts remain research output until a
separate ProofGraph validation and promotion path grants authority.
