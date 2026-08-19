# Round 5 formalization: the eight exceptional `C(p,q)` rays

Date: 2026-08-14 UTC

## Authority boundary

This is a formalization report for one research successor.  The Lean modules
described below are independently replayable mathematical evidence, but this
report creates no ProofGraph validation receipt, activation, closure record,
claim-status update, or other authority.  In particular, closing these eight
`C(p,q)` rays does not close the universal five-arm premise.

## Frozen discovery input

The formalization consumed the hostile-reviewed report exactly as follows:

```text
runtime/spider_universal_round5/cpq_exceptional_small_p.md
  20,081 bytes
  sha256 69a5380bea41e55867d961247d0988cee33de222bacc7a75dacd46981e7029e9
```

The established endpoint-ten construction and general `C -> spider` bridge
were imported at these exact identities:

```text
spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointTenFamily.lean
  47,721 bytes
  sha256 f3c9d3f8c2d028926897e1403f6020646346dade10dcf441b5009f57599133ab

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ResidualCPQ.lean
  44,051 bytes
  sha256 af86a98d1ba6f1881c9277213526ac059b34c3a8d25990a956c13af44abdb745
```

## New formal artifacts

```text
spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointSevenFamily.lean
  15,901 bytes
  sha256 5930b0336e09638676b7f0c84cc997c4e917f5c30aadf1fa4cc60410bbfdbd3e

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointSevenFamilyAudit.lean
  1,086 bytes
  sha256 5c116c56e25d2a03fadb08fa8633bfd91750d3f34ac05b1f273283c782ab5f6f

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ResidualCPQExceptional.lean
  60,002 bytes
  sha256 773d33fbfabade579c5cb4ed18a42c4c89a78b246c85c1eb335e4a313a6f334b

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ResidualCPQExceptionalAudit.lean
  2,963 bytes
  sha256 228e454921d8648aaf4e35e66556b287038aef6e6204b7dec9b9305c6423c32e
```

## Constructive endpoint seven, with provenance kept explicit

The discovery report cited the arbitrary-endpoint graceful-path theorem as
the endpoint-seven input for its odd construction.  The formalization does
not turn that published theorem into a project axiom and does not assume it.
Instead, `EndpointSevenFamily.lean` independently proves the narrower family
actually needed here:

```lean
EndpointSevenGracefulFamily :=
  forall n, 8 <= n ->
    exists values, IsEndpointSevenGracefulPermutation n values
```

The proof has three layers.

1. Fifteen direct permutations cover lengths `8..22`; their exact labels and
   differences are discharged by ordinary kernel reduction.
2. A fifteen-label Walecki prefix begins at seven, ends at zero, uses labels
   `{0,...,7} union {n-7,...,n-1}`, and has differences
   `{n-14,...,n-1}`.  These facts are proved symbolically.
3. Reflecting an endpoint-seven permutation of length `n-15` changes its first
   label to `(n-15)-8` while preserving all labels and differences.  Translating
   it by eight makes the prefix join difference exactly `n-15`.  Strong
   induction therefore supplies every length at least eight.

The exported closed theorem is:

```lean
endpointSevenGracefulFamily_closed : EndpointSevenGracefulFamily
```

This is a fixed-width constructive proof, not a hidden appeal to the source
theorem and not a finite search extrapolation.

## Exact odd and even fixed-crack constructors

`ResidualCPQExceptional.lean` encodes all eight affine `P,H` rows literally.
The common symbolic invariants are represented by
`IsResidualCPQExceptionalOddPrefix` and
`IsResidualCPQExceptionalEvenPrefix` and checked for each row.

For odd `p in {5,7,11,13}`, the proof consumes an endpoint-seven suffix of
length `p+q-16`, translates it by eleven, and verifies the join to the last
head label `p+q+2`.  The exact seams are:

```text
p=5:  q>=19
p=7:  q>=17
p=11: q>=13
p=13: q>=13
```

For even `p in {6,8,10,12}`, the proof consumes an endpoint-ten suffix of
length `p+q-17`, translates it by twelve, and verifies the join to the last
head label `p+q+5`.  The exact seams are:

```text
p=6:  q>=22
p=8:  q>=20
p=10: q>=18
p=12: q>=16
```

All four even seams initially use suffix length eleven.  That boundary is not
silently widened into the existing length-at-least-twelve family:

```lean
endpointTenGraceful_atLeastEleven
```

branches explicitly to the already kernel-checked
`endpointTenElevenCertificate_isGraceful` at length eleven and uses
`endpointTenGracefulFamily_closed` only from length twelve onward.  The audit
checks and prints the dependency surface of this seam separately.

## The exact 66 finite certificates

`residualCPQExceptionalBaseBlocks` contains exactly the 66 displayed block
pairs from the discovery report:

```text
p=5:  q=5..18   (14)
p=6:  q=6..21   (16)
p=7:  q=7..16   (10)
p=8:  q=8..19   (12)
p=10: q=10..17   (8)
p=11: q=11..12   (2)
p=12: q=12..15   (4)
p=13: no bases    (0)
total             66
```

For every row, Lean reduces the two lengths, exact residual label permutation,
and exact hub-started difference permutation.  The proof uses
`residualCPQ_of_kernel_checks`; it does not use `native_decide`.  The `p=13`
ordered ray begins at its symbolic seam, so the absence of a `p=13` base
theorem is deliberate and called out in the direct audit.

## Exported closure surface

The eight unconditional ray theorems are:

```text
residualCPQ_five_all
residualCPQ_six_all
residualCPQ_seven_all
residualCPQ_eight_all
residualCPQ_ten_all
residualCPQ_eleven_all
residualCPQ_twelve_all
residualCPQ_thirteen_all
```

The aggregate theorem requires an exact eight-way disjunction and has no
fallback case:

```lean
residualCPQ_exceptional_all (p q)
  (member : p=5 or p=6 or p=7 or p=8 or
            p=10 or p=11 or p=12 or p=13)
  (ordered : p <= q) : ResidualCPQ p q
```

Each ray also exports a hub-zero `S(2,2,2,p,q)` corollary through the existing
general bridge.  The aggregate bridge is:

```lean
residualCPQ_exceptional_all_s222pq_hubZero
```

Thus the report's eight exceptional small rays are closed in Lean, both as
the exact routed `C(p,q)` predicate and as the corresponding hub-zero spider
families.

## Replay and dependency audit

The following commands passed with Lean warnings promoted to errors:

```text
lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/EndpointSevenFamily.lean

lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/ResidualCPQExceptional.lean

lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/EndpointSevenFamilyAudit.lean

lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/ResidualCPQExceptionalAudit.lean
```

The audit reports only Lean's expected foundational dependencies:

```text
propext
Classical.choice
Quot.sound
```

The explicit length-eleven endpoint-ten certificate itself reports no axioms.
A forbidden-escape scan found no declaration of an axiom or opaque constant
and no occurrence of `sorry`, `admit`, `native_decide`, or `unsafe` in any of
the four new Lean files.

## Exact remaining scope

Combining this formalization with the already formalized `p=4` ray and the
reviewed predecessor's `p=9` and `14<=p<=25` mathematics leaves the routed
two-parameter `C(p,q)` research frontier at:

```text
p>=26, q>=p.
```

That frontier statement is a scoped mathematical conclusion.  It is not a
ProofGraph status mutation, and it does not claim the universal graceful
six-arm spider theorem or the still-open `FiveArmHubZeroPremise`.
