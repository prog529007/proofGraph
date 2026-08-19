# Interior-endpoint graceful paths: constructive Lean reduction

Status: authority-inert research/formalization artifact.  This report does not
activate a ProofGraph claim, close the five-arm premise, or assert the full
prescribed-endpoint theorem.

## Exact inherited target

`ResidualCPQAll.lean` names the following proposition:

```lean
def InteriorEndpointGracefulPathFamily : Prop :=
  ∀ n endpoint : Nat, 1 ≤ endpoint → endpoint + 1 < n →
    ∃ values : List Nat,
      IsInteriorEndpointGracefulPermutation n endpoint values
```

The witness must begin at `endpoint`, permute `0,...,n-1`, and have internal
absolute differences `1,...,n-1`, each exactly once.

## Source boundary checked before formalization

The cited primary source is Pavol Gvozdjak, *On the Oberwolfach Problem for
Cycles with Multiple Lengths*, Simon Fraser University PhD thesis (2004),
Lemma 2.2.1.  The official scan used in the campaign has SHA-256
`5b1dd2c2751aa54363835194a8faa345a27dbd1954cdb6d855991a0b182485cb`.

The source proof is not a short Walecki formula.  Printed pages 11--19 define
three classes of endpoint-rooted partial path forests, exclude two exceptional
substates, and use the extension transitions in Tables 2.1--2.3.  The gaps
where the numeric separation is 6, 7, or 8 are described as manually or
computationally checkable.  Consequently, the fixed endpoint-7/10/12 Lean
proofs cannot honestly be generalized merely by replacing their constants by
a variable: their bounded residual tables grow with that variable.

No source lemma was imported as an axiom.  This module instead formalizes the
uniform portion and leaves the exact remaining portion visible.

## Kernel-checked constructive reduction

For an endpoint `e`, define the reversed Walecki prefix

```text
e, n-e, e-1, n-e+1, ..., 1, n-1, 0.
```

It has `2e+1` labels, uses precisely the low interval `0,...,e` and the high
interval `n-e,...,n-1`, and its internal differences are
`n-2e,...,n-1`.

If `A` is a graceful permutation of length `r` beginning at `e`, reflect `A`
in `0,...,r-1`, translate it by `e+1`, and append it to the prefix for
`n=r+2e+1`.  The translated row begins at `r`, so its join to the terminal
prefix label zero has difference `r`; its internal differences are
`1,...,r-1`.  This proves the exact recurrence

```lean
interiorEndpointGraceful_step
    (r e : Nat) (positive : 1 ≤ e) (interior : e + 1 < r)
    (route : ∃ values, IsInteriorEndpointGracefulPermutation r e values) :
  ∃ values,
    IsInteriorEndpointGracefulPermutation (r + 2*e + 1) e values
```

Reflection reduces an arbitrary endpoint to one in the lower half.  Repeated
application of the recurrence then proves that the original full family is
equivalent to the normalized central band

```text
1 <= e,       2e < n,       n <= 3e+2.
```

This equivalence is exported as
`interiorEndpointFamily_iff_normalizedCentralEndpointFamily`.  It is a strict
reduction of the remaining formal obligation, not its discharge.

## Unconditional consequences

Three kernel-checked bases

```text
n=3:  1,0,2
n=4:  1,2,0,3
n=5:  1,4,0,2,3
```

and the width-three instance of the recurrence prove
`endpointOneGraceful_all` for every `n>=3`.

The endpoint required by the `T(p) -> C(p,q)` lift is `q-residualTCut(p)`.
Reflecting a graceful permutation beginning at `residualTCut(p)-1` produces
exactly that head.  Reusing the already closed endpoint-ten and endpoint-twelve
families therefore gives unconditional Lean theorems for

```text
C(14,q), C(15,q), C(18,q), C(19,q),       q >= p,
```

and the corresponding hub-zero `S(2,2,2,p,q)` certificates.  The aggregate
theorems are `residualCPQ_fixedEndpoint_largeRays` and
`fixedEndpoint_largeRays_s222pq_hubZero`.

## Exact retained files

```text
spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/InteriorEndpointFamily.lean
  23,210 bytes
  sha256 ae514e32250eed39eec86867c0cd015668d784ab725a1006d062a58193784b62

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/InteriorEndpointFamilyAudit.lean
  2,173 bytes
  sha256 be7d8a55bc20934e2eb0955a56c91ca05875cec5620da11210244a6d1a7c07a5
```

## Verification

Both the main module and audit were checked with warnings treated as errors.
The audit includes concrete endpoint-one length-100, `C(14,14)`, and
`C(19,23)` probes.  Every printed theorem depends only on Lean foundations:
`propext`, `Classical.choice`, and `Quot.sound` (the two prefix identities do
not use `Classical.choice`).

The retained files contain no `sorry`, `admit`, `native_decide`, `unsafe`, or
axiom declaration.

## Remaining exact gap

The full `InteriorEndpointGracefulPathFamily` is still unproved in Lean.  By
the checked equivalence, its entire remaining content is the normalized
central band `2e<n<=3e+2`.  Closing that band requires either a genuine formal
port of the published partial-path extension invariants and tables or a new
uniform central-band construction.  No finite fixed-endpoint table is promoted
as a universal proof.
