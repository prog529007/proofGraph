# Round 5 formalization: the complete large-`p` `C(p,q)` construction

Date: 2026-08-14 UTC

## Authority boundary

This report records an isolated Lean formalization of the hostile-reviewed
large-`p` discovery result.  It creates no ProofGraph proof receipt,
validation, activation, closure, claim-status update, or other authority.  In
particular, it does not close `FiveArmHubZeroPremise` and does not prove the
universal five-arm or six-arm statement.

The fourteen residue bases and the fourteen-step construction are closed in
Lean.  The final `T(p) -> C(p,q)` lift is kernel checked with one explicit
theorem parameter, `InteriorEndpointGracefulPathFamily`.  That proposition is
the strictly interior fragment of Gvozdjak's arbitrary-endpoint graceful-path
result used by the research proof.  This module neither declares it
primitively nor silently substitutes one of the already formalized fixed
endpoint families.

## Frozen inputs

The primary hostile-reviewed discovery input was:

```text
runtime/spider_universal_round5/cpq_p_ge_26.md
  17,796 bytes
  sha256 932ff239879cddbaf0dfba5d477a950c3b429fd70463703fab743c70d8d8f250
```

The exact existing predicate and graph bridge came from:

```text
spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ResidualCPQ.lean
  44,051 bytes
  sha256 af86a98d1ba6f1881c9277213526ac059b34c3a8d25990a956c13af44abdb745

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ResidualCPQAudit.lean
  2,009 bytes
  sha256 3296e3f788373852a644a449ceabc118588d118e88d647918b6a796053299e23
```

The reviewed mathematical predecessors and the source-bound endpoint account
were retained as context:

```text
runtime/spider_universal_round4/residual_cpq_p_ge_4.md
  14,378 bytes
  sha256 0c1ead576f49ca27fac050717518fe1dac099aed11f3811fb2834422f450a282

runtime/spider_universal_round4/residual_cpq_formalization.md
  6,866 bytes
  sha256 f784c4852a92d25c87a7ed2d56bbbd1cec9bfcafd74d8430668ef70c340e4d12

runtime/spider_universal_round3/one_outlier_q_completion.md
  12,047 bytes
  sha256 9a639a0febf9eb7769322333b2a39e786ebea513d53f65969450619e402b97a8
```

The formalization does not import the concurrently developed exceptional
small-`p` module.

## New isolated Lean artifacts

```text
spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ResidualCPQAll.lean
  55,650 bytes
  sha256 0575304dfd4047b71428ead848c35c64960a62b6b5118a0a0bf8f7b92ad71074

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ResidualCPQAllAudit.lean
  2,610 bytes
  sha256 8d50f9484061fa4028cad3df9d061e7164fd430828a2af8b95c34c15227e57e5
```

No existing Lean source, test, runner, documentation file, plan, or core
ProofGraph module was edited by this formalization worker.

## Exact `T(p)` surface

The module defines:

```text
residualTCut p = floor(p/2) + 4

residualTLabels p
  = [0] ++ {4,...,p+2} ++ [p+5]

residualTDifferences p
  = {1,...,p-1} ++ [p+1]
```

`AlternatesAcrossCut` is a recursive proposition whose first entry is on the
low side and whose expected side flips at every subsequent entry.
`IsResidualTWitness p row` requires all five exact conditions from the report:

1. `row.length = p+1`;
2. `row.head? = some 0`;
3. exact permutation of `residualTLabels p`;
4. exact permutation of `residualTDifferences p` by consecutive absolute
   differences;
5. alternation across `residualTCut p`.

`ResidualT p` is exactly the existence of such a row.  It contains no hidden
endpoint premise.

The endpoint formula needed by the row transformer is retained separately:

```text
residualTForcedEndpoint p
  = p/2 - 3   when p is even
  = p/2 + 10  when p is odd.
```

`IsResidualTInvariantWitness` is explicitly the exact `T` witness together
with that final-entry equation.  This separation matters: the research
report's alternating-sum derivation of the forced endpoint was not itself
formalized here.  No redundancy claim is hidden in the definition of exact
`T`.

## Kernel-checked bases and constructive recurrence

`residualTBaseRow` contains the fourteen complete displayed rows for
`p=14,...,27`.  The common checker converts Boolean `List.isPerm` reductions
to ordinary `List.Perm` proofs and checks length, head, cut alternation, and
the final endpoint.  The public theorem is:

```text
residualT_fourteen_through_twentySeven
  (p) (14 <= p) (p <= 27) : ResidualTInvariant p
```

For the symbolic step, `residualTShiftValue` fixes labels below the old cut
and adds fourteen to labels on or above it.  `residualTStepRow` appends exactly
the parity zipper in the reviewed report.  The formal proof establishes:

- injectivity and cut-side preservation of the piecewise map;
- every old difference increases by exactly fourteen;
- the even and odd join differences are exactly fourteen;
- the thirteen internal zipper differences are exactly `1,...,13`;
- the zipper labels are exactly the fourteen-label gap and remain disjoint
  from the transported old labels;
- the new row alternates across the new cut;
- the new final label is the parity-correct forced endpoint.

The genuine row transformer is:

```text
residualTInvariant_step_fourteen
  (p) (14 <= p) : ResidualTInvariant p -> ResidualTInvariant (p+14)
```

Strong induction, subtracting fourteen above the base window, gives:

```text
residualTInvariant_all_atLeastFourteen
  (p) (14 <= p) : ResidualTInvariant p

residualT_all_atLeastFourteen
  (p) (14 <= p) : ResidualT p
```

The module also exports the exact extensional implication
`residualT_step_fourteen : ResidualT p -> ResidualT (p+14)`.  Its proof is a
corollary of the unconditional residue-class closure.  The constructive
input-row transport is the separately named invariant theorem above; without
the alternating-sum endpoint derivation, the module does not claim to
transform an arbitrary exact-`T` row whose last entry has not been identified.

## The strictly interior endpoint premise

The only unclosed mathematical input has the exact type:

```text
InteriorEndpointGracefulPathFamily :=
  forall n endpoint,
    1 <= endpoint -> endpoint + 1 < n ->
      exists values,
        values.head? = some endpoint and
        ExactRange values 0 n and
        ExactRange (consecutiveAbsDifferences values) 1 (n-1).
```

This is narrower than a theorem for arbitrary endpoints.  In the lift it is
instantiated only at length `q` and endpoint

```text
q - residualTCut p.
```

Lean derives both strict-interior inequalities from `14<=p<=q`, including all
natural-subtraction side conditions.  The premise is an ordinary argument to
the exported theorems, so its provenance remains visible in every theorem
type that consumes it.

An optional constructive module proving this full interior family was not
attempted: doing so would be a separate general graceful-permutation theorem,
not a bounded completion of the present recurrence.  The already closed
endpoint-7, endpoint-10, and endpoint-12 families are not sufficient to
replace the variable endpoint used here.

## Exact `T -> C` lift

For an exact `T(p)` row `R`, the Lean constructor defines

```text
phi(x) = x       if x < residualTCut p
       = x + q   otherwise,

P = tail(map phi R),
Q = map (fun x => x + residualTCut p) B,
```

where `B` is the endpoint-controlled graceful permutation.  The proof checks
the target `IsResidualCPQWitness` directly:

- `P.length=p` and `Q.length=q`;
- `P++Q` is a permutation of
  `{4,...,p+q+2} union {p+q+5}`;
- the hub-started differences of `P` are the old `T` differences raised by
  `q`, namely `{q+1,...,q+p-1} union {p+q+1}`;
- the translated `Q` path starts at absolute label `q`, so its hub edge is
  `q`, while its internal differences are `{1,...,q-1}`;
- the concatenated difference lists are therefore a permutation of
  `{1,...,p+q-1} union {p+q+1}`.

All disjointness, subtraction, endpoint-translation, label bounds, and list
length facts are discharged in Lean.  The main exact constructor is:

```text
residualTLift_isWitness
```

and the route-level theorems are:

```text
residualT_implies_residualCPQ

residualCPQ_all_atLeastFourteen_of_interiorEndpointFamily
  : InteriorEndpointGracefulPathFamily ->
    14 <= p -> p <= q -> ResidualCPQ p q
```

Finally, the already reviewed generic graph bridge is consumed without
reimplementing graph semantics:

```text
all_s222pq_hubZero_atLeastFourteen_of_interiorEndpointFamily
  : InteriorEndpointGracefulPathFamily ->
    14 <= p -> p <= q ->
      exists certificate,
        IsHubZeroGraceful (s222pq p q ...) certificate
```

Thus the whole assigned large-`p` region `p>=26,q>=p` is formalized modulo
exactly one visible literature theorem parameter.  In fact the formal theorem
covers the stronger region `p>=14,q>=p`.

## Compilation and audit

The main source compiled with warnings promoted to errors.  After building its
module object, the direct audit also compiled with warnings promoted to errors:

```text
lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/ResidualCPQAll.lean

lake build ProofGraphSpiderUniversal.ResidualCPQAll

lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/ResidualCPQAllAudit.lean
```

The audit exposes every definition and public theorem listed above.  For each
proof-bearing public surface, `#print axioms` reported exactly:

```text
[propext, Classical.choice, Quot.sound]
```

These are the same expected Lean foundations used by the neighboring list
permutation developments.  No source theorem, opaque mathematical postulate,
or additional premise appears in the dependency report.  The literature
input instead remains a binder in the relevant theorem types.

A scan of both new Lean files for the prohibited escape-hatch tokens returned
no match.  The main file uses ordinary kernel reduction for finite bases and
contains no untrusted evaluation shortcut.  The audit file contains only
imports, `#check`, and `#print axioms` commands.

As a clean-environment check, both packages were copied without `.lake` or
manifest residue to `/tmp/proofgraph-cpq-large-xuAjlN/`; the exact target
`ProofGraphSpiderUniversal.ResidualCPQAllAudit` then built successfully from
scratch, including the new main module and its direct audit.

## Exact remaining formal premise

The large-`p` formalization is not unconditional.  The precise remaining
premise is:

```text
InteriorEndpointGracefulPathFamily
```

Supplying a kernel-checked proof of that proposition would immediately make
the exported `ResidualCPQ p q` and hub-zero `S(2,2,2,p,q)` results
unconditional for every `14<=p<=q`.  Until then, the present artifacts are an
exact conditional formalization and do not change ProofGraph authority or the
status of the universal spider claim.
