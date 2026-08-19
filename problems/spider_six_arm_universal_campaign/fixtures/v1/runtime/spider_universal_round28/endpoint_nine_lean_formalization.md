# Authority-inert note: constructive endpoint-nine Lean family

Status: frozen Lean formalization for hostile review.  This report and its two
isolated Lean modules are not ProofGraph authority nodes, campaign records,
claim closures, or a universal graceful-spider theorem.  They close exactly
the fixed-endpoint-nine premise exposed by the round-27 shifted
`S(2,2,e)` formalization.

## 1. Exact theorem boundary

Round 27 left the following ordinary proposition explicit:

```lean
EndpointNineGracefulPathFamily :=
  ∀ n : Nat, 10 ≤ n →
    ∃ values : List Nat,
      IsInteriorEndpointGracefulPermutation n 9 values
```

Here the predicate says that `values` begins at `9`, contains each label
`0,...,n-1` exactly once, and has consecutive absolute differences
`1,...,n-1` exactly once.  The name of the predicate does not add a separate
strict-interiority hypothesis, so the required boundary value `n=10` is in
scope.

The new unconditional theorem is

```lean
endpointNineGracefulPathFamily_closed :
  EndpointNineGracefulPathFamily
```

No endpoint-existence theorem from the literature, project-wide
`InteriorEndpointGracefulPathFamily`, new or project-specific axiom, or
unchecked evaluator is used.

## 2. Width-nineteen construction

For every recursive length `n>=29`, Lean uses the prefix

```lean
pairSequence
  (fun i => 9 - i)
  (fun i => n - 9 + i)
  0 9 ++ [0].
```

It has nineteen labels, begins at `9`, ends at `0`, and permutes the two
outer label intervals

```text
[0,10) and [n-9,n).
```

Its eighteen consecutive differences are exactly

```text
[n-18,n).
```

Put `m=n-19`.  By strong induction, take an endpoint-nine graceful
permutation on `0,...,m-1`.  Reflect every label by

```text
v |-> m-1-v
```

and then translate by ten.  Reflection preserves all internal differences;
the translated residual fills the middle label interval `[10,n-9)` and
begins at `m`.  Joining it to the prefix's final zero contributes difference
`m`.  Consequently the residual differences `[1,m)`, the join `{m}`, and the
prefix differences `[m+1,n)` partition every difference `1,...,n-1`.

The symbolic assembly theorem is

```lean
endpointNineAssemble_isGraceful
```

and the strong induction reduces the order by exactly nineteen.

## 3. Kernel-checked finite interval

The recurrence reaches the complete base interval `10<=n<=28`.
`endpointNineBaseCertificate` contains one literal fixed-head-nine
permutation for each of those nineteen lengths.  The theorem

```lean
endpointNineBaseCertificate_isGraceful
```

uses an exhaustive arithmetic split over all nineteen values and the existing
kernel theorem `checkExactRange_sound` to prove both exact label and exact
difference ranges.  There is no external certificate trust step inside Lean.

The isolated audit also definitionally reconstructs the first two recursive
outputs.  At `n=29` it obtains

```text
[9,20,8,21,7,22,6,23,5,24,4,25,3,26,2,27,1,28,0,
 10,19,11,18,12,17,13,16,14,15].
```

At `n=30` it obtains

```text
[9,21,8,22,7,23,6,24,5,25,4,26,3,27,2,28,1,29,0,
 11,20,10,18,12,19,14,17,13,15,16].
```

Both are proved graceful through the symbolic reflection-and-assembly
theorems, not merely accepted as additional literal bases.  An order-1000
instance is included as a large recurrence probe.

## 4. Unconditional round-27 consumer

Round 27 proved the start-three shifted family under the exact endpoint-nine
premise.  The new module instantiates it and exposes

```lean
endpointNine_shiftedTwoTwo_startThree_all
    (e : Nat) (lower : 2 ≤ e) :
    Nonempty (ShiftedThreeArmBlock 2 2 e 2).
```

Thus the Lean start-three result is now unconditional for every `e>=2`.  The
audit exercises this corollary at `e=1000`.

## 5. Independent replay and mutations

The transient independent checker is bound to these exact bytes:

```text
/tmp/proofgraph_endpoint_nine_audit.py
2986 bytes
SHA-256 0f2b397056c2be1cc76d560f80889b77a59b8542a65371042a3161d0f3dfa102
```

It parses the literal Lean table, independently recomputes label and
difference signatures for all nineteen bases, reconstructs and validates
every recursive length `29..1000`, and rejects four targeted mutations: a
duplicated base label, a label-preserving bad-difference swap, a corrupted
prefix-high label, and a corrupted reflection label.  Its frozen output is

```text
PASS base_rows=19 base_edges=342 recurrence_lengths=972 recurrence_edges=499122 mutations=4
```

These finite checks audit the implementation; the quantified theorem is the
symbolic Lean induction, not an inference from testing.

## 6. Axiom and source hygiene

The audit prints the axiom surface of the prefix lemmas, the finite-base
theorem, reflection, assembly, the closed endpoint family, the downstream
shifted-block corollary, and both explicit recurrence witnesses.  Lean reports
only its standard foundations `propext`, `Classical.choice`, and `Quot.sound`.
There is no `sorryAx` and the modules declare no new axioms.

A case-insensitive whole-word scan over both new modules found no proof command
or declaration using `sorry`, `admit`, `axiom`, `native_decide`, or `unsafe`.
A direct trailing-whitespace scan and a no-index diff check passed for both
currently untracked source paths.

## 7. Reproducible builds

The retained workspace passed:

```text
cd spider_universal_lean_pack
lake build -KwarningAsError=true \
  ProofGraphSpiderUniversal.EndpointNineFamily \
  ProofGraphSpiderUniversal.EndpointNineFamilyAudit

lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/EndpointNineFamily.lean

lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/EndpointNineFamilyAudit.lean
```

A separate source-only copy of `spider_pack` and
`spider_universal_lean_pack` excluded every inherited `.lake` directory and
ran the warning-as-error build.  It rebuilt all 28 required jobs and ended
with `Build completed successfully (28 jobs)`.  Its two source hashes matched
the retained sources exactly.

## 8. Frozen Lean outputs

| Path | Bytes | SHA-256 |
|---|---:|---|
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointNineFamily.lean` | 14,651 | `2d42e730630e38dac31f52d862e8359cf609ecaff99daca7eb83c88e223e8643` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointNineFamilyAudit.lean` | 3,330 | `0f52d5ef00dba129208a449441697c36659687e5ffc3e70e19c061ad8d48afa7` |

The modules are additive and isolated.  Neither is imported by a shared
umbrella module, documentation index, test suite, campaign runner, or
authority layer.

## 9. Explicit nonclaims

This checkpoint does not formalize or claim:

- the full arbitrary-interior-endpoint graceful-path family;
- a general fixed-endpoint construction parameterized by the endpoint;
- a shifted `S(2,2,e)` theorem for starts other than the already formalized
  starts two and three;
- the observed arbitrary-start or period-three pattern;
- a universal shifted three-arm theorem;
- hub-zero gracefulness of every five-arm spider;
- gracefulness of every six-arm spider; or
- any ProofGraph authority, campaign, or closure mutation.

It proves exactly the fixed endpoint-nine graceful-permutation family and
uses it to discharge round 27's sole premise for the start-three shifted
`S(2,2,e)` family.
