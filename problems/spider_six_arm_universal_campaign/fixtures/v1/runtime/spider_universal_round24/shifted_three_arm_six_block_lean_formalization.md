# Authority-inert note: Lean kernel for six-block shifted three-arm packing

Status: frozen Lean formalization for hostile review.  This report and its two
isolated Lean modules are not ProofGraph authority nodes, campaign records,
claim closures, or a universal graceful-spider theorem.  They formalize only
the explicit-witness packing kernel from the reviewed round-22 paper note.

## 1. Reviewed input and exact boundary

The formalization is bound to the frozen paper construction

```text
runtime/spider_universal_round22/shifted_three_arm_six_block_packing.md
11461 bytes
SHA-256 7907d2b12cd0e992afbaab0879c69434000ef259466e56f298e7b578bfe2202c
```

and its standalone replay checker

```text
/tmp/shifted_three_arm_six_block_audit.py
10249 bytes
SHA-256 14039d6ea12be659deb21a8792c7d5027d7475f8f067313fccad6ad2b87a09b8
```

The Lean theorem begins after the three endpoint-alpha paths have been
supplied.  It neither asserts nor axiomatizes the endpoint-existence theorem
of Cattell.  The quantified LOW/HIGH arithmetic bands and their
congruence-dependent punctures remain paper-level corollaries; the residual
set and all exploratory templates remain outside Lean.

## 2. Explicit endpoint-alpha API

The new structure

```lean
EndpointAlphaPathWitness (n ell root : Nat)
```

contains a root-to-leaf list `values` together with:

- `1 <= ell < n`;
- length `n` and first label `root`;
- labels exactly `0,...,n-1`;
- `AlphaAcrossCut (ell-1) values`; and
- internal differences exactly `1,...,n-1`.

Thus `0,...,ell-1` is the canonical low class and `ell,...,n-1` is the
canonical high class.  The structure is an explicit finite witness.  It does
not hide an endpoint-existence premise, a choice function over all orders, or
a literature theorem.

## 3. Formal transport kernel

For low/high block starts `a,b`, Lean defines

```text
T(x) = a+x             when x<ell,
T(x) = b+(x-ell)       when ell<=x,
D    = b-a-ell.
```

The constructor requires `a+ell<=b`, which is the formal version of the low
block preceding the high block.  The public transport lemmas prove:

1. the translated path labels permute the two canonical blocks
   `[a,a+ell-1]` and `[b,b+n-ell-1]`;
2. every alpha-crossing edge satisfies
   `|T(x)-T(y)|=|x-y|+D`;
3. the complete internal-difference list is the original list mapped by
   `delta |-> delta+D`; and
4. the translated internal differences permute the interval
   `[D+1,D+n-1]`.

These are symbolic theorems over natural numbers and lists.  No finite census,
search timeout, or unchecked evaluator enters their proofs.

## 4. Exact finite packing hypotheses

The two final hypotheses are deliberately visible `ExactRange` statements.

`SixBlockLabelPacking` states that the six canonical low/high intervals of
the three paths, grouped in an order-insensitive list, contain exactly once
every nonhub label

```text
gap+1, ..., gap+(n0+n1+n2).
```

Together with `a_i+ell_i<=b_i`, this is the formal finite-list version of six
blocks tiling the shifted label interval in any order with `L_i` before `H_i`.

`SixBlockDifferencePacking` states that each of the three canonical internal
intervals `[D_i+1,D_i+n_i-1]`, followed by its translated root label, jointly
contains exactly once every difference

```text
1, ..., n0+n1+n2.
```

Because `ExactRange` is permutation-invariant, this interleaved presentation
is equivalent to putting all three internal intervals first and the three
root differences last.  It is precisely the post-witness form of the paper
conditions that the internal intervals be disjoint subsets of the full range
and that the three translated roots biject with their complement.

## 5. Promoted theorem

The semantic output

```lean
ShiftedThreeArmBlock n0 n1 n2 gap
```

contains three arms of the stated lengths, nonhub labels exactly
`gap+1,...,gap+Q`, and hub-root-inclusive differences exactly `1,...,Q`, where
`Q=n0+n1+n2` and the hub is implicit with label zero.

The explicit constructor is

```lean
shiftedThreeArmBlock_of_sixBlockPacking
```

and the proposition-valued wrapper is

```lean
exists_shiftedThreeArmBlock_of_sixBlockPacking
```

They take three `EndpointAlphaPathWitness` objects, three low-before-high
inequalities, one `SixBlockLabelPacking` proof, and one
`SixBlockDifferencePacking` proof.  The proof maps the three witness paths,
uses the public transport lemmas on every internal edge, exposes each mapped
head as its hub-root difference, and transfers the two exact packing
identities to the final three-arm lists.

The terminology is intentionally shifted/gapped.  For `gap>0`, the returned
object is a building block and is not, by itself, a conventional graceful
labeling whose vertex labels are `0,...,Q`.

## 6. Hostile audit surface

The isolated audit imports only the new main module and checks the complete
public API.  It constructs six explicit endpoint-alpha witnesses and
definitionally reconstructs both reviewed paper certificates.

### LOW certificate

For `(n0,n1,n2;gap)=(4,6,8;0)`, with offsets `(6,0,10)` and root differences
`(6,10,18)`, Lean reduces the three output arms to

```text
[6,13,5,14]
[10,9,11,8,12,7]
[18,1,17,2,16,3,15,4]
```

and proves exact nonhub labels `1,...,18` and exact hub-root-inclusive
differences `1,...,18`.

### HIGH certificate

For `(n0,n1,n2;gap)=(5,5,5;4)`, with offsets `(5,10,0)` and root differences
`(10,5,15)`, Lean reduces the output arms to

```text
[10,16,9,17,8]
[5,19,6,18,7]
[15,11,14,12,13]
```

and proves exact nonhub labels `5,...,19` and exact differences `1,...,15`.
This probe exercises a genuinely positive shifted gap.

### Mutation rejection

Four independent negative probes are present:

1. moving one LOW high-block start down by one duplicates a label and removes
   another, so the label packing check returns `false`;
2. changing the first LOW prescribed root from canonical label `1` to `0`
   duplicates root difference `5` and removes root difference `6`, so the
   difference packing check returns `false`;
3. a label-preserving local permutation is proved not to cross the alpha cut;
   and
4. the same local permutation fails the exact internal-difference check.

These mutations audit the stated hypotheses; they make no nonexistence claim
about any shifted block or spider.

## 7. Axiom and source hygiene

The audit prints the axiom surface of both transport lemmas, the constructor,
and its existence wrapper.  Lean reports only its standard foundations
`propext`, `Classical.choice`, and `Quot.sound`; the files declare no new
axioms.

A case-insensitive source scan over both files found no occurrence of
`sorry`, `admit`, `axiom`, `native_decide`, or `unsafe`.  `git diff --check`
passed for both paths.

## 8. Reproducible builds

The retained workspace passed:

```text
cd spider_universal_lean_pack
lake build -KwarningAsError=true \
  ProofGraphSpiderUniversal.ShiftedThreeArmSixBlockPacking \
  ProofGraphSpiderUniversal.ShiftedThreeArmSixBlockPackingAudit

lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/ShiftedThreeArmSixBlockPacking.lean

lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/ShiftedThreeArmSixBlockPackingAudit.lean
```

A separate source-only copy of `spider_pack` and
`spider_universal_lean_pack` excluded every inherited `.lake` directory and
ran the same warning-as-error `lake build`.  It rebuilt all 26 required jobs
and ended with `Build completed successfully (26 jobs)`.  Post-build SHA-256
comparison confirmed that its two source files were byte-identical to the
retained sources.

## 9. Frozen Lean outputs

| Path | Bytes | SHA-256 |
|---|---:|---|
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeArmSixBlockPacking.lean` | 17,003 | `b786edd7fd068c31d6c8a991cf5fba7df49dfadebff32e5eafbc1246702a56c4` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeArmSixBlockPackingAudit.lean` | 6,300 | `fd8d65505c44f6b001b55d8f6e97b75f179f3a2f3fdb09f00ff2870738c73d51` |

The modules are additive and isolated.  Neither is imported by a shared
umbrella module.

## 10. Explicit nonclaims

This checkpoint does not formalize or claim:

- Cattell's endpoint-alpha path existence theorem or its sole omitted depth;
- the LOW or HIGH sufficient bands, their arithmetic simplifications, or
  their punctures;
- any repair of a puncture or classification of the two-template residual;
- a universal shifted-gap three-arm theorem or the TopThree-root normal form;
- hub-zero gracefulness of every five-arm spider;
- gracefulness of every six-arm spider; or
- any new ProofGraph authority, campaign, or closure status.

It proves exactly the reusable conditional six-block transport and assembly
kernel once three explicit endpoint-alpha witnesses and the two finite exact
packing identities are supplied.
