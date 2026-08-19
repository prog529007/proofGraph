# Authority-inert note: Lean checkpoint for shifted `S(2,2,e)` blocks

Status: frozen Lean formalization for hostile review.  This report and its two
isolated Lean modules are not ProofGraph authority nodes, campaign records,
claim closures, or a universal graceful-spider theorem.  They formalize the
reusable shifted-alpha tail kernel and the stated start-two/start-three
consequences below.

## 1. Exact reviewed input boundary

The checkpoint is bound to these exact paper/replay bytes:

```text
runtime/spider_universal_round26/shifted_22e_start_two_three_completion.md
10628 bytes
SHA-256 ffec9f69b2c9a0042967e823a5e99aa4ab9dea810ac349cfbefd9d8a7e2ce4dc

/tmp/proofgraph_shifted_22e_audit.py
13714 bytes
SHA-256 bfc114fb8408f6712ef1b6ab09c27d5a85fc789d5b325c68033a55c8b053a1d9

PASS finite_rows=48 finite_edges=856 alpha_bases=2 tail_examples=9 orientation_checks=96 certificate_mutations=48 report_mutations=7
```

The Lean source does not import the report, replay script, search binary, or
SAT code.  The certificate lists copied into Lean are checked by the kernel's
existing executable-to-propositional `checkExactRange_sound` bridge.

The paper note proves both starts unconditionally by invoking the published
arbitrary-endpoint graceful-path theorem.  This Lean checkpoint deliberately
does not formalize or axiomatize that literature theorem.  Consequently, the
formal start-three conclusion below is conditional; the stronger
paper-level unconditional start-three statement remains outside Lean.

## 2. Shifted-alpha semantic object

The new structure

```lean
ShiftedThreeArmAlphaBlock n0 n1 n2 gap cut
```

extends the existing `ShiftedThreeArmBlock`.  It therefore contains three
arms of lengths `n0,n1,n2`, nonhub labels exactly

```text
gap+1, ..., gap+(n0+n1+n2),
```

and hub-root-inclusive differences exactly

```text
1, ..., n0+n1+n2.
```

It additionally records that the first shifted label is at most `cut`, that
`cut` is below the top of the shifted interval, and that every edge on each
hub-to-leaf arm crosses `cut`.  The lower bound is intentionally
`gap+1 <= cut`, not merely `gap <= cut`: together with the upper bound, this
places the cut inside the old label interval; the fresh interval lies inside
the enlarged label interval.

## 3. Generic two-orientation tail kernel

For an extension of length `T`, Lean defines

```text
raise(x) = x       if x <= cut,
raise(x) = x + T   if cut < x,
fresh(y) = y + cut + 1.
```

The public transport lemmas prove that:

1. every old alpha-crossing edge difference `d` becomes `d+T`;
2. the raised old labels together with a translated graceful path fill the
   enlarged shifted label interval exactly; and
3. the fresh path's internal differences together with the joining edge fill
   `1,...,T`, while the raised old edges fill
   `T+1,...,T+n0+n1+n2`.

The general constructor is

```lean
ShiftedThreeArmAlphaBlock.extendArm2WithEndpoint
```

It takes an explicit graceful path on `T` vertices, the selected old leaf,
and the one exact joining-difference equation.  It returns

```lean
ShiftedThreeArmBlock n0 n1 (n2+T) gap.
```

Two public wrappers discharge the seam equation symbolically:

```lean
ShiftedThreeArmAlphaBlock.extendArm2Low
ShiftedThreeArmAlphaBlock.extendArm2High
```

For positive seam `h <= T`, the low wrapper uses old leaf
`cut+1-h` and graceful-path endpoint `T-h`; the high wrapper uses old leaf
`cut+h` and endpoint `h-1`.  Both orientations are genuinely exercised by
the audit.

## 4. Exact start-two theorem

The high-leaf base

```lean
shiftedTwoTwoStartTwoHighAlphaBase :
  ShiftedThreeArmAlphaBlock 2 2 9 1 7
```

has arms

```text
[10,3]
[13,2]
[12,4,8,7,9,6,11,5,14]
```

and seam seven.  This is the round-26 high-orientation audit row, promoted to
the formal base.  The existing kernel theorem
`endpointSixGracefulFamily_closed` supplies a graceful path beginning at six
for every length `T>=7`.  The high wrapper therefore covers every
`e=9+T>=16`.

The compact checked table retains exactly the 14 round-26 certificates
`e=2,...,15`.  The six later start-two paper rows `e=16,...,21` are valid but
redundant under this earlier high-tail threshold, so they are not duplicated
in Lean.  The resulting unconditional theorem is

```lean
shiftedTwoTwo_startTwo_all (e) (2 <= e) :
  Nonempty (ShiftedThreeArmBlock 2 2 e 1)
```

Thus every `S(2,2,e)`, `e>=2`, has a start-two shifted block, entirely from
kernel-checked inputs already present in the repository.

## 5. Exact conditional start-three theorem

The low-leaf base

```lean
shiftedTwoTwoStartThreeLowAlphaBase :
  ShiftedThreeArmAlphaBlock 2 2 20 2 14
```

has arms

```text
[22,3]
[24,4]
[23,9,20,7,25,8,17,14,15,13,18,6,21,11,19,12,16,10,26,5]
```

and seam ten.  The checked table retains all 28 start-three certificates
`e=2,...,29`.

The exact remaining input is exposed as

```lean
EndpointNineGracefulPathFamily :=
  forall n, 10 <= n ->
    exists values, IsInteriorEndpointGracefulPermutation n 9 values.
```

Reflection turns such an endpoint-nine path of length `T>=10` into the
endpoint `T-10` needed by the low wrapper.  This yields

```lean
shiftedTwoTwo_startThree_all_of_endpointNineFamily
```

for every `e>=2`.  The module also proves

```lean
interiorEndpointFamily_implies_endpointNineGracefulPathFamily
```

by checking the boundary length-ten Walecki row
`[9,0,8,1,7,2,6,3,5,4]` directly and applying
`InteriorEndpointGracefulPathFamily` only for the genuinely interior lengths
`n>=11`.  The final adapter is

```lean
shiftedTwoTwo_startThree_all_of_interiorEndpointFamily.
```

Neither endpoint-family proposition is asserted as a theorem without a
premise.  In particular, there is no hidden axiom closing endpoint nine.

## 6. Audit and mutations

The isolated audit checks the key public API and definitionally
reconstructs both first tail values.

For start two at `e=16`, the high wrapper produces

```text
[17,3]
[20,2]
[19,4,15,7,16,6,18,5,21,14,8,13,9,12,10,11]
```

with exact labels `2,...,21` and differences `1,...,20`.

For start three at `e=30`, the low wrapper produces

```text
[32,3]
[34,4]
[33,9,30,7,35,8,27,14,25,13,28,6,31,11,29,12,26,10,36,5,
 15,24,16,23,17,22,18,21,19,20]
```

with exact labels `3,...,36` and differences `1,...,34`.

The audit probes start-two values `2,15,16,1000`; conditional start-three
values `2,29,30`; and the interior-family adapter at `1000`.  Four independent
negative checks reject:

1. a duplicated/missing start-two label;
2. a label-preserving long-arm swap with a bad difference set;
3. two consecutive high-side labels that violate alpha crossing; and
4. a duplicated/missing endpoint-nine label.

These mutations audit the predicates only; they are not nonexistence claims.

## 7. Axiom and source hygiene

The audit prints the axiom surface of the label/difference transport, all
three tail constructors, both exact bases, the endpoint adapter, both final
families, and both explicit audit constructions.  Lean reports only its
standard foundations `propext`, `Classical.choice`, and `Quot.sound`.
There is no `sorryAx` and the files declare no new axioms.

A source scan over the two new modules found no proof command or declaration
using `sorry`, `admit`, `axiom`, `native_decide`, or `unsafe`.
`git diff --check` passed for both paths.

## 8. Reproducible builds

The retained workspace passed:

```text
cd spider_universal_lean_pack
lake build -KwarningAsError=true \
  ProofGraphSpiderUniversal.ShiftedTwoTwoCompletion \
  ProofGraphSpiderUniversal.ShiftedTwoTwoCompletionAudit

lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/ShiftedTwoTwoCompletion.lean

lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/ShiftedTwoTwoCompletionAudit.lean
```

A separate source-only copy of `spider_pack` and
`spider_universal_lean_pack` excluded every inherited `.lake` directory and
ran the warning-as-error build.  It rebuilt all 27 required jobs and ended
with `Build completed successfully (27 jobs)`.  Its two source hashes matched
the retained sources exactly.

## 9. Frozen Lean outputs

| Path | Bytes | SHA-256 |
|---|---:|---|
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoTwoCompletion.lean` | 34,193 | `3ac98126b1827f1a0380f68fa0f7cecef9d6e8d285d02c7cd4caf2069fd76f13` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoTwoCompletionAudit.lean` | 7,399 | `4a18c8c41159b5f0af9fbf4048d087d7319e61de07c7a2ba765242f45cfe8b89` |

The modules are additive and isolated.  Neither is imported by a shared
umbrella module, test suite, campaign runner, or authority layer.

## 10. Explicit nonclaims

This checkpoint does not formalize or claim:

- the published arbitrary-endpoint graceful-path theorem;
- an unconditional Lean proof of `EndpointNineGracefulPathFamily`;
- the paper note's stronger unconditional start-three conclusion;
- a shifted `S(2,2,e)` theorem for any start other than two or three;
- the observed period-three TopThree pattern or an arbitrary-start theorem;
- a universal shifted three-arm construction;
- any new five-arm frontier coverage (the start-three splice only recovers an
  already closed one-outlier ray);
- hub-zero gracefulness of every five-arm spider;
- gracefulness of every six-arm spider; or
- any ProofGraph authority, campaign, or closure mutation.

It proves exactly the generic endpoint-controlled two-orientation tail
constructor, the unconditional start-two family, and the start-three family
under the explicitly displayed endpoint-nine (or stronger interior-endpoint)
premise.
