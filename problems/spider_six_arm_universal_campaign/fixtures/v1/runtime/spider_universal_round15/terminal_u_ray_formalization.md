# Round-15 authority-inert Lean formalization: the complete `U_n=(2,2,3,4,n)` ray

Date: 2026-08-15 UTC

## Status and exact result

This is an authority-inert formalization report. It creates no ProofGraph
record, attempt, validation, activation, closure, claim-status update, or
typed-frontier revision. It changes no root claim.

```text
authority=false
claim_status=null
proofgraph_records=0
proofgraph_attempts=0
```

The new isolated Lean module proves constructively:

```text
terminalURay_hubZero
    (n : Nat) (lower : 4 <= n) :
    exists certificate : GracefulCertificate,
      IsHubZeroGraceful (terminalURaySpider n lower) certificate
```

where `terminalURaySpider n lower` has sorted arm lengths exactly
`[2,2,3,4,n]`. Thus every five-arm spider `S(2,2,3,4,n)`, `n>=4`, has a
graceful labeling whose hub is literally zero.

For `4<=n<=18`, fifteen displayed certificates are reduced directly by the
kernel. For `n>=19`, the proof puts `q=n-11`, consumes the already-closed
theorem `endpointSevenGracefulFamily_closed q`, and joins its endpoint-seven
graceful permutation to the reviewed fixed crack. The large certificate is
only hub-zero graceful. No theorem says it is TopFive.

The result closes only this exact ray. It does not close the `a0=2` terminal
face, `FiveArmHubZeroPremise`, or the universal six-arm theorem.

## Frozen input and new exact bytes

The reviewed mathematical input was

| artifact | bytes | SHA-256 |
|---|---:|---|
| `runtime/spider_universal_round15/terminal_u_ray_hubzero.md` | 13,330 | `2faf5052424e06d77cd161a09f90e82a5a5c58181891c783fd83143a67c08d8c` |

The inherited endpoint theorem and the structurally analogous long-tail
module were

| artifact | bytes | SHA-256 |
|---|---:|---|
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointSevenFamily.lean` | 15,901 | `5930b0336e09638676b7f0c84cc997c4e917f5c30aadf1fa4cc60410bbfdbd3e` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TerminalBoundaryLongTail.lean` | 23,789 | `71eeb2feeedb5fd02dc1578e32b6665906c9e7c53bd834ae137d6dab1f294094` |

The new files are

| artifact | lines | bytes | SHA-256 |
|---|---:|---:|---|
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TerminalURay.lean` | 548 | 21,825 | `1cf23addd235c0a5c23c2aa6415155caf62540b88bcbc4bfd251d9f204e7ff06` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TerminalURayAudit.lean` | 115 | 4,021 | `a0249f4da52234ee7bc2acf13e136aea3d5adc9682b5e41bef26932e45cfe87c` |

No test, shared documentation file, umbrella import, or campaign artifact was
edited by this formalization worker.

## Exported theorem surface

The module exports the exact sorted spider and its arithmetic:

```text
terminalURaySpider
terminalURaySpider_armLengths
terminalURaySpider_edgeCount
```

The finite interval is represented by

```text
terminalURaySmallCertificate
terminalURay_small_hubZero
```

The symbolic crack surface is

```text
terminalURayTranslate
terminalURayBlock0 ... terminalURayBlock4
terminalURayPrefix
terminalURayLargeCertificate
terminalURay_fixedLabels_perm
terminalURayTranslate_labels
terminalURayTranslate_differences
terminalURayTranslate_head
terminalURayFixedDifferences
terminalURay_fixedDifferences_perm
terminalURay_pathDifferences
```

The quantified bridge and closed family are

```text
terminalURay_of_endpointSeven
terminalURay_large_hubZero
terminalURay_nineteen_hubZero
terminalURay_hubZero
```

There is no exported residual-membership, old-family separation, TopFive,
terminal-face exhaustion, five-arm-premise, or universal-root theorem.

## Finite kernel certificates

`terminalURaySmallCertificate` contains exactly the fifteen paper
certificates for `n=4,...,18`, in the deterministic hub-first, contiguous-arm
layout expected by `FiveArmSpider`. Each private singleton theorem is

```text
exact <rfl, checkExactRange_sound _ _ _ rfl,
  checkExactRange_sound _ _ _ rfl>
```

so Lean computes the hub head, complete label range, and complete edge-
difference range directly. `terminalURay_small_hubZero` uses arithmetic to
split an arbitrary `4<=n<=18` into those fifteen cases. No solver status or
external certificate checker appears in the proof term.

## Symbolic large construction

For `q>=8`, an endpoint-seven permutation `values` has length `q`, labels
`0,...,q-1`, head seven, and consecutive differences `1,...,q-1`. The Lean
definition

```text
terminalURayTranslate values = values.map (fun value => value+11)
```

therefore uses exactly `11,...,q+10`, begins at 18, and preserves all tail
differences.

The four fixed blocks and long prefix are definitionally

```text
[q+22,1]
[q+20,2]
[q+19,4,q+21]
[q+16,8,q+13,3]
[q+14,7,q+11,10,q+12,9,q+15,6,q+17,5,q+18]
```

with the translated tail appended to the last row. The label proof constructs
an explicit `List.Perm` between the fixed labels and

```text
canonicalRange 1 10 ++ canonicalRange (q+11) 12.
```

It then inserts the translated interval `canonicalRange 11 q` and proves the
whole non-hub label range `canonicalRange 1 (q+22)`.

Including each hub edge and the seam from `q+18` into translated head 18, the
fixed difference list has offsets

```text
22,21,20,18,19,15,17,16,8,5,10,14,7,4,1,2,3,6,9,11,12,13,0.
```

`terminalURay_fixedDifferences_perm` proves that this is exactly
`canonicalRange q 23`, namely `q,...,q+22`. Appending the endpoint-seven tail
differences `1,...,q-1` yields `1,...,q+22`. The five block lengths reduce to
`2,2,3,4,q+11`, so `fiveBlockCertificate_hubZero` supplies the exact spider
certificate.

For arbitrary `n>=19`, `terminalURay_large_hubZero` proves `q=n-11>=8`,
obtains `values` from `endpointSevenGracefulFamily_closed`, and transports
`q+11=n`. The final theorem splits at `n=18`; it introduces no new premise.

## Audit and hostile mutations

The audit checks every exported proof-bearing declaration and exercises:

* both finite endpoints `n=4` and `n=18`;
* endpoint-family seams `q=8` and `q=9`;
* the exact first large certificate at `n=19`;
* the adjacent `n=20` large construction;
* the existential theorem at `n=1000`; and
* the final unconditional family theorem.

The exact `n=19` certificate is definitionally

```text
[0,30,1,28,2,27,4,29,24,8,21,3,
 22,7,19,10,20,9,23,6,25,5,26,
 18,11,17,12,16,13,15,14].
```

Two independent negative probes are proved in Lean.

1. Swapping low leaves one and two between the two length-two blocks
   preserves the label list but duplicates differences 27 and 28 and removes
   difference 29. The audit derives the impossible `Occurs 29` obligation.
2. Replacing the first label 30 by 29 duplicates label 29 and removes label
   30. The audit derives the impossible `Occurs 30` obligation.

These are falsification checks on the exact construction, not negative claims
about any spider.

## Warning-as-error and source-only builds

The retained workspace passed

```text
lake build -KwarningAsError=true \
  ProofGraphSpiderUniversal.TerminalURayAudit
```

with all 17 jobs successful. A separate source-only copy excluded every
inherited `.lake` directory and ran the same command from

```text
/tmp/proofgraph-terminal-u-isolated-20260815-O8JOww/
  spider_universal_lean_pack
```

It rebuilt all 17 jobs successfully. Post-build SHA-256 comparison confirmed
that the isolated source and audit were byte-identical to the retained files.

Direct source scans found no `native_decide`, `sorry`, `admit`, declared
`axiom`, or `unsafe` definition. `git diff --check` passed for both new Lean
files and this report.

The audit's `#print axioms` results are exactly within the standard inherited
surface:

```text
terminalURay_small_hubZero:
  [propext, Quot.sound]
terminalURay_pathDifferences:
  [propext, Quot.sound]
all other audited exported theorems:
  subset of [propext, Classical.choice, Quot.sound].
```

No project-specific axiom or unproved proposition is introduced.

## Exact nonclaims

1. The quantified large certificate is hub-zero graceful but is not asserted
   TopFive; its roots are not the five largest labels.
2. The paper report's residual and old-family separations are not formalized
   here and do not become authority through this module.
3. Closing `U_n` does not make either terminal stratum finite and supplies no
   recurrence for profiles with several independently unbounded arms.
4. No retained typed frontier, ProofGraph campaign, or claim status is
   changed.
5. `FiveArmHubZeroPremise` and the universal six-arm theorem remain open.

The correct successor is another exact terminal subfamily or a recurrence
that covers an unbounded multi-parameter region. This formalization should be
reviewed and integrated as one isolated positive theorem, never as root
closure.
