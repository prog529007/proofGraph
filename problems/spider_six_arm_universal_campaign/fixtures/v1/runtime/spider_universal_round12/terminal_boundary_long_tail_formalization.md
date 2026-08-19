# Round-12 authority-inert Lean formalization: the complete long-tail family

Date: 2026-08-15 UTC

## Authority boundary

This report records a kernel-checked mathematical formalization. It is not a
ProofGraph evidence receipt, validation receipt, activation, closure, or
claim-status update. This node created no ProofGraph records or attempts and
did not edit any core, test, typed-frontier, campaign, umbrella, or shared
documentation file.

```text
authority=false
claim_status=null
proofgraph_records=0
proofgraph_attempts=0
```

The exact retained conclusion is

```lean
theorem terminalBoundaryLongTail_hubZero
    (n : Nat) (lower : 4 ≤ n) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (terminalBoundaryLongTailSpider n lower) certificate
```

where `terminalBoundaryLongTailSpider n lower` has sorted arm lengths exactly
`[2,2,3,3,n]`. Thus every member of the family

```text
L_n = (2,2,3,3,n),  n >= 4
```

now has an unconditional kernel-checked hub-zero certificate.

This does not prove that the symbolic large certificate is TopFive. It does
not prove any residual-set separation, terminal-boundary exhaustion,
`FiveArmHubZeroPremise`, or the universal six-arm theorem.

## Frozen inputs and outputs

| Path | Bytes | SHA-256 |
|---|---:|---|
| `runtime/spider_universal_round11/topfive_terminal_boundary_long_tail.md` | 12,268 | `5588a075450ab3a794d9acb3a67365491af18eeced33be72a804f4aa6854e6ba` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointSevenFamily.lean` | 15,901 | `5930b0336e09638676b7f0c84cc997c4e917f5c30aadf1fa4cc60410bbfdbd3e` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/WaleckiCuts.lean` | 59,527 | `8aeb16b82ffc411baaef3e66a0ce60f7c82f0ea8d8045fc25bdc4a8efb7df084` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TerminalBoundaryLongTail.lean` | 23,789 | `71eeb2feeedb5fd02dc1578e32b6665906c9e7c53bd834ae137d6dab1f294094` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TerminalBoundaryLongTailAudit.lean` | 4,512 | `83d998c85091e3ac64d191cf98e9c26655a0258f415813d6a7b4b5cae376c232` |

## Proof decomposition

### Finite interval

`terminalBoundaryLongTailSmallCertificate` contains the fifteen complete
certificates displayed in the reviewed discovery report, for every
`4 <= n <= 18`. Each certificate is checked separately against the exact
numeric five-arm graph semantics: hub label zero, every vertex label exactly
`0,...,n+10`, and every edge difference exactly `1,...,n+10`. The public
theorem `terminalBoundaryLongTail_small_hubZero` dispatches over those fifteen
independent kernel checks.

### Symbolic crack

For `n >= 19`, put `q=n-11`, so `q>=8`. Given an endpoint-seven graceful
permutation of `0,...,q-1`, translate it by ten and attach it to the fixed
blocks

```text
[q+21,1]
[q+15,3]
[q+16,5,q+18]
[q+19,2,q+20]
[q+14,4,q+13,6,q+12,7,q+11,8,q+10,9,q+17] ++ translated_tail.
```

The formal proof establishes separately that:

- the fixed labels permute the nine low labels `1,...,9` and the twelve high
  labels `q+10,...,q+21`;
- the translated tail is exactly the middle interval `10,...,q+9`;
- the fixed hub, crack, and seam differences permute `q,...,q+21`;
- the tail differences permute `1,...,q-1`;
- the five block lengths are exactly `(2,2,3,3,q+11)`.

`fiveBlockCertificate_hubZero` then transports those two exact permutations
into the deterministic `FiveArmSpider` semantics. The reusable bridge is
`terminalBoundaryLongTail_of_endpointSeven`. The unbounded theorem invokes
only the already-kernel-closed theorem `endpointSevenGracefulFamily_closed`;
there is no external theorem axiom or search inference in this module.

The seam theorem `terminalBoundaryLongTail_nineteen_hubZero` explicitly uses
endpoint-seven length `q=8`. The audit also instantiates `q=9`, checks that the
`q=8` constructor reduces to the exact displayed n=19 certificate, and probes
the final theorem at `n=1000` without enumerating a thousand-vertex witness.

## Falsification and audit surface

The audit covers:

- the finite endpoints `n=4` and `n=18`;
- the endpoint-family seams `q=8` and `q=9`;
- the exact ground constructor at `n=19`;
- a large theorem instantiation at `n=1000`;
- a label-preserving low-seam swap, rejected because differences 10 and 17
  repeat while 11 and 16 disappear;
- a duplicate-label mutation, rejected because label 29 disappears.

The audit prints the axioms of every material theorem. The only reported Lean
foundational dependencies are the standard library axioms
`propext`, `Classical.choice`, and `Quot.sound` (some finite-only theorems do
not require `Classical.choice`). No `sorry`, `admit`, declared axiom, unsafe
definition, native-decide escape, or proof-by-search status occurs.

## Build evidence

The retained bytes passed both the current-pack build and an isolated build
copied without any `.lake` directory. The isolated workspace was

```text
/tmp/proofgraph-longtail-isolated-20260815-1fvbcA
```

and ran

```text
lake build ProofGraphSpiderUniversal.TerminalBoundaryLongTail
lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/TerminalBoundaryLongTailAudit.lean
```

The clean module build completed all 16 jobs successfully. The audit then
completed with warnings treated as errors. SHA-256 checks confirmed that both
Lean files in the isolated copy were byte-identical to the retained workspace
files listed above.

## Exact nonclaims

The result closes the particular infinite obstruction `L`; it does not make
the remaining terminal sets finite. In particular, profiles of the forms
`(2,b,c,d,e)` and `(3,3,c,d,e)` can still contain several independently
unbounded coordinates. No recurrence for those general finite cracks is
claimed here, so this formalization does not justify a finite ETA for the
overall universal theorem.
