# Round 5 discovery: every exceptional small `C(p,q)` ray

Date: 2026-08-14 UTC

## Authority boundary

This is free-form mathematical discovery output for one exact successor of the
machine-routed residual `C(p,q)` node.  It creates no ProofGraph proof receipt,
validation, activation, closure, claim-status update, or other authority.  The
only durable output of this worker is this Markdown report.  Search programs,
executables, and undisplayed logs were transient; no hidden witness corpus is
being presented as evidence.

The statements proved here are statements about `C(p,q)`.  The already
formalized generic implication from a `C(p,q)` witness to a hub-zero labeling of
`S(2,2,2,p,q)` is useful downstream, but is not silently folded into the claims
of this report.  This worker did not edit Lean, core code, tests, or project
documentation.

## Exact route and frozen context

The selected route is index 5 (zero based), identifier

```text
residual-s222pq-cpq-construction
```

from the exact round-two plan.  The bindings checked before discovery were:

```text
round-two routing plan
  runtime/spider_universal_second_campaign/frontier.routing.json
  9,565 bytes
  sha256 5708d4593a1957e16232681e3df1cae5710b1973c50f048baafac88b58feec1f

selected route, canonical JSON bytes
  1,006 bytes
  sha256 86c17b7533113eb0262ae9619c21f9f168052cd953ca69c9e003d3d36ef6a3be

declared residual source binding, canonical JSON
  548 bytes
  sha256 17215d8ba249d5752c90b58fe4117bfd66ec03053694def16018d02e7ec185d6

round-two campaign snapshot
  runtime/spider_universal_second_campaign/campaign.snapshot.json
  6,655 bytes
  sha256 82e4819bf8a979b9d7c4dce6702247a29b4f4a3049f5e2c34fe6f63f5996ac8d

bound residual source
  runtime/spider_universal_round2/residual_s222pq.md
  17,656 bytes
  sha256 705d7b26b92071a1afb0d1916d014836d5ee39f3694af4ffad7a7d96f11d6800

bound residual research submission
  sha256 d35e77f80e571fc068e5b756b0da36a6c6e2472a83105830a63df53d060e5920
```

The exact hostile-reviewed predecessor and its formal representation were read
as non-authoritative context:

```text
runtime/spider_universal_round4/residual_cpq_p_ge_4.md
  14,378 bytes
  sha256 0c1ead576f49ca27fac050717518fe1dac099aed11f3811fb2834422f450a282

runtime/spider_universal_round4/residual_cpq_formalization.md
  6,866 bytes
  sha256 f784c4852a92d25c87a7ed2d56bbbd1cec9bfcafd74d8430668ef70c340e4d12

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ResidualCPQ.lean
  44,051 bytes
  sha256 af86a98d1ba6f1881c9277213526ac059b34c3a8d25990a956c13af44abdb745

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ResidualCPQAudit.lean
  2,009 bytes
  sha256 3296e3f788373852a644a449ceabc118588d118e88d647918b6a796053299e23
```

For the tail theorem, the reviewed fixed-endpoint work and its primary-source
audit were also read:

```text
runtime/spider_universal_round4/endpoint_ten_family.md
  8,557 bytes
  sha256 b54797af2c73a4e997d990f3932d478032f2caabdaa6ba2ce92514e6c275d504

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointTenFamily.lean
  47,721 bytes
  sha256 f3c9d3f8c2d028926897e1403f6020646346dade10dcf441b5009f57599133ab
```

## Exact target and result

For `p<=q`, put `n=p+q`.  The routed sufficient construction `C(p,q)` asks for
ordered blocks `P,Q` of lengths `p,q` which partition

```text
V_n = {4,5,...,n+2} union {n+5}
```

and whose two hub-started difference lists partition

```text
D_n = {1,2,...,n-1} union {n+1}.
```

The predecessor left exactly

```text
p in {5,6,7,8,10,11,12,13},  q>=p
```

among the small fixed `p` values.  This report proves all eight rays.  The exact
small exceptional set is therefore empty.  The broader routed frontier is not
empty: the predecessor's `p>=26, q>=p` region remains untouched here.

## The endpoint input, kept explicit

Write `E_e(r)` for the statement that a graceful permutation of
`{0,...,r-1}` exists whose first entry is `e`.  The construction below consumes
only

```text
E_7(r)  for r>=8,
E_10(r) for r>=11.
```

This is the zero-indexed form of Gvozdjak's Lemma 2.2.1: for a path on `r`
vertices and any `m` with `1<=m<=r`, there is a graceful labeling assigning
`m` to an endpoint.  Take `m=8` or `m=11`, subtract one from all labels, and
orient that endpoint first.  The reviewed endpoint report above records the
official SFU thesis scan and the exact source statement.  This report does not
pretend that the full arbitrary-endpoint theorem has been formalized in Lean.

There is a narrower formal cross-check: `EndpointTenFamily.lean` independently
closes the fixed endpoint-10 family for lengths at least 12.  Thus all even-tail
instances with `r>=12` also have a kernel-checked supplier; the seam case
`r=11` is covered by the explicit Walecki row
`[10,0,9,1,8,2,7,3,6,4,5]`.  The odd endpoint-7 family remains an explicit
published-theorem input at this stage.

## Two shared fixed-crack kernels

The eight formulas are not isolated accidents.  They fall into two parity
kernels.  In each case `H` is a fixed head of the `q`-block and a graceful
permutation of the untouched interval is appended after it.

### Lemma 1: odd fixed-crack constructor

For odd `p` in `{5,7,11,13}`, put `k=16-p` and `r=q-k=n-16`.
If `n>=24` and `E_7(r)` holds, the displayed `P,H` row witnesses `C(p,q)`
after the endpoint tail is appended.  Indeed, the rows have lengths `p,k` and
satisfy, by direct expansion,

```text
labels(P) union labels(H)
  = {4,5,...,10} union {n-5,n-4,...,n+2} union {n+5},

hubDifferences(P) union hubDifferences(H)
  = {n-15,n-14,...,n-1} union {n+1},

last(H) = n+2.
```

Here `hubDifferences(H)` means the hub edge to the first entry followed by the
internal differences, not a join from `P`.  The untouched labels form the
interval `{11,...,n-6}`, of length `r`.  Choose an `E_7(r)` permutation and add
11 to every entry.  The resulting tail starts at 18 and has internal
differences `{1,...,r-1}`.  Since

```text
|(n+2)-18| = n-16 = r,
```

the join supplies the only missing difference.  Therefore `Q=H++tail` has
length `q`, and `P,Q` witness `C(p,q)`.  The seam `n>=24` is exactly what makes
`r>=8`, so endpoint 7 belongs to the tail label range.

### Lemma 2: even fixed-crack constructor

For even `p` in `{6,8,10,12}`, put `k=17-p` and `r=q-k=n-17`.
If `n>=28` and `E_10(r)` holds, the displayed `P,H` row witnesses `C(p,q)`
after the endpoint tail is appended.  Direct expansion of every even row gives

```text
labels(P) union labels(H)
  = {4,5,...,11} union {n-5,n-4,...,n+2} union {n+5},

hubDifferences(P) union hubDifferences(H)
  = {n-16,n-15,...,n-1} union {n+1},

last(H) = n+5.
```

The untouched interval is `{12,...,n-6}`, of length `r`.  Translate an
`E_10(r)` permutation by 12.  It starts at 22, so the join is

```text
|(n+5)-22| = n-17 = r.
```

Again the tail internal differences are `{1,...,r-1}`, completing `D_n`
exactly.  The seam `n>=28` is exactly `r>=11`.

### Exact formula rows and seams

The notation `q+c` has its literal integer meaning.  There is no modular or
asymptotic shorthand in this table.

| `p` | `k=length(H)` | `P` | `H` | symbolic seam |
|---:|---:|---|---|---:|
| 5 | 11 | `[q+6,9,q+2,6,q+10]` | `[q+3,8,q,10,q+1,7,q+5,4,q+4,5,q+7]` | `q>=19` |
| 6 | 11 | `[q+7,5,q+8,7,q+3,4]` | `[q+4,9,q+2,10,q+1,11,q+5,8,q+6,6,q+11]` | `q>=22` |
| 7 | 9 | `[q+8,4,q+7,5,q+6,6,q+12]` | `[q+5,7,q+4,8,q+3,9,q+2,10,q+9]` | `q>=17` |
| 8 | 9 | `[q+9,5,q+10,7,q+7,10,q+5,4]` | `[q+6,8,q+4,11,q+3,9,q+8,6,q+13]` | `q>=20` |
| 10 | 7 | `[q+11,5,q+12,7,q+9,10,q+5,11,q+7,4]` | `[q+8,8,q+6,9,q+10,6,q+15]` | `q>=18` |
| 11 | 5 | `[q+12,4,q+11,5,q+8,10,q+6,9,q+10,6,q+16]` | `[q+9,7,q+7,8,q+13]` | `q>=13` |
| 12 | 5 | `[q+13,5,q+14,8,q+12,7,q+8,11,q+7,9,q+11,4]` | `[q+10,10,q+9,6,q+17]` | `q>=16` |
| 13 | 3 | `[q+14,4,q+13,5,q+11,6,q+8,10,q+9,9,q+10,7,q+18]` | `[q+12,8,q+15]` | `q>=13` |

This is also the useful recurrence-level description: raising `p` by two moves
the prescribed zero crack two positions through a fixed-size 17-vertex odd
kernel class or 18-vertex even kernel class.  The concrete paths differ by row,
but the untouched middle interval and the low-difference tail keep exactly the
same form in terms of `n`.

## Explicit bases below the seams

The formulas cover `n>=24` in the odd rows and `n>=28` in the even rows.  The
following 66 rows are the complete finite complement.  Each line is a full
`C(p,q)` certificate, not a search-success reference: start both displayed
blocks at hub label zero, then sort their entries and their resulting edge
differences against `V_n,D_n`.

```text
p=5 q=5: P=[11, 4, 12, 6, 15]; Q=[5, 9, 8, 10, 7]
p=5 q=6: P=[12, 4, 13, 6, 16]; Q=[5, 11, 7, 10, 8, 9]
p=5 q=7: P=[13, 4, 14, 6, 17]; Q=[7, 12, 8, 5, 11, 9, 10]
p=5 q=8: P=[14, 4, 15, 6, 18]; Q=[8, 13, 7, 10, 11, 9, 5, 12]
p=5 q=9: P=[15, 4, 16, 6, 19]; Q=[9, 14, 7, 13, 5, 8, 12, 10, 11]
p=5 q=10: P=[16, 4, 17, 6, 20]; Q=[10, 15, 7, 13, 11, 14, 5, 12, 8, 9]
p=5 q=11: P=[17, 4, 18, 6, 21]; Q=[11, 5, 15, 7, 16, 9, 14, 13, 10, 12, 8]
p=5 q=12: P=[18, 4, 19, 6, 22]; Q=[12, 5, 16, 7, 17, 9, 15, 10, 14, 13, 11, 8]
p=5 q=13: P=[19, 4, 20, 6, 23]; Q=[13, 5, 17, 7, 18, 9, 16, 10, 15, 14, 12, 8, 11]
p=5 q=14: P=[20, 4, 21, 6, 24]; Q=[14, 5, 18, 7, 19, 9, 17, 10, 16, 11, 8, 12, 13, 15]
p=5 q=15: P=[21, 4, 22, 6, 25]; Q=[15, 5, 19, 7, 20, 9, 18, 10, 17, 11, 16, 13, 14, 12, 8]
p=5 q=16: P=[22, 4, 23, 6, 26]; Q=[16, 5, 20, 7, 21, 9, 19, 10, 18, 11, 17, 14, 15, 13, 8, 12]
p=5 q=17: P=[23, 4, 24, 6, 27]; Q=[17, 5, 21, 7, 22, 9, 20, 10, 19, 11, 18, 12, 8, 13, 16, 14, 15]
p=5 q=18: P=[24, 4, 25, 6, 28]; Q=[18, 5, 22, 7, 23, 9, 21, 10, 20, 11, 19, 12, 16, 13, 8, 14, 15, 17]
p=6 q=6: P=[13, 4, 14, 6, 17, 10]; Q=[5, 11, 9, 12, 8, 7]
p=6 q=7: P=[14, 4, 15, 6, 18, 10]; Q=[7, 13, 8, 5, 9, 11, 12]
p=6 q=8: P=[15, 4, 16, 6, 19, 10]; Q=[8, 13, 7, 9, 5, 12, 11, 14]
p=6 q=9: P=[16, 4, 17, 6, 20, 10]; Q=[9, 15, 7, 11, 8, 13, 14, 12, 5]
p=6 q=10: P=[17, 4, 18, 6, 21, 10]; Q=[9, 16, 8, 14, 11, 15, 5, 7, 12, 13]
p=6 q=11: P=[18, 4, 19, 6, 22, 10]; Q=[11, 17, 7, 16, 9, 14, 15, 13, 5, 8, 12]
p=6 q=12: P=[19, 4, 20, 6, 23, 10]; Q=[12, 5, 16, 7, 17, 9, 15, 14, 18, 13, 11, 8]
p=6 q=13: P=[20, 4, 21, 6, 24, 10]; Q=[13, 5, 17, 7, 18, 9, 15, 8, 11, 12, 16, 14, 19]
p=6 q=14: P=[21, 4, 22, 6, 25, 10]; Q=[14, 5, 18, 7, 19, 9, 16, 8, 12, 13, 15, 20, 17, 11]
p=6 q=15: P=[22, 4, 23, 6, 26, 10]; Q=[15, 5, 19, 7, 20, 9, 18, 11, 17, 14, 16, 21, 13, 12, 8]
p=6 q=16: P=[23, 4, 24, 6, 27, 10]; Q=[16, 5, 20, 7, 21, 9, 19, 11, 18, 22, 17, 8, 14, 13, 15, 12]
p=6 q=17: P=[24, 4, 25, 6, 28, 10]; Q=[17, 5, 21, 7, 22, 9, 20, 11, 19, 12, 16, 13, 15, 14, 8, 18, 23]
p=6 q=18: P=[25, 4, 26, 6, 29, 10]; Q=[18, 5, 22, 7, 23, 9, 21, 11, 20, 12, 16, 19, 24, 13, 14, 8, 15, 17]
p=6 q=19: P=[26, 4, 27, 6, 30, 10]; Q=[19, 5, 23, 7, 24, 9, 22, 11, 21, 12, 20, 25, 13, 17, 14, 8, 15, 16, 18]
p=6 q=20: P=[27, 4, 28, 6, 31, 10]; Q=[20, 5, 24, 7, 25, 9, 23, 11, 22, 12, 21, 8, 16, 15, 17, 14, 18, 13, 19, 26]
p=6 q=21: P=[28, 4, 29, 6, 32, 10]; Q=[21, 5, 25, 7, 26, 9, 24, 11, 23, 12, 22, 8, 17, 13, 18, 15, 16, 14, 20, 27, 19]
p=7 q=7: P=[15, 4, 16, 6, 19, 10, 5]; Q=[8, 14, 7, 11, 13, 12, 9]
p=7 q=8: P=[16, 4, 17, 6, 20, 10, 15]; Q=[9, 13, 5, 11, 8, 7, 14, 12]
p=7 q=9: P=[17, 4, 18, 6, 21, 10, 16]; Q=[9, 14, 7, 15, 5, 8, 12, 13, 11]
p=7 q=10: P=[18, 4, 19, 6, 22, 10, 17]; Q=[11, 5, 15, 7, 16, 14, 13, 8, 12, 9]
p=7 q=11: P=[19, 4, 20, 6, 23, 10, 18]; Q=[12, 5, 16, 7, 17, 13, 8, 11, 9, 15, 14]
p=7 q=12: P=[20, 4, 21, 6, 24, 10, 19]; Q=[13, 5, 17, 7, 18, 11, 16, 14, 15, 9, 12, 8]
p=7 q=13: P=[21, 4, 22, 6, 25, 10, 20]; Q=[14, 5, 18, 7, 19, 11, 17, 12, 16, 13, 15, 8, 9]
p=7 q=14: P=[22, 4, 23, 6, 26, 10, 21]; Q=[15, 5, 19, 7, 20, 11, 18, 12, 17, 14, 16, 8, 9, 13]
p=7 q=15: P=[23, 4, 24, 6, 27, 10, 22]; Q=[16, 5, 20, 7, 21, 11, 19, 12, 18, 15, 13, 17, 8, 9, 14]
p=7 q=16: P=[24, 4, 25, 6, 28, 10, 23]; Q=[17, 5, 21, 7, 22, 11, 20, 12, 19, 9, 15, 14, 18, 16, 13, 8]
p=8 q=8: P=[17, 4, 18, 6, 21, 10, 16, 7]; Q=[8, 15, 5, 9, 14, 11, 13, 12]
p=8 q=9: P=[18, 4, 19, 6, 22, 10, 17, 7]; Q=[11, 5, 14, 9, 12, 8, 16, 15, 13]
p=8 q=10: P=[19, 4, 20, 6, 23, 10, 18, 7]; Q=[12, 5, 15, 9, 13, 8, 17, 16, 14, 11]
p=8 q=11: P=[20, 4, 21, 6, 24, 10, 19, 7]; Q=[13, 5, 16, 9, 15, 11, 14, 12, 17, 18, 8]
p=8 q=12: P=[21, 4, 22, 6, 25, 10, 20, 7]; Q=[14, 5, 17, 9, 16, 11, 8, 19, 15, 13, 12, 18]
p=8 q=13: P=[22, 4, 23, 6, 26, 10, 21, 7]; Q=[15, 5, 18, 9, 17, 11, 14, 16, 20, 8, 13, 12, 19]
p=8 q=14: P=[23, 4, 24, 6, 27, 10, 22, 7]; Q=[16, 5, 19, 9, 18, 11, 17, 20, 15, 14, 12, 8, 21, 13]
p=8 q=15: P=[24, 4, 25, 6, 28, 10, 23, 7]; Q=[17, 5, 20, 9, 19, 11, 18, 13, 16, 14, 15, 21, 12, 8, 22]
p=8 q=16: P=[25, 4, 26, 6, 29, 10, 24, 7]; Q=[18, 5, 21, 9, 20, 11, 19, 12, 16, 22, 17, 14, 15, 13, 23, 8]
p=8 q=17: P=[26, 4, 27, 6, 30, 10, 25, 7]; Q=[19, 5, 22, 9, 21, 11, 20, 12, 23, 16, 13, 8, 24, 18, 14, 15, 17]
p=8 q=18: P=[27, 4, 28, 6, 31, 10, 26, 7]; Q=[20, 5, 23, 9, 22, 11, 21, 12, 24, 16, 19, 13, 8, 25, 18, 14, 15, 17]
p=8 q=19: P=[28, 4, 29, 6, 32, 10, 27, 7]; Q=[21, 5, 24, 9, 23, 11, 22, 12, 25, 16, 8, 26, 19, 13, 18, 14, 15, 17, 20]
p=10 q=10: P=[21, 4, 22, 6, 25, 10, 20, 7, 19, 5]; Q=[11, 18, 9, 17, 12, 16, 13, 15, 14, 8]
p=10 q=11: P=[22, 4, 23, 6, 26, 10, 21, 7, 20, 5]; Q=[12, 19, 9, 18, 13, 17, 11, 8, 16, 14, 15]
p=10 q=12: P=[23, 4, 24, 6, 27, 10, 22, 7, 21, 5]; Q=[13, 20, 9, 19, 11, 16, 12, 14, 8, 17, 18, 15]
p=10 q=13: P=[24, 4, 25, 6, 28, 10, 23, 7, 22, 5]; Q=[14, 21, 9, 20, 11, 19, 13, 18, 8, 12, 15, 17, 16]
p=10 q=14: P=[25, 4, 26, 6, 29, 10, 24, 7, 23, 5]; Q=[15, 22, 9, 21, 11, 20, 12, 18, 19, 8, 13, 17, 14, 16]
p=10 q=15: P=[26, 4, 27, 6, 30, 10, 25, 7, 24, 5]; Q=[16, 8, 22, 9, 21, 11, 20, 13, 19, 14, 18, 17, 15, 12, 23]
p=10 q=16: P=[27, 4, 28, 6, 31, 10, 26, 7, 25, 5]; Q=[17, 8, 23, 9, 22, 11, 21, 13, 20, 14, 18, 16, 15, 12, 24, 19]
p=10 q=17: P=[28, 4, 29, 6, 32, 10, 27, 7, 26, 5]; Q=[18, 8, 24, 9, 23, 11, 22, 13, 21, 14, 20, 25, 12, 15, 19, 17, 16]
p=11 q=11: P=[23, 4, 24, 6, 27, 10, 22, 7, 21, 5, 18]; Q=[11, 20, 12, 19, 9, 15, 16, 14, 17, 13, 8]
p=11 q=12: P=[24, 4, 25, 6, 28, 10, 23, 7, 22, 5, 19]; Q=[12, 21, 11, 18, 13, 17, 20, 9, 15, 14, 16, 8]
p=12 q=12: P=[25, 4, 26, 6, 29, 10, 24, 7, 23, 5, 20, 8]; Q=[13, 22, 11, 21, 14, 19, 15, 12, 18, 16, 17, 9]
p=12 q=13: P=[26, 4, 27, 6, 30, 10, 25, 7, 24, 5, 21, 8]; Q=[14, 23, 11, 22, 12, 20, 15, 9, 16, 13, 17, 19, 18]
p=12 q=14: P=[27, 4, 28, 6, 31, 10, 26, 7, 25, 5, 22, 8]; Q=[15, 24, 11, 23, 12, 20, 13, 19, 9, 14, 16, 17, 21, 18]
p=12 q=15: P=[28, 4, 29, 6, 32, 10, 27, 7, 26, 5, 23, 8]; Q=[16, 25, 11, 24, 12, 22, 14, 21, 15, 18, 13, 17, 19, 20, 9]
```

## Independent arithmetic validation

A separately implemented Python checker reads this report itself.  It does not
read the discovery search's state or success flags.  It parsed exactly eight
formula rows and 66 base rows, then checked:

1. every base block length, exact label partition, and exact hub-started
   difference partition;
2. every displayed `P,H` length and the two claimed common parity-kernel label
   and difference identities;
3. the untouched interval length, endpoint translation, and seam join;
4. the full conditional `C` label/difference partition after adding abstract
   tail ranges;
5. an actual complete `C` witness at all eight seams, using
   `[7,0,6,1,5,2,4,3]` for the length-eight endpoint-7 tail,
   `[7,0,9,1,6,2,8,5,3,4]` for the length-ten endpoint-7 tail needed at
   `(p,q)=(13,13)`, and the displayed length-eleven endpoint-10 Walecki tail.

For the symbolic rows it checked every `q` from the stated seam through
`seam+256`, plus `q=1000,10000,1000000`.  This stress sweep is not the
universal proof; the universal proof is the two displayed set calculations and
the explicit endpoint premise.  The checker returned:

```text
PASS formulas=8 bases=66 full_seams=8 prefix_instances=2080 conditional_exact_partitions=PASS

transient checker source
  /tmp/cpq_exception_verify.py
  6,106 bytes
  sha256 703649a3276847065d8641b67c9819d4a1f08b89b069005c72e36e618aeba353

canonical 66-line base block extracted from this report
  6,010 bytes
  sha256 678d092d4be18ed9453f6cd826364d3f5a18330aa94dd1d1025fe0134dcb2459
```

The checker used Python 3.14.4 on Linux `7.0.0-15-generic x86_64`.

## Discovery search, caps, and falsification boundary

The fixed-crack search was finite after choosing a head length `k`.  It made
the untouched labels one interval and represented every prefix label as either
a fixed low integer or `q` plus a fixed offset.  Since all retained prefix
differences are above the tail range, adjacent prefix labels must alternate
between those two classes.  The DFS therefore tracked only unused low labels,
high offsets, and difference offsets, with two paths from zero of lengths
`p,k`.  A second mode fixed the eventual tail-side endpoint and searched the
second path backwards.

The initial run tried every `1<=k<=22` for every target `p`, with
30,000,000 entered states per `(p,k)`.  The first successful `k` values were

```text
p=5:  k=11   (k=1..10 completed negative)
p=6:  k=11   (k=1..10 completed negative)
p=7:  k=9    (k=1..8 completed negative)
p=8:  k=9    (k=1..8 completed negative)
p=10: k=7    (k=1..6 completed negative)
p=11: k=5    (k=1..4 completed negative)
p=12: k=5    (k=1..4 completed negative)
p=13: k=3    (k=1..2 completed negative)
```

Targeted endpoint runs used a cap of at most 500,000,000 states; all of them
completed under 7,000,000.  At the minimal heads, search found endpoint `n+2`
for each odd row and only the outlier endpoint `n+5` for each even row.  Lower
regular high endpoints completed negatively.  These negative observations are
a sharp search-level boundary for this exact contiguous-tail alternating
ansatz, but they are not retained UNSAT certificates and are not claims about
`C` itself.  Runs beyond the first successful head which hit `NODE_LIMIT` have
no negative meaning.

```text
transient fixed-crack DFS source
  /tmp/cpq_exception_search.cpp
  5,480 bytes
  sha256 d838ca3e2ebb8334590565e6f1a7fe644ff8b369a92292d74b8d2450f277ad56

transient executable
  /tmp/cpq_exception_search
  35,640 bytes
  sha256 b7996af19667548443c8e1c0f8c3163bc2a4c0e6ed75c8442720c674a9df9bca
```

The finite base candidates came from the predecessor's direct exact `C` DFS,
then were copied into this report and checked by the separate Python
implementation above.  The relevant transient producer facts were:

```text
/tmp/cpq_search.cpp
  2,172 bytes
  sha256 44cea10fc3144ad655229439578505220aa0b9f169cdc396d50b68e9f1eb3a3d

/tmp/cpq_search
  30,376 bytes
  sha256 9ed961f0eab6c05fe527be7d7af2adde141bca9515debc04e2eaf283e9ff6a97

/tmp/cpq_search_4_12_q25.txt
  15,138 bytes
  sha256 293059670909b7f62fb5c11802e3dfef9478c30fcd46ef3bb8109e9801bd5c2f
```

The C++ tools were compiled with `g++ (Ubuntu 15.2.0-16ubuntu1) 15.2.0`,
`-std=c++17 -O3 -Wall -Wextra -pedantic`, on the same Linux host.

## Exact frontier after this node

Combining Lemmas 1 and 2 with the 66 explicit bases proves

```text
for every p in {5,6,7,8,10,11,12,13} and every q>=p, C(p,q).
```

Together with the predecessor's complete `p=4`, `p=9`, and `14<=p<=25`
rays, the hostile-reviewed `C` frontier within `p>=4` now reduces exactly to

```text
p>=26, q>=p.
```

This is a mathematical discovery conclusion, not a ProofGraph status change.
It does not claim the universal five-arm premise, a universal spider theorem,
or authority for the already separate formal `C -> hub-zero spider` bridge.
The only external tail ingredient in the odd constructor is the explicitly
named arbitrary-endpoint graceful-path theorem; it has not been hidden inside
search telemetry.

## Honest conclusion

The finite exceptional `p` set is closed at proof level by two shared
fixed-crack kernels plus 66 directly replayable bases.  The construction
explains the parity pattern: an odd fixed-size core surrounds a middle interval
and joins an endpoint-7 tail, while an even fixed-size core joins an endpoint-10
tail.  The residual two-parameter route is still open precisely on `p>=26`; no
authority or global closure follows from this report alone.
