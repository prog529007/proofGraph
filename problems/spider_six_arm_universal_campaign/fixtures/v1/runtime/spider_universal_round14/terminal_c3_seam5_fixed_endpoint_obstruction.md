# Round-14 authority-inert obstruction: fixed endpoints cannot preserve the seam-five `c=3` carrier

Date: 2026-08-15 UTC

## Authority boundary and exact outcome

This is free-form mathematical discovery output. It is not a Lean theorem, a
ProofGraph evidence or validation receipt, an activation, a closure of a
ProofGraph claim, a typed-frontier update, or a campaign-status update. This
worker created no ProofGraph record and edited no core, Lean, test,
typed-frontier, campaign, or shared documentation file.

```text
authority=false
claim_status=null
proofgraph_records=0
proofgraph_attempts=0
```

### Correction and superseded identity

This report supersedes the earlier 14,798-byte version with SHA-256
`683203d8c6efdba6b038ffa1c7137c77f9dbc141d3232aaceab60a3387393f3b`.
That version contained a translated contiguous-core subsection which treated
every core edge as if its offset shifted by `v-u`. This is false for a hub
edge: with the hub fixed at zero, translating a root high label by `v` shifts
the hub-edge offset by `v`, not by `v-u`. The invalid subsection and its
specialized search provenance are removed completely below. The independent
signed-leaf theorem, exact finite-crack partitions, and valid full-crack
telemetry are unchanged and have been rerun.

The requested fixed-endpoint bridge does **not** survive the reviewed
seam-five carrier. The exact negative theorem proved here is the following.

Fix a bipartite finite crack for the four completed arms `(3,3,3,d)` and a
prefix of length `t` on the fifth arm. Require its crack offsets to be exactly
`0,...,Q`, require the long `d`-arm leaf to retain seam five at the crack cut,
and complete the fifth arm by a graceful path with fixed normalized endpoint
`e` (directly or by reflection). Put

```text
m = floor(d/2),       ell = floor(t/2).
```

Then necessarily

```text
m+ell <= e       if d and t are both odd,
m+ell <= e+1     otherwise.                              (1)
```

Consequently no fixed endpoint can support this ansatz for unbounded `d`, no
matter how `t` is selected. In particular the already Lean-closed endpoint
families `e=7,10,12` fail uniformly from `d=18,24,28`, respectively. Increasing
the crack length only makes (1) harder.

Thus this node does not remove `InteriorEndpointGracefulPathFamily` from the
complete `(3,3,3,d,n)` face. It instead gives a sharp signed-leaf obstruction
to the proposed removal route. Any successful premise removal must let the
tail endpoint grow with `d`, abandon the seam-five leaf inside the crack, or
use a genuinely different, non-bipartite bridge.

## Frozen context

The relevant retained inputs were rehashed before this report was written.

| Path | Bytes | SHA-256 |
|---|---:|---|
| `runtime/spider_universal_round12/terminal_a0a1_three_face.md` | 17,022 | `6a7f359c7ca467b68b3449b2baf542a88328599da25759655c8a4d11c8b1c5fb` |
| `runtime/spider_universal_round13/terminal_a0a1a2_three_complete.md` | 19,493 | `919af479b07d5154c6daa8350dfbdd0c293b1863caf240e4c49a4e5159ed04ec` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointSevenFamily.lean` | 15,901 | `5930b0336e09638676b7f0c84cc997c4e917f5c30aadf1fa4cc60410bbfdbd3e` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointTenFamily.lean` | 47,721 | `f3c9d3f8c2d028926897e1403f6020646346dade10dcf441b5009f57599133ab` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointTwelveFamily.lean` | 51,705 | `2b92dd6e27b6ae93e4fb23fabcd1b6b10e11e413c76bb20098d0141f49859119` |

The round-12 core has total `S=d+9`, cut `3+floor(d/2)`, and a long
leaf at cut plus five for odd `d`, or cut plus one minus five for even `d`.
Its zipper sends `d` to `d+10` and the cut to cut plus five.

## Exact finite-crack partitions

Let the fifth arm have a crack prefix of `t` vertices followed by a graceful
tail of `q=n-t` vertices. Define

```text
Q = d+9+t,
A = 4+floor(d/2)+floor(t/2).                            (2)
```

The value of `A` is forced by alternating low and high labels from a hub
labeled zero: the crack contains `A-1` low positions. Reserve the interval

```text
A,...,A+q-1                                             (3)
```

for the graceful tail. Write a crack low label as `L_j=j` and a crack high
label as `H_j=q+j`. The remaining labels are exactly

```text
L_1,...,L_(A-1),          H_A,...,H_Q.                  (4)
```

Equations (3)--(4) are disjoint and partition every non-hub label
`1,...,q+Q`. A valid crack has hub and consecutive differences

```text
q+0,...,q+Q,                                             (5)
```

while the graceful tail has differences `1,...,q-1`. Hence (5) and the tail
partition every difference `1,...,q+Q`. Since

```text
q+Q = q+d+9+t = d+9+n,
```

this is the exact number of edges of `S(3,3,3,d,n)`. These are the symbolic
label and difference partitions; no finite search is used to quantify them.

### Fixed endpoint versus reflected fixed endpoint

If `t` is odd, the first tail vertex is on the low side. A graceful
permutation of `0,...,q-1` beginning at fixed endpoint `e` is translated to
(3), so the crack endpoint is

```text
L_(A+e).                                                (6)
```

If `t` is even, reflect that same permutation by `x -> q-1-x`. It remains
graceful and begins at `q-1-e`; after translation its first label is

```text
A+q-1-e = H_(A-1-e).                                   (7)
```

Thus (6) and (7) both consume one genuinely fixed endpoint family. They are
not a varying-endpoint assertion in disguise. In either orientation the
basic tail-range condition is `q>=e+1`; the retained Lean closures supply
endpoint seven for `q>=8`, endpoint ten for `q>=12`, and endpoint twelve for
`q>=13`. Formula (7) additionally needs a nonnegative high offset; failure of
that elementary condition only makes the ansatz impossible sooner.

## The signed-leaf identity

Give every high offset positive sign and every low offset negative sign. Let
`F` be the signed sum of the leaves of the first four arms. Let

```text
D = Q(Q+1)/2 - 2A(A-1).                                (8)
```

The sum of all crack edge offsets is `Q(Q+1)/2`. On the other hand, summing
`high-low` over all crack edges counts every internal crack vertex twice and
each of the five leaves once. Therefore twice the signed sum of all crack
vertices, minus the signed leaf sum, equals `Q(Q+1)/2`.

The non-tail pools (4) contribute the base value (8). Substituting the extra
tail endpoint (6) or (7) and then removing its signed leaf contribution gives
the exact identities

```text
F = D-(A+e)       if t is odd,
F = D+(A-1-e)     if t is even.                         (9)
```

This is a necessary identity for every crack assignment, independent of how
its internal vertices are permuted.

At the crack cut `C=A-1`, seam five requires the long-arm signed leaf to be

```text
+(A+4)            if d is odd,
-(A-5)            if d is even.                        (10)
```

The other three arms have odd length three, so their leaves are three
distinct high offsets in `A,...,Q`. If their sum is `R`, necessarily

```text
R <= Q+(Q-1)+(Q-2) = 3Q-3.                             (11)
```

Put `d=2m+1` or `2m`, and `t=2ell+1` or `2ell`. Direct substitution of
(2), (8)--(10) gives the complete four-parity table:

| parity of `d` | parity of `t` | `Q` | required `R` | `R-(3Q-3)` |
|---|---|---|---|---|
| odd | odd | `2m+2ell+11` | `7m+7ell+30-e` | `m+ell-e` |
| odd | even | `2m+2ell+10` | `7m+7ell+26-e` | `m+ell-e-1` |
| even | odd | `2m+2ell+10` | `7m+7ell+26-e` | `m+ell-e-1` |
| even | even | `2m+2ell+9` | `7m+7ell+23-e` | `m+ell-e-1` |

Combining the last column with (11) proves exactly (1). The obstruction is
sharp at the level used: `3Q-3` is the exact largest sum of three distinct
members of `A,...,Q`. Additional label, edge, or leaf exclusions can only
strengthen it.

## Consequences for the three Lean-closed endpoints

Since `ell>=0`, the weaker parity-independent consequence of (1) is

```text
floor(d/2) <= e+1.                                     (12)
```

| fixed endpoint | retained tail range | impossible for every `t` from |
|---:|---:|---:|
| `7` | `q>=8` | `d>=18` |
| `10` | `q>=12` | `d>=24` |
| `12` | `q>=13` | `d>=28` |

When `d` and `t` are both odd, the stronger first line of (1) applies. For
example, endpoint seven with `d=17,t=1` is already impossible if the long
leaf remains seam five. Ten residue templates cannot evade (12): on every
residue, `floor(d/2)` grows by five under `d -> d+10`, and allowing `t` to
grow only increases the left side.

## Why the reviewed bridge needs a varying endpoint

The round-12 construction is the special case `t=1`. It uses fifth-arm root
`H_Q` and tail endpoint `L_Q`, so their seam has offset zero. Its normalized
tail endpoint is therefore

```text
e(d) = Q-A
     = d+6-floor(d/2)
     = ceil(d/2)+6.                                    (13)
```

This is not fixed: `e(d+10)=e(d)+5`. The range condition `q>=e(d)+1`, with
`q=n-1`, becomes exactly

```text
n >= ceil(d/2)+8,                                      (14)
```

the reviewed round-12 threshold. Equations (1) and (13) explain the
structural issue: within a seam-five bipartite crack, an admissible endpoint
must grow at least at half the rate of `d` (up to the displayed parity
constant). The arbitrary interior-endpoint input was not merely an artifact
of choosing the wrong one among endpoints seven, ten, and twelve.

## Exact search and falsification telemetry

Search was used only to test whether a broader local rewiring escaped the
symbolic obstruction.

The retained round-13 bipartite crack solver, with fixed normalized endpoint
seven at `d=7`, returned exact `UNSAT` for every `t=1,...,7`. Its entered-state
counts were

```text
48482, 44, 157280, 728436, 1999225, 11690806, 29737671.
```

No cutoff occurred in those seven runs; `t>=8` is not classified by this
telemetry.

At `d=17,t=1`, dropping the seam-five leaf condition does permit a fixed
endpoint-seven crack. One exact offset certificate is

```text
H24,L3,H21 |
H22,L2,H25 |
H27,L1,H26 |
H17,L4,H18,L6,H16,L5,H20,L11,H12,L10,H13,L9,H14,L8,H15,L7,H23 |
H19,L19.
```

The last `L19` is the first tail vertex and occurs only there. The five edge
offset rows, including hub edges, are

```text
24,21,18 |
22,20,23 |
27,26,25 |
17,13,14,12,10,11,15,9,1,2,3,4,5,6,7,8,16 |
19,0,
```

which partition `0,...,27`. But its long leaf is `H23`; seam five at cut
eleven requires `H16`. Hence this is an exact counterexample to the broader
claim “fixed endpoint is impossible,” and equally an exact demonstration
that the found crack cannot be iterated by the reviewed seam-five zipper.

Keeping all lifted low labels fixed and permitting every high label to be
permuted, exhaustive search found no endpoint-seven or endpoint-twelve
version with the long leaf forced back to `H16` (150,442 and 152,478 entered
states, respectively, with no cutoff). These finite negative searches are
falsification telemetry only; theorem (1) comes from the signed-leaf identity.

A standalone checker independently evaluated the four symbolic formulas on
1,546,714 parameter instances, checked (13) through `d=500`, and replayed the
displayed `d=17` offset partition and leaf mismatch:

```text
/tmp/check_seam5_fixed_endpoint_obstruction.py
  2,413 bytes
  sha256 35a7440bb7eb94533fb33e3dee5fa66a971a469dc653b8daa41045fcf5a0937f

PASS
symbolic_instances=1546714
fixed_crack_offsets=0..27
d17_long_leaf=H23
d17_required_seam5_leaf=H16
```

The retained valid transient specialized search source was

```text
/tmp/search_lift_high_permutation.cpp
  3,084 bytes
  sha256 371a5bbd6f3e389a63336406d549222946262e99e6c59f556416868486e3d0b4
```

The checker and searches are provenance, not repository dependencies.

## Exact nonclaims and next viable target

This report does not disprove fixed-endpoint cracks at any single bounded
`d`; the displayed `d=17` certificate shows why such a claim would be false.
It does not rule out a construction that abandons seam five, reconstructs a
new carrier after each lift, uses non-bipartite crack edges, or changes the
tail decomposition. In particular, a `t`-growing recurrence coupled to new
cut-relative leaf metadata, or a local rewiring that deliberately destroys
and then reconstructs the alpha carrier, remains open. It proves no
graceful-path family and adds no Lean declaration.

What is ruled out is the proposed uniform route: no finite collection of
fixed endpoints, including `{7,10,12}`, can be attached to seam-five
`d -> d+10` cores while retaining the exact cut-relative leaf condition (10)
through this bipartite finite-crack partition for all `d>=7`.

The narrowest surviving path is not the full Gvozdjak theorem. It is a
one-parameter endpoint family whose endpoint grows with `d` and satisfies the
lower bound in (1), for example a constructive family near
`e=floor(d/2)+O(1)`, or a new crack recurrence that deliberately changes the
long leaf instead of preserving seam five. Either would be materially weaker
than formalizing every interior endpoint while avoiding the obstruction
proved here.
