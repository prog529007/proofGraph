# Round-12 authority-inert terminal-boundary theorem: a two-parameter `(3,3,3,d,n)` face

Date: 2026-08-15 UTC

## Authority boundary and exact outcome

This is free-form mathematical discovery output.  It is not a Lean theorem, a
ProofGraph evidence or validation receipt, an activation, a closure, a typed
frontier update, or a claim-status update.  This worker created no ProofGraph
record and edited no core, Lean, test, typed-frontier, campaign, or shared
documentation file.

```text
authority=false
claim_status=null
proofgraph_records=0
proofgraph_attempts=0
```

The exact theorem proved here at paper level is:

```text
For every 7 <= d <= n with
  n >= ceil(d/2)+8,
the five-arm spider S(3,3,3,d,n) has a graceful labeling whose hub is 0.   (1)
```

Equivalently, the lower bound on `n` is

```text
n >= max(d, ceil(d/2)+8).                                (2)
```

In particular, for every `d>=16`, (1) covers every sorted ray member
`n>=d`.  This is a genuine two-parameter face of the exact refresh-terminal
boundary `a0=a1=3`, not an isolated congruence ray.

The proof has two quantified pieces.  Ten exact hub-zero alpha cores for
`S(3,3,3,r)`, `r=7,...,16`, all carry the same half-seam `5` on their long
arm.  The reviewed alpha zipper adds ten vertices to that arm while preserving
the seam, so the ten residues cover every `d>=7`.  A one-vertex finite crack
then joins any such core to a graceful path with one prescribed endpoint,
giving (1).

The conclusion is deliberately only hub-zero gracefulness.  It is not stated
as `TopFivePathCover`.  It does not cover every profile with `a0=a1=3`, every
refresh-terminal profile, the full five-arm residual, `FiveArmHubZeroPremise`,
or the universal six-arm theorem.

## Frozen context and exact predicates

The following files were read as context.  Their byte identities were
recomputed immediately before this report was written.

| Path | Bytes | SHA-256 |
|---|---:|---|
| `runtime/spider_universal_round10/topfive_refresh_exhaustion.md` | 18,069 | `072fe4d8113dee5edd7b83981473005060f45a63fa773ceaee0a1e50eb1fe48c` |
| `runtime/spider_universal_round11/topfive_terminal_boundary_long_tail.md` | 12,268 | `5588a075450ab3a794d9acb3a67365491af18eeced33be72a804f4aa6854e6ba` |
| `runtime/spider_universal_round12/terminal_boundary_long_tail_formalization.md` | 5,844 | `ce19977b72eb8f36fb29cb363594d51246ac8d99af32fc25498a650a48b32c29` |
| `runtime/spider_universal_round8/topfive_frontier.scope.json` | 11,397 | `6db7c8959a7ca3a659d94e036a8cd3e1d5046078be4a0e73d9023325724eb782` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipper.lean` | 58,294 | `8e5fc0b217b32122fc8e7cbad58f1330004521fa06e75eb2024cc62737126067` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/HubZeroReduction.lean` | 7,937 | `6e310ff58011759017aae450d97c9679c821724c151d74e708295311935350d1` |

For a sorted five-arm profile the exact broad residual predicates are

```text
2 <= a0 <= a1 <= a2 <= a3 <= a4,
a2 >= 3,
a4 >= a0+2,                                             (3)
```

minus the five Walecki families, for odd `delta`,

```text
A   ((delta+1)/2,delta,delta,delta,delta),       delta>=5
B   ((delta+1)/2,delta,delta,2delta,3delta),     delta>=3
C   (delta,delta,(3delta+1)/2,2delta,3delta),    delta>=3
D   ((delta+1)/2,delta,delta,2delta,4delta),     delta>=3
E_W (delta,(3delta+1)/2,2delta,3delta,3delta),   delta>=3.
```

The exact length image of complement refresh is characterized in the
round-ten report by `a0>=3` and `a1>=4`.  Therefore every profile in (1),
whose first two coordinates are both three, is on the arithmetic terminal
boundary and has no complement-refresh precursor even at profile level.

The retained round-eight typed frontier still names only
`R \ (F union E union G union H)`.  The later `K`, `J`, and `L` subtractions
are reviewed research families, not a revised retained typed frontier.  This
report changes none of those authority facts.

## Ten exact hub-zero alpha cores

For a natural `d`, put

```text
S = d+9,
c = 3+floor(d/2).                                       (4)
```

A four-block certificate below denotes four arms rooted at an omitted hub
labeled `0`.  A block `[x0,...,xk]` contributes the hub edge of difference
`x0` and its consecutive internal differences.  It is a hub-zero alpha core
for `(3,3,3,d)` at cut `c` when:

1. the block lengths are exactly `(3,3,3,d)`;
2. their labels are exactly `1,...,S`;
3. their hub and internal differences are exactly `1,...,S`;
4. every root exceeds `c` and every internal edge crosses `c`; and
5. the long-arm leaf is `c+5` for odd `d`, or `c+1-5` for even `d`.

Here are the ten complete bases.  Blocks are separated by `|`.

```text
d=7:  10,3,12|13,2,14|16,1,15|8,4,9,6,7,5,11
d=8:  11,4,13|12,2,15|17,1,16|14,6,10,5,8,7,9,3
d=9:  10,5,14|13,2,16|18,1,17|15,3,11,4,8,7,9,6,12
d=10: 13,3,15|16,2,17|19,1,18|11,6,10,7,9,8,14,5,12,4
d=11: 14,3,16|17,2,18|20,1,19|12,4,11,6,15,5,9,8,10,7,13
d=12: 15,3,17|18,2,19|21,1,20|13,4,14,6,12,7,11,8,10,9,16,5
d=13: 16,5,18|19,2,20|22,1,21|15,3,17,7,12,8,11,9,10,4,13,6,14
d=14: 17,3,19|20,2,21|23,1,22|15,4,16,7,14,9,13,5,18,8,11,10,12,6
d=15: 18,5,20|21,2,22|24,1,23|17,3,19,7,16,6,14,8,13,9,12,10,11,4,15
d=16: 19,3,21|22,2,23|25,1,24|17,4,18,6,16,5,20,11,12,10,13,9,14,8,15,7
```

Serialize a certificate with commas inside blocks and `|` between blocks,
without spaces or a terminal newline.  Their individual SHA-256 digests are:

| `d` | cut `c` | long leaf | Certificate SHA-256 |
|---:|---:|---:|---|
| 7 | 6 | 11 | `acce4c4aaff4fc7e12af383a5cf6268470a9f4c943336465f990ecd01a4fa30a` |
| 8 | 7 | 3 | `ff43cd411070c05b7d5534b9293b64063deba3bdf77523bb857d737752bcbaff` |
| 9 | 7 | 12 | `adfefba8fae2dda5a83fefc95bbb7e510f7e0955922294f9c583a77d2d9bd6a5` |
| 10 | 8 | 4 | `2421d8f17909772922242ee79b42b26e57e8663a11a78911b0346b7fb2cc4b94` |
| 11 | 8 | 13 | `de2806b5b2c8a89900970405d36cdafc7122495109ce0304856c28b3c8bec0bc` |
| 12 | 9 | 5 | `b96c39540125cf19e86a371ffc0fa16667951d0acfb595622646b0ba94ef8549` |
| 13 | 9 | 14 | `4effaa69c00837775500918c6f48693d3b1e28e72ccf9d3cb3f19122a231c74f` |
| 14 | 10 | 6 | `9e4478cdf674c64cdb0c270bc781c18c875fc3389ce33bccfb7d49ef0b370271` |
| 15 | 10 | 15 | `823ccc0402c4b2f5f69b6446839b1889411ed17198433e2369b613244801e324` |
| 16 | 11 | 7 | `134fee252f75d23214ecfaa129b3387fc701710c61e0c2d2b62be57df5635714` |

Prefixing each canonical certificate by `d:` and joining the ten rows with
newlines, without a terminal newline, gives

```text
base_count=10
base_stream_sha256=
96a0356a9ff4ca221edda24b024437076c4b0b77cc1297dae7e01a224103e9ae
```

The displayed data, not the search that found it, proves all five base
conditions by finite inspection.

## The seam-five alpha recurrence

Suppose a core at total `S`, cut `c`, has the conditions above.  Shift every
old high label by ten and leave every old low label fixed:

```text
sigma(x) = x       if x <= c,
           x+10    if x > c.                            (5)
```

Every old edge crosses the cut, so a difference `j` becomes `j+10`.
The shifted old labels are

```text
[0,c] union [c+11,S+10],                                (6)
```

leaving exactly the fresh interval `c+1,...,c+10`.

If `d` is even, the selected leaf is `c+1-5=c-4`.  Append to that
shifted block the labels with offsets

```text
[6,5,7,4,8,3,9,2,10,1].                                (7)
```

The seam from `c-4` to `c+6` has difference ten, and the consecutive
differences inside (7) are `1,...,9`.  The new leaf is `c+1`.

If `d` is odd, the selected leaf is `c+5`, which (5) sends to `c+15`.
Append instead the labels with offsets

```text
[5,6,4,7,3,8,2,9,1,10].                                (8)
```

Again the joining seam has difference ten and the differences inside (8)
are `1,...,9`.  The new leaf is `c+10`.

In either case, (6)--(8) use every fresh label once and add exactly the
differences `1,...,10`, while the old differences become
`11,...,S+10`.  At the new cut

```text
c' = c+5,                                               (9)
```

all edges still cross.  The new long leaf is respectively
`c'+1-5` or `c'+5`; hence the same seam-five condition is preserved.  The
only changed length is

```text
d' = d+10.                                              (10)
```

This is the `half=5` instance of the reviewed low/high alpha zipper.  The
project's generic zipper list arithmetic is kernel-checked in the frozen
Lean source above, but the new four-core base carrier and this theorem are
not packaged as a Lean declaration here.

For arbitrary `d>=7`, define

```text
r = 7 + ((d-7) mod 10),
k = (d-r)/10.                                           (11)
```

Then `7<=r<=16`, `d=r+10k`, and iterating (5)--(10) `k` times from the
displayed `r`-base constructs a hub-zero alpha core for `(3,3,3,d)`.
Moreover its cut is exactly

```text
c = 3+floor(d/2),                                       (12)
```

because adding ten to `d` adds five to the cut.  Thus the ten finite bases
exhaust every residue, rather than giving ten unrelated rays.

## Specializing the finite-crack bridge

Fix the alpha core for `d` supplied above and put

```text
S = d+9,
Q = S+1 = d+10,
A = c+1 = 4+floor(d/2),
q = n-1.                                                (13)
```

Map each non-hub core label by

```text
tau_q(x) = x       if x <= c,
           x+q     if x > c.                            (14)
```

Every core edge crosses `c`, so its old difference `j` becomes `q+j`.
The four core arms therefore use differences

```text
q+1,...,q+S.                                            (15)
```

Let `P_q` be a graceful permutation of the interval

```text
A,...,A+q-1                                             (16)
```

whose first label is `Q`.  Make the fifth arm

```text
[q+Q] ++ P_q.                                           (17)
```

It has length `1+q=n`.  Its hub edge has difference `q+Q`, its first
internal seam has difference `q`, and the rest of `P_q` has differences
`1,...,q-1`.  Together with (15), the five arms have exactly the differences

```text
1,...,q+Q.                                              (18)
```

The labels also partition without overlap:

```text
shifted core lows     = 1,...,A-1,
tail interval         = A,...,A+q-1,
shifted core highs    = q+A,...,q+S,
new fifth-arm root    = q+Q.                            (19)
```

Thus they are exactly `1,...,q+Q`.  Since the total number of spider edges
is `S+n=S+q+1=q+Q`, equations (15)--(19) prove hub-zero gracefulness once
`P_q` exists.

The prescribed endpoint lies in (16) exactly when

```text
q >= Q-A+1
  = ceil(d/2)+7.                                        (20)
```

At equality, `Q=A+q-1` is the maximum of the interval and the ordinary
Walecki permutation beginning at its maximum supplies `P_q`.  For strict
inequality, `Q` is a non-extreme interval label and Gvozdjak's published
one-prescribed-endpoint theorem supplies `P_q`.  The exact primary source is
Pavol Gvozdjak, *On the Oberwolfach Problem for Cycles with Multiple
Lengths*, Simon Fraser University PhD thesis (2004), Lemma 2.2.1,
<https://summit.sfu.ca/item/2738>; the previously inspected official PDF had
1,673,078 bytes and SHA-256
`5b1dd2c2751aa54363835194a8faa345a27dbd1954cdb6d855991a0b182485cb`.

Since `q=n-1`, (20) is precisely `n>=ceil(d/2)+8`.  Adding the sortedness
condition `n>=d` gives (2), completing the quantified proof of (1).

## Exact residual and known-family separation

Every profile in (1) is sorted and satisfies (3): its third coordinate is
three and `n>=d>=7>=3+2`.  It is outside every Walecki family directly.
Families A, B, and D cannot have their first three coordinates all equal to
three; family C at `delta=3` starts `(3,3,5)`; and `E_W` at `delta=3`
starts `(3,5,6)`.

It is also disjoint from every positive research family named before this
node, by exact invariants rather than by failure to find a witness.

* The finite-word alpha families `F` and `E` have respectively one and zero
  odd arms: their generators add an even number to one arm, preserving this
  count.
* `G`, `H`, and `K` each have at most one odd arm from their displayed
  formulas.
* Every profile `(3,3,3,d,n)` has at least three odd arms.
* `J` and the stronger family `L` both start with two arms of length two,
  whereas this family starts with three arms of length three.

Consequently the family in (1) is a new positive subtraction from the
paper-level mixed-normal-form successor after `L`.  No negative family
membership is inferred from an absent witness.

## Exact computation and hostile replay

The ten bases were located by a transient exact bipartite-offset solver.  It
fixed the endpoint value, the seam-five long leaf, all label pools, and every
difference offset, and returned `SAT` only after a complete assignment.  The
displayed certificates were then checked independently, so search status is
not part of the mathematical proof.

```text
transient solver source:
  /tmp/boundary_general.cpp
  6,864 bytes
  sha256 afe353230f22c4ebec37b76f9deb27c2124c86a2a43899935076b44c54fc125d

transient solver binary:
  /tmp/boundary_general
  30,008 bytes
  sha256 845ce4add8c5888f0ef58b540874bbd5370fe2da58459c0256cffdad70c7c9be

compile command:
  g++ -O3 -std=c++20 /tmp/boundary_general.cpp -o /tmp/boundary_general

SAT=10
UNSAT=0
TIMEOUT=0
NODE_CAP=0
entered_states=574175311
max_entered_states=503200660 at d=16
```

The per-base entered-state counts for `d=7,...,16` were

```text
818, 8101, 6790, 77435, 127859,
1147134, 2173602, 22524720, 44908192, 503200660.
```

A standalone Python checker imported no project module.  It checked every
base's lengths, exact label and difference ranges, alpha crossing, and seam;
then it replayed 1,000 zipper lifts from each of the ten bases, checking the
same conditions at every state.  It instantiated the bridge at the sharp
endpoint threshold with an explicit maximum-first Walecki tail, checked the
full five-arm label and difference ranges, checked the residual and Walecki
filters, and required a cross-block low-label swap in each base to fail.

```text
/tmp/check_terminal_a0a1_three_face.py
  6,373 bytes
  sha256 62cd37f4b92460f2c4e705a963c60dd0a4b83bdecefbbcc1fb37d24136b6cfaa

PASS
base_count=10
lift_states=10010
mutation_rejections=10
base_stream_sha256=96a0356a9ff4ca221edda24b024437076c4b0b77cc1297dae7e01a224103e9ae
lift_summary_sha256=c77217e97ed2c4af036e57bb1fc193d5e0559875f0e51ff176431006aef8f13a
ground_bridge_sha256=97a36bc4d6b12a90b8beb633e2f770283f23c473071214aa5b294d3c14f113d2
```

These runs are transcription and falsification telemetry.  Quantification
comes from the exact recurrence (5)--(12), the symbolic bridge
(13)--(20), and the one-endpoint theorem, not from testing 1,000 cases.

The hostile scope checks were:

1. Alpha crossing includes every hub edge because the hub is literally zero
   and all four roots are above the cut.
2. The zipper changes only the selected long-arm length; label shifting on
   the other three arms does not change their lengths.
3. Both parity cases preserve the exact seam-five formula at the new cut.
4. All ten residues modulo ten are present; no eventual-periodicity leap is
   made from fewer bases.
5. The bridge tail begins at `Q` exactly once.  The preceding new root is
   `q+Q`; it is not another copy of the tail endpoint.
6. The equality case in (20) is handled by an explicit extreme-endpoint
   Walecki path, not by silently extending a non-extreme endpoint theorem.
7. The strict case prescribes only one path endpoint.  No conjectural
   simultaneous-two-endpoint result is used.
8. Parity separates `F/E/G/H/K`; exact leading coordinates separate `J/L`;
   missing positive witnesses are never treated as negative evidence.
9. The construction is hub-zero but generally not TopFive.  No stronger
   normal form is claimed.

## Remaining terminal boundary

This closes a large face but not the terminal boundary.  Within profiles of
the form `(3,3,3,d,n)`, it leaves all four rays `3<=d<=6` and exactly the
following 25 low-tail profiles for `7<=d<=15`:

```text
d=7:  n=7,...,11       (5)
d=8:  n=8,...,11       (4)
d=9:  n=9,...,12       (4)
d=10: n=10,...,12      (3)
d=11: n=11,...,13      (3)
d=12: n=12,13          (2)
d=13: n=13,14          (2)
d=14: n=14             (1)
d=15: n=15             (1)
```

More importantly, it says nothing uniform about

```text
(3,3,c,d,e) with c>=4,
```

which retains three independently unbounded coordinates.  The other exact
terminal side `a0=2` is likewise not exhausted by the already closed `L`
family.

The structural gain is that the finite-crack strategy now has a proved
recurrence on one nontrivial family of cracks: seam-five alpha cores absorb
arbitrary ten-step growth in a fixed arm, and the endpoint-tail bridge absorbs
the last arm.  A recurrence that also changes the third and fourth coordinates
of `(3,3,c,d,e)`, or a finite collection of such carriers exhausting them, is
still required before the universal theorem has a finite-basis proof.
