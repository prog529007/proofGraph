# Round-7 untrusted discovery node: a repeatable complement refresh

Date: 2026-08-15 UTC

## Authority boundary and outcome

This is theory-first, free-form mathematical discovery output.  It is not a
Lean theorem, a ProofGraph evidence or validation receipt, an activation, a
closure, or a claim-status update.  This node created no ProofGraph records and
edited no Lean or shared source file.

```text
authority=false
proofgraph_records=0
```

The positive result is an exact recurrence for the rooted strong-beta normal
form `TopFivePathCover`.  If four of a cover's path leaves are the four labels
`1,2,3,4`, a nine-vertex complement-and-refresh operation adds two vertices to
those four paths and one vertex to the fifth path.  The four distinguished
leaves remain literally `1,2,3,4`, so the operation repeats without a new
existence hypothesis.

Applied to the reviewed round-6 alpha base, it proves `TopFivePathCover` for

```text
G_t = sort(2+2t, 4+2t, 6+2t, 8+2t, 11+t),   t >= 0.       (1)
```

Every `G_t` lies in the exact residual `R`.  Moreover, `G_0` is the round-6
base and

```text
G intersect F = {G_0},                                    (2)
```

where `F` is the old five-generator even-zipper family.  Thus this is not a
reparameterization of the old result: every `t>=1` is new.  On this stronger
TopFive route, the exact symbolic successor is therefore

```text
R minus (F union G).                                      (3)
```

Nothing here proves the successor, all of `R`, `FiveArmHubZeroPremise`, or the
universal six-arm root.

## Frozen inputs and exact semantics

Only the following project artifacts are mathematical inputs.

| Path | Bytes | SHA-256 |
|---|---:|---|
| `runtime/spider_universal_round5/five_arm_core_frontier.md` | 21,094 | `f4c50273b8ef125fcadb39002a312a94cdfdf482d35d5a09d1608e7fae49d50e` |
| `runtime/spider_universal_round6/topfive_recurrence.md` | 15,481 | `a7a281f2f7ff94538049cdf2bfecc241e9545e334515c907a0be49eb3bc740c7` |
| `runtime/spider_universal_round6/topfive_literature.md` | 14,963 | `1a80f19e882d5bfab79d8fadc2c33ebf0548745df60c8382f7e19e2c7659eec8` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFivePathCover.lean` | 16,044 | `6351f068b77dd4daa7b808862c50103268fa4ee717e9f4e024bd582d53bac224` |

For five positive block lengths with total `M`, a `TopFivePathCover` consists
of five ordered blocks `B_i` such that

```text
length(B_i) = a_i;
flatten(B_0,...,B_4) is a permutation of 1,...,M;
the five block heads are exactly M-4,...,M;
the within-block differences are exactly 1,...,M-5.
```

Equivalently, after subtracting one from every label, this is a rooted optimal
strong-beta labeling of the five-component linear forest, with the five
largest labels at selected component endpoints.  The reviewed Lean bridge
proves that a TopFive cover yields a hub-zero graceful labeling.  It does not
provide the existence theorem proved on paper for the family below.

The inherited exact residual is

```text
R0 = {sorted a : 2 <= a0 <= ... <= a4, a2 >= 3,
                  a4 >= a0+2},
R  = R0 minus Walecki A--E.                              (4)
```

For odd `d`, the removed shapes are

```text
A ((d+1)/2,d,d,d,d),
B ((d+1)/2,d,d,2d,3d),
C (d,d,(3d+1)/2,2d,3d),
D ((d+1)/2,d,d,2d,4d),
E (d,(3d+1)/2,2d,3d,3d),
```

with the lower bounds fixed in the round-5 report.

## Main theorem: the nine-vertex complement refresh

Let `B_0,...,B_4` be a TopFive cover in the project's five-arm spider scope:
every block length `a_i` is at least two, and hence `M>=10`.  Write `r_i` for
the head and `z_i` for the distinct leaf of block `B_i`.  Suppose a
four-element index set `I` satisfies

```text
{z_i : i in I} = {1,2,3,4}.                              (5)
```

Keep the path identities while constructing the recurrence; whole-block
sorting may be done afterwards.  Define the reflection-with-shift

```text
phi(x) = M+5-x.                                          (6)
```

For each old block

```text
B_i = [r_i, u_(i,1), ..., u_(i,k_i), z_i],
```

form the new block

```text
B_i' = [r_i+9, phi(r_i), phi(u_(i,1)), ..., phi(u_(i,k_i)),
        phi(z_i), z_i]          if i in I,

B_i' = [r_i+9, phi(r_i), phi(u_(i,1)), ..., phi(u_(i,k_i)),
        phi(z_i)]               if i not in I.            (7)
```

For a two-vertex old block, the repeated schematic entries are simply absent;
formula (7) still includes both transformed old vertices.  Then `B_i'` has
length `a_i+2` on `I` and length `a_i+1` off `I`, and the five new blocks form
a TopFive cover at total `M+9`.

### Exact label partition

The transformed old labels are

```text
phi({1,...,M}) = {5,...,M+4}.                             (8)
```

The four appended leaves are exactly `{1,2,3,4}` by (5).  The old heads are
`{M-4,...,M}`, so the five prepended labels are

```text
{r_i+9} = {M+5,...,M+9}.                                 (9)
```

The three intervals in (8)--(9) and `{1,2,3,4}` are disjoint and concatenate
to `{1,...,M+9}`.  Thus no label is omitted or repeated.  Equation (9) also
proves directly that the new heads are the required top five labels.

### Exact internal-difference partition

Reflection preserves every old difference:

```text
|phi(x)-phi(y)| = |x-y|.
```

Consequently the transformed old block edges still give exactly
`{1,...,M-5}`.

For an old head `r=M-4+j`, `j=0,...,4`, the new prepended seam is

```text
(r+9)-phi(r) = 2r-M+4 = M-4+2j.
```

The five head seams therefore give

```text
{M-4, M-2, M, M+2, M+4}.                                (10)
```

For a distinguished old leaf `z in {1,2,3,4}`, the appended seam is

```text
phi(z)-z = M+5-2z.
```

These four tail seams give

```text
{M-3, M-1, M+1, M+3}.                                   (11)
```

The union of (10) and (11) is exactly `{M-4,...,M+4}`.
Together with the unchanged old differences this is
`{1,...,(M+9)-5}`.  This proves every TopFive field, including the two seam
edges often lost to off-by-one errors.

### Repeatability and sorting

For `i in I`, the final entry of `B_i'` is the same integer `z_i` that ended
`B_i`.  Hence the new distinguished leaves are again exactly
`{1,2,3,4}`.  The theorem can be reapplied indefinitely with the same four
path identities.  After `t` steps the labeled length vector is

```text
(a_i+2t for i in I, a_j+t for j not in I).               (12)
```

Sorting whole blocks changes neither their label partition nor any edge or
head set, so (12) gives a cover of the sorted spider profile even after the
fifth arm crosses other lengths.  Labels inside a block are never sorted.

## Compatibility with the alpha strengthening

The recurrence does not require an alpha cover.  It nevertheless preserves
alpha structure when the input has it, which supplies an independent check on
the construction and lets the resulting covers remain eligible for the old
even zipper.

Suppose every old edge crosses cut `c`, with `4<=c<=M-5`.  Put

```text
C = M+4-c.                                               (13)
```

If `x<=c<y`, then

```text
phi(x) >= C+1,   phi(y) <= C,
```

so every transformed old edge crosses `C`.  The transformed old roots lie in
`{5,...,9}` and `C>=9`, while the new heads lie in
`{M+5,...,M+9}`.  Each head seam crosses.  For a distinguished leaf `z`, the
new tail joins `phi(z)>=M+1` to `z<=4`; since `C<=M`, it also crosses.  Thus
the refreshed cover is alpha at cut `C`.

For the unextended fifth leaf, complementing swaps its side.  More precisely,
an old high leaf `c+h` becomes the low leaf `C+1-h`, and an old low leaf
`c+1-h` becomes the high leaf `C+h`.  Its seam parameter `h` is unchanged.
This checks both parity cases of the recurrence rather than relying only on
the difference multiset.

## The explicit new family

The round-6 base is the following alpha TopFive cover of
`(2,4,6,8,11)`, with `M=31`:

```text
[27,1]
[31,7,25,3]
[29,6,21,8,24,4]
[28,9,20,10,19,11,23,2]
[30,5,22,15,16,14,17,13,18,12,26].                     (14)
```

The first four leaves are `(1,3,4,2)`, hence exactly `{1,2,3,4}`.  Applying
the theorem repeatedly with those four block identities gives the ordered
lengths

```text
(2+2t,4+2t,6+2t,8+2t,11+t).
```

Sorting gives `G_t` from (1).  The covers remain alpha: their totals and cuts
are

```text
M_t = 31+9t,
c_t = floor(M_t/2).                                      (15)
```

The fifth leaf alternates by

```text
w_0=26,
w_(t+1)=M_t+5-w_t,
w_(2k)=26+9k,
w_(2k+1)=10+9k.                                         (16)
```

Thus it never collides with the four preserved low leaves.  Equations
(15)--(16) are consequences and consistency checks; repeatability already
follows directly from (7).

### First three exact certificates

Blocks are delimited by `|`.  Each line is reconstructible without an
undisplayed witness corpus.

```text
t=0, M=31, lengths=(2,4,6,8,11)
27,1 |
31,7,25,3 |
29,6,21,8,24,4 |
28,9,20,10,19,11,23,2 |
30,5,22,15,16,14,17,13,18,12,26
certificate_sha256=e663cb2e483968a848f3bd7d52865ae9a96f399325f75eb41793c7d71e9bdb8f

t=1, M=40, lengths=(4,6,8,10,12)
36,9,35,1 |
40,5,29,11,33,3 |
38,7,30,15,28,12,32,4 |
37,8,27,16,26,17,25,13,34,2 |
39,6,31,14,21,20,22,19,23,18,24,10
certificate_sha256=9841abb8ef387ee85484a2a7d91750ec36ab3fb4e99ed9e4565e7a9b29437092

t=2, M=49, lengths=(6,8,10,12,13)
45,9,36,10,44,1 |
49,5,40,16,34,12,42,3 |
47,7,38,15,30,17,33,13,41,4 |
46,8,37,18,29,19,28,20,32,11,43,2 |
48,6,39,14,31,24,25,23,26,22,27,21,35
certificate_sha256=81284a3ca9e1dc54e13ba756c17b0a2d369bf267b2e7ea1be51fdf66727a3b19
```

The certificate hash covers the single ASCII line obtained by joining entries
with commas and blocks with `|`, with no terminal newline.

## Exact coverage: `G` lies in `R`

Every coordinate in (1) is at least two.  Among the first four coordinates,
`8+2t` exceeds `2+2t` by six, so after sorting the longest arm exceeds the
shortest by at least six.  At `t=0` only the first coordinate can be two and
the third sorted coordinate is six; every displayed coordinate is
nondecreasing with `t`, so the third order statistic never decreases.
Therefore every `G_t` satisfies the broad conditions `R0` in (4).

The first four coordinates of (1) are even.  The fifth is odd for even `t`
and even for odd `t`; hence `G_t` has respectively one or zero odd arms.  For
odd `d`, family A has four or five odd arms, B/C/E have three or four, and D
has two or three.  Therefore no `G_t` belongs to A--E.  This proves

```text
G subset R.                                              (17)
```

The totals `31+9t` are distinct, so `G` is infinite.

## Rigorous separation from the round-6 family `F`

This argument uses the exact old recurrence, not bounded generation or parity
alone.  Keep the five path identities in `F`.  Round 6 proved the invariant

```text
delta_i = a_i+2h_i-2c = (2,0,0,6,3).                    (18)
```

Every state in `F` has exactly one odd arm, so its forced alpha cut satisfies
`2c=M-1`.  Therefore (18) is equivalent to

```text
a_i+2h_i = M+k_i,
k = (1,-1,-1,5,2).                                      (19)
```

Choosing generator `i` replaces `a_i` by `a_i+2h_i` and fixes the other
coordinates.  By (19), the labeled profile recurrence can be written exactly
as

```text
T_i(a): replace a_i by M+k_i.                            (20)
```

Consider any non-base state of `F`, and remove the last generator in one word
producing it.  Let `P` be the predecessor total, let `b_i` be the predecessor
value of the chosen arm, let `A_i` be its final value, and let `N` be the
final total.  Equations (20) give

```text
A_i = P+k_i,
N = P-b_i+A_i,
b_i = 2A_i-k_i-N.                                       (21)
```

All predecessor arms are at least two.  Hence a necessary condition for some
coordinate to have been the last generator is

```text
2A_i-k_i-N >= 2.                                        (22)
```

For `G_t`, let `L_t` be the longest coordinate and `N_t=31+9t`.  Since every
`k_i>=-1`, every possible assignment of sorted arms back to path identities
satisfies

```text
2A_i-k_i-N_t <= 2L_t+1-N_t.                             (23)
```

At `t=1`, the right side is `2*12+1-40=-15`; at `t=2` it is
`2*13+1-49=-22`.  For every `t>=3`, `L_t=8+2t`, so it is

```text
2(8+2t)+1-(31+9t) = -14-5t < 2.                         (24)
```

Thus (22) fails for every coordinate of every `G_t` with `t>=1`, independent
of block sorting or the two equal `k_i=-1` identities.  No such profile can be
a non-base state of `F`.  The exact base `G_0=(2,4,6,8,11)` generates `F`, so
(2) follows.

## Why nine vertices appear: a normalized ansatz and its obstruction

The recurrence was derived rather than guessed from the displayed base.
Consider the following whole class of isometric endpoint-refresh attempts.
For `s` between zero and five:

1. embed all old labels by `phi_s(x)=M+s+1-x` into
   `{s+1,...,M+s}`;
2. prepend the five new top labels to the five transformed old roots; and
3. append the `s` new low labels `{1,...,s}`, one each to `s` distinct old
   leaves.

This adds `s+5` vertices, so its new differences would have to be exactly

```text
M-4,...,M+s.                                             (25)
```

The sum of the five head seams is `5M`, independent of their pairing.  If the
selected old leaves are `z_1,...,z_s`, the sum of all tail seams is

```text
sM + s(s+1)/2 - sum_j z_j.
```

The sum of (25) is

```text
(s+5)M + (s+5)(s-4)/2.
```

Equating the two gives the exact necessary condition

```text
sum_j z_j = 10.                                         (26)
```

This immediately falsifies the head-only `+5` attempt: its selected-leaf sum
is zero, not ten.  More importantly, immediate repeatability using the newly
appended leaves would require

```text
1+...+s = 10.
```

The only solution with `0<=s<=5` is `s=4`.  Four distinct positive leaves
summing to ten must be exactly `{1,2,3,4}`.  Thus the hypotheses and the
nine-vertex size of the main theorem are forced within this normalized
isometric complement template.

For `s=4`, reverse-pairing the five head ranks produces offsets from `M`

```text
4,2,0,-2,-4,
```

and matching each low tail label to the equal old leaf produces

```text
3,1,-1,-3.
```

They partition `-4,...,4`, exactly as (10)--(11) prove.

## Falsification and independent arithmetic telemetry

A transient Python checker independently implemented formula (7), without
calling project code.  For every `t=0,...,1000` it checked:

1. the exact labeled block lengths before sorting;
2. labels exactly `1,...,M_t`;
3. heads exactly `M_t-4,...,M_t`;
4. internal differences exactly `1,...,M_t-5`; and
5. distinguished leaves exactly `{1,2,3,4}`.

It returned

```text
PASS iterations=1001 last_M=9031
summary_stream_sha256=
  32a96a86eb3e034752139bae50887cea7cd4dcdb09f7209c558997b59ac4ba0a
```

The digest covers canonical JSON summaries of every `t`, total, ordered
length vector, ordered heads, ordered leaves, and full-certificate SHA-256.
This is recurrence transcription telemetry, not a quantified proof.

Two label-preserving seam mutations were required to fail:

* Pairing new heads and transformed roots in the same order makes all five
  head seams equal `M`.  At the base it duplicates difference `31` and misses
  `27,29,33,35`.
* Cyclically assigning the four low tails instead of matching leaf `z` to low
  label `z` duplicates `29,31,33` and misses `28,30,32,34`.

Thus both pairings used in the theorem do mathematical work; label bijectivity
and the correct top-five head set alone do not make the recurrence valid.

The checker also exhaustively enumerated the finite seam permutations in the
normalized `s=0,...,5` ansatz after imposing (26):

| `s` | viable selected-leaf sets | exact pairings |
|---:|---|---:|
| 0 | none | 0 |
| 1 | none | 0 |
| 2 | `{4,6}` | 6 |
| 3 | `{1,2,7}`, `{1,3,6}`, `{1,4,5}`, `{2,3,5}` | 26 |
| 4 | `{1,2,3,4}` | 1 |
| 5 | none | 0 |

The one-step `s=2,3` patterns do not automatically reseed themselves: their
new low leaves sum to three or six rather than ten.  This table is diagnostic
finite enumeration.  The recurrence proof uses the explicit `s=4` pairing,
while the symbolic sum argument proves why `s=4` is the only immediately
repeatable member of the template.

Exact transient tool facts were

```text
/tmp/check_topfive_refresh.py
  6,059 bytes
  sha256 1a2c7a184e165fb8726446e5ec062fd4a35ae29dcf3ae5754650bb528a0afb2d

Python 3.14.4
Linux 7.0.0-15-generic x86_64
```

## Hostile self-check and exact remaining frontier

The following failure modes were checked explicitly.

1. Formula (7) prepends a new head *before the transformed old head* and, on
   four paths, appends a low leaf *after the transformed old leaf*.  Both seam
   edges are included in (10)--(11).
2. Complementing does not preserve the old top-five endpoint condition by
   itself.  The five fresh labels `r_i+9`, not the transformed roots, are the
   new heads.
3. The low labels are safe only because the selected old leaves are exactly
   `1,2,3,4`; using an arbitrary four-set of sum ten would contradict
   distinct positivity anyway.
4. Whole-block sorting after a step is harmless.  Sorting entries within a
   block, or forgetting the four path identities before the next step, is not
   part of the construction.
5. Alpha preservation is an additional theorem under `4<=c<=M-5`, not a
   hidden hypothesis of the TopFive recurrence.
6. The separation from `F` uses the last-step inverse (21)--(24) for every
   possible path identity.  It is not inferred from a finite generation depth.
7. `F` and `G` are not disjoint: they share exactly the base `G_0`.  Hence the
   correct subtraction is the union in (3), not a sum of cardinalities.
8. Mixed words using both this refresh and the old alpha zipper may cover more
   profiles, because the new covers remain alpha.  Their containment in `R`
   is not characterized here, so they are not silently removed from the
   frontier.

The exact positive theorem of this node is therefore the recurrence and the
family `G`.  Relative to the round-6 TopFive target `R minus F`, the sharpened
successor is precisely `R minus (F union G)`.  No counterexample to TopFive on
that successor was found, and no universal existence statement is claimed.
