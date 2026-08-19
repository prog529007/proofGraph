# Round-12 authority-inert discovery: the hidden four-generator terminal forest at `J_0`

Date: 2026-08-15 UTC

## Authority boundary and exact outcome

This is free-form mathematical discovery output.  It is not a Lean theorem, a
ProofGraph evidence or validation receipt, an activation, a closure, or a
claim-status update.  This worker created no ProofGraph records or attempts and
edited no core, Lean, test, typed-frontier, campaign, or shared documentation
file.

```text
authority=false
claim_status=null
proofgraph_records=0
proofgraph_attempts=0
```

The reviewed terminal ray

```text
J_z = (2,2,3,3,24+32z)
```

was formalized using only one repeatable low seam.  The exact same base
certificate in fact has usable seams on **all five** blocks: two low seams on
the length-two blocks, two high seams on the length-three blocks, and one low
seam on the length-24 block.  The alpha shift and the appropriate low or high
zipper therefore give a branching recurrence, not just the `J` ray.

Let a word be read from left to right over the block indices `{1,2,3,4}`;
block zero is never selected.  Starting from the base below, a selected block
`i` of seam `h_i` grows by `2h_i`, the cut grows by `h_i`, its own seam remains
`h_i`, and every other seam grows by `h_i`.  Then:

```text
Every finite word over {1,2,3,4} gives an exact TopFivePathCover after
sorting whole blocks.                                             (T)
```

Block zero stays of length two, so every profile in (T) lies on the terminal
stratum `a0=2`.  Words consisting only of `4` are exactly the already reviewed
`J` subray.  Consequently every word containing at least one of `1,2,3` is a
new, genuinely branching positive family outside `L`, `J`, `F`, `E`, `G`,
`H`, `K`, and all five Walecki families.  It has exactly two odd arms.

This is a four-generator infinite forest inside the post-`L` terminal
successor.  It does not cover every profile with `a0=2`, does not cover the
other terminal stratum `a0=a1=3`, and does not prove the remaining successor,
`FiveArmHubZeroPremise`, or the universal six-arm theorem.

## Frozen context

The following exact bytes were reread immediately before this report was
frozen.  The new argument depends on the `J_0` base and on the generic alpha
shift/zipper arithmetic, not on the still-separate Lean formalization of the
long-tail `L` theorem.

| Path | Bytes | SHA-256 |
|---|---:|---|
| `runtime/spider_universal_round9/topfive_successor_discovery.md` | 22,880 | `bc1bf5a79da54be30d72efa798a1481635f21359ca8b2763bdd4388059ed1e84` |
| `runtime/spider_universal_round10/topfive_refresh_exhaustion.md` | 18,069 | `072fe4d8113dee5edd7b83981473005060f45a63fa773ceaee0a1e50eb1fe48c` |
| `runtime/spider_universal_round11/topfive_zipper_j_formalization.md` | 8,722 | `a0ea2471b60d0ab9bbbfdef29393ee004ae4e98e4a27f1ebdfb0f64387e3244e` |
| `runtime/spider_universal_round11/topfive_terminal_boundary_long_tail.md` | 12,268 | `5588a075450ab3a794d9acb3a67365491af18eeced33be72a804f4aa6854e6ba` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFivePathCover.lean` | 16,044 | `6351f068b77dd4daa7b808862c50103268fa4ee717e9f4e024bd582d53bac224` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipper.lean` | 58,294 | `8e5fc0b217b32122fc8e7cbad58f1330004521fa06e75eb2024cc62737126067` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipperAll.lean` | 58,730 | `6c8386a707cd646452ffff4e861eed3fc9bca58f8fe112e0988865f12d9d99b3` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipperSortedAll.lean` | 9,392 | `c5fef57b4cac9b86c85b6a6737e16831203a398706c9c6e8b0036d1715a02200` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipperJ.lean` | 28,276 | `4e010f2c6f2b2353efbd035ace32890d809c7baa4cbe728d53a1898c2654c798` |

The generic low/high zipper list identities and alpha-shift identities are
already kernel checked in the named zipper modules.  However, those modules do
not package the new mixed-orientation carrier `LLHHL`, and no existing theorem
quantifies (T).  The induction below is therefore honestly paper-level until a
new Lean carrier and its audit are added.

## The exact mixed-orientation base

At total `M=34` and inclusive-low cut `c=16`, take the reviewed `J_0` blocks

```text
B0 = [31,2]
B1 = [30,3]
B2 = [33,5,29]
B3 = [32,6,28]
B4 = [34,16,17,15,18,14,19,13,20,12,21,11,
      22,10,23,9,24,8,25,4,27,7,26,1].                  (1)
```

They have lengths `(2,2,3,3,24)`, flatten to `1,...,34`, have heads
`30,...,34`, and have internal differences `1,...,29`.  Every internal edge
crosses the cut 16.  The five leaf equations are

```text
2  = 16+1-15,       low seam  h0=15,
3  = 16+1-14,       low seam  h1=14,
29 = 16+13,         high seam h2=13,
28 = 16+12,         high seam h3=12,
1  = 16+1-16,       low seam  h4=16.                    (2)
```

Thus the base orientation and seam vector are

```text
orientation = (L,L,H,H,L),
h           = (15,14,13,12,16).                         (3)
```

The earlier `J` node retained only the last low equation because that was the
minimum structure needed to iterate block four.  Equations (2)--(3) expose
additional valid data already present in the same checked bytes; they do not
alter the base certificate.

## The mixed-orientation alpha step

Suppose five blocks at total `M` satisfy the exact TopFive conditions, every
internal edge crosses an inclusive-low cut `c`, and block `i` has a positive
seam `h_i` with one of the two leaf equations

```text
low:  leaf_i = c+1-h_i, with h_i <= c,
high: leaf_i = c+h_i.                                   (4)
```

Choose any block `i` and write `h=h_i`.  Shift every old label by

```text
phi(x) = x       if x <= c,
         x+2h    if x > c.                              (5)
```

If the selected leaf is low, append the `2h` fresh labels with offsets

```text
h+1,h,h+2,h-1,...,2h,1.                                 (6L)
```

If it is high, append the offsets

```text
h,h+1,h-1,h+2,...,1,2h.                                 (6H)
```

Every offset in (6L) or (6H) is added to `c`.  Set

```text
M'   = M+2h,
c'   = c+h,
ell_i' = ell_i+2h,      ell_j' = ell_j for j != i,
h_i'   = h_i,           h_j'   = h_j+h for j != i.      (7)
```

This is an exact preservation lemma for an arbitrary mixture of low and high
leaf orientations.

### Labels and roots

The old low labels remain `1,...,c`; the fresh labels are
`c+1,...,c+2h`; and the old high labels become
`c+2h+1,...,M+2h`.  Hence the new flattening is exactly `1,...,M'`.
Since `c <= M-5`, every old root was high and shifts by `2h`, so the new root
set is exactly

```text
M'-4,...,M'.                                             (8)
```

### Differences and crossing

Every old internal edge crossed `c`; (5) therefore raises each old absolute
difference by exactly `2h`.  The selected leaf-to-zipper bridge together with
the internal edges of either (6L) or (6H) has differences exactly
`1,...,2h`.  Thus the new internal differences are

```text
{1,...,2h} union {2h+1,...,M+2h-5}
  = {1,...,M'-5}.                                       (9)
```

Shifted old edges cross `c'=c+h`, and each fresh zipper alternates around that
cut, so all new internal edges cross `c'`.

### Seam preservation

For a selected low leaf, (6L) ends at `c+1`, which is
`c'+1-h`; for a selected high leaf, (6H) ends at `c+2h`, which is `c'+h`.
An unselected low leaf is unshifted and satisfies

```text
c+1-h_j = c'+1-(h_j+h),
```

while an unselected high leaf shifts by `2h` and satisfies

```text
c+h_j+2h = c'+(h_j+h).
```

This proves (7) for every orientation.  Positivity is immediate.  For every
low seam, `h_j <= c` is preserved because both sides grow by `h` when the
block is unselected, while a selected seam stays bounded by the larger cut.
All hypotheses therefore remain available for the next letter of a word.

Equations (5)--(9), rather than bounded search, are the induction proof.

## The new terminal forest

Read a finite word `w` over `{1,2,3,4}` from left to right and apply (7) to
the corresponding raw block at each letter.  Denote the resulting raw blocks,
lengths, cut, and seams by `State(w)`.  Induction using the preceding lemma
proves that every `State(w)` is an exact alpha TopFive cover.

The raw lengths need not remain ordered.  Sorting their five lengths and
moving each entire block with its length preserves the flattened labels, root
set, and flattened internal-difference set.  It therefore gives an exact
`TopFivePathCover` for the sorted profile.  The established bridge then gives
a hub-zero graceful labeling.

Because the alphabet omits zero,

```text
ell_0(w)=2                                                (10)
```

for every word.  All length increments are even, so every state has exactly
the two odd arms descended from blocks two and three.  A word `4^z` leaves all
other lengths fixed and keeps `h4=16`; its profile is exactly

```text
(2,2,3,3,24+32z)=J_z.                                   (11)
```

Conversely, if a word contains `1`, then the second length-two arm grows; if
it contains `2` or `3`, at least one length-three arm grows.  Lengths never
decrease.  Hence every word not of the form `4^z` lies outside
`L={(2,2,3,3,n):n>=4}`.  This proves the promised new family:

```text
T_J = { sort(lengths(State(w))) :
          w in {1,2,3,4}*, w contains 1 or 2 or 3 }.

For every a in T_J, TopFivePathCover(a), hence a is hub-zero graceful. (12)
```

This is not merely a union of four rays.  Letters do not commute in general,
because selecting one seam increases every other seam and therefore changes
the later step sizes.

## A closed four-parameter slice

The branching definition is the strongest clean statement.  A fixed-order
slice makes its dimension and arithmetic explicit.  Apply

```text
1^w 2^x 3^y 4^z
```

for arbitrary natural numbers `w,x,y,z`, and put

```text
A = 13 + 14w,
B = 12 + 14w + xA,
C = 16 + 14w + xA + yB.                                 (13)
```

Repeatedly selecting a block leaves its selected seam constant, so the raw
lengths after these four stages are exactly

```text
( 2,
  2  + 28w,
  3  + 2xA,
  3  + 2yB,
  24 + 2zC ).                                           (14)
```

Their whole-block sort has an exact TopFive cover for every quadruple.  The
condition

```text
w+x+y > 0                                                (15)
```

removes precisely the all-fourth-generator slice of this normal form and
places (14) in the new post-`L` family.  Thus (14)--(15) alone give a concrete
four-parameter quantified subfamily, while (12) additionally includes every
mixed generator order.

The three first new one-step profiles are

```text
word 1: (2,3,3,24,30),
word 2: (2,2,3,24,29),
word 3: (2,2,3,24,27).                                  (16)
```

## Exact residual and old-family separation

Every member of `T_J` is sorted after the final whole-block permutation,
starts at two by (10), has third coordinate at least three, and has maximum
at least 24.  Therefore it satisfies the broad residual inequalities

```text
2 <= a0 <= ... <= a4,
a2 >= 3,
a4 >= a0+2.                                             (17)
```

All members have exactly two odd arms.  The inherited families `F`, `E`,
`G`, `H`, and `K` have respectively one, zero, at most one, at most one, and
at most one odd arm: their zipper/refresh increments are even and their
displayed base formulas have those parity counts.  Hence

```text
T_J intersection (F union E union G union H union K) = empty. (18)
```

By definition (12), `T_J` is disjoint from `L`, and therefore also from
`J subset L`.

For the five Walecki families, split on whether letter `1` occurs.  If it
does not, blocks zero and one both retain length two.  No Walecki profile has
two arms of length two.  If letter `1` does occur, its seam at the first such
step is at least its base value 14, so block one immediately reaches length
at least 30.  A Walecki profile with smallest arm two must have `d=3` in
family A, B, or D; their maxima are respectively `3`, `9`, and `12`.
Families C and E have smallest arm at least three.  Thus no profile in this
second case is Walecki either.  Combining with (17) proves

```text
T_J subset R minus (F union E union G union H union K union L). (19)
```

Here `R` is the exact residual after the five Walecki families.  Equation
(19) is a paper-level positive set separation.  It is not a typed-frontier
update, and lack of a `T_J` word is not licensed as negative membership
evidence.

## Exhaustive construction replay and falsification

A standalone Python checker imported only `itertools` and `hashlib`, and no
project module.  It implemented (5)--(7) directly from the literal blocks
(1), then checked each generated state in two ways:

1. the five non-hub blocks use every label `1,...,M` exactly once, have the
   requested lengths and top-five heads, and retain the exact alpha crossing
   and seam equations; and
2. after adding the five hub edges from label zero, all `M` edge differences
   are exactly `1,...,M`.

It exhaustively checked every word over `{1,2,3,4}` through depth six, in
length-first then lexicographic order.  The exact output was

```text
word_depth_counts=1,4,16,64,256,1024,4096
words_checked=5461
labels_checked=5018194
maximum_M=1778 maximum_word=412341
metadata_stream_sha256=64424017eac85982caad09be199b524e98e2552acb154d756d96abebb107739a
certificate_stream_sha256=ae2398a52f5c3c82ae98be680536d9561bcc48e2cb61a59cfbe4ca2390dbdcc5
```

For the metadata stream, the empty word is `-`; every line is

```text
word:l0,l1,l2,l3,l4:cut:h0,h1,h2,h3,h4
```

For the certificate stream, every line is

```text
word:block0_entries|block1_entries|...|block4_entries
```

Entries within a block are comma-separated.  Lines are joined by one newline
with no terminal newline.  This precisely fixes both reported digests.

The same checker evaluated (13)--(14) independently for every
`0 <= w,x,y,z <= 4`, all 625 quadruples, and required the recursive lengths
to equal the closed formula before validating the full certificates.  It
returned

```text
closed_box_checked=625
closed_stream_sha256=e66356a1e428413a1f3f9198e7ae440461183304874cf89c052040487e32f640
```

That stream has lines
`w,x,y,z:l0,l1,l2,l3,l4`, in nested lexicographic loop order, joined without
a terminal newline.

Seven label-preserving or orientation mutations were then required to fail:
the final two labels were swapped independently in each of the five base
blocks, and the wrong zipper orientation was used once on low block one and
once on high block two.  All seven were rejected because their complete edge
difference multisets ceased to be `1,...,M`:

```text
mutations_rejected=7
reasons=all_differences,all_differences,all_differences,all_differences,
        all_differences,all_differences,all_differences
```

These bounded checks guard the transcription and recurrence implementation.
The quantified proof is the range-partition induction (5)--(9), not the depth
bound.

## Independent exact-search checks

As a second implementation, the retained exact alpha-forest solver was run
from scratch on the three one-step sorted profiles (16).  This solver assigns
differences by rollback forest search and enforces alpha crossing; it does not
call the recurrence checker or seed it with (1).  Every returned certificate
was parsed by a separate range checker for exact lengths, labels, roots, and
internal differences.

```text
profile=2,3,3,24,30  SAT  nodes=16128
  certificate_sha256=1c584ff1c8877b681b5dbf9716453e653825b9b80008ec1b1422cc7860c67cd6
profile=2,2,3,24,29  SAT  nodes=747
  certificate_sha256=82ad0afa48ad0d7edfd0d876a2f3d5ba564abb8895b22c8aa1812d657ff09f16
profile=2,2,3,24,27  SAT  nodes=290226
  certificate_sha256=dd40a9e739065c168b09f3ca63639cb0e6a0d6cf9d2b814777ecfce83445832e

solver_line_stream_sha256=
e9d7a04292b9eb4532dd07d9824cc33c73e02de4841885c0313bd9af3a6e9b41
```

Each certificate digest serializes only its five arm blocks, with commas
inside blocks and `|` between blocks, without `0|`, spaces, or a terminal
newline.  The solver line stream joins the three complete deterministic output
lines in displayed profile order, again without a terminal newline.

The exact transient solver identities, already independently bound in the
round-ten report, were rechecked:

```text
/tmp/alpha_topfive_search.cpp
  bytes=4152
  sha256=7540c33b72e700a6ba6f1e1d94aad3b27d04fb53cb7318c351b3a3b8c1236fd6
/tmp/alpha_topfive_search_noterm
  bytes=48680
  sha256=aeb04fd9609dd8aa322808a19732a59cc4274c169e222711dfb8531ce121fd5c
```

The independent SAT results are corroboration only.  No cutoff result is used,
and no solver status is promoted to a theorem.

## Exact remaining boundary and next structural target

The new family demonstrates that the terminal boundary already contains a
large noncommutative alpha forest; the earlier `J` ray exposed only one branch
of it.  The honest paper-level successor, if this node is independently
reviewed and retained, can subtract `T_J` in addition to the already reviewed
families.  The currently retained typed frontier remains unchanged until a
separate materialization step supplies an explicit positive-word witness type.

The construction preserves the parity vector `even,even,odd,odd,even` and is
therefore not an exhaustion mechanism for `a0=2`.  Two promising next targets
are:

1. package the mixed-orientation carrier and arbitrary generator selector in
   Lean, then use a word witness as the exact positive membership object; and
2. find alpha bases in the other parity classes, or a finite-crack recurrence
   that changes fixed-arm lengths, so that terminal profiles not reachable from
   the `J_0` seam dynamics descend to finitely many bases.

No such exhaustion, inverse normal form, or finite-basis theorem is claimed
here.  The main five-arm premise and universal six-arm root remain open.
