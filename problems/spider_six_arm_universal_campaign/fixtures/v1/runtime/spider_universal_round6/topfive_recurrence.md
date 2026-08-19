# Round-6 untrusted discovery node: an alpha-zipper recurrence for TopFivePathCover

Date: 2026-08-14 UTC

## Authority boundary

This is free-form mathematical discovery output.  It is not a Lean theorem, a
ProofGraph evidence or validation receipt, an activation, a closure, or a claim
status update.  No ProofGraph records were created.  In particular, the
recursive family proved below is a proper subfamily of the exact residual and
does not prove `FiveArmHubZeroPremise` or the universal six-arm root.

```text
authority=false
proofgraph_records=0
```

There are three paper-level results in this report:

1. a signed-sum obstruction for the alpha strengthening of
   `TopFivePathCover`;
2. an exact homogeneous zipper recurrence which preserves that strengthening;
   and
3. one exact threshold base which turns the recurrence into a branching
   infinite family lying wholly in the round-five residual `R`.

The explicit base and 19,531 finite recurrence checks were independently
verified by a transient arithmetic checker.  Those checks guard the
transcription; the quantified recurrence and obstruction rest on the symbolic
arguments below.

## Frozen inputs and exact target

Only the following frozen project artifacts are mathematical inputs.

| Path | Bytes | SHA-256 |
|---|---:|---|
| `runtime/spider_universal_round5/five_arm_core_frontier.md` | 21,094 | `f4c50273b8ef125fcadb39002a312a94cdfdf482d35d5a09d1608e7fae49d50e` |
| `runtime/spider_universal_round5/top_five_path_cover_formalization.md` | 6,876 | `2f19042913f2ffc9c81f20f502c7f900aa4f10a1f7452031fc6d8afa80e4e82e` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFivePathCover.lean` | 16,044 | `6351f068b77dd4daa7b808862c50103268fa4ee717e9f4e024bd582d53bac224` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFivePathCoverAudit.lean` | 2,075 | `cb9200178f2d34b882b436fa2a0d9a273f54012294fd694856b4eb6c11f37e20` |

For a sorted profile

```text
2 <= a0 <= a1 <= a2 <= a3 <= a4,
M = a0+a1+a2+a3+a4,
```

the inherited broad residual is

```text
R0 := a2 >= 3 and a4 >= a0+2.
```

The exact residual `R` is `R0` with the already formalized Walecki families
A--E removed.  For odd `d` those five shapes are

```text
A ((d+1)/2,d,d,d,d),
B ((d+1)/2,d,d,2d,3d),
C (d,d,(3d+1)/2,2d,3d),
D ((d+1)/2,d,d,2d,4d),
E (d,(3d+1)/2,2d,3d,3d),
```

with the lower bounds recorded in the round-five report.

`TopFivePathCover` asks for five ordered blocks of the prescribed lengths,
using labels `1,...,M` exactly once, with block heads exactly
`M-4,...,M`, and with all within-block differences exactly
`1,...,M-5`.  The reviewed Lean module proves that any such cover gives a
hub-zero graceful labeling.  It does not assert existence.

## The alpha strengthening

Call a top-five cover **alpha across cut `c`** when `1<=c<=M-5` and every
internal block edge has one endpoint in `[1,c]` and the other in `[c+1,M]`.
The cut bound puts all five top heads above the cut.  This is only a
strengthening of the internal linear forest; it makes no new claim about the
five hub edges.

Let `o` be the number of odd arm lengths.  Every block begins at a top-five
head, hence above the cut.  Alternation then shows that an even block ends
below the cut and an odd block ends above it.  Counting lower and upper labels
gives the forced cut

```text
M-c - c = o,
c = (M-o)/2.                                             (1)
```

### Exact signed leaf equation

Let `ZH` and `ZL` be the sets of high and low block leaves.  There are `o`
high leaves and `5-o` low leaves.  Put

```text
D = 1+...+(M-5) = (M-5)(M-4)/2,
Rsum = (M-4)+...+M = 5M-10.
```

Summing `high-low` over every internal edge counts an internal vertex twice
and each root or leaf once.  Since all roots are high, this gives

```text
D = 2(sum_[c+1,M] x - sum_[1,c] x)
    - Rsum - sum(ZH) + sum(ZL).
```

After simplifying,

```text
sum(ZH) - sum(ZL) = M(M+1)/2 - 2c(c+1).                 (2)
```

The roots already occupy `M-4,...,M`.  Therefore the largest possible `o`
high leaves are `M-5,M-6,...`, while the smallest possible `5-o` low leaves
are `1,2,...`.  Substitution of (1) into (2) yields the necessary bound

```text
M >= 30 + o^2.                                          (3)
```

More precisely, the required signed leaf sum minus that unconstrained maximum
is

```text
(30+o^2-M)/2.
```

At equality the leaves are forced to be the `o` largest non-root labels and
the `5-o` smallest positive labels.

### Exact seam bounds and the failure of the plus-two idea

A low leaf suitable for the recurrence below has the form

```text
leaf = c+1-h.
```

Bounding the other leaves as above in (2) gives the necessary condition

```text
h >= 11 + o(o+1)/2.                                     (4)
```

Similarly a high leaf of the form `c+h` requires

```text
h >= 11 + o(o-1)/2.                                     (5)
```

These are valid necessary bounds even when the relaxed extremal lists overlap
the specified leaf; enforcing distinctness only makes the bounds stronger.

The tempting homogeneous `+2` alpha lift would have `h=1`: its old leaf would
be `c` or `c+1`, and the two inserted labels would supply differences `2,1`.
Equations (4)--(5) rule this out for every possible `o`.  Equivalently, in an
alpha top-five cover the unique internal edge of difference one can never be
terminal.  Thus the smallest append zipper is not merely absent in bounded
search; it is symbolically impossible on the entire scope.

For example, `(2,2,3,3,4)` has `M=14` and `o=2`, already contradicting the
stronger size requirement `M>=34`.  This is an obstruction only to the alpha
normal form, not to `TopFivePathCover`: the frozen round-five report gives a
valid non-alpha cover of this profile.

## Main recurrence: the even alpha zipper

Assume an alpha top-five cover at cut `c`, and fix a positive integer `h`.
There are two symmetric seams.

### Low-leaf seam

Suppose a chosen block ends at `c+1-h`.  Shift the old labels by

```text
phi(x) = x       when x <= c,
       = x+2h    when x > c.                             (6)
```

Append to the chosen block the `2h` labels `c+z`, where the offset list is

```text
L_h = concat over j=1,...,h of [h+j, h+1-j]
    = [h+1,h,h+2,h-1,...,2h,1].                         (7)
```

Starting from offset `1-h`, the consecutive differences of this zipper are

```text
[2h,1,2,...,2h-1].                                      (8)
```

### High-leaf seam

Suppose instead that the chosen block ends at `c+h`.  Apply the same shift
(6), and append offsets

```text
H_h = concat over j=0,...,h-1 of [h-j, h+1+j]
    = [h,h+1,h-1,h+2,...,1,2h].                         (9)
```

After (6), the old leaf has offset `3h`; the differences from it through
`H_h` are again exactly (8).  The two offset lists are reflections of one
another in `2h+1`.

### Proof that the recurrence is exact and repeatable

The image of the old labels under (6) is

```text
[1,c] union [c+2h+1,M+2h].
```

The zipper uses every missing label `c+1,...,c+2h` once.  Every old internal
edge crossed `c`, so its difference increases by exactly `2h`.  The old
differences `1,...,M-5` therefore become

```text
2h+1,...,M+2h-5,
```

and (8) supplies the complementary differences `1,...,2h`.

All five old heads were above `c`; after shifting, they are exactly

```text
M+2h-4,...,M+2h.
```

Thus the new blocks satisfy every field of `TopFivePathCover` for the profile
obtained by adding `2h` to the chosen arm.

The new cut is

```text
C = c+h.                                                (10)
```

Old crossing and noncrossing sides remain separated by `C`, and both zippers
alternate about `C`.  In the low case the new leaf is `c+1=C+1-h`; in the
high case it is `c+2h=C+h`.  Hence the same seam parameter `h` survives and
the operation can be repeated on the same arm indefinitely.  Arm parity is
unchanged.

Other seams also survive.  If another arm has parameter `k`, its old leaf is
unshifted in the low case and shifted by `2h` in the high case.  Relative to
the new cut, its parameter is `k+h`.  Consequently an alpha cover carrying
seam vector `(h_0,...,h_4)` remains in the same class after any choice `i`:

```text
arm_i' = arm_i + 2h_i,
h_i'   = h_i,
h_j'   = h_j+h_i  for j != i.                           (11)
```

This is the promised homogeneous, branching recurrence.

## An exact threshold base inside `R`

The following blocks form an alpha top-five cover for `(2,4,6,8,11)` at
`M=31`, cut `c=15`:

```text
[27,1]
[31,7,25,3]
[29,6,21,8,24,4]
[28,9,20,10,19,11,23,2]
[30,5,22,15,16,14,17,13,18,12,26].
```

Their internal difference rows are

```text
[26]
[24,18,22]
[23,15,13,16,20]
[19,11,10,9,8,12,21]
[25,17,7,1,2,3,4,5,6,14].
```

The labels are exactly `1,...,31`, the heads are exactly `27,...,31`, and
the displayed differences are exactly `1,...,26`.  Every displayed edge has
one label at most 15 and one label above 15.

Here `o=1`, so (3) is met at equality.  Accordingly the low leaves are
exactly `{1,2,3,4}` and the high leaf is `26`.  In block order the exact seam
vector is

```text
h = (15,13,12,14,11).                                  (12)
```

The smallest low seam `12` meets (4) at equality, and the high seam `11`
meets (5) at equality.  This explains why the first useful alpha base appears
far beyond the failed `+2` seam rather than treating the solver output as an
unmotivated accident.

## The generated residual family

Define `F` recursively from

```text
a = (2,4,6,8,11),
h = (15,13,12,14,11)
```

by allowing any finite sequence of the five updates (11), and sort the arm
lengths only when interpreting the resulting spider profile.  The zipper
proof gives `TopFivePathCover` for every state in `F`; whole-block sorting
does not alter labels, heads, or internal differences.

This is genuinely a branching family, not just five rays.  The five simplest
subfamilies, obtained by repeating a single generator, are

```text
sort(2+30t, 4,      6,      8,      11),
sort(2,     4+26t, 6,      8,      11),
sort(2,     4,      6+24t, 8,      11),
sort(2,     4,      6,      8+28t, 11),
sort(2,     4,      6,      8,      11+22t),             (13)
```

for every `t>=0`.

Every generated profile lies in the exact residual `R`.  To see the broad
conditions, arm lengths never decrease, so the third sorted length is at
least six.  Put

```text
delta_i = a_i+2h_i-2c.
```

The update adds `2h_i` to every `a_j+2h_j` and adds `h_i` to `c`, so each
`delta_i` is invariant.  At the base

```text
delta = (2,0,0,6,3).                                    (14)
```

After a nonempty update ending in choice `i`, comparison with any `j!=i`
before that update gives

```text
a_i' - a_j = 2h_j + delta_i-delta_j >= 22-6 = 16.       (15)
```

Thus the last-chosen arm is the unique longest arm, with spread at least 16;
the base itself has spread nine.  Hence every state satisfies `R0`.

Exactly one arm is odd throughout `F`.  By contrast A has four or five odd
arms, B/C/E have three or four, and D has two or three.  Therefore no state
of `F` is in A--E, proving

```text
F subset R.                                             (16)
```

The containment is proper: `(2,2,3,3,4)` belongs to `R` but has two odd
arms, whereas every member of `F` has exactly one.

The fifth ray in (13), for instance, gives the entirely new symbolic core
family `(2,4,6,8,11+22t)`.  At `t=1` its edge count is 53, already beyond the
complete round-five search through 30 edges.

## Independent computation and falsification telemetry

The base was found by a transient exact forest search which forced top-five
hub neighbors and forced every internal edge to cross the cut (1).  The
successful command was

```text
/tmp/alpha_topfive_search_noterm 2 4 6 8 11 1000000000 120
```

and returned

```text
SAT profile=2,4,6,8,11 M=31 cut=15 nodes=17180452
cert=0|27,1|31,7,25,3|29,6,21,8,24,4|
       28,9,20,10,19,11,23,2|
       30,5,22,15,16,14,17,13,18,12,26
```

The line breaks above are only for readability.  The search status is not
used as proof: the full certificate is displayed and independently checked.
Two exploratory all-even `M=30` searches stopped at their 15-second limits:

```text
(2,4,6,8,10): TIMEOUT after 34,603,008 entered states
(4,6,6,6,8):  TIMEOUT after 36,569,088 entered states.
```

They are scheduling facts only, not `UNSAT` results and not evidence against
alpha covers at `M=30`.

An independent Python checker validated the base and every recurrence word
of lengths zero through six.  For each word it checked the exact label range,
head set, internal-difference range, alpha crossings, forced cut, both seam
formulas, `R0`, parity exclusion from A--E, and the update itself.  Its output
was

```text
PASS depth_counts=1,5,25,125,625,3125,15625
     states=19531
     sha256=812745d4ebb273d61584d811e05d354f94e240273ee448611ff5cf2661000920
```

The digest covers ASCII summaries of every word, cut, seam vector, and sorted
profile in deterministic depth/lexicographic order.  It is reproducibility
telemetry, not authority.

Exact transient tool facts were

```text
/tmp/alpha_topfive_search.cpp
  4,152 bytes
  sha256 7540c33b72e700a6ba6f1e1d94aad3b27d04fb53cb7318c351b3a3b8c1236fd6

/tmp/alpha_topfive_search_noterm
  48,680 bytes
  sha256 aeb04fd9609dd8aa322808a19732a59cc4274c169e222711dfb8531ce121fd5c

/tmp/check_alpha_zipper.py
  3,287 bytes
  sha256 ba2f37866424591b8e86ee33f0df1934cad9569c6f768acf58dfe7c2791223a4
```

The binary was built with `g++ (Ubuntu 15.2.0-16ubuntu1) 15.2.0`, `-O3`, and
`-std=c++20`.  The checker used Python 3.14.4.  The host reported Linux
`7.0.0-15-generic x86_64`.

## Hostile self-check and exact remaining frontier

The following failure modes were checked explicitly.

1. The recurrence shifts only labels above the cut, so every old difference
   changes uniformly only because the alpha crossing hypothesis is present.
   Dropping that hypothesis invalidates the proof.
2. The zipper has `2h` new vertices and `2h` new internal edges; its first
   difference from the old leaf is included in (8).  There is no off-by-one
   omission.
3. The top-five heads are a set.  The proof shifts every old head and does not
   assign a particular new top label to a sorted arm.
4. Sorting whole blocks after a recurrence is harmless, but sorting labels
   within a block would destroy the construction and is never done.
5. The bound (3) is necessary only for the alpha strengthening.  It is not an
   obstruction to arbitrary top-five covers or hub-zero graceful labelings.
6. The family `F` is infinite and lies in `R`, but it is not cofinal in `R`
   under any coordinatewise order claimed here.  No bounded check is promoted
   to a universal existence statement.

Consequently the exact symbolic frontier after this node is

```text
R_new = R minus F.                                      (17)
```

This is a strict narrowing: the base belongs to `F`, and each ray in (13)
contains infinitely many distinct residual profiles.  Nothing in this report
proves `TopFivePathCover` on `R_new`, and the weaker possibility of proving
hub-zero gracefulness outside the top-five normal form also remains open.

A useful successor is now sharply specified: search for additional alpha
threshold bases satisfying (3)--(5), which can each seed another branching
zipper family, while separately developing a non-alpha construction for the
large complement left by (17).  The current universal root remains open and
authority-inert.
