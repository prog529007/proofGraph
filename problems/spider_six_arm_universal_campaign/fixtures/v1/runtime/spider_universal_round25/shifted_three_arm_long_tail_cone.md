# Authority-inert note: a shifted-alpha crack with an arbitrary graceful tail

Status: frozen paper-level construction for hostile review.  This note is not
a ProofGraph authority node, campaign record, Lean proof, SAT exhaustion, or
closure claim for the five- or six-arm spider problem.  Its main result is one
quantified sufficient long-tail cone for shifted three-arm blocks.  It does
not assert that the displayed hypotheses are necessary.

## 1. Target and path inputs

Let `S(c,d,e)` have a zero hub and three root-to-leaf arms with respectively
`c,d,e` nonhub vertices.  An `s`-shifted block means

```text
nonhub labels = [s,c+d+e+s-1],
edge differences = [1,c+d+e].
```

Thus the gap in the alternative notation is `g=s-1`.  When `s>1` this is a
gapped building block, not a conventional graceful labeling on
`[0,c+d+e]`.

Two published path facts are used, with `P_n` denoting the path on `n`
vertices.

1. **Alpha endpoint theorem.**  A prescribed endpoint of `P_n` can receive
   every label in `[0,n-1]` in an alpha labeling, except that for `n=4u+1`
   the two labels `u,3u` are omitted.  If the endpoint is in the high class,
   the low labels are `[0,floor(n/2)-1]`, and only the high omission `3u` can
   occur.
2. **Arbitrary graceful endpoint theorem.**  A prescribed endpoint of
   `P_n` can receive every label in `[0,n-1]` in an ordinary graceful
   labeling.

These statements are existence inputs.  The interval construction below is
otherwise explicit.

## 2. Exact long-tail theorem

Let

```text
2 <= c <= d,                 s >= 1,
fc = floor(c/2),             C = ceil(c/2),
fd = floor(d/2),             D = ceil(d/2),
A  = s+fc+fd.
```

Assume

```text
s <= C,                      s+fc <= D.               (1)
```

Impose the two exact endpoint exclusions

```text
c=4u+1  ==>  s    != u+1,
d=4v+1  ==>  s+fc != v+1.                              (2)
```

**Shifted-alpha-crack long-tail theorem.**  Under (1)--(2), for every

```text
e >= 3A                                                   (3)
```

there is an `s`-shifted block for `S(c,d,e)`.

The bound (3) automatically makes `e>=d`, so the result lies in the intended
sorted regime.  A clean exception-free subcone is obtained by taking `c,d`
even: then (1) becomes

```text
s <= c/2,                    s+c/2 <= d/2,
```

and every `e>=3(s+c/2+d/2)` is covered.

### Relation to the already reviewed five-arm outer cone

This theorem is new as an explicit shifted-three-arm block and as a reusable
fixed-crack/tail recurrence.  It does **not** enlarge the project's already
reviewed five-arm iterated-alpha outer cone under the canonical split.  In
that application

```text
g=floor(a/2)+floor(b/2)=K2,            s=K2+1.
```

Then `s<=ceil(c/2)` is exactly `c>2*K2`, and its puncture is exactly
`c=4*K2+1`.  Writing `K3=K2+floor(c/2)`, the second condition is exactly
`d>2*K3`, with puncture `d=4*K3+1`.  Those are the round-20 iterated-alpha
conditions, whose final one-arm splice in fact accepts a much weaker lower
bound on `e`.  No new five-arm profile or ProofGraph frontier point is claimed
from this comparison.

## 3. The fixed shifted-alpha crack

Put

```text
r=2A,                        Q0=c+d+r.
```

The six consecutive blocks below tile `[s,Q0+s-1]`:

```text
Lc = [s,       s+fc-1],
Ld = [s+fc,    A-1],
Lr = [A,       r-1],
Hr = [r,       r+A-1],
Hd = [r+A,     r+A+D-1],
Hc = [r+A+D,   Q0+s-1].                              (4)
```

The letters `L,H` designate the low and high classes of three alpha-labeled
paths.  Their lengths are respectively

```text
(fc,C), (fd,D), (A,A),
```

so (4) has no gap or overlap.

Choose high-root alpha words on the `c`- and `d`-vertex paths whose root
labels in their native intervals `[0,c-1]`, `[0,d-1]` are

```text
ic=c-s,                      id=d-s-fc.                (5)
```

Conditions (1) say exactly that `ic` and `id` lie in their high classes.
For `c=4u+1`, `ic=3u` is equivalent to `s=u+1`; for `d=4v+1`, `id=3v` is
equivalent to `s+fc=v+1`.  Thus (2) is exactly the Cattell exclusion.  The
other omitted values `u,v` are in the low class and cannot equal (5).

For the even `r`-vertex path use the explicit alpha word

```text
A, A-1, A+1, A-2, A+2, ..., 1, 2A-1, 0.              (6)
```

It starts at the smallest high label `A`, ends at the low label `0`, and its
successive differences are exactly `1,...,r-1`.  The first entry is the arm
root and the last entry is the opposite leaf; after block translation they
become `r` and `A`, respectively.  They must not be conflated.

Map each native low class increasingly into its `L` block and each native
high class increasingly into its `H` block.  The three high-minus-low offsets
are

```text
c arm: r+d,                  d arm: r,                 r arm: 0.
```

Consequently their internal difference intervals are

```text
c arm: [r+d+1,Q0-1],
d arm: [r+1,r+d-1],
r arm: [1,r-1].                                      (7)
```

Equations (5)--(6) put the three roots at

```text
c root: Q0,                   d root: r+d,             r root: r.       (8)
```

The roots in (8) fill exactly the three holes in (7), so the fixed
`S(c,d,r)` crack is `s`-shifted and difference-complete.  More strongly, all
of its nonhub low labels are `[s,r-1]`, all high labels are
`[r,Q0+s-1]`, and every edge has its high endpoint larger than its low
endpoint.  The far leaf of the `r` arm in (6) has actual label `A`.

## 4. Attach an arbitrary long tail

For the requested `e`, set

```text
T=e-r.
```

By (3), `T>=A`.  Add `T` to every high-class label of the crack, retaining
all low labels.  Every crack edge crosses from low to high, so its old
difference `delta` becomes `T+delta`.  The shifted crack labels are now

```text
[s,r-1] union [r+T,Q0+s-1+T],                         (9)
```

leaving the `T`-label interval `[r,r+T-1]` unused.

Take a graceful word on `T` vertices whose prescribed endpoint has label

```text
p=T-A.                                                (10)
```

This is permitted because `0<=p<=T-1`.  Translate the word by `r` and join
its prescribed endpoint to the old `r`-arm leaf labeled `A`.  The new
endpoint label is

```text
r+p = 2A+T-A = A+T,
```

so the joining edge has difference exactly `T`.  The tail's internal
differences are `[1,T-1]`.  It therefore supplies `[1,T]`, while the shifted
crack supplies `[T+1,T+Q0]`.

The vertex intervals in (9) together with the tail fill

```text
[s,Q0+s-1+T] = [s,c+d+e+s-1],
```

and the old `r` arm has acquired exactly `T` new edges, hence has final
length `e`.  This proves the theorem.  Notice also that the final root labels
are the transparent set

```text
e, e+d, c+d+e.
```

## 5. Two exact method lemmas

These lemmas delimit natural recurrence and terrace approaches.  Neither is
a nongracefulness result.

### 5.1 One-step gap cycling

Suppose any shifted spider block with `Q` edges has nonhub labels
`[g+1,Q+g]`, and let `x=g+1`.  If `x` is not a root, replace only its label
by `x+Q`.  This changes the nonhub interval to `[g+2,Q+g+1]`.  Every edge not
incident with `x` keeps its difference, while an incident difference `d`
becomes `Q-d`.

Therefore the operation preserves difference-completeness exactly when the
incident difference set at `x` is invariant under `d -> Q-d`.  In a path
forest this means either

```text
degree(x)=2 and its two incident differences sum to Q,
```

or

```text
degree(x)=1, Q is even, and its incident difference is Q/2.
```

If `x` is a root, cycling it makes its hub difference exceed `Q`, so the
nonroot hypothesis is necessary.  Iteration is possible, but the condition
must be rechecked in the current cyclic labeling at every step.

### 5.2 Why cutting one graceful permutation cannot give TopThree

Translate a TopThree three-path forest to labels `[0,Q-1]`.  Its internal
differences are `[1,Q-3]`; its three selected roots are consecutive, but the
root values are irrelevant to this obstruction.

If such a forest were obtained by deleting two edges from a graceful
Hamilton path on `[0,Q-1]`, the deleted edges would have differences
`Q-2,Q-1`.  The unique `Q-1` edge is `0--(Q-1)`.  A `Q-2` edge is either
`0--(Q-2)` or `1--(Q-1)`.  Hence the two deleted edges share `0` or `Q-1`.
In the Hamilton path they must be the two edges incident with that shared
vertex, so deleting them creates a singleton component.  Thus no TopThree
forest whose three path orders are all at least two can arise by this
two-edge cutting construction.  This rules out that terrace ansatz only.

## 6. A sharp limitation of the six-contiguous-block ansatz

Consider the exact six-block lemma in which every path's low block precedes
its high block.  For `(2,2,e)` the four blocks of the two short arms are
singletons.  For every `e>=6` and `s in {1,2,3}`, this ansatz cannot produce
an `s`-shifted block, although other constructions may do so.

Here is the finite symbolic case split.  If `k` short singleton blocks lie
strictly between the two long-arm blocks, the long internal differences are

```text
[k+1,k+e-1].
```

Requiring the two singleton-pair differences to be distinct and outside this
interval leaves, up to interchange of the short arms, only the following
three arrangements.  In the table `x` is `floor(e/2)` or `ceil(e/2)`; vertex
positions are actual labels.

| `k` | four singleton positions | three missing differences |
|---:|---|---|
| 0 | `s,s+1,s+e+2,s+e+3` | `e,e+2,e+4` |
| 2 | `s,s+x+1,s+x+2,s+e+3` | `2,e+2,e+4` |
| 4 | `s+x,s+x+1,s+x+2,s+x+3` | `2,4,e+4` |

For `e>=6` and `1<=s<=3`, at most one singleton position in each row is one
of its missing differences.  But the two short components each require its
root singleton to be a distinct missing difference.  This is impossible.
The `k=1,3` layouts necessarily leave one short edge crossing only one
long half-block, putting its difference inside the long interval; the other
distributions for `k=0,2,4` either duplicate the two short differences or
reduce to the displayed rows.  This proves the stated ansatz obstruction.

The restriction is deliberately exact: it is not an obstruction to general
shifted blocks, to noncontiguous color-class packings, or to a different
fixed crack.

## 7. Independent arithmetic replay

Standalone checker:

```text
/tmp/proofgraph_shifted_long_tail_audit.py
bytes 9007
SHA-256 7814333b5d867e658a118d4d95d771463167d1eed6b21af790d5329e54d6013f
```

Replay output:

```text
PASS: 8295 symbolic long-tail rows; 4 explicit endpoint constructions; 10800 difference-valid (2,2,e) six-block layouts rejected; mutations rejected
```

The symbolic grid varies `c=2..30`, `d=c..40`, every permitted `s`, and
three boundary/interior values of `e`.  It checks the six block endpoints,
root values, difference partitions, tail interval, and endpoint coordinates.
Four small instances independently synthesize the required endpoint paths
and validate complete arm words.  The `(2,2,e)` replay enumerates all 90
low-before-high block orders, all eight root-color choices, `e=6..80`, and
`s=1,2,3`; it supports the finite case split but is not its proof.  One label
mutation and one forbidden Cattell endpoint are deliberately rejected.

## 8. Source identity and nonclaims

The endpoint-alpha theorem is R. Cattell, *Graceful labellings of paths*,
Discrete Mathematics 307 (2007), 3161--3176,
DOI `10.1016/j.disc.2007.03.046`.  Panpa--Imnang--Wasuanankul, Theorem 2.3,
states the endpoint-label form used here and explicitly attributes it to
Cattell.  Superdock, Theorem 2.8, reproduces the equivalent alpha-depth
classification:

```text
https://arxiv.org/pdf/1403.1564v1
SHA-256 d398fe6168894ee65ce11700b2e5a300fada1e6d9c00113d6db3ebed96df1a84
```

The arbitrary graceful endpoint theorem is recorded in Panpa et al.,
Theorem 2.2, and in M. A. Ollis, *Sequences in dihedral groups with distinct
partial products*, Australasian Journal of Combinatorics 78(1) (2020),
Section 5:

```text
https://ajc.maths.uq.edu.au/pdf/78/ajc_v78_p035.pdf
SHA-256 943d6067b69b307c4fea44f909cc189887881710a355be31c77911aa164f46af
```

Panpa et al. was checked in the author-upload human-readable full-paper view
at
`https://www.researchgate.net/publication/395249293_Graceful_Labeling_of_Spider_Graphs_With_at_Most_Five_Legs`.
No stable local payload hash is claimed for that view.

The replay does not prove either published path theorem.  No finite search is
used to infer the quantified long-tail result.  The result is a sufficient
cone, not a universal shifted-three-arm theorem, not a TopThree theorem, and
not a closure claim for the five-arm premise or six-arm root.
