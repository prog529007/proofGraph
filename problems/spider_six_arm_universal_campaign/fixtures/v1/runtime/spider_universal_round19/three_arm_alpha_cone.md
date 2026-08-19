# Authority-inert note: a root-zero-alpha three-arm cone and its two-equal-tail splice

Status: provisional paper-level report for hostile review. This is not a
ProofGraph authority node, repository artifact, Lean proof, exhaustion result,
or universal five-/six-leg closure claim.

## 1. Exact target and notation

`S(a,b,c)` denotes a three-arm spider whose arm lengths count edges, with
`2 <= a <= b <= c`. A `q`-edge alpha labeling uses every vertex label in
`[0,q]`, every edge difference in `[1,q]`, and a cut such that every edge
crosses the cut. “Hub-zero alpha” additionally requires the branch vertex to
have label zero.

For any three-arm profile define

```
k(a,b)   = floor(a/2) + floor(b/2),
s(a,b,c) = 1 + floor(a/2) + floor(b/2) + floor(c/2).
```

The second quantity is not optional labeling data. The bipartition class of
the hub consists of the hub and the even-depth vertices on every arm, so it
has exactly `s(a,b,c)` vertices. If the hub is zero in an alpha labeling, this
class must receive the complete low interval `[0,s-1]`; hence the alpha cut is
forced to be `s-1`.

## 2. Source statement and off-by-one audit

Panpa--Imnang--Wasuanankul use `P_n` for a path on `n` vertices. Their
Theorem 3.1 assumes a graph `G` with an alpha labeling of index `alpha` and a
specified vertex `v` labeled zero. If

```
n > 2*alpha                 and                 n != 4*alpha + 1,
```

then joining `v` by one new edge to an endpoint of `P_n` produces an alpha
labeling of the joined graph in which `v` is still zero. Thus both properties
needed here--alpha, not merely graceful, and preservation of the zero at the
attachment vertex--are explicit conclusions of the published theorem.

To translate this without an off-by-one shift, take `G` to be the path made
from the `a`- and `b`-arms, with their meeting vertex as `v`. This path has
`a+b` edges and `a+b+1` vertices. Rosa's prescribed-zero path theorem supplies
a hub-zero alpha labeling unless this is the four-edge path rooted at its
central vertex, exactly the pair `(a,b)=(2,2)`. The hub-side color class in
this two-arm path has size

```
1 + floor(a/2) + floor(b/2) = k(a,b) + 1,
```

so the alpha index in Panpa's theorem is exactly `alpha=k(a,b)`.

Finally, the new edge followed by all `n-1` edges of `P_n` is one spider arm
of edge length `n`. Therefore Panpa's variable is exactly `n=c`, not `c+1`
or `c-1`.

This proves the following source-backed cone.

**Three-arm cone theorem.** If `(a,b)!=(2,2)`, put
`k=floor(a/2)+floor(b/2)`. Then `S(a,b,c)` has a hub-zero alpha labeling
whenever

```
c > 2*k                       and                 c != 4*k + 1.
```

Equivalently, the strict lower bound is

```
c >= a+b+1  if a,b are both even,
c >= a+b    if exactly one of a,b is odd,
c >= a+b-1  if a,b are both odd,
```

with the same single excluded value `c=4k+1` for this construction.

Panpa et al. Lemma 3.6 handles the centered-`P_5` pair separately: it gives a
branch-zero alpha labeling of `S(2,2,c)` for `c=5` and every `c>=7`.

Define the proved three-arm region `C` to consist of

```
1. (a,b)!=(2,2), c>2*k(a,b), c!=4*k(a,b)+1; or
2. (a,b)=(2,2), and c=5 or c>=7.
```

Every profile in `C` has a hub-zero alpha labeling with low-class size
`s(a,b,c)`.

## 3. Why the broader classical alpha theorem does not preserve the hub

Huang--Kotzig--Rosa, as reproduced in Superdock Theorems 2.33 and 2.64,
proves that every three-arm spider other than `S(2,2,2)` has an ordinary alpha
labeling. Its displayed amalgamation starts from two zero-rooted alpha
components, applies the inverse labeling to the first, and assigns the
identified vertex the first component's alpha index. The final cut is the sum
of the component indices. Except for a trivial zero-index component, the
identified vertex is therefore neither zero nor the final cut.

Consequently this classical theorem does not supply the hub-zero-alpha input
needed below. Panpa Theorem 3.2 similarly gives hub-zero *graceful* labelings
of all three-arm spiders, but not hub-zero alpha labelings. Panpa Lemma 3.5
also preserves hub zero only in an ordinary graceful conclusion. None of
these statements can be silently strengthened to the required input.

## 4. Independent rederivation of the shifted two-equal-arm block

Let `1 <= s <= N`. Panpa Theorem 2.2 (the arbitrary-endpoint graceful path
theorem, due to Cattell) gives a graceful labeling `g` of the path on `N`
vertices whose selected endpoint `v` has label `N-s`. Put `v` in color class
`A` and call the other class `B`.

Make two copies of this path and connect a new zero hub to the copy of `v` in
each. In copy `i in {0,1}`, label

```
x in A : s + i*N       + g(x),
x in B : s + (1-i)*N   + g(x).
```

For each block index `j`, copy `j` contributes `g(A)` and copy `1-j`
contributes `g(B)` to `[s+jN,s+(j+1)N-1]`. The two blocks are therefore filled
once, giving nonhub labels `[s,2N+s-1]`. The two attachment vertices have
labels `N` and `2N`, so the hub differences are `N,2N`.

For an internal path edge orient from `A` to `B`, write
`epsilon=g(B)-g(A)` and `d=abs(epsilon)`. The set of its two copied
differences is

```
{abs(N+epsilon), abs(-N+epsilon)} = {N-d, N+d}.
```

As `d` runs once through `[1,N-1]`, these fill `[1,2N-1]` except `N`; the hub
edges fill `N` and `2N`. Hence the two-arm block has

```
vertex labels {0} union [s,2N+s-1],
edge differences [1,2N].
```

For `N=1`, necessarily `s=1`, there are no internal edges and the two hub
edges give the result directly.

## 5. Alpha-gap splice and the exact five-arm consequence

Let `A=S(a,b,c)` be in `C`, let `q=a+b+c`, and let its hub-zero alpha labeling
have low-class size `s=s(a,b,c)`. Take `N>=s`, put `Q=2N`, and form the shifted
two-arm block above.

Keep the labels `[0,s-1]` on the low vertices of `A`, add `Q` to every high
label of `A`, and identify its zero hub with the shifted block's zero hub. The
three label intervals are

```
A low:          [0,s-1],
equal block:    [s,Q+s-1],
A high:         [Q+s,Q+q].
```

They fill `[0,Q+q]` exactly. Every old edge of `A` ran from high to low, so
adding `Q` to its high endpoint changes old difference `d` into `Q+d`. Thus
`A` supplies differences `[Q+1,Q+q]`, while the shifted equal block supplies
`[1,Q]`.

**Two-equal-tail theorem.** For every `(a,b,c)` in `C` and every
`N>=s(a,b,c)`, the five-arm spider

```
S(a,b,c,N,N)
```

has a hub-zero graceful labeling.

There is no extra gap restriction in the sorted two-equal-tail regime. In
the first branch of `C`, `c>2k` implies

```
s = k+1+floor(c/2) <= c;
```

and the same inequality holds for `S(2,2,5)` and all `S(2,2,c)` with `c>=7`.
Therefore every `N>=c` automatically satisfies `N>=s`, giving the clean
sorted statement:

> If `2<=a<=b<=c<=N` and `(a,b,c)` lies in `C`, then
> `S(a,b,c,N,N)` is hub-zero graceful.

## 6. Finite replay and mutation audit

Independent checker:

```
/tmp/proofgraph_three_arm_alpha_cone_audit.py
bytes 9506
SHA-256 eeda62ad94a1f4b8e0ef17e2393428b9970d59d463f45a43ed3aa6430c00840b
```

Replay output:

```
PASS source_cone_instances=146 splice_instances=292
     r2_symbolic_rows=100 mutation_rejections=4
```

The source-cone replay independently finds the required centered and endpoint
alpha paths on a bounded grid, instantiates the explicit interval formula,
and checks hub zero, all vertex labels, all differences, the forced cut, and
all arm lengths. The splice replay uses `N=s,s+1`. It also checks both signs
of the `r=2` coefficient identity for `N=1..50`. Deliberately changing either
Panpa interval shift, the high shift in the alpha-gap splice, or an equal-block
root is rejected. These are sanity and falsification checks, not quantified
evidence by exhaustion.

A separate bounded DFS run and Patterson's independent 2017 enumeration
through 16 vertices both suggest that hub-zero alpha labelings may fail, among
sorted arms at least two and total edge count at most 14, exactly at

```
(2,2,2), (2,2,3), (2,2,4), (2,3,3), (3,3,3), (2,2,6),
(2,4,4), (3,4,4), (4,4,4), (4,4,5), (4,4,6).
```

This list is explicitly conjectural telemetry here. A returned `NONE` is not
promoted to mathematical nonexistence, no timeout is read as a negative, and
no claim is made that profiles outside `C` lack hub-zero alpha labelings. The
classical theorem proves only that `S(2,2,2)` lacks any alpha labeling.

## 7. Source identity and capture provenance (2026-08-15 UTC)

1. A. Panpa, S. Imnang, T. Wasuanankul, *Graceful Labeling of Spider Graphs
   With at Most Five Legs*, Journal of Applied Mathematics (2025), Article ID
   5826777, DOI `10.1155/jama/5826777`. Theorem 2.2, Theorem 3.1, Lemma 3.6,
   and Theorem 3.2 were checked in the human-readable full-paper text exposed
   by the ResearchGate mirror at the literal URL
   `https://www.researchgate.net/publication/395249293_Graceful_Labeling_of_Spider_Graphs_With_at_Most_Five_Legs`.
   This is an unbound human-readable citation: direct shell retrieval returned
   HTTP 403, no raw mirror payload is retained, and no content hash or stable
   line binding is claimed.
2. Matthew C. Superdock, *The Graceful Tree Conjecture: A Class of Graceful
   Diameter-6 Trees*, arXiv:1403.1564v1 (2014). Theorem 2.7 records Rosa's
   prescribed-zero alpha path theorem; Theorems 2.33 and 2.64 expose the
   ordinary-alpha amalgamation and its hub-label boundary. Literal retrieval
   URL: `https://arxiv.org/pdf/1403.1564v1`. The locally frozen input is
   `/tmp/arxiv_1403.1564.audit.pdf`, extracted for inspection with
   `pdftotext -layout`; it is 544,682 bytes with SHA-256
   `d398fe6168894ee65ce11700b2e5a300fada1e6d9c00113d6db3ebed96df1a84`.
3. Brandon J. Patterson, *New Classes of Graceful Spiders and Related
   Computational Results*, M.S. thesis, Ball State University (2017). Literal
   retrieval URL:
   `https://cardinalscholar.bsu.edu/server/api/core/bitstreams/b44ff232-a480-4d64-aa44-8dff4535e28c/content`.
   Its Appendix A.4 is used only as independent finite telemetry about alpha
   branch labels, never as a quantified proof. The locally frozen input is
   `/tmp/new_classes_graceful_spiders.pdf`, retrieved with redirect-following
   HTTPS and extracted for inspection with `pdftotext -layout`; the PDF is
   553,137 bytes with SHA-256
   `b8cc18647021b76666186bb5b93eb92d145c882865aa2d06aff8d5d097a0c9ec`.

## 8. Explicit nonclaims

This note does not characterize all hub-zero-alpha three-arm spiders. It does
not close the excluded surface `c=4k+1`, the near-balanced complement of
`c>2k`, or the small `(2,2,c)` gaps. It does not prove every
`S(a,b,c,N,N)`, every five-arm hub-zero premise, or the universal six-arm
theorem. It creates no ProofGraph authority, closure, attempt, or status
record, and it contains no Lean formalization.
