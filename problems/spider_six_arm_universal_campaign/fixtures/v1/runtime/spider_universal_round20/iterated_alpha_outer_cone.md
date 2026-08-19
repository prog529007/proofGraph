# Authority-inert note: an iterated-alpha full-dimensional five-arm cone

Status: provisional paper-level report for hostile review. This is not a
ProofGraph authority node, repository artifact, Lean proof, bounded-exhaustion
result, universal five-arm theorem, or closure of the six-leg spider root.

## 1. Exact notation and the forced-index lemma

`S(a,b,c,d,e)` denotes a five-arm spider whose arm lengths count edges. All
profiles in the theorem below are sorted:

```text
2 <= a <= b <= c <= d <= e.
```

A `q`-edge alpha labeling of a tree uses every vertex label in `[0,q]`, every
edge difference in `[1,q]`, and an index `alpha` such that every edge crosses
from a label at most `alpha` to a label greater than `alpha`. “Hub-zero alpha”
additionally requires the branch vertex to have label zero. “Hub-zero
graceful” does not assert an alpha cut.

For a hub-zero alpha spider with arm lengths `l_1,...,l_t`, its alpha index is
forced:

```text
K(l_1,...,l_t) = sum_i floor(l_i/2).
```

Indeed, the hub-side bipartition class consists of the hub and the even-depth
vertices on every arm, so it has `1+K` vertices. Since the hub has label zero,
connectedness forces this to be the low class. A tree with `q` edges has
`q+1` vertices, so its graceful injection into `[0,q]` is a bijection. The low
class must therefore be exactly `[0,K]`, and the only alpha index is `K`.

For the five parameters define

```text
K2 = floor(a/2) + floor(b/2),
K3 = K2 + floor(c/2),
K4 = K3 + floor(d/2).
```

The subscripts record the number of arms in the alpha core. They are derived
indices, not choices of a favorable source labeling.

## 2. Exact published attachment input and its iteration

Panpa--Imnang--Wasuanankul use `P_n` for a path on `n` vertices. Their
Theorem 3.1 says: if `G` has an alpha labeling of index `alpha`, a specified
vertex `v` has label zero, and

```text
n > 2*alpha                    and                    n != 4*alpha+1,
```

then joining `v` by one new edge to an endpoint of `P_n` gives an alpha
labeling of the joined graph in which `v` is still zero. The conclusion is
again hub-zero alpha, so the theorem can be applied repeatedly. The paper does
not state the new index in this theorem; the forced-index lemma above supplies
it for the spider instances used here.

There is no arm-length off-by-one. The new edge from the old hub to the first
vertex of `P_n`, followed by the `n-1` internal path edges, is an arm of exactly
`n` edges. Thus attaching the `c`-arm uses `n=c`, and attaching the `d`-arm
uses `n=d`.

Start with the path formed by the `a`- and `b`-arms, rooted at their meeting
vertex. It is `P_(a+b+1)` in the source's vertex-count convention. The
prescribed-zero alpha path theorem, reproduced as Panpa et al. Theorem 2.1,
applies unless the root is the central vertex of `P_5`. In the sorted two-arm
translation this exception is exactly `(a,b)=(2,2)`. Its forced index is `K2`.

For `(a,b)!=(2,2)`, the first application of Theorem 3.1 is valid when

```text
c > 2*K2                       and                    c != 4*K2+1.
```

It gives a hub-zero alpha `S(a,b,c)`. The hub-side class gains the
`floor(c/2)` even-depth vertices of the new arm, so its forced index is `K3`.
The theorem can then be applied a second time when

```text
d > 2*K3                       and                    d != 4*K3+1.
```

It gives a hub-zero alpha `S(a,b,c,d)` of forced index `K4`.

### The centered-`P_5` branch

For `(a,b)=(2,2)`, Panpa et al. Lemma 3.6 separately supplies a hub-zero alpha
labeling of `S(2,2,c)` when

```text
c=5  or  c>=7.
```

Its forced index is

```text
K3 = 2 + floor(c/2).
```

Under the same second-stage conditions `d>2*K3` and `d!=4*K3+1`, Theorem 3.1
then gives a hub-zero alpha `S(2,2,c,d)` of index
`K4=K3+floor(d/2)`.

## 3. The r=1 shifted finish

Let `A=S(a,b,c,d)` be either four-arm alpha core above, let `q=a+b+c+d`, and
put

```text
s = K4+1.
```

For any `e>=s`, choose a graceful labeling `g` of the path on `e` vertices
whose selected endpoint has label `e-s`; the arbitrary-endpoint graceful path
theorem allows every value in `[0,e-1]`. Label these `e` new vertices by

```text
s + g(x).
```

After joining the selected endpoint to a new zero hub, the nonhub labels are
exactly `[s,e+s-1]`. The internal path differences are `[1,e-1]`, and the hub
edge has difference

```text
s + (e-s) = e.
```

This is precisely the `r=1` case of the reviewed shifted/gapped equal-spider
block: it has labels `{0} union [s,e+s-1]` and differences `[1,e]`. It is not
a standalone conventional graceful labeling when `s>1` because of its gap.

To splice it to `A`, retain the core's low labels `[0,s-1]`, add `e` to all
of its high labels, and identify the two zero hubs. The vertex intervals are

```text
core low:      [0,s-1],
new arm:       [s,e+s-1],
core high:     [e+s,e+q].
```

They fill `[0,e+q]` exactly. Every core edge crossed the alpha cut, so shifting
its high endpoint by `e` turns old difference `j` into `e+j`. The new arm
supplies `[1,e]` and the core supplies `[e+1,e+q]`. The resulting five-arm
labeling is graceful and keeps the hub at zero.

The final premise `e>=s` is automatic in the sorted cone. Write `d=2m` or
`d=2m+1`.

- If `d=2m`, the strict inequality `d>2*K3` gives `m>=K3+1`, hence
  `s=K3+m+1<=2m=d`.
- If `d=2m+1`, it gives `K3<=m`, hence
  `s=K3+m+1<=2m+1=d`.

Therefore `s<=d<=e`.

## 4. Exact theorem

Define the **regular iterated cone** by

```text
(a,b)!=(2,2),
c>2*K2,   c!=4*K2+1,
d>2*K3,   d!=4*K3+1.
```

Define the **exceptional iterated cone** by

```text
(a,b)=(2,2),
c=5 or c>=7,
d>2*K3,   d!=4*K3+1,
```

where `K3=2+floor(c/2)` in this branch.

**Iterated-alpha outer-cone theorem.** Every sorted
`S(a,b,c,d,e)` in the union of these two cones has a hub-zero graceful
labeling.

This is full-dimensional in the elementary parameter-space sense: it imposes
open-ended inequalities and one excluded value at each alpha-attachment
stage, while all five sorted coordinates can vary through unbounded sets. It
is not an equal-tail slice. For example, both

```text
S(2,3,5,9,e)  for every e>=9,
S(2,2,5,9,e)  for every e>=9
```

are included. In each example `K3=4`, `K4=8`, and `s=9`.

## 5. Why the shifted last step is materially stronger than a third alpha attachment

Directly applying Panpa Theorem 3.1 to attach the final `e`-arm would require

```text
e > 2*K4                       and                    e != 4*K4+1.
```

That route has the stronger conclusion that the five-arm result is still
alpha, but it is much more restrictive as an existence route. The shifted
finish requires only `e>=K4+1` and concludes hub-zero graceful. The recursive
bound on `d` already proves `K4+1<=d`, so no growth or congruence condition on
the sorted last arm remains.

For `S(2,3,5,9,e)`, direct alpha iteration requires `e>=17` and excludes
`e=33`; the shifted finish covers every `e>=9`, including `9<=e<=16` and
`e=33`. This comparison concerns these two sufficient constructions. It does
not assert that profiles rejected by direct iteration lack alpha labelings.

## 6. Comparison with the Shan--Zhong chain cone

Shan--Zhong, arXiv:2605.14295v2, Theorem 3, gives a different sufficient
condition for sorted leg lengths `l_1,...,l_s`. Its first growth condition is

```text
l_2 >= 2*l_1+2  if l_2 is not 1 modulo 4,
l_2 >= 2*l_1+4  if l_2 is     1 modulo 4,
```

and every later step satisfies `l_(i+1)>=2*l_i+2`. For five arms this includes
a final requirement `e>=2*d+2`. Their theorem concludes graceful; its
statement does not assert that the center receives zero.

The cone proved here instead has recursive sum/index bounds
`c>2*K2` and `d>2*K3`, with exact exclusions `4*K2+1` and `4*K3+1`, and the
shifted last step leaves only sortedness `e>=d`. Neither sufficient condition
contains the other:

- `(2,3,5,9,9)` is in the regular iterated cone here, but fails Shan--Zhong's
  first condition because `3<2*2+2`.
- `(2,6,17,36,74)` satisfies their literal five-stage chain, but is excluded
  from this route because `K2=4` and `c=17=4*K2+1`.

These examples compare theorem hypotheses only; neither exclusion is a
nonexistence result.

## 7. Boundary and nonclaims

The construction proves a substantial sufficient region, not the universal
five-arm hub-zero premise. Balanced profiles are generally outside its long-arm
conditions. No claim is made that a profile outside either branch lacks a
hub-zero graceful or alpha labeling, and the single excluded values are
exceptions to this published attachment route, not obstructions to gracefulness.

The result does not by itself close the requested universal six-leg spider
case, does not certify a ProofGraph root, and does not promote a literature
statement or finite replay to Lean. Its role is to remove a genuine
full-dimensional unbalanced cone while preserving the exact rooted conclusion
needed downstream.

## 8. Independent symbolic, finite, and mutation audit

Transient checker:

```text
/tmp/proofgraph_iterated_alpha_outer_cone_audit.py
14,757 bytes
SHA-256 ecd7548761da8a9878af43cd468e41ca06bb2892973914bf0248a2d294300f19
```

Replay output:

```text
PASS regular_four_arm_cores=5 exceptional_four_arm_cores=4
     graceful_five_arm_finishes=18 parity_rows=39961
     direct_route_misses=120883 mutation_rejections=10
```

The label-level replay independently finds small hub-zero alpha base witnesses,
instantiates the explicit interval construction behind both Theorem-3.1
attachments, instantiates the arbitrary-endpoint `r=1` finish, and checks every
vertex label, edge difference, alpha crossing, forced index, arm length, and
hub label. The representatives cover odd/even attachments, strict-boundary
values, both base branches, and `e=d,d+1`.

The separate integer audit checks `K4+1<=d` over 39,961 parity rows and compares
the final-step predicates. Deliberate corruptions of the core-high shift,
new-path interval shift, forced `floor(d/2)` index, gap start, final-arm root,
both strict inequalities, and both excluded values are rejected. The checker
also verifies the two exact Shan--Zhong non-containment examples. These runs are
sanity and falsification checks, not evidence for quantified truth by
exhaustion.

## 9. Source identity and capture provenance (2026-08-15 UTC)

1. A. Panpa, S. Imnang, T. Wasuanankul, *Graceful Labeling of Spider Graphs
   With at Most Five Legs*, Journal of Applied Mathematics (2025), Article ID
   5826777, DOI `10.1155/jama/5826777`. Theorem 2.1, Theorem 2.2, Theorem 3.1,
   and Lemma 3.6 were checked in the full human-readable author-upload page at
   the literal URL
   `https://www.researchgate.net/publication/395249293_Graceful_Labeling_of_Spider_Graphs_With_at_Most_Five_Legs`.
   The official Wiley DOI page is
   `https://onlinelibrary.wiley.com/doi/10.1155/jama/5826777`. Direct automated
   retrieval of the Wiley page returned HTTP 403. No raw Panpa payload is
   retained here, so these are explicitly unbound human-readable citations;
   no content hash or stable line binding is claimed.
2. The reviewed shifted-block input is frozen at
   `runtime/spider_universal_round18/shifted_equal_spider_amalgamation.md`,
   11,678 bytes, SHA-256
   `40f2111588d564b1dd2734f361306535dc238e8b36c04696094612d28aaa0708`.
   Section 3 above independently rederives the complete `r=1` specialization
   used here; no broader equal-arm conclusion is silently imported.
3. Songling Shan and Yucheng Zhong, *Graceful Labeling of Two Families of
   Spiders*, arXiv:2605.14295v2 [math.CO], Theorem 3. The exact official
   versioned HTML inspected for the comparison is
   `https://arxiv.org/html/2605.14295v2`; the abstract record is
   `https://arxiv.org/abs/2605.14295v2`. No local payload or hash is claimed.
