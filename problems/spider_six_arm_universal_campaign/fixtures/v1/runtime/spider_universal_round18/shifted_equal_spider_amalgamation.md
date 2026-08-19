# Authority-inert note: shifted equal spiders and the diagonal five-leg family

Status: provisional mathematical report for hostile review. This file records a
symbolic construction and finite sanity checks. It is not a ProofGraph authority
node, not a repository artifact, not a Lean proof, and not an exhaustion or root
closure claim.

## 1. Notation and external inputs

`S(l_1,...,l_t)` is the spider whose `t` legs have the listed edge lengths and
whose common branch vertex is the hub. A standard graceful labeling of a tree
with `q` edges uses vertex labels `[0,q]` and edge differences `[1,q]`.

The construction uses these published path facts.

1. **Endpoint-graceful path theorem (Cattell).** For a path on `n` vertices,
   every `x in [0,n-1]` can be the label of a prescribed endpoint in a graceful
   labeling. Cattell is the primary cited source. Ollis, AJC 78 (2020), section
   5, states: “for any x < n there is a graceful sequence of length n that starts
   with x,” citing Cattell, Flandrin--Fournier--Germa, and Gvozdjak. Panpa et al.
   (2025), Theorem 2.2, gives the same endpoint statement.
2. **Centered alpha-zero path theorem (Rosa).** In Superdock's convention
   `P_m` has `m` edges. Superdock, Theorem 2.7, states that a prescribed vertex
   of `P_m` can receive zero in an alpha labeling except when it is the central
   vertex of `P_4`. Thus the path formed by two legs of lengths `a,b`, rooted at
   their meeting vertex, has a root-zero alpha labeling except exactly when
   `(a,b)=(2,2)`.
3. **Exceptional short spider (Panpa--Imnang--Wasuanankul).** Lemma 3.6 states
   that `S(2,2,n)` has a branch-zero graceful labeling for `n>=3`, and that the
   labeling can be alpha for `n=5` or `n>=7`.

The block formula below is suggested by Stanton--Zarnke's Delta-plus-one
construction as reproduced in Superdock, Theorem 2.19. That theorem itself
requires its attachment vertex to have label zero. It therefore must **not** be
invoked directly with endpoint label `n-s` unless `s=n`. Here only its explicit
bipartition/reflection formula is reused; the shift, recentering, vertex
partition, and difference partition are proved separately.

## 2. Shifted equal-spider theorem

**Theorem.** For all integers `r,n>=1` and `1<=s<=n`, `S(n^r)` has a hub-zero,
`s`-shifted, difference-complete labeling `F` with

```
V_F = {0} union [s, rn+s-1],       E_F = [1,rn].
```

When `s>1`, this is not a conventional graceful labeling: its nonhub vertex
labels contain a gap below `s`. “Shifted” or “gapped difference-complete” is
required terminology.

**Construction.** Take a graceful labeling `g` of the path on `n` vertices,
with prescribed endpoint `v` labeled `g(v)=n-s`; this exists by Cattell's
endpoint theorem. Let `(A,B)` be its bipartition with `v in A`. Make `r` copies,
indexed `i=0,...,r-1`, and join a new hub `h` to the copy of `v` in every copy.
Set `F(h)=0` and

```
F_i(x) = s + i n         + g(x),  x in A,
F_i(x) = s + (r-1-i) n   + g(x),  x in B.
```

**Vertex partition.** For every block index `j in [0,r-1]`, block
`[s+jn,s+(j+1)n-1]` contains the labels `s+jn+g(A)` contributed by copy `j`
and `s+jn+g(B)` contributed by copy `r-1-j`. Since `g(A)` and `g(B)` disjointly
partition `[0,n-1]`, every block is filled once. Together with the hub this is
exactly `{0} union [s,rn+s-1]`.

The root in copy `i` receives

```
s + i n + g(v) = s + i n + n-s = (i+1)n.
```

Thus the hub-edge differences are `n,2n,...,rn`.

**Internal difference partition.** Orient a path edge from `x in A` to `y in
B`, put `epsilon=g(y)-g(x)`, and let `d=|epsilon|`. Its difference in copy `i`
is

```
abs((r-1-2i)n + epsilon).
```

The coefficient set is `C_r={r-1,r-3,...,1-r}`, which is symmetric, so the
set over all copies is independent of the sign of `epsilon`.

If `r=2k+1`, the coefficients are `0, +/-2, ..., +/-2k`. The zero coefficient
gives `d`. For each `j=1,...,k`, the pair `+/-2j` gives

```
2jn-d in [(2j-1)n+1, 2jn-1],
2jn+d in [2jn+1, (2j+1)n-1].
```

If `r=2k`, the coefficients are `+/-1,+/-3,...,+/-(2k-1)`. For each
`j=1,...,k`, the pair `+/-(2j-1)` gives

```
(2j-1)n-d in [(2j-2)n+1, (2j-1)n-1],
(2j-1)n+d in [(2j-1)n+1, 2jn-1].
```

As the original path differences `d` run once through `[1,n-1]`, either parity
case therefore produces precisely

```
[1,rn-1] minus {n,2n,...,(r-1)n}.
```

The hub edges fill all omitted multiples and add `rn`, proving `E_F=[1,rn]`.
For `n=1` there are no internal edges and the hub edges alone give `[1,r]`.

## 3. Alpha-gap amalgamation

**Theorem.** Let `A` be a tree with `q` edges, a distinguished vertex `z`, and
an alpha labeling `a` with `a(z)=0`. Let the lower color class have size `s`.
For any `r,n>=1` with `s<=n`, identify `z` with the hub of the shifted
`S(n^r)` above. The resulting tree is hub-zero graceful.

**Proof.** Since `A` is a tree and `z` is lower, its low and high label sets are
`[0,s-1]` and `[s,q]`. Put `Q=rn`. Retain the low labels of `A`, add `Q` to all
its high labels, and retain the shifted equal-spider labels. The three disjoint
vertex intervals are

```
A low:       [0,s-1],
spider:      [s,Q+s-1]  (plus the already identified zero hub),
A high:      [Q+s,Q+q].
```

They fill `[0,Q+q]`. Every edge of `A` joins a high and low label, so its old
difference `d` becomes `Q+d`; its differences are `[Q+1,Q+q]`. The shifted
spider supplies `[1,Q]`. Hence all differences `[1,Q+q]` occur once.

## 4. Consequences

### 4.1 One short leg and four equal legs

Root an alpha-labeled path of `a` edges at an endpoint labeled zero. Its hub
color class has size `s=1+floor(a/2)`. Consequently

```
S(a,n,n,n,n)
```

is hub-zero graceful whenever `n>=1+floor(a/2)`, in particular unconditionally
in the sorted regime `1<=a<=n`.

### 4.2 Two short legs and three equal legs

For `(a,b)!=(2,2)`, root the alpha-labeled path of `a+b` edges at the vertex
splitting it into lengths `a,b`. Its hub color class has size

```
s = 1 + floor(a/2) + floor(b/2).
```

Thus `S(a,b,n,n,n)` is hub-zero graceful whenever `s<=n`.

In the sorted range `2<=a<=b<=n`, the inequality always holds if `n` is odd.
If `n=2k` is even, it can fail only at `a=b=n`: if `a<=n-1`, then
`s<=(k-1)+k+1=n`. The exceptional `a=b=n` graph is the equal-five spider and
is supplied directly by the shifted theorem (for example with `r=5,s=1`).

### 4.3 The central-P4 slice

For `(a,b)=(2,2)`, use Panpa et al. Lemma 3.6. When `n=5` or `n>=7`, take its
branch-zero alpha labeling of `S(2,2,n)`. The lower branch color class has size

```
s = 3 + floor(n/2) <= n.
```

Apply alpha-gap amalgamation with the `r=2` shifted equal-`n` spider. This gives
a branch-zero graceful labeling of `S(2,2,n,n,n)` for `n=5` and all `n>=7`.
The remaining sorted values have these directly replayed branch-zero
certificates; each arm is listed outward from hub zero:

```
n=2: [10,6] | [9,4] | [8,5] | [7,1] | [2,3]
n=3: [13,8] | [12,6] | [11,7,4] | [10,3,5] | [9,1,2]
n=4: [16,10] | [13,5] | [15,8,7,3] | [14,9,6,4] | [12,1,11,2]
n=6: [21,13] | [19,7] | [22,15,4,14,12,6]
     | [20,11,8,9,5,10] | [18,1,17,2,16,3]
```

Combining 4.2 and 4.3 proves the clean family statement:

> Every `S(a,b,n,n,n)` with `2<=a<=b<=n` has a hub-zero graceful labeling.

### 4.4 Explicit diagonal `D_n=S(3,3,n,n,n)`

The short core is the seven-vertex path

```
[5,1,6,0,3,2,4],
```

an alpha labeling with center zero and low labels `[0,2]`, so `s=3`. Put
`Q=3n`, use the `r=3,s=3` shifted equal spider, and shift the short core's high
labels by `Q`. Its two length-three arms are

```
[Q+6,1,Q+5] and [Q+3,2,Q+4].
```

The shifted equal core supplies labels `{0} union [3,Q+2]` and differences
`[1,Q]`; these two arms supply the remaining vertex labels and differences.
This proves `D_n` hub-zero graceful for every `n>=3`, hence for the requested
`n>=5`.

## 5. Independent finite replay and mutation audit

Standalone checker:

```
/tmp/proofgraph_shifted_spider_audit.py
SHA-256 64923ed881a57147c229e36209c345c44198bcdf138776af065140785f5d60ac
bytes 6845
```

Replay output:

```
PASS: 5580 shifted instances; 198 D_n instances with two rejected mutations
each; 2 alpha-core examples; 4 residual hub-zero certificates
```

The shifted grid covers `r=1..12`, `n=1..30`, and every `s=1..n`, checking
both signs in the coefficient identity. The diagonal grid covers `n=3..200`.
At every diagonal value, one short-core shift mutation and one equal-root
mutation are rejected. These computations are sanity checks only, not evidence
of quantified truth by exhaustion.

### Preservation boundary (failed strengthening)

Superdock Theorems 2.64--2.65 give ordinary alpha labelings of certain three-
and four-leg spiders, but their proof uses Theorem 2.33. In that theorem's
displayed construction the identified zero roots receive the first component's
alpha index `k_1`, not zero. Therefore those theorems cannot be used as
hub-zero alpha inputs to the gap amalgamation without a separate argument.

This is a real obstruction, not just a missing proof. `S(1,1,2,2)` satisfies
the “at least two legs are not 2” hypothesis of Theorem 2.65, yet has no
hub-zero alpha labeling. If its hub were zero, its hub-side class would be
`{0,1,2}` and the opposite class `{3,4,5,6}`. The four hub edges would consume
differences `3,4,5,6`. Difference 1 on either remaining length-two edge then
forces the pair `(2,3)`, after which difference 2 would require reusing label 2
or 3. Thus the tempting general `r=1` four-arm outer-cone strengthening is
withdrawn.

## 6. Source identity and retrieval audit (2026-08-15 UTC)

1. Matthew C. Superdock, *The Graceful Tree Conjecture: A Class of Graceful
   Diameter-6 Trees*, arXiv:1403.1564v1 (2014). Relevant statements: Theorem
   2.7 (Rosa centered alpha-zero path) and Theorem 2.19 (Stanton--Zarnke
   Delta-plus-one formula). Pinned PDF URL `https://arxiv.org/pdf/1403.1564v1`:
   SHA-256 `d398fe6168894ee65ce11700b2e5a300fada1e6d9c00113d6db3ebed96df1a84`,
   544682 bytes.
2. M. A. Ollis, *Sequenceable Groups and Related Topics*, Australasian Journal
   of Combinatorics 78 (2020), 35--60. Section 5 records the arbitrary endpoint
   theorem and cites the primary sources. PDF SHA-256
   `943d6067b69b307c4fea44f909cc189887881710a355be31c77911aa164f46af`,
   210077 bytes, from `https://ajc.maths.uq.edu.au/pdf/78/ajc_v78_p035.pdf`.
3. R. Cattell, *Graceful labellings of paths*, Discrete Mathematics 307 (2007),
   3161--3176, DOI `10.1016/j.disc.2007.03.046`. This is the primary endpoint
   theorem identity cited by both Ollis and Panpa et al.
4. A. Panpa, S. Imnang, T. Wasuanankul, *Graceful Labeling of Spider Graphs
   With at Most Five Legs*, Journal of Applied Mathematics 2025, Article ID
   5826777, DOI `10.1155/jama/5826777`. Theorem 2.2 and Lemma 3.6 were checked
   in the human-readable full-paper view at the author-upload ResearchGate URL
   `https://www.researchgate.net/publication/395249293_Graceful_Labeling_of_Spider_Graphs_With_at_Most_Five_Legs`
   (displayed-paper lines 199--214 and 460--486). This is an **unbound
   human-readable citation**: no stable full-text payload was downloaded and
   retained locally, so no local path, byte count, extraction hash, framing
   hash, or PDF-content hash is claimed for it. Wiley's PDF endpoint was
   Cloudflare-blocked during the shell audit.

## 7. Explicit nonclaims

No solver timeout is interpreted as unsatisfiability. No exhaustive search is
used in the proof. No repository authority, ProofGraph root closure, complete
six-leg theorem, or Lean formalization is claimed here. The only quantified
claims are the symbolic constructions above, conditional on the precisely
identified published path inputs.
