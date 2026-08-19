# Authority-inert note: a Walecki signed-splice strip on the balanced five-arm boundary

Status: provisional paper-level theorem for hostile review.  This note is not
a ProofGraph authority node, not a campaign output, not a Lean proof, not an
exhaustion result, and not a universal five- or six-arm closure claim.  It
freezes one quantified construction on a proper near-diagonal strip.

## 1. Exact theorem and scope

Write `S(a,b,c,d,e)` for the spider whose five arm lengths count edges.

**Walecki signed-splice strip theorem.**  Let

```text
2 <= a <= b <= c,
(a,b) != (2,2),
floor(a/2) + floor(b/2) = c-1.
```

Put `h=ceil(c/2)`.  If

```text
0 <= t <= h-1,
```

and, when `c=4s+1`, additionally `t!=s`, then

```text
S(a,b,c,c,c+t)
```

has a graceful labeling whose hub has label zero.

The condition on the short pair is equivalently

```text
a+b = 2c-2 + #{odd members of (a,b)}.
```

Thus the unequal-tail part is a genuine infinite strip.  For even `c`, it
covers

```text
c < e <= 3c/2-1;
```

for odd `c`, it covers

```text
c < e <= floor(3c/2),
```

apart from `e=c+(c-1)/4` when `c=1 (mod 4)`.  The value `t=0` recovers an
already known three-equal-tail case.  Nothing here covers arbitrary `d>c`,
tails beyond this strip, the excluded centered pair `(a,b)=(2,2)`, an
arbitrary hub-zero three-arm labeling, or the full balanced interior.

## 2. Source statements and the two endpoint theorems

Panpa--Imnang--Wasuanankul use `P_n` for the path on `n` vertices.  The
following statements are distinct and both are needed.

1. Their Theorem 2.2, attributed to Cattell, says that a prescribed endpoint
   of `P_n` can receive any label in `[0,n-1]` in a graceful labeling.  No
   alpha property is asserted.  This theorem supplies the ordinary middle
   path below.
2. Their Theorem 2.3, also attributed to Cattell, says that a prescribed
   endpoint can receive any label `i` in an alpha labeling, except that for
   `n=4s+1` the two reflected endpoint labels `s` and `3s` are excluded.
   Their Lemma 3.3 specializes the result to the lower endpoint class of an
   odd path: for `n=2k+1`, lower labels `[0,k]` are all possible at the
   endpoint except `i=s` when `n=4s+1`.  This is the exact exception in the
   theorem above.  The reflected `3s` exception lies in the upper class and
   is irrelevant to the requested lower endpoint.

For even `n=2k`, every requested `i in [0,k-1]` from Theorem 2.3 is
necessarily in the lower class.  For odd `n`, Lemma 3.3 fixes that class
explicitly.  Equivalently, Cattell's complete alpha-depth theorem says that
the depth set of a leaf of the path with `4s` edges omits exactly `s`.
Superdock Theorem 2.8 reproduces that formulation; his `P_m` has `m` edges,
so his exception `P_{4s}` is Panpa's `P_{4s+1}`.

The remaining source inputs are:

* Panpa Theorem 2.1 (Rosa): a prescribed vertex of a path can receive zero in
  an alpha labeling except at the central vertex of the five-vertex path;
* Panpa Lemma 3.5: if a `q`-edge graph has an alpha labeling of index `alpha`
  with attachment vertex zero, then attaching an endpoint of `P_n` preserves
  a zero at the attachment vertex in a graceful labeling whenever
  `n>alpha`.

The proof below uses an explicit Walecki specialization of Lemma 3.5.  It
does not use the much broader ordinary hub-zero conclusion of Panpa Theorem
3.2 as if that conclusion were alpha.

## 3. The Walecki three-arm carrier

Let

```text
alpha = floor(a/2)+floor(b/2) = c-1
q     = a+b+c.
```

The path formed by the `a`- and `b`-arms, rooted at their meeting vertex,
has a root-zero alpha labeling by Panpa Theorem 2.1.  The only central
five-vertex exception is exactly `(a,b)=(2,2)`, which was excluded.  The
hub-side bipartition class has

```text
1 + floor(a/2)+floor(b/2) = c
```

vertices, so its labels are `[0,c-1]` and the alpha index is forced to be
`c-1`.

Apply Panpa Lemma 3.5 with `n=c`, choosing on its new `c`-vertex path the
translated Walecki word

```text
c + (0,c-1,1,c-2,2,c-3,...).
```

Its endpoint is `c`, as required in the displayed construction of Lemma
3.5.  Put

```text
h = ceil(c/2),                 k = floor(c/2),
O = c + [0,h-1],              E = c + [h,c-1].
```

The labels in `O` occur at odd depth from the hub and those in `E` at even
depth.  The Walecki arm has internal differences `[1,c-1]`, always with its
even-depth label larger than its odd-depth label, and its hub edge has
difference `c`.

The Lemma-3.5 carrier therefore has the following exact bipartition profile.
If `X` is the class containing the zero hub and `Y` is the other class, then

```text
carrier labels on X: [0,c-1] union E,
carrier labels on Y: O union [2c,q].
```

Its long-arm internal differences are `[1,c-1]`, the long hub edge is `c`,
and the two short arms use `[c+1,q]`.

## 4. Exact signed spectrum and complements

Set

```text
e = c+t,                 Q = c+e = 2c+t,                 M = q+Q.
```

Keep the labels on `X` and add `Q` to every label on `Y`.  Since `Q>=2c`,
the shifted labels remain distinct.  On the Walecki internal edges the old
odd-depth label was smaller, so difference `delta` becomes `Q-delta`.
On the long hub edge and every short-core edge the shifted odd-depth label
was larger, so difference `delta` becomes `Q+delta`.  Hence the shifted
carrier has

```text
V_Q = [0,c-1] union E union (Q+O) union [Q+2c,Q+q],

T_Q = [Q-c+1,Q-1] union [Q+c,Q+q].
```

Taking complements in `[0,M]` and `[1,M]` gives the exact obligation for
the two new arms:

```text
L_Q = O union [2c,Q+c-1] union (Q+E),

D_Q = [1,Q-c] union [Q,Q+c-1]
    = [1,e]   union [Q,Q+c-1].
```

This is a signed spectrum: replacing every old difference by `Q+delta`
would be false.  The negative Walecki signs are exactly what create the gap
`[Q-c+1,Q-1]` in the carrier and the low interval `[1,Q-c]` in its
complement.

## 5. Filling the complement

### 5.1 The special `c`-arm

By the endpoint-alpha theorem in Section 2, take an alpha graceful word `g`
of length `c` on `[0,c-1]`, starting at `t`, whose endpoint class is the
lower interval `[0,h-1]`.  This exists precisely under the stated condition
on `t`.

Map its labels by

```text
x in [0,h-1]  |-> c+x,
y in [h,c-1]  |-> Q+c+y.
```

The image label set is exactly `O union (Q+E)`.  Every edge of `g` goes
from a lower `x` to a higher `y`, so its image difference is

```text
(Q+c+y) - (c+x) = Q+(y-x).
```

The internal differences are therefore `[Q+1,Q+c-1]`.  Its prescribed
endpoint becomes `c+t=e`, so attaching that endpoint to the zero hub adds
difference `e`.  This gives a length-`c` arm with difference set

```text
{e} union [Q+1,Q+c-1].
```

### 5.2 The ordinary `e`-arm

The middle label interval `[2c,Q+c-1]` has exactly `e` elements.  Panpa
Theorem 2.2 supplies a graceful word on `[0,e-1]` with prescribed endpoint
`t`.  Translate every label by `2c`.  Its endpoint is

```text
2c+t = Q,
```

so after attachment to the zero hub this length-`e` arm has difference set

```text
[1,e-1] union {Q}.
```

This use of Theorem 2.2 is only graceful; no alpha assertion is needed.

The two new arms partition `L_Q`, and their differences partition `D_Q`:

```text
({e} union [Q+1,Q+c-1])
union
([1,e-1] union {Q})
= [1,e] union [Q,Q+c-1].
```

Together with the shifted carrier, all vertex labels `[0,M]` and all edge
differences `[1,M]` occur exactly once, while the common hub remains zero.
This proves the theorem.

## 6. Why the endpoint exception is real for this construction

When `c=4s+1` and `t=s`, the required special path would be an alpha
labeling of `P_c` whose prescribed endpoint lies in the lower class and has
label `s`.  Cattell's alpha-depth theorem says exactly that this depth is
absent.  The construction therefore genuinely stops there; the ordinary
endpoint theorem for the middle path cannot repair the missing alpha word.

This is an obstruction to this exact complement filler, not a claim that
`S(a,b,c,c,c+s)` is nongraceful or lacks some different hub-zero labeling.

## 7. Independent bounded replay and mutations

Transient standalone checker:

```text
/tmp/proofgraph_balanced_signed_splice_strip_audit.py
bytes 10990
SHA-256 c2237434582ff0e5704d57e986a779f2c6315b931e6dcf374a2c443df7907cc5
```

Output:

```text
PASS construction_instances=124 interval_rows=192
     exception_rejections=3 mutation_rejections=3
```

The checker independently synthesizes the centered root-zero alpha path,
the lower-endpoint alpha word, and the arbitrary-endpoint graceful word for
the bounded range `3<=c<=14`.  It verifies 124 full five-arm labelings and
192 symbolic complement rows.  Exact finite backtracking rejects the first
three lower-endpoint exceptions `(c,t)=(5,1),(9,2),(13,3)`.  Deliberately
changing by one (i) the carrier bipartition shift, (ii) the upper labels of
the special arm, or (iii) the middle-arm root is rejected.

There were no solver calls, timeouts, or unknown outcomes in this replay.
The finite computation is a sanity and mutation audit only.  Quantified
existence comes from the cited path theorems and the interval proof above,
not from the bounded census.

## 8. Source identity and retrieval audit (2026-08-15 UTC)

1. A. Panpa, S. Imnang, and T. Wasuanankul, *Graceful Labeling of Spider
   Graphs With at Most Five Legs*, Journal of Applied Mathematics 2025,
   Article ID 5826777, DOI
   [10.1155/jama/5826777](https://doi.org/10.1155/jama/5826777).  Relevant
   statements: Theorems 2.1--2.3, Lemma 3.3, Lemma 3.5, and Theorem 3.2.
   The publisher identifies the article as open access under CC BY.  The
   exact theorem text was cross-checked against the author-shared full-text
   rendering on ResearchGate on 2026-08-15.
2. R. Cattell, *Graceful labellings of paths*, Discrete Mathematics 307
   (2007), 3161--3176, DOI
   [10.1016/j.disc.2007.03.046](https://doi.org/10.1016/j.disc.2007.03.046).
   Panpa et al. explicitly attribute their Theorems 2.2 and 2.3 to Cattell.
3. Matthew C. Superdock, *The Graceful Tree Conjecture: A Class of Graceful
   Diameter-6 Trees*, arXiv:1403.1564v1 (2014), Theorem 2.8, independently
   reproduces Cattell's complete alpha-depth classification.  Pinned PDF:
   `https://arxiv.org/pdf/1403.1564v1`, 544682 bytes,
   SHA-256
   `d398fe6168894ee65ce11700b2e5a300fada1e6d9c00113d6db3ebed96df1a84`.

The source audit does not adopt Panpa Theorem 3.4 as a hub-zero theorem: that
theorem proves ordinary gracefulness for five-leg spiders.  The hub-zero
conclusion here follows from the explicit construction above.
