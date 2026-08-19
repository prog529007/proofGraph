# Authority-inert note: an alpha-gap five-arm corollary of six-block packing

Status: frozen paper-level construction with a standalone finite audit.  This
file is not a ProofGraph authority node, retained campaign record, Lean proof,
exhaustion result, or universal five-/six-arm theorem.  It composes one
published path theorem with the two fixed sufficient bands in the independently
reviewed round-22 six-block note.  Its complement is only the residual of this
named construction.

## 1. Target and notation

`S(a,b,c,d,e)` is the spider whose five arm lengths count edges.  Throughout,

```text
2 <= a <= b <= c <= d <= e.
```

Put

```text
k  = floor(a/2)+floor(b/2),       S = k+1,
fc = floor(c/2),                  C = ceil(c/2),
fd = floor(d/2),                  D = ceil(d/2),
fe = floor(e/2),                  E = ceil(e/2),
Q  = c+d+e.
```

The capital `S` in the formulas is the first available positive label, not a
spider.  Sortedness gives

```text
k <= 2*floor(c/2) <= c,
```

so `0<=k<=c`, the intended gap range of the round-22 bands.

## 2. Exact two-arm alpha input and its one exception

The `a`- and `b`-arms together form a path with `a+b` edges.  Distinguish the
vertex at distance `a` from one leaf and `b` from the other; this is the future
hub.  Rosa's prescribed-zero result says that a prescribed vertex of a path
has label zero in an alpha labeling unless it is the central vertex of the
four-edge path.

There are two common path conventions here.  Superdock writes `P_m` for a
path with `m` edges, so his exceptional path is `P_4`.  In vertex-count
notation it is the five-vertex path `P_5`.  In the present split-arm notation,
the prescribed hub is that central vertex exactly when

```text
(a,b) = (2,2).
```

Thus, when `(a,b)!=(2,2)`, choose a root-zero alpha labeling of this path.
The hub-side color class contains the hub and precisely the even-depth
vertices on both arms, hence has size

```text
1+floor(a/2)+floor(b/2) = k+1.
```

Because it contains label zero, it is the low alpha class.  The two class
label sets and the alpha index are consequently forced to be

```text
low labels  = [0,k],
high labels = [k+1,a+b],
alpha index = k.
```

The exclusion `(a,b)=(2,2)` is only a failure of this alpha-core input.  It is
not a claim that any five-arm profile beginning with `(2,2)` is nongraceful.

## 3. Exact LOW/HIGH five-arm theorem

Define the LOW endpoints

```text
Llo = max(1, d-fe-C+1),
Lhi = min(d-fe, c+d-fe-C-fd, E).
```

The three conditional LOW punctures are

```text
c=4u+1 : S = d-fe-u,
d=4v+1 : S = fc+v+1-fe,
e=4w+1 : S = w+1.                                      (P_LOW)
```

Define the HIGH endpoints

```text
Hlo = e+c-D-C+1,
Hhi = min(e, e+c-D, c+d+E-D-C).
```

The three conditional HIGH punctures are

```text
c=4u+1 : S = e+c-D-u,
d=4v+1 : S = e-v,
e=4w+1 : S = fc+fd+w+1.                                (P_HIGH)
```

Each puncture is removed only when its displayed congruence holds and its
displayed value lies in the relevant band.  Several displayed punctures may
coincide.

**Fixed-six-block five-arm corollary.**  Suppose

```text
2 <= a <= b <= c <= d <= e             and
(a,b) != (2,2).
```

Then `S(a,b,c,d,e)` has a hub-zero graceful labeling if either

```text
Llo <= S <= Lhi
```

and none of `(P_LOW)` holds, or

```text
Hlo <= S <= Hhi
```

and none of `(P_HIGH)` holds.

The six displayed points are inherited Cattell endpoint-depth omissions for
the exact root sides, block words, and root assignments used in round 22.
They are limitations of these fixed certificates, not nonexistence claims.

## 4. Construction and exact partitions

Let `A` be the root-zero alpha path from Section 2.  Apply the round-22 LOW or
HIGH construction to `(c,d,e)` with gap `g=k`.  It supplies three arms joined
to a zero hub with

```text
nonhub labels = [k+1,k+Q],
differences   = [1,Q].
```

The LOW branch uses root sides `(LOW,HIGH,HIGH)` for `(c,d,e)`, block word

```text
eL, cL, dL, dH, cH, eH,
```

and root differences `(d,c+d,Q)` on the `(c,d,e)` arms.  The HIGH branch
uses root sides `(LOW,LOW,HIGH)`, block word

```text
dL, cL, eL, eH, cH, dH,
```

and root differences `(e+c,e,Q)` on the `(c,d,e)` arms.  The band
inequalities are exactly the root-block membership conditions; the six
punctures are exactly the forbidden relative endpoint coordinates.

Identify the zero hub of this shifted block with the zero hub of `A`.  Retain
each low label of `A`, add `Q` to every high label of `A`, and retain every
shifted-block label.

### Vertex partition

The three pieces are the disjoint consecutive intervals

```text
A low:          [0,k],
shifted block:  [k+1,k+Q],
A high lifted:  [k+Q+1,a+b+Q].
```

They fill `[0,a+b+Q]` exactly.  The identified zero is counted only in the
first interval; the shifted block contributes only its nonhub interval.

### Difference partition

Every edge of `A` crosses its alpha cut.  If its low and high labels are
`x<=k<y`, its old difference is `y-x`; after lifting only the high endpoint,
the difference is

```text
(y+Q)-x = Q+(y-x).
```

The original core differences `[1,a+b]` therefore become
`[Q+1,Q+a+b]`.  The shifted block supplies `[1,Q]`.  Hence the two disjoint
difference intervals fill

```text
[1,Q] disjoint-union [Q+1,Q+a+b] = [1,Q+a+b].
```

The common hub retains label zero, proving the corollary.

## 5. Bounded arithmetic telemetry, separate from the theorem

For a deliberately modest sanity grid, enumerate every sorted tuple

```text
2 <= a <= b <= c <= d <= e <= 16.
```

There are `11,628` tuples.  Of these, `680` have the central-`P_5` core
`(a,b)=(2,2)` and are outside this construction.  Among the remaining
`10,948` Rosa-eligible tuples:

```text
unpunctured LOW band     1,592
unpunctured HIGH band       26
fixed-band union          1,618
fixed-band residual       9,330
```

The LOW and HIGH bands are disjoint in this range, as follows already from
the symbolic ordering proof in round 22.  Before endpoint punctures the two
raw bands contain `1,785` tuples; `167` eligible tuples in those raw bands are
removed by one or more inherited punctures.

Thus the two fixed sufficient bands cover `1,618/10,948`, approximately
`14.78%`, of this bounded *eligible* grid and leave approximately `85.22%`
outside these formulas.  This is
only coverage telemetry for two named sufficient constructions.  It is not a
progress percentage toward all five-arm profiles, a density theorem, or
evidence of nonexistence in the residual.

## 6. Standalone replay and mutation audit

The independent companion checker is

```text
/tmp/proofgraph_five_arm_six_block_composition_audit.py
10869 bytes
SHA-256 104fae015c501695756ff1ce6adbd13c20345d385c2bab8f78df101c483f0a63
```

It uses only the Python standard library and does not import the round-22
checker.  On all `10,948` Rosa-eligible telemetry tuples it compares the
simplified bands and punctures against direct
block-start/root-membership/relative-coordinate conditions.  For three small
examples it independently searches for the
root-zero alpha core and the endpoint-alpha paths, translates all six blocks,
performs the alpha-gap splice, and checks the complete vertex and difference
sets.  It also rejects the centered `P_5` alpha core by raw finite search and
rejects one deliberate label mutation in each full certificate.

Exact replay output:

```text
PASS total=11628 central_p5=680 eligible=10948 low=1592 high=26 covered=1618 residual=9330 raw=1785 puncture_lost=167 full_certificates=3 mutations=3 raw_central_p5_rejections=1
LOW profile=(2, 3, 4, 5, 5) cert=0|19,1|17,2,18|5,13,6,12|9,8,10,7,11|14,4,15,3,16
LOW profile=(3, 4, 6, 7, 7) cert=0|27,1,26|24,3,25,2|7,19,8,18,9,17|13,12,14,11,15,10,16|20,6,21,5,22,4,23
HIGH profile=(4, 4, 5, 5, 5) cert=0|23,2,21,1|22,4,20,3|10,16,9,17,8|5,19,6,18,7|15,11,14,12,13
```

Each arm word is listed outward from hub zero.  This replay is a sanity and
falsification audit only; no finite search is used to prove quantified
existence.

## 7. Source and reviewed-input binding (2026-08-15 UTC)

1. The shifted-block input is the independently reviewed 11,461-byte
   [`shifted_three_arm_six_block_packing.md`](../spider_universal_round22/shifted_three_arm_six_block_packing.md),
   SHA-256
   `7907d2b12cd0e992afbaab0879c69434000ef259466e56f298e7b578bfe2202c`.
   Sections 3--5 of that note prove the symbolic packing lemma and the exact
   LOW/HIGH bands used here.  This note imports only those statements, not its
   bounded telemetry.
2. Matthew C. Superdock, *The Graceful Tree Conjecture: A Class of Graceful
   Diameter-6 Trees*, arXiv:1403.1564v1 (2014), Section 2.1, defines `P_n` as
   the path with `n` edges.  Its Theorem 2.7 reproduces Rosa's result: a
   prescribed vertex can receive zero in an alpha labeling unless it is the
   central vertex of `P_4`.  Pinned PDF
   `/tmp/arxiv_1403.1564.audit.pdf`: 544,682 bytes, SHA-256
   `d398fe6168894ee65ce11700b2e5a300fada1e6d9c00113d6db3ebed96df1a84`,
   retrieved from `https://arxiv.org/pdf/1403.1564v1`.
3. Superdock attributes that theorem to A. Rosa, *Labelling snakes*, Ars
   Combinatoria 3 (1977), 67--74.  The original paper was not independently
   byte-bound in this note; the exact theorem input is bound through the
   pinned Superdock reproduction above.
4. The six endpoint punctures enter only through the reviewed round-22 input,
   which binds the primary endpoint source R. Cattell, *Graceful labellings of
   paths*, Discrete Mathematics 307 (2007), 3161--3176, DOI
   `10.1016/j.disc.2007.03.046`, and Superdock Theorem 2.8's reproduction of
   the alpha-depth exception.

## 8. Explicit nonclaims and formalization boundary

This corollary does not handle `(a,b)=(2,2)`, either raw-band interval
residual, or any of the six fixed-template punctures.  It does not say those
profiles lack hub-zero graceful labelings.  It does not classify all
six-block orders, root sides, or root assignments.  It does not prove the
five-arm hub-zero premise or the universal six-arm theorem and changes no
ProofGraph authority, attempt, status, closure, or typed-frontier state.

The symbolic alpha-gap splice is a suitable eventual Lean lemma once the
generic six-block kernel and explicit alpha witnesses are available.  This
bounded census and its isolated certificate choices should remain outside
Lean.
