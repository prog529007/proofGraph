# Authority-inert note: six-block packing for shifted three-arm blocks

Status: frozen paper-level construction for hostile review.  This file is not
a ProofGraph authority node, campaign record, Lean proof, SAT exhaustion, or
universal spider theorem.  It proves one general packing lemma and two explicit
parameter bands.  Its residual set is the residual of those two bands only.

## 1. Shifted-block semantics

Let `2 <= c <= d <= e`, put `Q=c+d+e`, and let `g>=0`.  A shifted three-arm
block of type `(c,d,e;g)` consists of a zero hub and three root-to-leaf arms
having respectively `c,d,e` nonhub vertices, such that

```text
nonhub labels = [g+1,g+Q],
edge differences = [1,Q].
```

Thus each displayed arm word below lists exactly its nonhub labels, beginning
at the vertex adjacent to the zero hub.  This is a building block, not by
itself a conventional graceful labeling with vertex set `[0,Q]` when `g>0`.

## 2. Exact endpoint input

Write `P_n` for the path on `n` vertices.  The endpoint alpha theorem used
here says that a prescribed endpoint can receive any label in `[0,n-1]` in an
alpha labeling, except that when `n=4s+1` the labels `s` and `3s` are omitted.

The following equivalent block-coordinate form is convenient.  Choose whether
the prescribed endpoint is to lie in the low or high alpha class, and put

```text
ell = ceil(n/2)   if the endpoint is low,
ell = floor(n/2)  if the endpoint is high,
h   = n-ell.
```

The low labels are `[0,ell-1]` and the high labels are `[ell,n-1]`.  Every
relative coordinate in the chosen endpoint class is attainable, with the
single relative-coordinate omission

```text
s  when n=4s+1.
```

For a high endpoint this is the reflected absolute-label omission `3s`, since
`ell=2s`; hence the same relative coordinate describes both orientations.
Complementing a path exchanges the two absolute omissions but does not repair
the omitted relative coordinate.

## 3. Six-block packing lemma

For three arm sizes `n_i>=2`, let `Q=sum_i n_i`.  For each arm choose a root
side `sigma_i` in `{LOW,HIGH}` and define

```text
ell_i = ceil(n_i/2)   if sigma_i=LOW,
ell_i = floor(n_i/2)  if sigma_i=HIGH,
h_i   = n_i-ell_i.
```

Form six named blocks `L_i,H_i` of respective lengths `ell_i,h_i`.  Choose any
order of the six blocks in which `L_i` precedes `H_i` for every `i`, and tile
the integer interval `[g+1,g+Q]` consecutively in that order.  Let `a_i,b_i`
be the starts of `L_i,H_i`, and put

```text
D_i = b_i-a_i-ell_i.
J_i = [D_i+1,D_i+n_i-1].
```

Assume:

1. the three `J_i` are pairwise disjoint subsets of `[1,Q]`;
2. if `R=[1,Q] \ union_i J_i`, there is a bijection `rho:{1,2,3}->R` such
   that `rho(i)` lies in `L_i` when `sigma_i=LOW` and in `H_i` when
   `sigma_i=HIGH`;
3. writing `x_i=rho(i)-start(sigma_i block)`, one has `x_i!=s` whenever
   `n_i=4s+1`.

Then a shifted three-arm block of type `(n_1,n_2,n_3;g)` exists.  Moreover,
the construction is effective once endpoint alpha paths are supplied.

### Proof

Choose, by the endpoint theorem, an alpha labeling `f_i` of `P_{n_i}` whose
specified endpoint has relative coordinate `x_i` in class `sigma_i`.  Translate
its low and high classes separately by

```text
f < ell_i :  f |-> a_i+f,
f >= ell_i:  f |-> b_i+(f-ell_i).
```

Every path edge crosses the alpha cut.  If its original difference is
`delta`, its translated difference is

```text
(b_i-a_i-ell_i)+delta = D_i+delta.
```

Since the original path differences are exactly `[1,n_i-1]`, the translated
internal differences are exactly `J_i`.  The six blocks tile
`[g+1,g+Q]`, so all nonhub labels are used once.  The chosen endpoint of arm
`i` has label `rho(i)`; adjoining a zero hub therefore contributes precisely
the three missing differences `R`.  Conditions 1--3 now give all differences
`[1,Q]` exactly once.  This proves the lemma.  `square`

The lemma is symbolic: no finite census is used in its proof.

## 4. The LOW band

Set

```text
fc=floor(c/2), C=ceil(c/2),
fd=floor(d/2), D=ceil(d/2),
fe=floor(e/2), E=ceil(e/2),
S=g+1.
```

Choose root sides `(LOW,HIGH,HIGH)` for `(c,d,e)` and block word

```text
eL, cL, dL, dH, cH, eH.
```

The offsets and internal spectra are

```text
(D_c,D_d,D_e) = (d,0,c+d),
J_d = [1,d-1],
J_c = [d+1,d+c-1],
J_e = [c+d+1,Q-1].
```

Thus the missing differences are `{d,c+d,Q}`.  Assign them respectively to
the roots of the `c,d,e` arms.  Root-block membership is exactly

```text
S+fe       <= d   <= S+fe+C-1,
S+fe+C+fd  <= c+d <= S+fe+C+d-1,
S+fe+c+d   <= Q   <= S+Q-1.
```

For sorted `c<=d<=e`, these inequalities simplify exactly to

```text
Llo = max(1, d-fe-C+1),
Lhi = min(d-fe, c+d-fe-C-fd, E),
Llo <= S <= Lhi.                                      (LOW)
```

The Cattell omissions remove the following values of `S` if they lie in this
band:

```text
c=4u+1 : S=d-fe-u,
d=4v+1 : S=fc+v+1-fe,
e=4w+1 : S=w+1.                                      (P_LOW)
```

Consequently `(LOW)` minus `(P_LOW)` is a quantified sufficient band.

For example, `(c,d,e;g)=(4,6,8;0)` gives

```text
0|6,13,5,14|10,9,11,8,12,7|18,1,17,2,16,3,15,4.
```

## 5. The HIGH band

Choose root sides `(LOW,LOW,HIGH)` for `(c,d,e)` and block word

```text
dL, cL, eL, eH, cH, dH.
```

Here

```text
(D_c,D_d,D_e) = (e,c+e,0),
J_e = [1,e-1],
J_c = [e+1,e+c-1],
J_d = [e+c+1,Q-1].
```

The missing differences are `{e,e+c,Q}`.  Assign them respectively to the
roots of the `d,c,e` arms.  Root-block membership is exactly

```text
S       <= e   <= S+D-1,
S+D     <= e+c <= S+D+C-1,
S+D+C+fe <= Q  <= S+D+C+e-1.
```

For sorted `c<=d<=e`, these inequalities simplify exactly to

```text
Hlo = e+c-D-C+1,
Hhi = min(e, e+c-D, c+d+E-D-C),
Hlo <= S <= Hhi.                                      (HIGH)
```

The Cattell omissions remove the following values of `S` if they lie in this
band:

```text
c=4u+1 : S=e+c-D-u,
d=4v+1 : S=e-v,
e=4w+1 : S=fc+fd+w+1.                                (P_HIGH)
```

Thus `(HIGH)` minus `(P_HIGH)` is a second quantified sufficient band.

For example, `(c,d,e;g)=(5,5,5;4)` gives

```text
0|10,16,9,17,8|5,19,6,18,7|15,11,14,12,13.
```

## 6. Exact residual of these two corollaries

Restrict now to the intended application range `0<=g<=c`, equivalently

```text
U = [1,c+1] intersect Z
```

for `S`.  Define

```text
B_L = U intersect [Llo,Lhi],
B_H = U intersect [Hlo,Hhi],
P_L = B_L intersect the conditional points in (P_LOW),
P_H = B_H intersect the conditional points in (P_HIGH).
```

The two displayed constructions cover exactly

```text
(B_L \ P_L) union (B_H \ P_H).                       (COVER)
```

Here "exactly" refers to these two fixed block words, root sides, and root
assignments; it is not a necessity theorem for the general six-block lemma or
for shifted blocks.

The bands are always ordered and disjoint.  Indeed `Lhi<=d-fe`, while

```text
Hlo-(d-fe) = (e-d)+fe+fc-D+1 >= 1.
```

For the last inequality, `e>=d` gives `fe>=floor(d/2)` and `fc>=1`.
Therefore the exact residual of `(COVER)` is

```text
(U \ (B_L union B_H)) union P_L union P_H.            (RESIDUAL)
```

The first term is at most three integer intervals: before `B_L`, between the
two bands, and after `B_H`; the second and third terms contain at most six
explicit congruence-dependent points.  Empty or out-of-scope intervals and
points are simply discarded.

The punctures are limitations of the named endpoint choices, not shifted-block
nonexistence.  For instance `(4,4,5;1)` lies at the LOW puncture caused by its
five-vertex `e` arm, but the genuinely different root-side choice
`(HIGH,HIGH,LOW)` and word

```text
cL, eL, dL, dH, eH, cH
```

give the repair

```text
0|13,3,14,2|9,8,10,7|4,12,5,11,6.
```

No claim is made here that all punctures or interval residuals admit such a
repair.

## 7. Standalone replay and mutation audit

The companion checker is

```text
/tmp/shifted_three_arm_six_block_audit.py
10249 bytes
SHA-256 14039d6ea12be659deb21a8792c7d5027d7475f8f067313fccad6ad2b87a09b8
```

It uses only the Python standard library.  Unlike an arithmetic-only band
checker, it constructs endpoint alpha paths, translates their two classes,
assembles complete arm words, and verifies exact label and difference sets.
Its finite sanity grid has `2<=c<=12`, `c<=d<=15`, `d<=e<=18`, and
`0<=g<=c`.  It compares the raw root-block inequalities with both simplified
bands on 5,401 rows and reconstructs 732 complete certificates lying in the
unpunctured bands.  It also independently exhausts the raw `P_5` alpha search
at the omitted endpoint depth, verifies three displayed example certificates,
and rejects three single-label corruptions.

Exact replay output:

```text
PASS band_rows=5401 reconstructed=732 examples=3 certificate_mutations=3 raw_endpoint_rejections=1
LOW arms=(4, 6, 8) gap=0 offsets=(6, 0, 10) roots=(6, 10, 18) cert=0|6,13,5,14|10,9,11,8,12,7|18,1,17,2,16,3,15,4
HIGH arms=(5, 5, 5) gap=4 offsets=(5, 10, 0) roots=(10, 5, 15) cert=0|10,16,9,17,8|5,19,6,18,7|15,11,14,12,13
REPAIR arms=(4, 4, 5) gap=1 offsets=(9, 0, 4) roots=(13, 9, 4) cert=0|13,3,14,2|9,8,10,7|4,12,5,11,6
```

This bounded replay is a sanity and mutation audit only.  Quantified existence
comes from the endpoint theorem and the symbolic interval proof in Sections
3--5.  No timeout, cutoff, or failed search is interpreted as nonexistence.

## 8. Source identity and reviewed-input binding (2026-08-15 UTC)

1. A. Panpa, S. Imnang, and T. Wasuanankul, *Graceful Labeling of Spider
   Graphs With at Most Five Legs*, Journal of Applied Mathematics 2025,
   Article ID 5826777, DOI
   [10.1155/jama/5826777](https://doi.org/10.1155/jama/5826777).
   Relevant statements are Theorem 2.3 and Lemma 3.3.  The publisher PDF was
   not byte-bound here because direct retrieval returned HTTP 403.
2. R. Cattell, *Graceful labellings of paths*, Discrete Mathematics 307
   (2007), 3161--3176, DOI
   [10.1016/j.disc.2007.03.046](https://doi.org/10.1016/j.disc.2007.03.046).
   This is the primary endpoint-alpha source cited by Panpa et al.
3. Matthew C. Superdock, *The Graceful Tree Conjecture: A Class of Graceful
   Diameter-6 Trees*, arXiv:1403.1564v1 (2014), Theorem 2.8, reproduces
   Cattell's complete alpha-depth classification.  Pinned PDF
   `/tmp/arxiv_1403.1564.audit.pdf`: 544682 bytes, SHA-256
   `d398fe6168894ee65ce11700b2e5a300fada1e6d9c00113d6db3ebed96df1a84`.
4. The exact endpoint API and notation conversion were inherited from the
   already reviewed authority-inert source note
   `runtime/spider_universal_round21/balanced_walecki_signed_splice_strip.md`:
   10486 bytes, SHA-256
   `c5933cd1421e20fa24d9685696bb9d8cf23d94a51be4261bb0da7ab82a5b4e2a`.

## 9. Explicit nonclaims and formalization boundary

This note does not prove the universal shifted-gap three-arm theorem for
`0<=g<=d`, does not prove the TopThree-root normal form, and does not classify
the complement `(RESIDUAL)`.  It does not establish nonexistence anywhere.
It does not use or claim a SAT exhaustion.  It does not close the five-arm or
six-arm graceful-spider problem and creates no authority or campaign state.

The six-block lemma is a reasonable Lean target: its hypotheses are finite-set
identities plus three imported endpoint witnesses, and it is reusable across
block orders.  The two band simplifications are also suitable corollaries once
that kernel exists.  Exploratory block words, isolated SAT certificates, and
unproved residual heuristics should remain outside Lean until they become
stable quantified statements.
