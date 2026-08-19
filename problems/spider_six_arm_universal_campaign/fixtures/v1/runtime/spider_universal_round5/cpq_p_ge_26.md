# Round 5 discovery: the complete large-`p` `C(p,q)` frontier

Date: 2026-08-14 UTC

## Authority boundary

This is free-form mathematical discovery output for one exact successor of the
machine-routed residual `C(p,q)` node.  It creates no ProofGraph proof receipt,
validation, activation, closure, claim-status update, or other authority.  The
only durable output of this worker is this Markdown report.  Search and checker
programs were transient files under `/tmp`; no undisplayed witness corpus is
being presented as evidence.

There is a proof-level result below: the predecessor's near-alpha statement
`T(p)` holds for every `p>=14`, by a fourteen-step symbolic recurrence and
fourteen explicit residue bases.  Consequently `C(p,q)` holds for every
`p>=14, q>=p`.  This closes the exact large-`p` region assigned to this node,
namely `p>=26, q>=p`, at the mathematical-discovery level.  It does not close a
ProofGraph claim and does not prove the universal five-arm premise.

## Exact route and frozen context

The selected object is route index 5 (zero based), identifier

```text
residual-s222pq-cpq-construction
```

from the exact round-two routing plan.  Before doing mathematics this worker
recomputed and checked these identities:

```text
round-two routing plan
  runtime/spider_universal_second_campaign/frontier.routing.json
  9,565 bytes
  sha256 5708d4593a1957e16232681e3df1cae5710b1973c50f048baafac88b58feec1f

selected route, canonical JSON bytes
  1,006 bytes
  sha256 86c17b7533113eb0262ae9619c21f9f168052cd953ca69c9e003d3d36ef6a3be

declared residual source binding, canonical JSON bytes
  548 bytes
  sha256 17215d8ba249d5752c90b58fe4117bfd66ec03053694def16018d02e7ec185d6

round-two campaign snapshot
  runtime/spider_universal_second_campaign/campaign.snapshot.json
  6,655 bytes
  sha256 82e4819bf8a979b9d7c4dce6702247a29b4f4a3049f5e2c34fe6f63f5996ac8d

bound residual source
  runtime/spider_universal_round2/residual_s222pq.md
  17,656 bytes
  sha256 705d7b26b92071a1afb0d1916d014836d5ee39f3694af4ffad7a7d96f11d6800

bound residual research submission
  sha256 d35e77f80e571fc068e5b756b0da36a6c6e2472a83105830a63df53d060e5920
```

The bound residual file was byte-identical to its content-addressed object in
the `sha256/70/` shard of the round-two campaign.

The exact hostile-reviewed mathematical predecessors and formal semantic
cross-check were:

```text
runtime/spider_universal_round4/residual_cpq_p_ge_4.md
  14,378 bytes
  sha256 0c1ead576f49ca27fac050717518fe1dac099aed11f3811fb2834422f450a282

runtime/spider_universal_round5/cpq_exceptional_small_p.md
  20,081 bytes
  sha256 69a5380bea41e55867d961247d0988cee33de222bacc7a75dacd46981e7029e9

runtime/spider_universal_round4/residual_cpq_formalization.md
  6,866 bytes
  sha256 f784c4852a92d25c87a7ed2d56bbbd1cec9bfcafd74d8430668ef70c340e4d12

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ResidualCPQ.lean
  44,051 bytes
  sha256 af86a98d1ba6f1881c9277213526ac059b34c3a8d25990a956c13af44abdb745

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ResidualCPQAudit.lean
  2,009 bytes
  sha256 3296e3f788373852a644a449ceabc118588d118e88d647918b6a796053299e23
```

The arbitrary-endpoint theorem used by the inherited `T -> C` lift is recorded,
with primary and peer-reviewed citations, in:

```text
runtime/spider_universal_round3/one_outlier_q_completion.md
  12,047 bytes
  sha256 9a639a0febf9eb7769322333b2a39e786ebea513d53f65969450619e402b97a8
```

The reviewed fixed endpoint-10 and endpoint-12 families were checked as nearby
context, but neither is an input to the construction in this report.  In
particular, no fixed endpoint claim is being silently generalized into the
arbitrary-endpoint theorem:

```text
runtime/spider_universal_round4/endpoint_ten_family.md
  8,557 bytes
  sha256 b54797af2c73a4e997d990f3932d478032f2caabdaa6ba2ce92514e6c275d504

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointTenFamily.lean
  47,721 bytes
  sha256 f3c9d3f8c2d028926897e1403f6020646346dade10dcf441b5009f57599133ab

runtime/spider_universal_round4/endpoint_twelve_family.md
  9,252 bytes
  sha256 78ceae0ab152f0d6a70c2bfc21f642cf294028845326a4339ba23d80afe44345

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointTwelveFamily.lean
  51,705 bytes
  sha256 2b92dd6e27b6ae93e4fb23fabcd1b6b10e11e413c76bb20098d0141f49859119
```

## Exact target and semantic replay

For `p<=q`, put `n=p+q`.  The routed sufficient construction `C(p,q)` asks
for ordered blocks `P,Q` of lengths `p,q` which partition

```text
V_n = {4,5,...,n+2} union {n+5}
```

and whose two hub-started difference lists, with hub label zero, partition

```text
D_n = {1,2,...,n-1} union {n+1}.
```

This agrees exactly with `IsResidualCPQWitness` in the checked Lean file: its
two length equalities preserve the ordered cut, its label permutation is
`residualCPQLabels`, and its concatenated `pathDifferences 0` permutation is
`residualCPQDifferences`.  The route is sufficient, not necessary, for a
hub-zero labeling of `S(2,2,2,p,q)`.

The round-four predecessor proved the complete rays `p=4`, `p=9`, and
`14<=p<=25`.  The round-five exceptional predecessor proved the rays

```text
p in {5,6,7,8,10,11,12,13}.
```

Thus the exact inherited mathematical frontier, and the exact scope of this
node, is

```text
p>=26, q>=p.
```

## Falsification first: the endpoint of `T(p)` is forced

The useful predecessor statement `T(p)` asks for a sequence
`R=(r_0,...,r_p)` with

```text
r_0 = 0,
labels(R) = {0,4,5,...,p+2,p+5},
differences(R) = {1,2,...,p-1,p+1},
a(p) = floor(p/2)+4,
r_i < a(p) exactly when i is even.
```

Before searching for a recurrence, one can derive a necessary endpoint
invariant.  Every edge crosses the cut, so orienting it from its low label to
its high label removes the absolute values.  All internal vertices have degree
two, `0` is one endpoint, and the final `r_p` is the other endpoint.

For `p=2m`, the low and high sets are

```text
L = {0} union {4,...,m+3},
H = {m+4,...,2m+2} union {2m+5}.
```

The other endpoint is low.  Hence

```text
sum(differences) = 2 sum(H) - 2 sum(L) + r_p.
```

Direct summation gives

```text
sum(differences) = 2m^2+m+1,
2(sum(H)-sum(L)) = 2m^2+4,
r_p = m-3.
```

For `p=2m+1`, the other endpoint is high and

```text
sum(differences) = 2 sum(H) - 2 sum(L) - r_p,
2(sum(H)-sum(L)) = 2m^2+4m+12,
sum(differences) = 2m^2+3m+2,
r_p = m+10.
```

So the endpoint condition used below is not an extra search ansatz: it is
forced by `T(p)` itself.

This also independently explains every completed negative `T(p)` case from
the predecessor.  For even `p=4,6,8,10,12`, the forced endpoint is respectively
`-1,0,1,2,3`; it is either not a label or repeats the initial endpoint zero.
For odd `p=5,7,11,13`, the forced endpoint is respectively `12,13,15,16`,
none of which belongs to the required sparse label set.  At `p=9`, the forced
endpoint is the outlier label `14`, and the predecessor has a certificate.
For every odd `p>=15` and every even `p>=14`, the forced endpoint is an
available label in the correct side of the cut.

Thus, on the relevant domain `p>=4`, the obstruction proves

```text
T(p) can hold only for p=9 or p>=14.
```

The construction below proves that these necessary conditions are also
sufficient.  This is stronger falsification evidence than a bounded search:
it gives an exact classification of the deliberately stronger `T` ansatz.

## The fourteen-step recurrence

### Lemma

For every `p>=14`,

```text
T(p) implies T(p+14).
```

### Common shifted old path

Put `a=floor(p/2)+4`, and let `R` witness `T(p)`.  Define

```text
psi(x) = x       if x<a,
psi(x) = x+14    if x>=a.
```

Because all old edges cross the cut, every old difference rises by exactly
fourteen.  The transformed old path therefore has difference set

```text
{15,16,...,p+13} union {p+15}.
```

The new target difference set is

```text
{1,2,...,p+13} union {p+15},
```

so precisely `1,...,14` remain.

The old low labels remain fixed and the old high labels rise by fourteen:

```text
psi(labels(R))
  = {0} union {4,...,a-1}
      union {a+14,...,p+16} union {p+19}.
```

The target labels for `T(p+14)` are

```text
{0} union {4,...,p+16} union {p+19}.
```

Consequently the fourteen unused labels are the consecutive interval
`{a,...,a+13}`.  The new cut is `a(p+14)=a+7`: its first seven labels are low
and its last seven are high.

### Even zipper

Let `p=2m`.  The forced old endpoint is `m-3=a-7` and is unchanged by `psi`.
After the transformed old row append

```text
a+7, a+6, a+8, a+5, a+9, a+4, a+10,
a+3, a+11, a+2, a+12, a+1, a+13, a.
```

Starting with the join from `a-7`, the fourteen new differences are, in
order,

```text
14,1,2,3,4,5,6,7,8,9,10,11,12,13.
```

The entries alternate high/low across the new cut.  The final entry is `a`.
Writing `p+14=2(m+7)`, the forced endpoint for the new row is

```text
(m+7)-3 = m+4 = a,
```

so the recurrence invariant is preserved.

### Odd zipper

Let `p=2m+1`.  The forced old endpoint is `m+10=a+6`.  It is a high label, so
its transformed value is `a+20`.  Append

```text
a+6, a+7, a+5, a+8, a+4, a+9, a+3,
a+10, a+2, a+11, a+1, a+12, a, a+13.
```

Again the join and internal differences are exactly

```text
14,1,2,3,4,5,6,7,8,9,10,11,12,13,
```

and the entries alternate low/high across the new cut.  The final label is
`a+13`.  Since `p+14=2(m+7)+1`, its forced endpoint is

```text
(m+7)+10 = m+17 = a+13.
```

This proves the recurrence in both parities by exact label and difference set
identities, not by a finite sweep.

## Fourteen complete residue bases

One base for each residue modulo fourteen is enough.  Each row below includes
its initial zero and is a complete arithmetic certificate for `T(p)`.  The
rows `p=14,...,25` are replayed from the hostile-reviewed round-four report;
the final two rows fill the only missing residue bases.

| `p` | complete `R` |
|---:|---|
| 14 | `[0,15,5,16,7,19,6,14,8,13,9,12,10,11,4]` |
| 15 | `[0,16,4,15,5,14,6,20,7,13,8,12,9,11,10,17]` |
| 16 | `[0,17,4,18,6,21,10,14,7,16,8,13,11,12,9,15,5]` |
| 17 | `[0,16,4,22,7,17,6,19,5,14,9,15,8,12,11,13,10,18]` |
| 18 | `[0,19,4,20,7,18,8,17,5,13,12,14,11,15,10,16,9,23,6]` |
| 19 | `[0,20,4,21,6,24,10,18,5,17,7,16,9,15,11,14,12,13,8,19]` |
| 20 | `[0,21,4,22,6,25,10,20,8,19,5,18,9,17,11,16,12,15,13,14,7]` |
| 21 | `[0,22,4,23,6,26,10,21,7,19,9,17,8,15,11,16,13,14,12,18,5,20]` |
| 22 | `[0,23,4,24,6,27,10,22,7,21,5,18,11,20,9,19,13,17,12,15,14,16,8]` |
| 23 | `[0,24,4,25,6,28,10,23,7,22,5,19,8,20,12,17,13,16,14,15,9,18,11,21]` |
| 24 | `[0,25,4,26,6,29,10,24,7,23,5,20,8,21,11,22,13,18,12,19,15,16,14,17,9]` |
| 25 | `[0,26,4,27,6,30,10,25,7,24,5,21,8,20,9,23,14,18,11,19,13,16,15,17,12,22]` |
| 26 | `[0,27,4,26,5,25,6,31,7,24,8,23,9,22,11,21,12,20,13,19,14,18,15,17,16,28,10]` |
| 27 | `[0,28,4,29,6,32,10,27,7,25,9,24,5,26,12,22,11,20,8,21,13,19,14,18,15,17,16,23]` |

Their final entries are exactly the forced endpoint: `m-3` for even `p=2m`
and `m+10` for odd `p=2m+1`.  Induction with the fourteen-step recurrence now
proves

```text
T(p) for every p>=14.
```

Together with the predecessor's `p=9` certificate and the obstruction above,
this gives the exact classification

```text
for p>=4, T(p) holds iff p=9 or p>=14.
```

## Replaying the `T(p) -> C(p,q)` lift

For completeness, this node independently replayed the predecessor's lift
rather than treating its name as a search flag.  Fix `p>=14`, `q>=p`, put
`n=p+q`, and let `R` witness `T(p)`.  Map its nonzero entries by

```text
phi(x) = x       if x<a(p),
phi(x) = x+q     if x>=a(p).
```

Use `phi(r_1),...,phi(r_p)` as `P`.  Every edge crosses the cut, so its
difference rises by `q`; hence the hub-started differences of `P` are

```text
{q+1,...,q+p-1} union {q+p+1}
  = {q+1,...,n-1} union {n+1}.
```

The labels left for `Q` are exactly the interval

```text
I = {a(p),a(p)+1,...,a(p)+q-1}.
```

Because `q>=p>=14`, the absolute label `q` lies in `I`.  Gvozdjak's published
arbitrary-endpoint graceful-path lemma supplies a graceful permutation of this
`q`-label interval beginning at `q`.  Used as `Q`, its hub difference is `q`
and its internal differences are `1,...,q-1`.  Thus `P,Q` partition exactly
`V_n` and their hub-started differences partition exactly `D_n`.

The endpoint theorem is the zero-indexed form of Lemma 2.2.1 in Pavol
Gvozdjak's 2004 Simon Fraser University thesis, *On the Oberwolfach Problem for
Cycles with Multiple Lengths*.  The reviewed round-three report binds the
official thesis scan and Matt Ollis's peer-reviewed corroboration.  This report
distinguishes that published theorem input from the new endpoint invariant and
fourteen-step recurrence proved here.

Therefore, at proof level,

```text
for every p>=14 and every q>=p, C(p,q).
```

In particular this proves every instance in this node's inherited frontier
`p>=26, q>=p`.

This also resolves the two proposed construction directions cleanly.  The
small-exception predecessor's fixed-crack method holds `p` fixed and leaves a
growing middle interval for an endpoint-controlled tail; no such separate
large-`p` crack is needed here.  Instead, the arbitrary-endpoint tail is kept
entirely inside the existing `T -> C` lift, while a periodic symbolic template
advances the finite `T` kernel itself by fourteen.  The new zipper is therefore
a genuine large-`p` generalization of the same high-shift/Walecki idea, without
turning a bounded fixed-crack search into a universal assertion.

## Independent computation and reproducibility

### Exact base and recurrence checker

A separately written Python checker contains the fourteen displayed base rows,
reconstructs each recurrence instance from the formulas in this report, and
checks from scratch:

1. row length and initial/final endpoints;
2. exact sparse-label permutation;
3. exact difference permutation;
4. alternation across the prescribed cut;
5. exact coverage of every integer `p` in the requested stress range by one of
   the fourteen residue bases.

The exact command

```text
python3 /tmp/cpq_p_ge_26_verify.py --max-p 5000
```

returned

```text
PASS bases=14 strengthened_instances=4987 exact_cover=p14..p5000 recurrence_step=14
```

with these transient identities:

```text
/tmp/cpq_p_ge_26_verify.py
  3,069 bytes
  sha256 9cbfdb60c99e88a20b86cd4b854dce7dae7b94ba9aba051c8f6d80cfc64db16d
```

The sweep is a falsification test only.  Universality comes from the displayed
set identities and induction.

### Independent `p=26` residue search

The `p=26` base was found by an exact edge-selection search, not extrapolated
from neighboring rows.  For each desired difference it enumerated every
low/high edge with that difference, imposed the forced degrees (one at `0` and
`10`, two elsewhere), rejected degree infeasibility and premature cycles, and
then traversed and fully validated the selected graph as one path.  A
minimum-remaining-values choice found the displayed row after 28 recursive
states.  The exact replay returned

```text
PASS p=26 nodes=28 endpoint=10 path=0,27,4,26,5,25,6,31,7,24,8,23,9,22,11,21,12,20,13,19,14,18,15,17,16,28,10
```

with:

```text
/tmp/cpq_p26_degree_search.py
  3,378 bytes
  sha256 4f232260f87a24722e6ba389900fcb2f0cb6cc5cee86586d5a424086050e40a0
```

The `p=27` row was also independently recovered by the predecessor's exact
path DFS, at 36,703,996 entered states under a 100,000,000-state cap, and then
checked by the separate recurrence checker.  The relevant retained transient
tool identities were:

```text
/tmp/cpq_template_search.cpp
  1,898 bytes
  sha256 db2993b5ca7481a7a2ccaa19478fc7e9ee6e1ae30959fa3ffa20c9ca7ff9a7fb

/tmp/cpq_template_search
  25,656 bytes
  sha256 804fd166d950897790713c6975dc84017f5095e3b9dabcd1d4bbaaaa75ca88af
```

The checker and degree search used Python 3.14.4.  The older DFS executable was
built using `g++ (Ubuntu 15.2.0-16ubuntu1) 15.2.0` with C++17.  The host was
Linux `7.0.0-15-generic x86_64`.

No search cutoff is used as evidence of failure.  The exact negative `T(p)`
classification comes from the endpoint-sum invariant, and the exact positive
large-`p` result comes from explicit bases plus a symbolic recurrence.

## Exact remaining frontier

Within this node's assigned region,

```text
p>=26, q>=p,
```

the remaining mathematical `C(p,q)` frontier is empty.

Combining this report with the two bound predecessors yields, at mathematical
proof level,

```text
for every 4<=p<=q, C(p,q).
```

Equivalently, the entire routed `C` construction region used for
`S(2,2,2,p,q)` has no remaining mathematical case for `p>=4`.  The generic
`C ->` hub-zero-spider bridge already exists separately in Lean, but this new
recurrence and its bases have not yet been promoted or formalized there.

This conclusion does **not** say that the universal five-arm premise is proved,
does not cover arbitrary five-arm profiles, and does not create ProofGraph
authority.  The exact downstream work is hostile review, formalization of the
endpoint invariant/recurrence/bases and its arbitrary-endpoint input, then the
project's normal validation and promotion process.

## Honest conclusion

The large-`p` obstacle was not a genuinely two-parameter search.  The forced
endpoint sum invariant exposes a fourteen-periodic structure in `T(p)`, and a
fixed Walecki zipper advances any witness by fourteen while preserving that
endpoint.  Fourteen explicit rows close all residue classes.  This proves
`T(p)` for every `p>=14`, and therefore `C(p,q)` for every `p>=14,q>=p`.

Together with the reviewed exceptional-ray work, the exact mathematical
`C(p,q)` frontier for `4<=p<=q` is empty.  That is a substantial discovery
result for one routed subfamily, while the framework's authority boundary and
the still-open universal five-arm goal remain unchanged.
