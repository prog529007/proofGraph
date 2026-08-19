# Round-13 authority-inert attack: exact inverse normal forms and the next terminal bases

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

There are four exact paper-level results.

1. Every fixed mixed-orientation alpha-zipper forest has a deterministic
   inverse normal form.  The last generator is the unique minimum seam, so a
   word is recovered backwards or rejected without search.
2. The reviewed `J_0` forest therefore has an exact membership algorithm, up
   to the at most `5!=120` assignments of a sorted profile to its raw blocks.
3. The full infinite ray

   ```text
   U_n = (2,2,3,4,n),  n >= 4,
   ```

   lies in the exact `a0=2` residual after `F,E,G,H,K,L,T_J`.  This is a sharp
   obstruction to exhaustion by the current forests, including on the parity
   class already represented by `T_J`.
4. Three new exact alpha bases give three further four-generator terminal
   forests.  The base `(2,2,4,6,16)` has minimum possible total for any alpha
   cover, while `(2,3,3,3,28)` and `(2,3,3,3,35)` attain the minimum possible
   totals in the previously missing three-odd and four-odd classes.

These forests do not exhaust `a0=2`.  They do not prove the other terminal
stratum, `FiveArmHubZeroPremise`, or the universal six-arm theorem.

## Frozen inputs

The following exact bytes were reread before this report was frozen.

| Path | Bytes | SHA-256 |
|---|---:|---|
| `runtime/spider_universal_round5/five_arm_core_frontier.md` | 21,094 | `f4c50273b8ef125fcadb39002a312a94cdfdf482d35d5a09d1608e7fae49d50e` |
| `runtime/spider_universal_round6/topfive_recurrence.md` | 15,481 | `a7a281f2f7ff94538049cdf2bfecc241e9545e334515c907a0be49eb3bc740c7` |
| `runtime/spider_universal_round7/topfive_successor_search.md` | 14,990 | `56240e2d3e9e347332ea637459d35880af6268f5ca20c0f12bd5d643429238c2` |
| `runtime/spider_universal_round7/topfive_structural_attack.md` | 18,206 | `803b6e0f071b4ac1127f8be0a47924f147f561d615b7bceaa7cbbd40bd0f06f3` |
| `runtime/spider_universal_round8/topfive_successor_discovery.md` | 23,147 | `8f95e04e2837adb30e042e1c4d1bb86042ede2b060da82ee05ee6edddb185d42` |
| `runtime/spider_universal_round9/topfive_successor_discovery.md` | 22,880 | `bc1bf5a79da54be30d72efa798a1481635f21359ca8b2763bdd4388059ed1e84` |
| `runtime/spider_universal_round11/topfive_terminal_boundary_long_tail.md` | 12,268 | `5588a075450ab3a794d9acb3a67365491af18eeced33be72a804f4aa6854e6ba` |
| `runtime/spider_universal_round12/topfive_terminal_j_alpha_forest.md` | 17,934 | `abe797ec5258ef644730670900d5d72577f3a366cc73e73da4c0a233eabb6687` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFivePathCover.lean` | 16,044 | `6351f068b77dd4daa7b808862c50103268fa4ee717e9f4e024bd582d53bac224` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipper.lean` | 58,294 | `8e5fc0b217b32122fc8e7cbad58f1330004521fa06e75eb2024cc62737126067` |

The mixed-orientation forward lemma is not reproved here.  The exact label,
difference, crossing, and seam-preservation proof is the one in the final
frozen input.  This report attacks its inverse and its failure to exhaust.

## Exact terminal scope and inherited predicates

Write a sorted profile as

```text
a=(2,a1,a2,a3,a4),  2<=a1<=a2<=a3<=a4.
```

The broad residual condition is `a2>=3` and `a4>=4`.  The exact residual `R`
removes the five Walecki profiles, for odd `d`,

```text
A ((d+1)/2,d,d,d,d),                 d>=5,
B ((d+1)/2,d,d,2d,3d),               d>=3,
C (d,d,(3d+1)/2,2d,3d),              d>=3,
D ((d+1)/2,d,d,2d,4d),               d>=3,
E (d,(3d+1)/2,2d,3d,3d),             d>=3.              (1)
```

The exact older positive predicates used below are the word-generated alpha
families `F` and `E`, the three displayed formula families

```text
G_t = sort(2+2t,4+2t,6+2t,8+2t,11+t),
H_t = sort(2+2t,4+t,6+2t,8+2t,10+2t),
K_t = sort(2+2t,2+2t,4+2t,4+2t,18+t),                  (2)
```

the complete hub-zero family

```text
L_n=(2,2,3,3,n),  n>=4,                                (3)
```

and the reviewed `J_0` terminal alpha forest `T_J`.  For exact computation,
`F` starts from

```text
(a,h,c)=((2,4,6,8,11),(15,13,12,14,11),15),            (4F)
```

`E` starts from

```text
(a,h,c)=((2,4,6,8,10),(13,11,15,14,12),15),            (4E)
```

and both allow all five generator indices.  The `J_0` carrier starts from

```text
(a,h,c)=((2,2,3,3,24),(15,14,13,12,16),16)             (4J)
```

and allows indices `{1,2,3,4}`.  The report predicate `T_J` additionally
requires a word containing `1`, `2`, or `3`; pure `4` words lie in `L`.

Let

```text
O = F union E union G union H union K union L union T_J. (5)
```

All set statements below use these exact predicates, not absence of an
untrusted witness.

## Deterministic inverse theorem

Consider any fixed mixed-orientation alpha base with raw lengths `a_i`, seams
`h_i>0`, cut `c`, and a fixed allowed generator alphabet.  The inherited
forward update at generator `i` is

```text
a_i' = a_i+2h_i,       a_j'=a_j              (j!=i),
h_i' = h_i,            h_j'=h_j+h_i          (j!=i),
c'   = c+h_i.                                           (6)
```

### The invariant

For every raw block define

```text
delta_i = a_i+2h_i-2c.                                  (7)
```

Substitution in (6) proves `delta_i'=delta_i` for the selected block and for
every unselected block.  Thus the ordered delta vector is invariant throughout
the forest.

### The last letter is forced

Suppose a nonempty word ends in generator `i`.  In the resulting state,

```text
h_i'=h_i,
h_j'=h_j+h_i > h_i = h_i'  for every j!=i.              (8)
```

Therefore `i` is the unique minimum coordinate of the seam vector.  No other
last letter is possible.  Put `q=min_j h_j'`.  The only possible predecessor
is

```text
a_i^- = a_i'-2q,       a_j^-=a_j'             (j!=i),
h_i^- = q,             h_j^-=h_j'-q           (j!=i),
c^-   = c'-q.                                            (9)
```

If the minimum is tied, its index is outside the generator alphabet, a value
in (9) is invalid, or repeated inversion does not reach the exact base, the
state is not in that forest.  Conversely, every valid sequence of inverses
ending at the base reverses to applications of (6), so it proves membership.
Equations (8)--(9) are an if-and-only-if recognition theorem, not merely a
necessary test.  They also show that distinct words give distinct raw states.

### Recognition from sorted lengths

Let `o` be the invariant number of odd block lengths and `M=sum_i a_i`.  An
alpha cover has forced cut

```text
c=(M-o)/2.                                               (10)
```

For a proposed assignment of sorted lengths to the five raw blocks, (7)
therefore forces

```text
h_i=(M-o+delta_i-a_i)/2.                                 (11)
```

There are at most `120` assignments.  Reject nonintegral or nonpositive seams,
then apply (8)--(9).  Hence membership of a sorted profile in a fixed forest is
finite and exact.  Duplicate lengths only reduce the number of assignments.

For (4J),

```text
delta=(0,-2,-3,-5,24).                                  (12)
```

Together, (10)--(12) give an exact inverse recognizer for the full `J_0`
carrier.  A recovered word is in `T_J` precisely when it contains `1`, `2`,
or `3`.  This mathematical negative membership result is local to the defined
forest; it is not a ProofGraph typed-frontier update or an authority-bearing
negative witness.

## A sharp infinite obstruction to the current forests

For every `n>=4`, define

```text
U_n=(2,2,3,4,n).                                        (13)
```

It is sorted, has third coordinate three, and has maximum at least four.  No
Walecki family in (1) has two initial arms equal to two, so `U_n` lies in `R`.

It also avoids every family in (5):

- `F` has one odd arm.  When `n` is odd, `U_n` has two.  When `n` is even,
  `U_n` has one but has two length-two arms, while `F` starts with only one and
  never decreases a length.
- `E` has no odd arms, whereas `U_n` has one or two.
- A profile in `G` or `H` has at most one arm of length two, and after `t=0`
  has none.  It cannot equal `U_n`.
- `K_0=(2,2,4,4,18)` has third coordinate four, while every `K_t` for `t>0`
  has no length-two arm.
- A profile in `L` has fourth coordinate three rather than at least four.
- `T_J` has two odd arms.  This excludes even `n`.  For odd `n`, its three
  even raw blocks descend from lengths `2,2,24`; the length-24 block never
  decreases, whereas the even arms of `U_n` are exactly `2,2,4`.

Thus

```text
{U_n:n>=4} subset R minus O.                            (14)
```

Equation (14) is stronger than the parity observation in the `T_J` report:
half the ray has the same two-odd parity as `T_J` and is still excluded by the
raw length/inverse invariant.  Current zipper forests cannot exhaust `a0=2`.

## Three next alpha bases

The inherited signed-leaf theorem says that an alpha TopFive cover with `o`
odd arms must satisfy

```text
M >= 30+o^2.                                            (15)
```

The following complete blocks meet the exact label, top-five-head, internal-
difference, and cut-crossing conditions.

### A globally minimum successor base

At `M=30`, `c=15`, use

```text
[27,2]
[28,5]
[30,6,21,1]
[29,8,24,7,25,3]
[26,15,16,14,17,13,18,12,19,11,20,10,22,9,23,4].       (16)
```

The lengths, orientation, and seams are

```text
a=(2,2,4,6,16),  orientation=LLLLL,
h=(14,11,15,13,12).                                    (17)
```

This base lies in `R` and outside `O`.  It is all-even, so it is not in `F`,
`L`, or `T_J`.  At total 30, the only `E` state is its different base
`(2,4,6,8,10)`; `G,H,K` reduce to their displayed small bases and none equals
(17).  The lower bound (15) proves that no alpha construction in any parity
class has smaller total.  This is a minimum-total, though not claimed unique,
new alpha base in the exact successor.

### Minimum bases for the missing parity counts

At `M=39`, `c=18`, use

```text
[36,2]
[37,6,33]
[38,5,34]
[39,7,32]
[35,18,19,17,20,16,21,15,22,14,23,13,24,12,
 25,11,26,10,28,9,29,8,30,4,27,3,31,1].                (18)
```

Here

```text
a=(2,3,3,3,28),  orientation=LHHHL,
h=(17,15,16,14,18).                                    (19)
```

At `M=46`, `c=21`, use

```text
[42,1]
[44,4,41]
[45,6,40]
[46,8,39]
[43,7,36,3,30,2,37,5,35,9,34,10,33,11,32,12,31,13,
 29,14,28,15,27,16,26,17,25,18,24,19,23,20,22,21,38]. (20)
```

Here

```text
a=(2,3,3,3,35),  orientation=LHHHH,
h=(21,20,19,18,17).                                    (21)
```

The totals in (19) and (21) are exactly `30+3^2` and `30+4^2`, so (15)
proves parity-class minimality.  These are the two parity counts not
represented by the old `E`, `F`, and `J_0` threshold bases.

### The generated terminal forests

For each of (17), (19), and (21), leave block zero unselected and allow every
finite word over `{1,2,3,4}`.  The already reviewed mixed-orientation lemma
applies verbatim, so every word has an alpha TopFive cover after sorting whole
blocks, hence a hub-zero graceful certificate.  Call the three sorted forests
`T_0`, `T_3`, and `T_4` according to their odd-arm counts.

Every state keeps block zero at length two and satisfies the broad residual.
The three-odd forest `T_3` is disjoint from `F,E,G,H,K,T_J` by parity.  It is
disjoint from `L` because it has only one length-two arm.  Its maximum stays at
least 28, excluding the only Walecki B/D profiles with minimum two; the other
Walecki families have minimum at least three.  Thus `T_3 subset R minus O`.

The same argument is simpler for `T_4`: its four-odd parity excludes every
old positive family, including `L`, and its fixed length-two arm plus maximum
at least 35 excludes all Walecki cases.  Thus `T_4 subset R minus O`.

The all-even `T_0` is disjoint from `F,L,T_J` and all Walecki families, but a
universal separation from the all-even word family `E` is not proved here.
The honest new set is therefore

```text
T_0^new = T_0 minus O.                                  (22)
```

It is nonempty because its base (17) lies outside `O`.  Through the complete
bounded classification below, every enumerated `T_0` profile lies outside
`O`; this finite fact is not promoted to a quantified separation theorem.

## Exhaustive bounded classification with no cutoffs

A standalone deterministic classifier enumerated every sorted profile in
`R` with `a0=2` and total `M<=100`.  It generated `F`, `E`, the full `J_0`
carrier, and the three new forests forward only while total stayed within the
bound.  Since every update strictly increases total, this traversal is
complete.  It evaluated (1)--(3) directly and removed pure-four `J_0` words
from `T_J` because they are already in `L`.

Independently, it applied (7)--(11) to every bounded residual profile.  The
inverse recognizer agreed exactly with forward generation for all six forests.
There was no SAT search, timeout, node cap, or unknown status in this census.

Through `M<=100`, the individual old-family counts inside the exact scope are

```text
F=11, E=12, G=1, H=1, K=1, L=87, T_J=6.
```

The only old overlaps are `(2,4,6,8,10)` in `E intersection H` and
`(2,4,6,8,11)` in `F intersection G`, so `|O|=117`.  The exact cumulative
counts are:

| Bound | `R`, `a0=2` | old union | remaining | new hits | after new |
|---:|---:|---:|---:|---:|---:|
| 30 | 592 | 19 | 573 | 1 | 572 |
| 40 | 2,464 | 30 | 2,434 | 2 | 2,432 |
| 60 | 15,710 | 60 | 15,650 | 7 | 15,643 |
| 80 | 54,959 | 85 | 54,874 | 14 | 54,860 |
| 100 | 142,044 | 117 | 141,927 | 25 | 141,902 |

At `M<=100`, the old-successor parity counts are

```text
o=0: 10,657
o=1: 35,690
o=2: 52,320
o=3: 33,719
o=4:  9,541.                                           (23)
```

The bounded portions of `T_0,T_3,T_4` have respectively 13, 7, and 5
profiles.  All 25 are in the old successor and are mutually disjoint by
parity.  After their removal the counts are

```text
o=0: 10,644
o=1: 35,690
o=2: 52,320
o=3: 33,712
o=4:  9,536.                                           (24)
```

The classification stream has one line per profile in total-then-
lexicographic order,

```text
a0,a1,a2,a3,a4:membership-tags-or--
```

joined by newlines without a terminal newline.  Its SHA-256 is

```text
f7063ce98bbd545da4189f43ddb5f8664656ee07341ceec8281d402c7421276d
```

The 86 bounded obstruction profiles `U_4,...,U_89` similarly have stream
SHA-256

```text
aaee4438acea9b7d11dff73c3efe7dc552b45e8756ccd7e63de92b8e2f02a190.
```

The deterministic forest-state streams through `M<=100` are fixed at:

```text
F   raw=13 profiles=13 sha256=53e4ebffeeb8cfc6c6003a4b7cca0a7720e4d67ab6e97323bb1e25997563935f
E   raw=15 profiles=15 sha256=8c8ff3abab72f8d3f91e11e5d794874fd8a28a27c1baeb3432b72a6fe857abcd
J_0 raw=9 profiles=9 sha256=306c1246bbdfb2e140922410aa56e9bc8a5cad3b99127bfe4f0824906ecfbbfc
T_0 raw=13 profiles=13 sha256=f33aa8b0f07cddc2233b2c9c28fa1b24429dd0b687a538b6afcb0dd744e100b5
T_3 raw=7 profiles=7 sha256=3fbb601cee757c8c97fecc81eb2c673e1f135d0e2200d3f253d2454712a8eef1
T_4 raw=5 profiles=5 sha256=db688ec3ab2462ad0c78ae2b1df1d530a35009611ef211153f05353fbbf56fda
```

Each state line is `word:raw-arms:cut:seams`, sorted bytewise before hashing.

## Independent certificate and recurrence checks

A standalone checker implemented the low/high zipper lists directly and did
not import project code.  For every word over `{1,2,3,4}` through depth six
from each new base, it checked requested block lengths, the exact label range,
top-five heads, internal differences, cut crossing, seam equations, and the
complete hub-zero difference range.  Each depth had

```text
1,4,16,64,256,1024,4096
```

words, for 5,461 states per base.  Its stream digests were:

```text
T_0 metadata    206c20f5e87a5ed4ca0b46e6bc25d8516ff831bc50c63f900e9d03f0dbe411e7
T_0 certificates 6b9766897678cec3762b4dc74d32a30c006369dca7fd6562647c3c3ab4486004
T_3 metadata    c7fb645a2425ed7850da4885818b928a0577c46e94537963169f105e7a335afa
T_3 certificates 3d7277d43f5b51ea5335ae6e8cdb6ce408f737ee7c91af20c1326e8ae3e0ec76
T_4 metadata    53894455627cf8d06af789151912bcf116f977bcf6b7e23e88c296658abe0f4f
T_4 certificates 8881b737849faf50934e5808cbf56d676fd80966390ba06d54d15ebbab7cac8f
```

The transient exact threshold solver independently returned the displayed
certificates (16), (18), and (20), without a cutoff:

```text
(2,2,4,6,16)  SAT  nodes=209
  certificate_sha256=787683da34abba1d925761b9eea8ce37c6ca293e130fb2ce0c4c51173f60db73
(2,3,3,3,28)  SAT  nodes=14,718,482
  certificate_sha256=53a00347a6e42150dd59f780237c19780ab6971e4a3e200e7551fd0dcc759270
(2,3,3,3,35)  SAT  nodes=2,436
  certificate_sha256=a1addbf3c4f1a560d3b66540d801f5bd875812beb07e6fea4e7b446a8cbd5c95
solver_line_stream_sha256=
ea3d3fd3bea75e7cfb3df17cad2fd902dbb0f3f302f777f31e60ce6e72dabef0
```

Certificate digests omit `0|`, spaces, and a terminal newline.  The solver
line stream joins its three complete output lines in displayed order.

As a second implementation, the already frozen generic rollback forest solver
also returned SAT on all three profiles, with 1,142, 37,833, and 376,440
entered nodes.  Its independently found certificates are different from the
displayed ones.  Their digests are respectively

```text
fa7e5d3b19f9cd11626371a5a9963b829c93e39500cd6694941addcd59957a74
6c0e17fd231b878578636021e86dfe8994bdd60096152cdfc1295e3932fe9bde
5ab9152dbbb49a130d3e4a9e28a0eb8c1f0de893e62001ec93830d65b805dc09
```

and its line-stream digest is
`fdd1d56fd8c98dd11a13ee08912300036fdb4321dda4efad863e2442cffca732`.
These SAT results are corroboration; the complete displayed certificates and
the symbolic recurrence are the mathematical argument.

Exact transient tool identities were:

```text
/tmp/a0_terminal_classify.py
  bytes=8,156
  sha256=1bd89d16794aa714362de296982a6cd1ef7033aa32084c6dd2b4c5de4ed92ae2
/tmp/check_new_terminal_bases.py
  bytes=4,015
  sha256=feeb134ad3fc50c166c5683f380ea15e1611fb3f1c453108d4fe2698b92b5f12
/tmp/alpha_threshold_search.cpp
  bytes=5,870
  sha256=6252c5d094119abf85c2c503b14b55fe30a08d86ba01b654984ae66e0028b82d
/tmp/alpha_threshold_search
  bytes=48,792
  sha256=7ebb91302dc3632dba4eba468109199d21cd26fa6d8bce876c4f45527349633d
/tmp/alpha_topfive_search.cpp
  bytes=4,152
  sha256=7540c33b72e700a6ba6f1e1d94aad3b27d04fb53cb7318c351b3a3b8c1236fd6
/tmp/alpha_topfive_search_noterm
  bytes=48,680
  sha256=aeb04fd9609dd8aa322808a19732a59cc4274c169e222711dfb8531ce121fd5c
```

The host used Python 3.14.4, `g++ 15.2.0 -O3 -std=c++20`, and Linux
`7.0.0-15-generic x86_64`.

## Hostile self-check and exact nonclaims

1. The inverse theorem stops at the exact chosen base.  A base may itself have
   a unique minimum seam; continuing past it would be an invalid recognizer.
2. The minimum-seam claim uses positivity of every precursor seam.  This is a
   carrier hypothesis, not an inference from lengths alone.
3. Sorting loses raw block identities.  Recognition therefore tries every
   compatible assignment; it never sorts the delta vector independently.
4. A failed inverse descent proves nonmembership only in the specified
   mathematical forest.  It does not prove nonexistence of another TopFive or
   hub-zero construction.
5. Bound (15) applies only to the alpha strengthening.  Small profiles in the
   residual may have non-alpha TopFive covers or weaker hub-zero certificates.
6. `T_0 subset R` is proved, but `T_0` is not claimed disjoint from all of `E`
   beyond the finite census.  Only `T_0^new` in (22) is a post-old family by
   definition.
7. The 142,044-profile census is exact only through `M<=100`.  It is not a
   solver-to-theorem inference and does not establish asymptotic density.
8. The three new forest theorems are paper-level.  No new Lean carrier,
   audit, typed-frontier witness, durable campaign node, or ProofGraph authority
   record is created here.

The next minimal structural target is not another blind congruence ray.  It is
the explicit obstruction (13): seek a finite-crack hub-zero construction for
all `(2,2,3,4,n)`, or an alpha-base system whose inverse normal forms cover all
of that ray.  Any claimed finite basis should be checked by (8)--(11), and then
tested against the still larger families `(2,2,3,b,n)` before it is described
as terminal-stratum exhaustion.  The whole `a0=2` stratum, the other terminal
stratum `a0=a1=3`, `FiveArmHubZeroPremise`, and the universal root remain open.
