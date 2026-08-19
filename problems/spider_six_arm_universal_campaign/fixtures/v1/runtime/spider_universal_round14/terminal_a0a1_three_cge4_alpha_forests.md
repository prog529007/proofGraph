# Round-14 authority-inert attack: four three-generator alpha forests on the remaining `a0=a1=3` face

## Status and exact scope

This is a paper-level, authority-inert research report.  It does not alter a
ProofGraph node, the retained typed frontier, any root claim, any Lean source,
or any test.  Its target is the sorted five-arm face

```text
S(3,3,c,d,e),                    4 <= c <= d <= e.       (1)
```

Supersession note: these bytes replace the earlier 20,114-byte report with
SHA-256
`da6b7aaa14fabadd6b3421ba3fcd9da9e5a552d28358c06faf2767feaa51fd21`.
That version's census digest had an undocumented transport prefix and is
superseded.  The 237 certificates and every mathematical result are
unchanged; the corrected reproducible digest and exact framing appear in
(24).

There are two positive results.

1. Every one of the 237 profiles in (1) with total
   `M=6+c+d+e <= 35` has an explicit TopFive path cover, and hence a hub-zero
   graceful certificate.  The complete certificate stream was replayed and
   independently checked.
2. For each possible odd-arm count `o=2,3,4,5`, an exact alpha TopFive base
   at the sharp signed-leaf threshold `M=30+o^2` seeds a free three-generator
   mixed-orientation forest.  All words over the three variable blocks are
   covered.  In particular, each parity sector contains an explicit
   three-parameter subfamily indexed by `0 <= p <= q <= r`.

The second result is genuinely three-coordinate and infinite, but sparse.  It
does **not** prove (1) for all `c,d,e`, for all sufficiently large coordinates,
or on a cofinite subset.  The first result is a finite certificate theorem,
not an extrapolation from solver success.  Search timeouts below are unknown,
not counterexamples.

## Frozen inputs and inherited meaning

The exact already reviewed inputs used here are:

| artifact | bytes | SHA-256 |
|---|---:|---|
| `runtime/spider_universal_round12/topfive_terminal_j_alpha_forest.md` | 17,934 | `abe797ec5258ef644730670900d5d72577f3a366cc73e73da4c0a233eabb6687` |
| `runtime/spider_universal_round13/topfive_terminal_j_alpha_forest_formalization.md` | 8,403 | `895b6a48bc8eccfacd70a8893c84552091e90c58ef5f055837dd8c1f29e490f9` |
| `runtime/spider_universal_round13/terminal_a0_inverse_and_threshold_bases.md` | 20,800 | `df6f68077ab300c6f7a6e5ec9118bb8ff7bf0a403bde0ee989e733da23fb000e` |
| `runtime/spider_universal_round13/terminal_a0a1a2_three_complete.md` | 19,493 | `919af479b07d5154c6daa8350dfbdd0c293b1863caf240e4c49a4e5159ed04ec` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFivePathCover.lean` | 16,044 | `6351f068b77dd4daa7b808862c50103268fa4ee717e9f4e024bd582d53bac224` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipper.lean` | 58,294 | `8e5fc0b217b32122fc8e7cbad58f1330004521fa06e75eb2024cc62737126067` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveTerminalJAlphaForest.lean` | 68,300 | `a20e9af11f79ef6f554621a34c45b53c8f955b2eacf06fb7b675cab5761cbef8` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveTerminalJAlphaForestAudit.lean` | 8,548 | `1919dfcaad9358d7b2e151095668dd6067f83c4b1bdddfb24a0dc8bac29e35e1` |

The corrected Lean forest bytes were independently reviewed before this
report.  The current exact Lean source gate is the 55,283-byte
`tests/test_spider_universal_lean.py`, SHA-256
`0e4b6a8cded8313778ad91ef6f9f790d70818e2ff8d49e00864f1d3eb04074e8`,
with `4/4` passing in that review.  Those facts bind inherited infrastructure;
this report itself adds no Lean theorem.

A five-block list below omits the common hub label zero.  Its first entries are
the five labels `M-4,...,M`; its internal differences are `1,...,M-5` exactly.
Joining zero to the five first entries therefore supplies differences
`M-4,...,M`, so the resulting spider is graceful with hub zero.  This is the
meaning of an explicit TopFive path cover here.

## Exact residual and old-family boundary

For a sorted profile the broad residual predicates are

```text
2 <= a0 <= a1 <= a2 <= a3 <= a4,
a2 >= 3,
a4 >= a0+2,                                             (2)
```

minus the five Walecki families, for odd `delta`,

```text
A   ((delta+1)/2,delta,delta,delta,delta),       delta>=5
B   ((delta+1)/2,delta,delta,2delta,3delta),     delta>=3
C   (delta,delta,(3delta+1)/2,2delta,3delta),    delta>=3
D   ((delta+1)/2,delta,delta,2delta,4delta),     delta>=3
E_W (delta,(3delta+1)/2,2delta,3delta,3delta),   delta>=3. (3)
```

The exact length image of complement refresh has `a0>=3` and `a1>=4`.
Consequently every member of (1) that satisfies the broad residual predicates
is on the other terminal refresh boundary at profile level; its pair
`a0=a1=3` has no refresh precursor.  This does not revise
the retained round-nine typed frontier, which remains
`R \ (F union E union G union H)`; later reviewed families remain research
subtractions only.

Among (3), the only profile whose first two coordinates are both three is

```text
C at delta=3: (3,3,5,6,9).                             (4)
```

The old alpha families `F` and `E` have respectively one and zero odd arms,
and the formula families `G,H,K` have at most one.  The families `J`, `L`,
and `T_J` retain an arm of length two.  These exact invariants will separate
the new forests below; absence of a search witness is never used as a
negative family predicate.

## Why the four totals are sharp for alpha covers

Call a TopFive cover alpha across cut `k` when every internal edge crosses
from `[1,k]` to `[k+1,M]`.  If `o` arms are odd, every block begins high and
alternation forces exactly `o` high leaves.  Counting the two sides gives

```text
k=(M-o)/2.                                               (5)
```

The inherited signed-leaf equation then gives the necessary condition

```text
M >= 30+o^2.                                             (6)
```

At equality the `o` high leaves are forced to be the `o` largest labels below
the top-five roots, and the `5-o` low leaves are forced to be
`1,...,5-o`.  Thus the totals `34,39,46,55` below are not arbitrary search
cutoffs: each is the smallest possible total of any alpha TopFive cover in
its parity class.  Bound (6) concerns only the alpha strengthening, not
arbitrary TopFive or hub-zero certificates.

## Four exact threshold bases

Name the bases `A2,A3,A4,A5` by their number of odd arms.  The complete block
lists are as follows.

### `A2`: two odd arms, `M=34`, cut `k=16`

```text
[31,7,28]
[32,4,29]
[33,6,26,3]
[34,5,24,2]
[30,16,17,15,18,14,19,13,20,12,21,11,22,10,23,8,25,9,27,1]. (7)
```

### `A3`: three odd arms, `M=39`, cut `k=18`

```text
[35,4,34]
[39,5,33]
[36,3,28,1]
[37,11,31,2]
[38,6,30,7,29,8,27,9,26,10,25,12,24,13,23,14,22,15,
 21,16,20,17,19,18,32].                                (8)
```

### `A4`: four odd arms, `M=46`, cut `k=21`

```text
[42,8,40]
[46,6,41]
[43,4,37,1]
[44,3,30,2,39]
[45,7,36,5,35,9,34,10,33,11,32,12,31,13,29,14,28,15,
 27,16,26,17,25,18,24,19,23,20,22,21,38].             (9)
```

### `A5`: five odd arms, `M=55`, cut `k=25`

```text
[52,7,50]
[55,8,47]
[51,1,36,2,48]
[54,6,43,5,49]
[53,4,44,3,45,9,42,10,41,11,40,12,39,13,38,14,37,15,
 35,16,34,17,33,18,32,19,31,20,30,21,29,22,28,23,27,
 24,26,25,46].                                         (10)
```

In raw block order their metadata are

| base | arm lengths | orientation | seams | leaves |
|---|---|---|---|---|
| `A2` | `(3,3,4,4,20)` | `HHLLL` | `(12,13,14,15,16)` | `(28,29,3,2,1)` |
| `A3` | `(3,3,4,4,25)` | `HHLLH` | `(16,15,18,17,14)` | `(34,33,1,2,32)` |
| `A4` | `(3,3,4,5,31)` | `HHLHH` | `(19,20,21,18,17)` | `(40,41,1,39,38)` |
| `A5` | `(3,3,5,5,39)` | `HHHHH` | `(25,22,23,24,21)` | `(50,47,48,49,46)` |

Here a low leaf with seam `h` is `k+1-h`, and a high leaf is `k+h`.
Direct checking of (7)--(10) gives, respectively,

```text
labels       1..34, 1..39, 1..46, 1..55;
roots        30..34,35..39,42..46,51..55;
differences  1..29, 1..34, 1..41, 1..50;
all internal edges cross the displayed cut.             (11)
```

The leaf sets are exactly the forced equality cases of (6).  Hence each list
is an alpha TopFive path cover of its displayed profile, not merely metadata
returned by a solver.

## The free three-generator recurrence

For a mixed alpha state let raw block `i` have length `a_i`, positive seam
`h_i`, and common cut `k`.  Apply the reviewed low/high zipper to a selected
block `i`.  Its metadata update is

```text
a_i' = a_i+2h_i,       a_j'=a_j              (j!=i),
h_i' = h_i,            h_j'=h_j+h_i          (j!=i),
k'   = k+h_i.                                           (12)
```

For completeness, the certificate operation keeps every old low label fixed,
shifts every old high label up by `2h_i`, and appends `2h_i` labels to the
selected block.  Relative to the old cut, their offsets are

```text
low selected leaf:  (h+1,h),(h+2,h-1),...,(2h,1),
high selected leaf: (h,h+1),(h-1,h+2),...,(1,2h).       (13)
```

The final leaf has the same low/high orientation at the new cut.  Unselected
low leaves stay fixed, unselected high leaves shift by `2h`, and both cases
give the seam update in (12).  The label, difference, crossing, and TopFive
partitions are the reviewed mixed-orientation zipper theorem; they were also
reconstructed directly in the hostile replay below.

In each `Ao`, leave raw blocks zero and one unselected and allow every finite
word over

```text
{2,3,4}.                                                 (14)
```

Blocks zero and one therefore remain length three.  The other blocks start at
least four and only grow, so sorting whole blocks after any word always gives
a profile of the form (1).  Equations (7)--(14) prove

```text
T_o = { sort(lengths(State_Ao(w))) : w in {2,3,4}* }
TopFivePathCover(a) for every a in T_o, o=2,3,4,5.       (15)
```

Thus every member of every `T_o` is hub-zero graceful.  This is a free
three-letter construction: after a nonempty word ending in `i`, seam `i` is
the unique minimum seam, because every other seam has just gained the
positive value `h_i`.  The last letter and then the whole raw word are forced
by rollback.  In particular, (15) is genuinely branching and does not merge
distinct raw words.

## A literal three-parameter closed form

Write the three variable base lengths and seams as `(x,y,z;A,B,C)`:

| base | `(x,y,z;A,B,C)` |
|---|---|
| `A2` | `(4,4,20;14,15,16)` |
| `A3` | `(4,4,25;18,17,14)` |
| `A4` | `(4,5,31;21,18,17)` |
| `A5` | `(5,5,39;23,24,21)` |

Apply the ordered word `2^p 3^q 4^r`.  Repeated selection preserves the
selected seam, so (12) gives the raw lengths

```text
X = x + 2Ap,
Y = y + 2q(B+pA),
Z = z + 2r(C+pA+q(B+pA)).                               (16)
```

For every `0 <= p <= q <= r`, these are already sorted.  Indeed

```text
Y-X = (y-x)+2(q(B+pA)-pA) >= 0,
Z-Y = (z-y)+2(r(C+pA+q(B+pA))-q(B+pA)) >= 0,            (17)
```

because `A,B,C` are positive and `p<=q<=r`.  Therefore each row above proves
the explicit three-parameter theorem

```text
S(3,3,X,Y,Z) is TopFive and hub-zero graceful
for every 0 <= p <= q <= r.                             (18)
```

Parity is preserved because every increment is even.  The four rows of (18)
have exactly `2,3,4,5` odd arms, respectively, so all parity sectors possible
on (1) are represented.

## Exact inverse recognition and sharp reduction

For any raw block define the invariant

```text
delta_i = a_i+2h_i-2k.                                  (19)
```

The four base delta vectors are

```text
A2 (-5,-3,0,2,20)
A3 (-1,-3,4,2,17)
A4 (-1,1,4,-1,23)
A5 (3,-3,1,3,31).                                      (20)
```

Substitution in (12) proves that (19) is invariant.  Given a candidate raw
state whose unique minimum seam is at an allowed index `i`, put

```text
q=min_j h_j,
a_i^- = a_i-2q,       a_j^-=a_j              (j!=i),
h_i^- = q,            h_j^-=h_j-q             (j!=i),
k^-   = k-q.                                            (21)
```

Repeated valid rollback reaches exactly one chosen base or rejects.  From a
sorted profile, its parity fixes `o` and hence the candidate base; (5), (19),
and

```text
h_i=(M-o+delta_i-a_i)/2                                 (22)
```

recover candidate seams for each of at most 120 assignments of sorted arms to
raw blocks.  Trying those assignments and (21) is an exact finite recognizer
for the union of the four forests.  Failed recognition proves only
nonmembership in these four specified forests.  It is not a nongracefulness
witness and not a negative ProofGraph authority record.

## Exact old-family separation

Every state in (15) keeps its first two sorted lengths equal to three and its
other raw lengths at least four.  It has at least two odd arms.  Consequently:

* odd-arm count separates all four forests from `F,E,G,H,K`, which have at
  most one odd arm;
* minimum length three separates them from `J,L,T_J`, which retain a length-two
  arm;
* (4) is the only Walecki profile with first pair `(3,3)`, while every new
  forest has maximum at least 20, so (4) is not in any `T_o`.

Every forest member therefore satisfies (2), lies on the terminal refresh
boundary, and is outside all of the named old paper-level positive families.
This is an exact set separation for (15), not a claim that the entire face (1)
is new or unresolved.

## Complete bounded census through `M=35`

The number of sorted triples in (1) at each total is

```text
M:count
18:1 19:1 20:2 21:3 22:4 23:5 24:7 25:8 26:10
27:12 28:14 29:16 30:19 31:21 32:24 33:27 34:30 35:33
total: 237.                                             (23)
```

The exact generic rollback solver returned `SAT` TopFive certificates for all
237 profiles with a 300,000,000-node cap and 30-second per-profile search
limit.  There were no cutoffs or timeouts.  The invocation for a profile was

```text
/tmp/hubzero_spider_search 3 3 c d e 300000000 30 topfive
```

where the final argument is the literal word `topfive`.  The canonical stream
is framed as follows, with no implicit shell prefix.

1. Decode stdout as text and put `raw_line = completed.stdout.strip()`.
2. On the domain obtained by enumerating totals `M=18,...,35`, sort rows by
   the numeric five-tuple `(3,3,c,d,e)`.
3. On each row apply the regular-expression replacement
   `re.sub(r' seconds=[^ ]+', '', row)`.  The deleted substring includes its
   one leading space, leaving exactly one space between the `nodes=...` and
   `cert=...` fields.
4. Join the 237 resulting ASCII rows with one LF between adjacent rows and no
   terminal LF.

The resulting byte string has length 35,628.  Its SHA-256 digest is

```text
350642a7dcc1ee693df89d1883dfb0ed286c5c3b2c57879a4a1b805c13af7adf. (24)
```

The largest deterministic entered-node count was `20,676,347`, at
`(3,3,4,6,19)`.  The independent hostile execution piped every certificate
into a separate parser.  For each line it checked the requested sorted block
lengths, labels `1..M`, roots `M-4..M`, internal differences `1..M-5`, and the
combined hub-zero difference range `1..M`.  It independently validated
`237/237` and reproduced (24) exactly.

The mathematical target (1) includes two special low profiles: `(3,3,4,4,4)`
fails the broad inequality `a4>=a0+2`, and (4) is already Walecki.  Removing
those leaves 235 exact residual profiles through `M=35`, all TopFive by the
same census.

As a hostile boundary probe, the 37 profiles at `M=36` gave 28 `SAT` and nine
timeouts at an eight-second limit:

```text
(3,3,4,4,22) (3,3,4,5,21) (3,3,4,6,20)
(3,3,4,7,19) (3,3,4,8,18) (3,3,5,5,20)
(3,3,5,6,19) (3,3,5,7,18) (3,3,6,6,18).                (25)
```

No status in (25) is `UNSAT`; all nine are simply unknown to that bounded
run.  They are not used in (23)--(24) or in any theorem above.

## Independent recurrence, inverse, and mutation replay

The four displayed base certificates were independently reconstructed by the
threshold solver without a cutoff:

```text
base profile       entered nodes   certificate SHA-256
A2 (3,3,4,4,20)        583,118     09e88d32fd1fb90aebe0f9d478964fead2e3cadf4ed06d593e7b8e83b10ef5d2
A3 (3,3,4,4,25)          2,518     4ff5d7dc47b94a6754e0c6e6ea2dba3900a357c14b460f79b3e94fe2dee983c0
A4 (3,3,4,5,31)          2,696     ee86ce54ad09b95eabf39e688cf5fa40fda730297fdec85771ff931d44bca93c
A5 (3,3,5,5,39)         13,045     34071fb4802cd5fdf4b8bd8cd449b938991d780c79252985673fd4e8fdd041d9
solver-line stream SHA-256:
1c116f123c75ed3e9ff49978336c1760276d69b13abe0f24d25984bc05ebbaa0. (26)
```

Certificate digests in (26) omit the common `0|`, spaces, and terminal
newline.  A second implementation materialized (13) directly for every word
through depth six.  Each base had depth counts

```text
1,3,9,27,81,243,729,  total 1,093.                      (27)
```

Every generated state passed length, label, root, difference, crossing,
seam, TopFive, and hub-zero checks.  The streams were

```text
base metadata SHA-256                                                 certificate SHA-256
A2   1b8b57d84d50ee6b99bfef3a1d91a15281247e998ebf287c319b8127a5daf8b2 4f03497ea2750cd40715206bef702edc54ecccf61c9489b3b9393f1dcbd0e9e4
A3   ad32f8faf63b6b30182058bde98f449bbf105c947056447a6db32d822e53f725 edc50db4c0f8ea11f227aae8c44be12f6f3c14e14207407709aa5156ba48e3d5
A4   98ee477c1d560b7195dcf2e3ca48a1d02445fb10f0998a62b30dc28b42e15652 390c90e0d94024a691cef787466609991a93203b04c6ebe460a2c5146824ede8
A5   8a7a37fe73798371dc7b2f771dacf165242469936048ce07e2dd89de02dcd22c dafb302bf2bb31f7db52c80587e03e9be88ebe35f3c60b7cac29feb21b4afba7
all  772b10a415904de522470eb999295f7712a18b02f6842ad0fbc603540ff75d88 aaf5dbe706909a7d157f5805c4432e06b312cfcd92ba99bf538c95cc2369f4b0. (28)
```

The replay also checked 4,368 nonempty-state inverse steps, rejected 640
single-field mutations, and found 1,093 distinct raw states and 1,093 distinct
sorted profiles per base through depth six.  Formula (16) and sortedness were
separately checked on all 336 cases with `0<=p<=q<=r<=6` across the four
bases.

An exact metadata-only census through `M<=100` found respectively
`7,5,4,2` profiles in `A2,A3,A4,A5`, 18 total, among 17,353 target profiles in
(1).  Its bytewise-sorted metadata stream digest was

```text
dee59b45e3a0e66ee037f8e145df66a5fca65761aa3f36ca8367b70848fead1d. (29)
```

This finite count is a useful nonexhaustion warning: the free forests are
structurally three-generator, but they do not approximate a cofinite theorem
at small total.

## Reproducibility identities

The exact transient tools used were

```text
/tmp/alpha_threshold_search.cpp
  bytes=5,870
  sha256=6252c5d094119abf85c2c503b14b55fe30a08d86ba01b654984ae66e0028b82d
/tmp/alpha_threshold_search
  bytes=48,792
  sha256=7ebb91302dc3632dba4eba468109199d21cd26fa6d8bce876c4f45527349633d
/tmp/hubzero_spider_search.cpp
  bytes=5,324
  sha256=5a69afb6e40499a895f4b78381dc8ed08eab0d9f20c0f83ca46bcf0a4b271d92
/tmp/hubzero_spider_search
  bytes=48,968
  sha256=26e34c34586b44344b650bf11051db57c8366fab9968e3f8e037d85b87590b3f
/tmp/check_new_terminal_bases.py
  bytes=4,015
  sha256=feeb134ad3fc50c166c5683f380ea15e1611fb3f1c453108d4fe2698b92b5f12
/tmp/reproduce_cge4_census_sha.py
  bytes=1,284
  sha256=e31cd2d422278baad9ce97d6e438b5e9992abe3b4bf1aba718f04a16b15526de
```

The generic checker was imported read-only and supplied the four displayed
base dictionaries inline.  The minimal census reproducer implements the
literal invocation, numeric sort, and byte framing in (24); the independent
hostile checker separately audits every certificate.  No transient or shared
source was edited by this report.  The host used Python `3.14.4`,
`g++ 15.2.0 -O3 -std=c++20`, and Linux `7.0.0-15-generic x86_64`.

## Hostile audit and exact nonclaims

1. Equations (7)--(18) prove four paper-level alpha TopFive forests.  They do
   not prove every profile in (1), any cofinite subset, or all sufficiently
   large `d,e` for fixed `c`.
2. The complete `c=3` theorem in the frozen round-13 report is a different
   subface.  Combining it with this report still does not close the whole
   `a0=a1=3` terminal stratum.
3. Bound (6) is an obstruction only to alpha TopFive covers below the stated
   parity threshold.  It is not an obstruction to general TopFive covers,
   hub-zero certificates, or gracefulness.
4. A failed inverse test under (19)--(22) proves only nonmembership in the
   four exact forests.  It is not `UNSAT` and not nongracefulness.
5. Every timeout in (25) remains unknown.  Solver exhaustion is not converted
   to a negative theorem.
6. Sorting can erase raw identities; the exact recognizer therefore tests
   every compatible raw assignment.  It never sorts the delta or seam vector
   independently.
7. The bounded census theorem stops at `M=35`.  Its certificates do not imply
   an induction or recurrence for arbitrary larger profiles.
8. The report does not retain a newer campaign, change the latest durable
   round-nine status, or authorize subtraction from the typed frontier.
9. No terminal/full FiveArm theorem, six-leg spider root closure, or universal
   spider theorem is claimed.

The next structural target is now sharp: augment the exact recognizable union
`T_2 union T_3 union T_4 union T_5` with fixed-crack bases whose inverse normal
forms cover whole residue boxes, or prove a finite-tail bridge that turns a
two-coordinate `(3,3,c,d)` core system into arbitrary sufficiently long `e`.
The nine profiles in (25) are the first computational stress boundary, but
they are not privileged mathematical counterexample candidates.
