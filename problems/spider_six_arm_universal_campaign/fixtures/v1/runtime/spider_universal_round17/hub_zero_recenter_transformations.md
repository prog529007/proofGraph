# Authority-inert research node: recentering graceful five-leg spiders

Date: 2026-08-15 UTC

## Authority boundary

This is an independent mathematical research note.  It is not a ProofGraph
record, a validator receipt, a Lean proof, a closure claim, or evidence for the
universal six-leg spider root.  It does not change the status of the
`FiveArmHubZeroPremise`.  The results below concern explicit transformations of
an already graceful labeling and, more narrowly, the exact
Huang--Kotzig--Rosa (HKR) amalgamation used in the published proof of ordinary
five-leg gracefulness.  A failure of one of these transformations is only a
method obstruction, not a nongracefulness or non-hub-zero result.

No pre-existing repository, campaign, documentation, Lean, or test file was
edited by this node.  This note is the single isolated authority-inert artifact
created for the round and remains subject to independent hostile review.

## Frozen context reviewed

The mathematical reconstruction was made against the following exact project
artifacts and local primary-source extraction.  The replay checker below
re-hashes every row before doing arithmetic.

| Input | Bytes | SHA-256 |
|---|---:|---|
| `runtime/spider_universal_first_campaign/five_arm_hub_zero_followup.md` | 13,104 | `095c5a9fc7f9a022d40be6679ec1ab35d15abd7ac09c0b6f1cbb7ecfa896d5a8` |
| `runtime/spider_universal_round5/five_arm_core_frontier.md` | 21,094 | `f4c50273b8ef125fcadb39002a312a94cdfdf482d35d5a09d1608e7fae49d50e` |
| `runtime/spider_universal_round5/top_five_path_cover_formalization.md` | 6,876 | `2f19042913f2ffc9c81f20f502c7f900aa4f10a1f7452031fc6d8afa80e4e82e` |
| `runtime/spider_universal_round6/topfive_literature.md` | 14,963 | `1a80f19e882d5bfab79d8fadc2c33ebf0548745df60c8382f7e19e2c7659eec8` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFivePathCover.lean` | 16,044 | `6351f068b77dd4daa7b808862c50103268fa4ee717e9f4e024bd582d53bac224` |
| `/tmp/five_arm_complement_shan_zhong_v2.pdf` | 381,044 | `ff93c4587735be31f7339e17b5c7472696b83ec1bf852c807ec07d7a376fe36f` |
| `/tmp/five_arm_complement_shan_zhong_v2.txt` | 48,543 | `6ac3cbbcc7eef724d2cdaa449aee01f49ff45553229a73c822d91a8f534bf06b` |

The Panpa--Imnang--Wasuanankul article was checked on its primary publisher
page, linked in Section 6.  The publisher PDF endpoint returned HTTP 403, so
this note does not invent a local identity for it.

## Outcome

There are four precise conclusions.

1.  Cyclic label rotation gives a genuine quantified recentering theorem.  If
    a graceful labeling has hub label `h`, rotate the label interval modulo
    `M+1` so that `h` becomes zero.  The result is graceful exactly when the
    differences on edges crossing the cut at `h` are closed under
    `d -> M+1-d`.  The reflected rotation has the analogous criterion with the
    other convention at the cut.

2.  On the exact HKR output used by Panpa--Imnang--Wasuanankul, these criteria
    can be solved completely.  If the alpha-labeled path consists of the two
    selected legs and has `P` edges, while the hub-zero three-leg spider has
    `Q` edges, then the positive rotation works if and only if `P=2`; the
    reflected rotation works if and only if `Q=3`.  These are statements about
    the exact construction, conditional on the required input labelings
    existing.  In the project's `all arm lengths >= 2` scope, every such
    decomposition has `P>=4` and `Q>=6`, so neither transformation can work.
    The two positive unit-leg cases therefore do not close any part of the
    current premise.

3.  The exact forest formulation of hub-zero gracefulness has a flexible root
    set.  `TopFivePathCover` is only the special case in which that root set is
    the top five labels.  A general switching theorem from an unrooted optimal
    strong-beta labeling to this top-five rooted form is impossible already on
    five disjoint copies of `P_2`, because the rooted target itself does not
    exist there.  This does not obstruct the flexible-root hub-zero target.

4.  Natural transformations which preserve every edge assignment, or even
    every arm's unordered difference set, are also too weak in general.  A
    concrete ordinary graceful labeling of `S(2,2,2,2,2)` cannot be recentered
    by any modular-affine relabeling of its label circle, nor by signs and
    within-arm order switches that retain its five arm-difference pairs.  The
    same spider has a different hub-zero labeling, so the example isolates the
    need for cross-arm difference repacking and proves no graph-level
    impossibility.

## 1. Exact target and the two forest formulations

Let a five-leg spider have positive arm lengths

```text
a_1,...,a_5,                  M = a_1+...+a_5.
```

Delete its hub, retain on each resulting path the endpoint formerly adjacent
to the hub, and call the resulting rooted linear forest `F(a)`.  It has `M`
vertices and `M-5` edges.

### 1.1 Flexible-root formulation: exact hub-zero equivalence

The spider has a graceful labeling with hub zero if and only if there is a
bijection

```text
g : V(F(a)) -> {1,...,M}
```

such that, if `R` is the set of the five labels on the selected endpoints,
then the set of internal edge differences of `F(a)` is exactly

```text
{1,...,M} \ R.                                      (1)
```

Indeed, after attaching a zero hub, the five new edge differences are exactly
the five selected endpoint labels `R`; (1) says that they and the internal
differences partition the required range.  Conversely, deleting the zero hub
from a graceful labeling gives precisely this data.  This is also the ordered
five-block formulation: the blocks flatten to `1,...,M`, and the block heads
plus all within-block differences are `1,...,M`.

For comparison, an ordinary graceful labeling `f` whose hub has label `h`
gives a different punctured forest object:

```text
f(V(F(a))) = {0,...,M} \ {h},
B = {|f(r_i)-h| : i=1,...,5},
internal differences = {1,...,M} \ B.              (2)
```

The root labels `f(r_i)` in (2) are generally not the root differences `B`.
Center relocation must simultaneously replace the missing label `h` by the
missing label `0` and turn root distances from `h` into the root labels
themselves, while retaining a complete difference range.  Ordinary
gracefulness alone does not perform either operation.

### 1.2 Top-five formulation: a strictly stronger special case

`TopFivePathCover(a)` fixes

```text
R = {M-4,M-3,M-2,M-1,M}
```

and hence fixes the internal differences to `{1,...,M-5}`.  Subtracting one
from all forest labels gives a bijection to `{0,...,M-1}`, differences
`{1,...,M-5}`, and one selected endpoint in each component whose five labels
are `{M-5,...,M-1}`.  Thus it is exactly a rooted optimal strong-beta labeling
of the five-path forest.  The endpoint condition is indispensable; the
numerical assertion that the unrooted strong beta-number is `M-1` is weaker.

## 2. Exact cyclic recentering theorem

Let a tree with `M` edges have a graceful labeling

```text
f : V -> {0,...,M},
```

let the intended root or hub `c` have label `h=f(c)`, put `N=M+1`, and write

```text
iota(d) = N-d,                  1 <= d <= M.
```

There are two cyclic-dihedral maps of the label circle which send `h` to zero:

```text
R_h^+(x) = x-h             if x >= h,
           x-h+N           if x <  h;                 (3)

R_h^-(x) = h-x             if x <= h,
           h-x+N           if x >  h.                 (4)
```

Both are bijections of `{0,...,M}` and both map `h` to `0`.

Define two crossing spectra from the original labeling:

```text
C_h^+ = { |f(u)-f(v)| : uv is an edge and
                           min(f(u),f(v)) <  h <= max(f(u),f(v)) },       (5)

C_h^- = { |f(u)-f(v)| : uv is an edge and
                           min(f(u),f(v)) <= h <  max(f(u),f(v)) }.       (6)
```

The distinction is only on edges incident with the `h`-labeled vertex.

### Theorem 2.1 (crossing-spectrum recentering)

For either sign `epsilon` in `{+,-}`, the recentered labeling
`R_h^epsilon o f` is graceful if and only if

```text
C_h^epsilon = iota(C_h^epsilon).                     (7)
```

Equivalently, for every complementary pair `{d,N-d}`, either both members or
neither member lie in the crossing spectrum.  The self-complementary
difference `N/2`, when `N` is even, causes no restriction.

#### Proof

Consider (3).  An edge whose endpoint labels are on the same side of the cut
has its absolute difference `d` unchanged.  An edge satisfying (5) has new
difference `N-d`.  Thus, on the complete old difference set `{1,...,M}`, the
operation fixes `d` outside `C_h^+` and applies `iota` to `d` inside
`C_h^+`.  On each two-element orbit `{d,N-d}`, the output contains both values
exactly once if and only if the two membership decisions agree.  This is (7).
The one-element orbit `d=N/2` is automatic.  Formula (4) gives the same
calculation with the weak inequality on the other side, hence with (6).  QED.

This is a positive transformation theorem: condition (7) is finite,
quantified, and exactly checkable on any supplied ordinary graceful labeling.
It is not a claim that every graceful labeling satisfies (7).

### 2.2 Modular-affine extension

The same calculation gives an exact criterion for every invertible multiplier,
not only the two dihedral maps.  Let `k` be a unit modulo `N` and put

```text
T_{k,h}(x) = k(x-h) mod N, represented in {0,...,M}.  (8)
```

For every `1 <= d <= M`, let `e_d` be the unique edge of old difference `d`,
orient it from its lower old endpoint `x_d` to its higher endpoint, and put

```text
r_d = kd mod N in {1,...,M},
w_k(d) = 1  iff  T_{k,h}(x_d)+r_d >= N.              (9)
```

The new difference on `e_d` is `r_d` if `w_k(d)=0` and `N-r_d` if
`w_k(d)=1`.  Since `r_{N-d}=N-r_d`, the two edges of old differences `d` and
`N-d` produce the two distinct complementary new values if and only if their
wrap bits agree.  Multiplication by a unit permutes complementary residue
pairs.  Therefore

```text
T_{k,h} o f is graceful
iff
w_k(d)=w_k(N-d) for every 1 <= d < N/2.              (10)
```

Again, the `N/2` edge is automatic.  For `k=1` and `k=-1`, (10) specializes
to Theorem 2.1.  Criterion (10) suggests a finite multiplier search, but does
not guarantee that a successful multiplier exists.

## 3. Apply the theorem to the exact HKR/Panpa construction

The published five-leg theorem decomposes the non-all-two case into:

* an alpha-labeled path `G` made from two selected legs, with `P` edges and
  interior link `u`; and
* a graceful three-leg spider `H` with `Q` edges whose hub `v` has label zero.

The path is first put in the HKR input form in which its link has its alpha
index `alpha`.  Let its alpha labeling be `a`.  Thus every path edge joins a
label at most `alpha` to a label greater than `alpha`, and `a(u)=alpha`.
Let the hub-zero graceful labeling of `H` be `b`, with `b(v)=0`.

The standard HKR output `F` on the vertex amalgamation identifies `u` and `v`
and assigns

```text
F(x) = a(x)          if x is in G and a(x) <= alpha,
       a(x)+Q        if x is in G and a(x) >  alpha,
       alpha+b(x)    if x is in H.                   (11)
```

The common vertex has label `alpha`.  The `H` edge differences remain
`1,...,Q`.  If a path edge had alpha-label difference `d`, its new difference
is `Q+d`; consequently the `G` edge differences are `Q+1,...,Q+P`.  The total
edge count is `M=P+Q`.

Let `I` be the two alpha-label differences on the two path edges incident with
the interior link `u`, and let `A` be the three edge differences incident with
the hub of `H`.

### Theorem 3.1 (exact positive-rotation criterion)

For the HKR labeling (11), `R_alpha^+ o F` is graceful if and only if

```text
P=2.                                                   (12)
```

#### Proof

All nonlink vertices of `H` have labels strictly above `alpha`, so no `H` edge
crosses the positive cut.  Every path edge not incident with `u` goes from a
label below `alpha` to a shifted label above it and crosses.  The two edges at
`u` have their lower endpoint equal to `alpha` and do not cross.  Therefore

```text
C_alpha^+ = {Q+d : d in {1,...,P}\I},
|C_alpha^+| = P-2.                                    (13)
```

The complement of the full interval `{Q+1,...,Q+P}` under
`iota(d)=P+Q+1-d` lies in `{1,...,P}`.  If (13) is complement-closed, it must
therefore lie in the overlap

```text
{Q+1,...,Q+P} intersect {1,...,P},
```

whose size is at most `max(P-Q,0)`.  Since a three-leg spider has `Q>=3`, this
size is at most `P-3`, contradicting `|C_alpha^+|=P-2` whenever `P>2`.  If
`P=2`, both path edges are incident with `u`, the crossing spectrum is empty,
and Theorem 2.1 applies.  QED.

The argument is independent of the choice of alpha labeling and of the two
incident differences `I`.

### Theorem 3.2 (exact reflected-rotation criterion)

For the HKR labeling (11), `R_alpha^- o F` is graceful if and only if

```text
Q=3.                                                   (14)
```

This is conditional on the required alpha-labeled path input existing.

#### Proof

Every path edge now crosses, including the two edges incident with `u`.
Within `H`, exactly its three hub edges cross: the hub has label `alpha` and
every other `H` vertex has label greater than `alpha`.  Hence

```text
C_alpha^- = {Q+1,...,Q+P} union A,                    (15)
```

where `A` is a three-element subset of `{1,...,Q}`.  Moreover,

```text
Q is in A.                                             (16)
```

To see (16), the difference `Q` in a hub-zero graceful labeling of the
`Q`-edge tree can only be the edge with endpoint labels `0` and `Q`; the
unique zero-labeled vertex is the hub.

If `Q=3`, all three edges of `H` are hub edges, `A={1,2,3}`, and (15) is the
entire set `{1,...,P+Q}`.  It is complement-closed.

Suppose `Q>3`.  Complementing the high block in (15) gives `{1,...,P}`.  If
`P>=4`, closure would force at least
`{1,...,min(P,Q)}`--at least four values--into the three-element set `A`, a
contradiction.  If `P=3`, closure forces `A={1,2,3}`, contradicting (16).  If
`P=2`, closure forces `1,2` into `A`; together with (16), this gives
`A={1,2,Q}`.  But the complement of `Q` is `P+1=3`, which belongs neither to
`A` nor to the high block beginning at `Q+1`.  This is again a contradiction.
Thus closure holds exactly when `Q=3`.  QED.

The proof uses only the number of hub edges of `H` and the forced membership
`Q in A`; it is independent of every other choice in the hub-zero labeling of
`H`.

### 3.3 Consequences and the exact scope boundary

Theorems 3.1--3.2 give two genuine unit-leg successes for a valid HKR input:

* positive rotation works when the two path legs are both unit, so `P=2`;
* reflected rotation works when the three `H` legs are all unit, so `Q=3`.

The second bullet still requires the remaining two-leg path to admit the
specified alpha labeling at its interior link.  In particular, the path whose
two legs have lengths `(2,2)` is the exceptional central vertex of `P_5` in
the path alpha-labeling theorem used by Panpa et al.; Theorem 3.2 does not
remove that input requirement.

Neither success enters the current ProofGraph premise, which assumes every
arm length is at least two.  In that scope, every choice of two path legs has
`P>=4` and every remaining three-leg spider has `Q>=6`.  Thus both canonical
cyclic recenterings are structurally impossible on every non-all-two HKR
output, for every decomposition and every permitted choice of the two input
labelings.  The all-two profile is handled separately in the published paper
by the hub-zero labeling of a symmetrical spider; it is not an HKR-recentering
success.

The standard input switches do not change this conclusion:

* reversing the alpha labeling, reversing the path, or exchanging the two
  selected legs can change `I` but not (13), its size, or its interval;
* choosing a different hub-zero labeling of `H` can change `A` but not
  `|A|=3` or `Q in A`;
* complementing the complete HKR output and then positively rotating it is
  exactly the reflected rotation already covered by Theorem 3.2; and
* choosing a different two-plus-three partition still leaves `P>=4,Q>=6` in
  the minimum-two scope.

This exhausts those particular choices and the two dihedral recenterings.  It
does not exhaust arbitrary label permutations or switches that move edge
differences between arms.

## 4. Sharp limits of general switching claims

### 4.1 An ordinary graceful labeling resisting all modular-affine recenterings

Consider `S(2,2,2,2,2)` with hub label `1` and the five arm blocks

```text
[2,5], [7,3], [8,6], [9,4], [10,0].                  (17)
```

The vertex labels are exactly `0,...,10`.  Its root/internal difference pairs
are

```text
(1,3), (6,4), (7,2), (8,5), (9,10),                  (18)
```

so the edge differences are exactly `1,...,10`; (17) is an ordinary graceful
labeling.

Here `N=11` is prime, so every `k=1,...,10` is a unit.  Direct substitution in
(8) gives the following sorted edge-difference multisets:

```text
k= 1: 1,1,2,3,4,5,6,7,8,9
k= 2: 1,1,2,2,3,3,5,6,7,7
k= 3: 1,2,2,3,3,5,6,7,7,10
k= 4: 1,2,3,3,4,4,6,6,9,10
k= 5: 1,1,2,2,3,4,5,5,7,8
k= 6: 1,2,3,3,4,4,5,6,9,10
k= 7: 1,1,3,4,5,6,7,8,9,9
k= 8: 1,1,2,3,4,6,6,7,8,9
k= 9: 1,2,3,4,6,6,7,8,9,10
k=10: 1,2,2,3,3,4,4,5,5,10.
```

Every row misses at least one value in `1,...,10`.  Thus no
modular-affine permutation of this particular ordinary labeling recenters it
gracefully.  This refutes a universal transformation theorem of the form
"take any ordinary graceful labeling and apply (8)."  It does not say that
the graph lacks another useful ordinary labeling.

### 4.2 Even arm-local difference rearrangement is insufficient

Keep only the five unordered arm-difference pairs from (18), but now allow
each pair to be placed in either edge order and allow either sign for the
second step from a zero hub.  There is still no valid labeling by `1,...,10`.

The pair `{9,10}` has only one in-range realization: root `10`, leaf `1`.
The pair `{5,8}` is then forced to root `8`, leaf `3`.  The pair `{4,6}` is
then forced to root `6`, leaf `2` (its alternatives use `10` or leave the
range).  But the pair `{1,3}` now has no possible root, since both candidate
root labels `1` and `3` are already used.  This contradiction is independent
of how the remaining pair `{2,7}` is treated.

On the other hand, the same spider has the known hub-zero labeling

```text
[10,3], [1,7], [9,4], [2,6], [8,5].                  (19)
```

Its unordered arm-difference pairs are

```text
{10,7}, {1,6}, {9,5}, {2,4}, {8,3},
```

which repack differences across the old arm pairs.  Therefore (17)--(19)
locate the obstruction to these local switches exactly: successful relocation
may require global reassignment of differences among arms.  They do not
obstruct such a reassignment.

### 4.3 No universal unrooted-to-top-five strong-beta switch

The linear forest of five copies of `P_2` has an unrooted optimal strong-beta
labeling with endpoint pairs

```text
(0,1), (3,5), (6,9), (4,8), (2,7),                   (20)
```

whose differences are `1,...,5` and whose labels are `0,...,9`.

It has no top-five rooted optimal strong-beta labeling.  If one selected
endpoint of every edge had the five labels `5,...,9`, the other endpoints
would have labels `0,...,4`; every edge would run from the lower set to the
upper set.  The sum of its five differences would then be

```text
(5+6+7+8+9) - (0+1+2+3+4) = 25,
```

but a strong-beta difference set `{1,...,5}` has sum `15`.  Contradiction.

Thus even existence of an unrooted optimum does not imply the rooted
top-five condition, and no switching theorem can assert that implication for
all five-path forests.  This is the known reason `TopFivePathCover` is too
strong even though the flexible-root hub-zero labeling (19) exists.  It says
nothing negative about a switching theorem aimed directly at the flexible
condition (1); constructing such a theorem would be tantamount to substantial
progress on the unresolved premise.

## 5. Proven claims and explicit nonclaims

Proved in this note:

* the exact cyclic crossing-spectrum criterion, Theorem 2.1;
* the modular-affine paired-wrap criterion (10);
* the exact HKR positive-rotation equivalence `P=2`;
* the exact HKR reflected-rotation equivalence `Q=3`;
* the resulting impossibility of both canonical rotations on the HKR branch
  in the minimum-two scope;
* the exact flexible-root forest equivalence for hub-zero gracefulness;
* the explicit finite switching barriers (17)--(20).

Not proved or claimed:

* universal hub-zero gracefulness of five-leg spiders;
* any counterexample to that premise;
* that no transformation of the published ordinary labeling can work;
* that no non-affine label permutation or cross-arm switch can work;
* that every HKR output fails every multiplier `k` in (8);
* that the unit-leg successes contribute to the project's minimum-two scope;
* that ordinary five-leg gracefulness implies the rooted optimal strong-beta
  condition; or
* any new six-leg spider theorem.

The surviving mathematical frontier is therefore clean: the known HKR output
cannot be repaired by its two canonical cyclic recenterings in the project
scope, fixed-edge and arm-local switches are not general enough, and the
top-five strong-beta form is genuinely overstrong.  A positive general route
must permit a more global reallocation of edge differences among arms, or
construct the flexible-root forest labeling (1) directly.

## 6. Source and replay provenance

The exact published construction and its quantifiers were checked against the
primary publisher rendering of A. Panpa, S. Imnang, and T. Wasuanankul,
*Graceful Labeling of Spider Graphs With at Most Five Legs*, Theorem 3.4 and
its proof:

<https://onlinelibrary.wiley.com/doi/10.1155/jama/5826777>

The explicit HKR label shifts and the statement that the identified vertex
receives the alpha index were independently checked in S. Shan and Y. Zhong,
*Graceful Labeling of Two Families of Spiders*, arXiv:2605.14295v2, Lemma 1
and the following paragraph:

<https://arxiv.org/pdf/2605.14295v2>

The proofs of Theorems 2.1, 3.1, and 3.2 are symbolic and do not depend on a
search.  As a transcription check only, all choices of two omitted incident
differences and all three-element root-difference sets containing `Q` were
enumerated for `2<=P<=20`, `3<=Q<=20`; the complement-closure outcomes agreed
with `P=2` and `Q=3` in every case.  The ten rows following (18) were replayed
independently in two implementations, and all `2^10=1024` within-arm
order/sign choices for (18) were also checked, with zero solutions.  These
finite replays are sanity checks for the displayed exact calculations, not
authority for a universal claim.

### Complete deterministic replay

The complete checker reviewed with this note is frozen separately at:

| Checker | Bytes | SHA-256 |
|---|---:|---|
| `/tmp/check_five_arm_hub_zero_recenter.py` | 13,554 | `14165b562c491776192c7519823620c238da8dcb976d3117d5b7913bea75e14f` |

It uses only the Python standard library.  The recorded environment and exact
invocation were:

```text
Python 3.14.4, x86_64
cd /root/proofgraph
python3 /tmp/check_five_arm_hub_zero_recenter.py --repo /root/proofgraph
```

The checker first verified all seven context identities in the frozen table.
It then produced these deterministic counts:

```text
all labeled trees through 8 vertices                 280,392
graceful labeled trees among them                        975
cyclic crossing-spectrum iff checks                   14,976
unit-multiplier paired-wrap iff checks                 31,718

HKR positive spectra, all 2<=P<=40, 3<=Q<=40,
  all two-element incident sets                       405,080
HKR positive closed spectra (exactly P=2)                  38
HKR reflected spectra, same range,
  all three-element A containing Q                    385,320
HKR reflected closed spectra (exactly Q=3)                 39

affine multipliers on (17) tested                          10
affine recentering successes                                0
within-arm order/sign cases                              1,024
within-arm solutions                                         0
```

It also checked both displayed `S(2^5)` witnesses, the exact ten affine rows,
the unrooted strong-beta witness, and the `25 != 15` rooted sum.  The canonical
JSON result ended with:

```text
status PASS
RESULT_SHA256 b3212572829234b46b58abc6d83efdc0d7a475097762b8601e1bce71087bbce8
```

The checker is deliberately bounded where it enumerates examples.  The
unbounded statements in this note rest on the displayed symbolic proofs; the
enumerations are mutation-sensitive transcription replays, not replacements
for those proofs.
