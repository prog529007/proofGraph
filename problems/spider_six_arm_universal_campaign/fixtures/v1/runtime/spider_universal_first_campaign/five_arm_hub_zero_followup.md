# Untrusted research node: five-arm hub-zero premise

Date: 2026-08-14 UTC

## Authority boundary

This is an open-ended research-worker output. It is not a proof artifact, a
validator receipt, a closure record, or mathematical authority. Nothing here
changes any claim status. The computations are positive witness searches, and
their telemetry is not exhaustion evidence for any negative claim. Every
literature-derived statement still needs source pinning and formal review before
promotion. The main premise remains unresolved.

## Exact target

The target is the `FiveArmHubZeroPremise` currently defined in
`spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/HubZeroReduction.lean`:

> For every sorted five-arm spider with arm lengths
> `2 <= l0 <= l1 <= l2 <= l3 <= l4`, there is a certificate whose hub-first
> label list starts with `0`, whose vertex labels are exactly `0,...,M`, and
> whose edge differences are exactly `1,...,M`, where
> `M = l0+l1+l2+l3+l4`.

This is strictly stronger than ordinary five-arm gracefulness.

An exact and useful equivalent encoding removes most graph boilerplate. For
arm lengths `a1,...,a5`, find five ordered blocks

```text
B_i = (x_i,1, ..., x_i,ai)
```

whose concatenation is a permutation of `1,...,M`, such that the multiset

```text
{ x_i,1 : 1 <= i <= 5 }
  union
{ |x_i,j - x_i,j-1| : 1 <= i <= 5 and 2 <= j <= ai }
```

is also exactly `1,...,M`. The first term in each block is its difference
from the zero hub. This is a “graceful permutation with five resets to zero”
or prescribed five-block path-decomposition problem.

## Methods and budgets

### Semantic and source audit

I inspected the exact Lean predicate and its deterministic hub-first,
contiguous-arm ordering. I then reviewed these primary sources:

1. Dumitru and Nacu, *Alternating Extremes in Graceful Labelings of Full
   Binary Trees and Spider Trees*, arXiv:2607.12597v2, especially Lemma 3.1,
   Proposition 3.8, and the offset formulation in Section 3.5:
   <https://arxiv.org/html/2607.12597v2#S3.SS5>.
2. Panpa, Imnang, and Wasuanankul, *Graceful Labeling of Spider Graphs With
   at Most Five Legs*, Journal of Applied Mathematics 2025, Article 5826777,
   DOI 10.1155/jama/5826777:
   <https://onlinelibrary.wiley.com/doi/10.1155/jama/5826777>. An accessible
   full-text rendering used for the proof details is at
   <https://www.researchgate.net/publication/395249293_Graceful_Labeling_of_Spider_Graphs_With_at_Most_Five_Legs>.
3. Shan and Zhong, *Graceful Labeling of Two Families of Spiders*,
   arXiv:2605.14295v1, especially Theorem 4:
   <https://arxiv.org/html/2605.14295v1>.
4. Bahls, Lake, and Wertheim, *Gracefulness of Families of Spiders*, Involve
   3 (2010), 241--247, especially the odd-leg construction in Theorem 1:
   <https://msp.org/involve/2010/3-3/involve-v3-n3-p01-p.pdf>.
5. The Dumitru--Nacu accompanying LDF implementation:
   <https://github.com/bogdan27182/graceful-paper>.

No attempt was made to treat secondary summaries as theorem authority.

### Bounded search

I made a transient `/tmp` research variant of the cited C++17 LDF solver. The
variant did not pre-place a primary arm: it pinned the hub to `0`, made all
differences `1,...,M` available, and searched all five arms. Equal-length-arm
symmetry breaking and failed-state memoization were retained. I added a strict
post-check that independently reconstructs the requested arm-length multiset,
requires hub `0`, and verifies that labels and differences are the two exact
ranges. The transient program was compiled with `g++ -std=c++17 -O3 -pthread`.

The checked profile universe was every nondecreasing five-tuple with entries at
least `2` and total edge count at most `40`: 5,326 profiles. Search used 20
threads, a 2,000,000-state memo ceiling per instance, and two traversal orders:

* longest arm first, 1,000,000 entered search states per profile: 5,220 found,
  106 node-limit/inconclusive, zero failed;
* shortest arm first, the same limits: 5,271 found, 55 node-limit/inconclusive,
  zero failed.

Only five profiles hit the node limit in both passes:

```text
(2,2,3,14,14)
(2,4,10,10,12)
(2,4,10,10,13)
(2,4,10,10,14)
(2,4,10,12,12)
```

Each was rerun longest-first with a 10,000,000-state ceiling and produced a
strictly checked witness. Their successful state counts were respectively
1,798,366; 3,364,891; 3,364,892; 2,747,156; and 3,710,429. Therefore every one
of the 5,326 enumerated profiles produced a checked hub-zero witness. This is
exhaustive enumeration of profiles in the stated finite range, but it is not a
universal proof and makes no assertion for total edge count above 40.

As small formula sanity tests, separate direct checkers replayed the
Shan--Zhong `(2,2,2,2,L)` formula for `2 <= L <= 10,000` and the specialized
five-arm Bahls formula for `1 <= m <= 100` and every `0 <= r <= 5`. These loops
test implementations of already stated formulas; they do not replace the
published proofs.

## Literature boundary: why the known five-arm theorem is insufficient

Panpa--Imnang--Wasuanankul Theorem 3.4 proves that every five-leg spider is
graceful. Its construction decomposes a five-arm spider into a three-arm spider
whose branch vertex is labeled `0` and a path with an alpha-labeling whose
interior link is labeled `0`, then applies the Huang--Kotzig--Rosa vertex
amalgamation theorem.

The amalgamation does not preserve zero at the shared vertex. When the path
link initially has label `0`, the construction first applies the reverse
alpha-labeling, moving that link to the alpha index, and shifts the three-arm
labels by the same index. The resulting five-arm hub is generally the nonzero
alpha index. Thus Theorem 3.4 establishes ordinary gracefulness but not
`FiveArmHubZeroPremise`. This is exactly the distinction stated by
Dumitru--Nacu after Proposition 3.8.

## Two proven hub-zero subregions

### Near-uniform five-arm spiders

Bahls--Lake--Wertheim Theorem 1 covers arms of lengths `m` and `m+1`. For an
odd number of arms, their explicit construction labels the center `0`. Hence
it directly covers every five-arm profile whose maximum and minimum differ by
at most one, inside the exact campaign scope.

The following specialization is ready for code or formalization. Let `r` arms
have length `m+1`, the remaining `5-r` have length `m`, order the longer arms
first, put `N=5m+r`, index arms by `i=1,...,5`, and index depth from the hub by
`j=1,...,m` or `m+1`. Put the hub at `0` and define

```text
f(i,j) = N - (i-1)/2 - 5(j-1)/2                  i,j odd
f(i,j) = N - 2 - i/2 - 5(j-2)/2                 i,j even
f(i,j) = i/2 + 5(j-1)/2                         i even, j odd
f(i,j) = 2 + (i+1)/2 + 5(j-2)/2                 i odd, j even
```

Every displayed quotient is integral in its parity case. The published proof
shows that this is graceful. For example, `S(2,2,2,2,2)` receives the arm
blocks

```text
[10,3], [1,7], [9,4], [2,6], [8,5].
```

### Four length-two arms and one arbitrary arm

Shan--Zhong Theorem 4 gives a graceful labeling with center `0` whenever one
arm has arbitrary length and all other arms have length at most two. Within
the campaign's minimum-length-two scope this is precisely
`S(2,2,2,2,L)` for every `L >= 2`.

Here is the formula specialized to four short arms. Put `s=4` and `M=L+8`.
For `i=1,...,4`, label the `i`th two-edge arm from the hub outward by

```text
(M-(2i-1), 2i-1)             if L is odd,
(M-2(i-1), 2i-1)             if L is even.
```

For the long arm `x_0,x_1,...,x_L`, put `f(x_0)=0`. If `L` is odd, put

```text
f(x_j) = j/2                         j = 0 mod 4
f(x_j) = M-(j-1)/2                   j = 1 mod 4
f(x_j) = 7+(j+2)/2                   j = 2 mod 4
f(x_j) = M-7-(j+1)/2                 j = 3 mod 4.
```

If `L` is even, put

```text
f(x_j) = j/2                         j = 0 mod 4
f(x_j) = M-8-(j-1)/2                 j = 1 mod 4
f(x_j) = 7+(j+2)/2                   j = 2 mod 4
f(x_j) = M-1-(j-3)/2                 j = 3 mod 4.
```

For `L=2` this yields the particularly transparent hub-zero witness

```text
[10,1], [8,3], [6,5], [4,7], [2,9],
```

whose ten edge differences are exactly `1,...,10`.

## A proof-level obstruction to the strengthened offset normal form

Dumitru--Nacu also describe a stronger offset target in which the five hub-edge
differences are the top five differences. This cannot be a universal lemma at
offset `c=0`, already on `S(2,2,2,2,2)`.

For this residual, `s=10`. At `c=0`, the strengthened form forces the five arm
starts to be `6,7,8,9,10`. Since every arm has length two, the five endpoints
must then be `1,2,3,4,5`, and the five internal differences must be
`1,2,3,4,5`. But every start exceeds every endpoint, so the sum of the five
internal differences would be

```text
(6+7+8+9+10) - (1+2+3+4+5) = 25,
```

whereas `1+2+3+4+5=15`. Contradiction.

The nearby offset `c=1` is also impossible for this residual. Normalized arm
starts would be `5,6,7,8,9`, with endpoints `1,2,3,4,10`. If start `h` is
paired with endpoint `10`, all other starts exceed their low endpoints, so the
sum of internal differences is

```text
((5+6+7+8+9)-h) - (1+2+3+4) + (10-h) = 35-2h,
```

which is at least `17`, not the required `15`.

This matters at the six-arm base profile too: for an outside-label primary arm
of length `2=2q`, `q=1`, and the paper's even-arm parameter permits only
`c=q-k` in `{0,1}`. Thus the strengthened top-five-start route cannot cover
`S(2,2,2,2,2,2)` in that layout. This does **not** obstruct Proposition 3.8 or
the ordinary hub-zero premise: the valid witness displayed above simply uses
hub starts `{2,4,6,8,10}` instead of five consecutive top starts.

This finite sum argument is a good formal-lemma candidate because it safely
prunes a tempting but overstrong discovery branch.

## Reusable search strategy

The effective producer state is small and exact:

```text
available_labels     bitset for 1,...,M
available_differences bitset for 1,...,M
current_arm, depth, current_label
first_labels          for equal-arm symmetry breaking
```

At a step from label `x`, try unused differences in descending order and each
sign, retaining `y=x+/-d` only when `y` is an unused label in `[1,M]`. Start
each arm from current label `0`. Failed states can be memoized by the two
bitsets plus arm/depth/current label and the equal-arm first-label boundary.
Trying both longest-first and shortest-first arm orders is materially better
than treating arm order as a cosmetic choice: at total at most 40 their
node-limit sets intersected in only five profiles.

For retained campaign evidence, the producer should emit the five blocks as
opaque output and a separate checker should verify exact block lengths, hub
zero, label range, and difference range. `NODE_LIMIT` remains inconclusive;
only a checked block decomposition is positive evidence.

## Sharpened frontier and next subclaims

The exact universal premise is still open. The current useful partition is:

* formally published hub-zero region A: all five arms have lengths in
  `{m,m+1}`;
* formally published hub-zero region B: `(2,2,2,2,L)` for arbitrary `L>=2`;
* computational positive frontier: every sorted scoped profile with total
  edges at most 40, with no authority beyond the checked singleton witnesses;
* unresolved remainder: total edges above 40, spread at least two, and at
  least two arms longer than two.

Recommended next proof nodes:

1. Formalize the specialized Bahls formula and the specialized Shan--Zhong
   formula against `IsHubZeroGraceful`. These are real infinite subregion
   lemmas and should not be hidden as generic literature notes.
2. Formalize the `S(2^5)` sum obstruction so the strengthened consecutive-top
   hub-edge branch is explicitly closed as impossible, without touching the
   main premise.
3. Attack `S(2,2,2,p,q)` (starting with the symmetric family
   `S(2,2,2,L,L)`). It is the next natural bridge between the one-long-arm
   formula and the unrestricted five-arm premise, and it includes profiles
   that are difficult for one LDF ordering but easy for the other.
4. Search for a prescribed-block graceful-permutation constructor: a
   permutation of `1,...,M` cut into five requested block lengths whose reset
   difference multiset is again `1,...,M`. This formulation exposes the exact
   combinatorial object a constructive proof must generate.
5. Retain future bounded witnesses individually and independently replay them;
   do not promote aggregate DFS telemetry into a theorem or a negative result.

## Honest outcome

No counterexample to `FiveArmHubZeroPremise` was found. The node did not prove
the premise. It did establish a sharper research position: ordinary five-arm
gracefulness does not preserve the needed pin, two explicit infinite hub-zero
subregions are reusable now, all 5,326 profiles through 40 edges have checked
positive witnesses, and a proposed stronger offset normal form has a simple
exact obstruction at the smallest scoped residual.

Again, this Markdown file is untrusted discovery output. It confers no
authority, no promotion, and no claim closure.
