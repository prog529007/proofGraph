# Top-five rooted path-cover literature and theorem-synthesis audit

Date: 2026-08-14 UTC

## Authority boundary and outcome

This is an authority-inert research report.  It creates no ProofGraph record,
changes no theorem status, and is not evidence for the universal spider root.  No
shared, core, or Lean file was edited by this node.

The audit found no published theorem that implies `TopFivePathCover` on the exact
remaining region `R`.  In particular:

* the published theorem that every five-leg spider is graceful is not hub-pinned;
* the published one-endpoint theorem for graceful permutations does not provide
  the simultaneous endpoint control required by the natural twizzler/gluing
  approach examined here; and
* the strongest directly aligned 2026 source explicitly leaves the strengthened
  offset five-arm problem as Question 1.

The genuine new result of this node is instead a sharp, reversible reduction:
`TopFivePathCover(a0,...,a4)` is exactly a **rooted optimal strong-beta labeling**
of the five-component linear forest

```text
F(a) := P_a0 disjoint-union P_a1 disjoint-union ... disjoint-union P_a4,
```

where `P_ai` has `ai` vertices.  The endpoint condition is essential; the numeric
statement `beta_s(F(a)) = M-1` alone is weaker.  This reduction does not remove a
profile from `R`, but places the target precisely within—and more strongly than—a
known open linear-forest labeling frontier.

## Frozen project semantics

The following inputs were read as fixed context:

| File | Bytes | SHA-256 |
|---|---:|---|
| `runtime/spider_universal_round5/five_arm_core_frontier.md` | 21,094 | `f4c50273b8ef125fcadb39002a312a94cdfdf482d35d5a09d1608e7fae49d50e` |
| `runtime/spider_universal_round5/top_five_path_cover_formalization.md` | 6,876 | `2f19042913f2ffc9c81f20f502c7f900aa4f10a1f7452031fc6d8afa80e4e82e` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFivePathCover.lean` | 16,044 | `6351f068b77dd4daa7b808862c50103268fa4ee717e9f4e024bd582d53bac224` |
| `runtime/spider_universal_round3/one_outlier_q_completion.md` | 12,047 | `9a639a0febf9eb7769322333b2a39e786ebea513d53f65969450619e402b97a8` |

For sorted arm lengths and total edge count

```text
2 <= a0 <= a1 <= a2 <= a3 <= a4,
M = a0+a1+a2+a3+a4,
```

the broad residual is

```text
R0 := a2 >= 3 and a4 >= a0+2
```

within that sorted minimum-two scope.  The exact remaining region is `R0` minus
the following already closed Walecki families, where `d` is odd:

```text
A ((d+1)/2,d,d,d,d),                   d>=5
B ((d+1)/2,d,d,2d,3d),                 d>=3
C (d,d,(3d+1)/2,2d,3d),                d>=3
D ((d+1)/2,d,d,2d,4d),                 d>=3
E (d,(3d+1)/2,2d,3d,3d),               d>=3.
```

`TopFivePathCover(a)` means that five ordered blocks of respective lengths `ai`
flatten to exactly `{1,...,M}`, their five first entries form exactly
`{M-4,...,M}`, and their within-block absolute differences form exactly
`{1,...,M-5}`.  This is stronger than merely requiring a hub-zero graceful
labeling.  The frozen bounded search found it for all 982 exact profiles in `R`
with `M <= 30`; that computation is not a universal existence proof.

## Exact rooted strong-beta equivalence

Let `F(a)` be the abstract disjoint union of five vertex-paths of orders
`a0,...,a4`.  It has

```text
|V(F(a))| = M,
|E(F(a))| = M-5.
```

Define a rooted optimal strong-beta labeling of `F(a)` to be a bijection

```text
f : V(F(a)) -> {0,...,M-1}
```

such that:

1. the edge differences are exactly `{1,...,M-5}`; and
2. one selected endpoint of each path component has a label, and the set of those
   five endpoint labels is exactly `{M-5,...,M-1}`.

Then

```text
TopFivePathCover(a)  iff  F(a) has a rooted optimal strong-beta labeling.   (*)
```

Proof of `(*)`:

* Given a top-five cover, regard each block as an oriented component and subtract
  `1` from every vertex label.  The flattened labels become `{0,...,M-1}`;
  differences are unchanged and equal `{1,...,M-5}`; the five block heads become
  the selected endpoints `{M-5,...,M-1}`.
* Conversely, orient each component away from its selected endpoint, read its
  labels as a block, and add `1` to every label.  The five blocks then have the
  prescribed orders, flatten to `{1,...,M}`, have heads `{M-4,...,M}`, and retain
  the internal differences `{1,...,M-5}`.

This is an elementary inference from the project definition, not a theorem quoted
from the literature.

In the terminology of Ichishima--Muntaner-Batle--Oshima, condition 1 is a
strong-beta labeling.  Since a graph of order `M` needs a label interval of width
at least `M-1`, any labeling in `(*)` attains the minimum possible value
`beta_s(F(a)) = M-1`.  The reverse implication from that numerical equality is
invalid without condition 2: an optimal strong-beta labeling need not put the five
largest labels on one endpoint of each of the five components.

## Published results and their exact non-implications

### 1. The exact strengthened target is explicitly open

Bogdan Dumitru and Mihai Nacu, *Alternating Extremes in Graceful Labelings of
Full Binary Trees and Spider Trees*, arXiv:2607.12597v2, Sections 3.5--3.6:

* [versioned PDF](https://arxiv.org/pdf/2607.12597v2)
* transient PDF: 280,361 bytes, SHA-256
  `5a0fe30a75da574505cffbb2723cd84f9e7ea6768e095c25b8a8bb70c1b4760f`

For a five-arm residual with `s` edges and offset `c`, the paper defines non-hub
labels `c+1,...,c+s` with differences `1,...,s`.  It then states a stronger form
whose hub-edge differences are `s-4,...,s`; after normalization its five arm starts
are

```text
s-c-4, s-c-3, s-c-2, s-c-1, s-c
```

and its internal differences are `1,...,s-5`.  At `c=0` and `s=M`, this is exactly
the project's top-five head and internal-difference condition.  Section 3.6, Q1,
asks for an offset five-arm residual theorem, “especially the strengthened form
above.”  Therefore this source identifies the target; it does not solve it.

The paper's Proposition 3.8 proves only the conditional reduction from universal
hub-zero five-arm gracefulness to six-arm gracefulness.  Its self-matched packing
theorems use a hub labeled `1` and may fill unused labels with hub leaves; they do
not yield the prescribed five-component, minimum-length-two rooted cover here.

### 2. Ordinary five-leg gracefulness does not pin the hub

Apichai Panpa, Suwicha Imnang, and Tanetpol Wasuanankul, *Graceful Labeling of
Spider Graphs With at Most Five Legs*, Journal of Applied Mathematics 2025,
Article 5826777, Theorem 3.4:

* [DOI](https://doi.org/10.1155/jama/5826777)
* [publisher article](https://onlinelibrary.wiley.com/doi/10.1155/jama/5826777)

The published theorem says that all five-leg spiders are graceful.  In the
non-all-two case, its proof combines a three-leg spider whose branch vertex is `0`
with an alpha-labeled path at a specified `0`-vertex, using the
Huang--Kotzig--Rosa amalgamation theorem.  The theorem's conclusion is ordinary
gracefulness and contains no branch-label conclusion.

The label at the identified vertex is resolved explicitly by Songling Shan and
Yucheng Zhong, *Graceful Labeling of Two Families of Spiders*,
arXiv:2605.14295v2, Lemma 1 and the paragraph immediately following it:

* [versioned PDF](https://arxiv.org/pdf/2605.14295v2)
* transient PDF: 381,044 bytes, SHA-256
  `ff93c4587735be31f7339e17b5c7472696b83ec1bf852c807ec07d7a376fe36f`

Their exact statement of the amalgamation construction shifts the second graph by
the alpha index and says that, in either input-label case, the identified vertex is
assigned the alpha index.  They immediately note that the center is consequently
no longer labeled `0`.  Thus the Panpa--Imnang--Wasuanankul proof cannot be read as
a general hub-zero theorem, much less as `TopFivePathCover`.

Shan--Zhong's own Theorem 4 supplies a hub-zero labeling only for spiders with one
leg of arbitrary length and all other legs of length at most two.  That is an
already routed special shape, not the residual `R`.

The publisher PDF for the 2025 Panpa paper returned HTTP 403 in this environment,
so no local hash is claimed for it.  Its Theorem 3.4 statement and proof wording
were checked on the indexed primary publisher article page; the amalgamation's
output label was checked independently in the versioned Shan--Zhong primary PDF.

### 3. One prescribed endpoint is a theorem; two are conjectural in general

Pavol Gvozdjak, *On the Oberwolfach Problem for Cycles with Multiple Lengths*, PhD
thesis, Simon Fraser University, 2004, Lemma 2.2.1:

* [official record](https://summit.sfu.ca/item/2738)
* [official PDF](https://summit.sfu.ca/_flysystem/fedora/sfu_migrate/2738/b35246704.pdf)
* prior transient PDF: 1,673,078 bytes, SHA-256
  `5b1dd2c2751aa54363835194a8faa345a27dbd1954cdb6d855991a0b182485cb`

This proves that any chosen symbol can occur at an endpoint of a graceful path,
equivalently that a graceful permutation may begin with any chosen symbol.

Matt A. Ollis, *Sequences in Dihedral Groups with Distinct Partial Products*,
Australasian Journal of Combinatorics 78(1) (2020), Section 5:

* [journal PDF](https://ajc.maths.uq.edu.au/pdf/78/ajc_v78_p035.pdf)
* transient PDF: 210,077 bytes, SHA-256
  `943d6067b69b307c4fea44f909cc189887881710a355be31c77911aa164f46af`

Ollis restates the arbitrary single-start theorem.  His Theorem 5.1 gives necessary
conditions for simultaneous endpoints `x,y` of a length-`n` graceful permutation:

```text
|x-y| has the parity of floor(n/2),
|x-y| <= n/2,
(n-1)/2 <= x+y <= (3n-3)/2.
```

The assertion that these conditions are sufficient is then explicitly named
Gvozdjak's Conjecture, not a theorem.  The paper records the conjecture as known
to hold through `n <= 20`.

This distinction blocks one natural shortcut, not every possible construction.
In the fixed-crack/twizzler architecture examined by this node, one endpoint of a
tail is prescribed to realize the seam difference, while its other endpoint must
land in the required top-five root set.  Invoking the one-endpoint theorem for both
conditions would silently assume the conjectural two-endpoint result.

### 4. Linear-forest strong-beta results stop short of this target

Rikio Ichishima, Francesc A. Muntaner-Batle, and Akito Oshima, *The Measurements
of Closeness to Graceful Graphs*, Australasian Journal of Combinatorics 62(3)
(2015), 197--210:

* [journal PDF](https://ajc.maths.uq.edu.au/pdf/62/ajc_v62_p197.pdf)
* transient PDF: 126,554 bytes, SHA-256
  `f82e5fe92bcba29d854732cfb0192d009016652989cd99050849a00cbfc3e139`

The paper defines `beta_s`.  Theorem 4.1 proves that every forest has finite strong
beta-number, but its general construction gives no equality `beta_s(F)=|V(F)|-1`
and no endpoint placement.

Rikio Ichishima, Susana C. Lopez, Francesc A. Muntaner-Batle, and Akito Oshima,
*On the Beta-Number of Forests with Isomorphic Components*, Discussiones
Mathematicae Graph Theory 38 (2018), 683--701:

* [repository PDF](https://upcommons.upc.edu/bitstreams/676abd16-0fa3-4494-b0bc-f2ac88fd1fd1/download)
* transient PDF: 287,057 bytes, SHA-256
  `1dca5a9f3312760e0512af3825639304e61078c04923bc8cc80c08392bf66acb`

Its results concern repeated isomorphic components.  Most importantly for the
boundary, its Conjecture 2 says that a forest of order `p` should have strong
beta-number either `p-1` or `p`.  It does not assert that the optimum is always
`p-1`, and it contains no five-root endpoint condition.

Rikio Ichishima and Akito Oshima, *On the Beta-Number of Linear Forests with an
Even Number of Components*, AKCE International Journal of Graphs and
Combinatorics 15 (2018), 238--241, DOI `10.1016/j.akcej.2017.11.003`:

* [publisher article](https://www.sciencedirect.com/science/article/pii/S0972860017301792)
* [DOI](https://doi.org/10.1016/j.akcej.2017.11.003)

This determines the (strong) beta-number for linear forests with two components
and derives partial formulas for multiple copies of the same linear forest.  It
does not cover five arbitrary path orders.  The direct publisher PDF returned
HTTP 403 here, so no local hash is claimed.

Consequently, even after forgetting the five endpoint roots, a theorem giving
`beta_s(P_a0 union ... union P_a4)=M-1` for five arbitrary component orders was
not found.  The rooted requirement in `(*)` is strictly sharper again.

## Bounded shortcut falsification

These observations are development diagnostics only; none is a theorem or an
UNSAT certificate.

For the infinite ray `(2,2,3,3,q)`, a fixed-crack ansatz was tested in which a
translated graceful-permutation tail uses one interval and a fixed core supplies
the remaining four short components and seam.  If the fixed part of the long arm
has length `c`, interval counting forces its lower endpoint to be

```text
A = 5 + floor(c/2),
```

and the fixed core must realize relative edge offsets `{-c,...,5}`.  Two
independent transient enumerator formulations reported no instance for the tested
core ranges (one through `c <= 17`, the more explicit path enumeration through
`c <= 11`).  The programs were exploratory and are not retained, so these results
are not promoted to proof-level nonexistence.  They only falsify the expectation
that a very small fixed crack would immediately turn the published one-endpoint
theorem into a uniform construction.

Likewise, limited Walecki equal-block reversals did not yield five components of
the required orders with all five top labels at component endpoints.  This does
not rule out other twizzlers.  It reinforces the precise endpoint-control gap
above.

No counterexample to `TopFivePathCover` was found.  The already frozen exact
solver's positive range through `M=30` remains the relevant bounded evidence.

## Exact open remainder and suggested successor

No profile is removed by this literature node.  The exact open statement remains

```text
For every profile a in R, TopFivePathCover(a).
```

Equivalently by `(*)`:

```text
For every a in R, the five-component linear forest F(a) has an optimal
strong-beta labeling in which the five largest vertex labels occur at one
selected endpoint of each component.
```

A sound successor should therefore target one of the following without importing
an unproved endpoint conjecture:

1. a rooted strong-beta induction that extends one component by two vertices while
   preserving the collective top-five endpoint set;
2. a direct five-component path-packing construction, possibly using a new
   twizzler invariant rather than the exhausted invariant Walecki cuts; or
3. a proved special simultaneous-endpoint lemma with exactly the restricted
   endpoint pairs produced by a seam construction.

The first new bounded layer is `M=31`, but extending computation alone will not
close the symbolic remainder.  The literature boundary is sharp: ordinary
five-leg gracefulness, a single prescribed graceful-permutation endpoint, and
finite strong beta-number are all published; the rooted optimal five-path cover
needed here is not.
