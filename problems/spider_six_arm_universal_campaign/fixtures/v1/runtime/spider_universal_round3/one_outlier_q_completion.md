# Round 3 successor result: the one-outlier path `Q(q)`

## Authority boundary

This is a free-form discovery result for one machine-routed successor node.  It
creates no authoritative claim, status, validation, activation, or closure record.
The mathematical argument below proves the routed statement, but promotion into
the proof graph still requires the campaign's independent validation path.

No `sorry`, `admit`, new axiom, `unsafe`, or `native_decide` is used.  This node
adds no Lean source.

## Exact route and source binding

The node read and selected exactly the route whose identifier is

```text
residual-s2223q-one-outlier-path
```

from `runtime/spider_universal_second_campaign/frontier.routing.json`.
The relevant immutable identities are:

```text
round-2 routing-plan file
  9,565 bytes
  sha256 5708d4593a1957e16232681e3df1cae5710b1973c50f048baafac88b58feec1f

selected route, canonical JSON bytes
  2,068 bytes
  sha256 998283d789bb8e717be4db07ec265e2ce1e2341046193df7ec1d9e0aa738827b

declared residual source-binding digest (and independently recomputed canonical digest)
  sha256 17215d8ba249d5752c90b58fe4117bfd66ec03053694def16018d02e7ec185d6

round-2 campaign snapshot
  6,655 bytes
  sha256 82e4819bf8a979b9d7c4dce6702247a29b4f4a3049f5e2c34fe6f63f5996ac8d

bound residual primary output
  runtime/spider_universal_round2/residual_s222pq.md
  17,656 bytes
  sha256 705d7b26b92071a1afb0d1916d014836d5ee39f3694af4ffad7a7d96f11d6800

bound residual research submission (from the source-binding object)
  sha256 d35e77f80e571fc068e5b756b0da36a6c6e2472a83105830a63df53d060e5920
```

The selected obligation is precisely this statement.  For every natural number
`q >= 7`, find a sequence `A=(a_1,...,a_q)` which

1. starts at `a_1=q-3`;
2. permutes `{0,1,...,q-2} union {q+3}`; and
3. has consecutive absolute-difference set `{1,2,...,q-1}`.

This report calls that statement `Q(q)`, as does the bound source.  Nothing here
changes the source's already explicit fact that `Q(3),...,Q(6)` fail while the four
corresponding spiders have valid certificates in a different normal form.

## Result

`Q(q)` holds for every `q >= 7`.

The infinite construction begins at `q=24`.  The seventeen values `7 <= q <= 23`
are handled by the explicit certificates recorded below.  Thus this successor route
has no remaining mathematical case.

## The endpoint-controlled graceful-path input

Gvozdjak's Lemma 2.2.1 states that for every `n` and `1 <= m <= n`, the path
on labels `{1,...,n}` has a graceful labeling with an endpoint labeled `m`.
We invoke only the conservative interior instance `m=11<n`: after subtracting
one and orienting that endpoint first, for every `n >= 12` there is a permutation

```text
B=(b_1,...,b_n)
```

of `{0,...,n-1}` with `b_1=10` and consecutive absolute differences
`{1,...,n-1}`.

This is Lemma 2.2.1 of Pavol Gvozdjak's 2004 Simon Fraser University thesis.  The
thesis proves it by extending endpoint-rooted partial paths while preserving stated
invariants.  Matt Ollis's peer-reviewed 2020 paper also records the zero-indexed
form: a graceful permutation of length `n` can begin with any chosen symbol.  The
proof below needs the result only with the fixed endpoint `10` and `n >= 12`.

Although the displayed lemma also covers it, the endpoint-extreme instance
`n=11`, endpoint `10` is supplied directly by the complemented Walecki
permutation

```text
(10,0,9,1,8,2,7,3,6,4,5).
```

Its differences are `10,9,...,1`.

## Uniform construction for every `q >= 24`

Set

```text
n = q - 13.
```

Choose a graceful permutation

```text
B=(b_1,...,b_n)
```

of `{0,...,n-1}` which starts at `b_1=10`.  The endpoint lemma supplies it when
`q >= 25`; the displayed Walecki permutation supplies it when `q=24`.

Define `A_q` by concatenating the fixed-form prefix

```text
P_q = (
  q-3, 0, q-2, 2, q-4, 1, q-6,
  3, q-5, 5, q-7, 4, q+3
)
```

with the translate of `B`

```text
(b_1+6, b_2+6, ..., b_n+6).
```

This is a symbolic constructor, not a search recipe.

### Label proof

The ordinary labels in `P_q` are exactly

```text
{0,1,2,3,4,5} union {q-7,q-6,q-5,q-4,q-3,q-2},
```

and its one exceptional label is `q+3`.  The translated permutation has label set

```text
{6,7,...,q-8}.
```

For `q >= 24` these sets are disjoint, and their union is exactly

```text
{0,1,...,q-2} union {q+3}.
```

There are `13+(q-13)=q` entries, and the first one is `q-3`.

### Difference proof

Reading through the twelve edges internal to `P_q` gives, in order,

```text
q-3, q-2, q-4, q-6, q-5, q-7,
q-9, q-8, q-10, q-12, q-11, q-1.
```

Because `b_1=10`, the first translated entry is `16`, so the join from `q+3`
has difference

```text
(q+3)-16 = q-13.
```

Consequently the prefix and join differences are exactly

```text
{q-13,q-12,...,q-1}.
```

Translation preserves the internal differences of `B`, which are

```text
{1,2,...,n-1} = {1,2,...,q-14}.
```

The two disjoint ranges combine to `{1,...,q-1}`.  This proves `Q(q)` for every
`q >= 24`.

## Explicit finite certificates for `7 <= q <= 23`

Every row is the complete `A`, not a search trace.  Directly sorting its entries
and consecutive differences gives the two target sets in the definition of `Q(q)`.

| `q` | `A` |
|---:|---|
| 7 | `[4,10,5,1,2,0,3]` |
| 8 | `[5,11,4,0,2,3,6,1]` |
| 9 | `[6,12,4,7,0,5,1,3,2]` |
| 10 | `[7,0,6,1,3,2,5,13,4,8]` |
| 11 | `[8,0,9,3,7,14,4,6,1,2,5]` |
| 12 | `[9,0,10,2,8,15,4,7,3,5,6,1]` |
| 13 | `[10,0,11,2,9,1,7,3,8,5,6,4,16]` |
| 14 | `[11,0,12,2,10,3,9,5,7,8,17,4,1,6]` |
| 15 | `[12,0,13,2,11,1,8,3,9,5,6,4,18,10,7]` |
| 16 | `[13,0,14,2,12,1,10,3,9,4,19,11,7,6,8,5]` |
| 17 | `[14,0,15,2,13,1,11,20,4,12,5,10,6,3,9,7,8]` |
| 18 | `[15,0,16,2,14,1,12,21,4,11,3,13,7,10,5,9,8,6]` |
| 19 | `[16,0,17,2,15,1,13,3,12,4,22,11,5,10,14,7,8,6,9]` |
| 20 | `[17,0,18,2,16,1,14,3,15,6,13,23,4,12,7,11,5,8,10,9]` |
| 21 | `[18,0,19,2,17,1,15,3,16,5,14,24,4,12,6,13,8,11,7,9,10]` |
| 22 | `[19,0,20,2,18,1,16,3,17,5,15,6,14,25,4,11,7,13,8,10,9,12]` |
| 23 | `[20,0,21,2,19,1,17,3,18,5,16,6,15,7,14,26,4,10,13,8,12,11,9]` |

These seventeen certificates plus the uniform argument prove the exact routed
universal statement.

## Independent computation and structural checks

The old round-2 DFS was read only as discovery context and was wrapped transiently
to expose candidate sequences.  A separately written C++17 program then performed
all validation and the construction stress test.  Its validator independently checks
length, prescribed first entry, unique target labels, and every target difference;
it does not trust a search success flag.

The independent program reported:

```text
PASS bases=17 prefix_identity_q=24..1000000 assembled_q=24..5000 total_search_nodes=38845490 max_search_nodes=154814 max_nodes_q=4983
```

The `q=24..1,000,000` sweep checked the fixed prefix's label separation and the
exact top-difference identity.  For every `24 <= q <= 5000`, an independent search
constructed the endpoint-controlled `B`, assembled `A_q` by the formula above, and
ran the full validator.  There were no failures or cutoffs.  This computation is a
stress test only; the universal conclusion comes from the endpoint lemma and the
symbolic set calculation.

Separate exact algebra ruled out several tempting variants during development:

* appending the outlier to an ordinary low-label graceful path can work only when
  the required endpoint parity permits it, so that approach cannot uniformly cover
  all four residue classes;
* inserting `q+3` into a low-label graceful path while preserving the replaced
  difference forces a half-integral neighbor when `q` is even;
* the successful fixed prefix must leave its ordinary suffix starting at `16`, hence
  the normalized graceful endpoint is exactly `10`.

Those failed shortcuts are not negative evidence for `Q(q)`; they only explain why
the endpoint-controlled suffix is the useful abstraction.

### Transient executable identities

```text
round-2 search source read as context
  /tmp/s222pq_qpath.cpp
  3,316 bytes
  sha256 e43644c0e393e05adafdf6b78cdd2facad2c25a05c0d166e56e70acf350569cc

round-2 executable read as context
  /tmp/s222pq_qpath
  sha256 07a847abbc8b3115cf8bc9858bf44f6cffa8e952e48115206d7ac06ae91e1bf9

candidate-print wrapper
  /tmp/qpath_print.cpp
  639 bytes
  sha256 bd790ac335c5930d05515b6a1db1fb6ebf53ec9519c24e66ba42cc44aee39730

candidate-print executable
  /tmp/qpath_print
  sha256 37f58a292dd3d120d10e72cab260ca72a4cdd0d5d5d009cde206c1c71322d475

independent validator / suffix-search source
  /tmp/one_outlier_verify.cpp
  4,727 bytes
  sha256 1004471163cd3c52bec3cd7faadba956ad079983f015ab24cb0e748994c06352

independent validator / suffix-search executable
  /tmp/one_outlier_verify
  31,512 bytes
  sha256 e91edc834cdb4639077475aa51eb22a4c793b8bb4366c96039bbdc9235dfcd35
```

The compiler was `g++ (Ubuntu 15.2.0-16ubuntu1) 15.2.0`, invoked with
`-std=c++17 -O3 -Wall -Wextra -pedantic`.  The host reported Linux
`7.0.0-15-generic`, `x86_64`.  No bulk sweep witness corpus is retained beyond
the displayed finite certificates.

## Sources and exact literature boundary

The proof used these primary or peer-reviewed sources:

1. Pavol Gvozdjak, *On the Oberwolfach Problem for Cycles with Multiple Lengths*,
   PhD thesis, Simon Fraser University, 2004:
   <https://summit.sfu.ca/item/2738> and the official PDF
   <https://summit.sfu.ca/_flysystem/fedora/sfu_migrate/2738/b35246704.pdf>.
   Local transient copy: 1,673,078 bytes, SHA-256
   `5b1dd2c2751aa54363835194a8faa345a27dbd1954cdb6d855991a0b182485cb`.
   Its `pdftotext -layout` extraction was 135,043 bytes, SHA-256
   `60dca54a639334193bd5209a9e99d07ad4fe5e03de7781e264c315ae7e5f8cfe`.
2. Matt A. Ollis, *Sequences in Dihedral Groups with Distinct Partial Products*,
   Australasian Journal of Combinatorics 78(1) (2020), 35--60, especially
   Section 5: <https://ajc.maths.uq.edu.au/pdf/78/ajc_v78_p035.pdf>.
   Local transient copy: 210,077 bytes, SHA-256
   `943d6067b69b307c4fea44f909cc189887881710a355be31c77911aa164f46af`.
   Its text extraction was 70,898 bytes, SHA-256
   `6ec83da789fc7cd5df0dc2a731ff2f80439397775de5063c2e19c1648c16c314`.
3. Rohan Cattell, *Graceful labellings of paths*, Discrete Mathematics 307
   (2007), 3161--3176, DOI `10.1016/j.disc.2007.03.046`:
   <https://www.sciencedirect.com/science/article/pii/S0012365X07001215>.
   Only the official metadata and abstract were accessible; the proof does not rely
   on inaccessible text from this item.

`pdftotext` was version 26.01.0.  Web search was used to locate the official
sources; no search-result snippet is treated as proof.

Local campaign contexts actually read were the exact routing plan, the round-2
snapshot, the bound residual report, its content-addressed copy under
`runtime/spider_universal_second_campaign/content/v1/objects/sha256/70/`, and the
round-2 transient DFS source listed above.  No peer round-3 output was consumed.

## Proof/computation boundary and sharp residual gap

At proof level:

* the published endpoint-controlled graceful-path lemma supplies `B` for every
  required suffix length;
* the displayed symbolic concatenation proves the label and difference identities
  for every `q >= 24`;
* the seventeen displayed finite sequences are explicit certificates for
  `7 <= q <= 23`.

At computation level only:

* DFS suggested the fixed-prefix pattern and the small certificates;
* the independent program checked the certificates, 999,977 prefix instances,
  and 4,977 fully assembled instances.

The exact `Q(q)` route therefore has **no remaining mathematical gap**.  What
remains is procedural/formal: independently validate this submission, optionally
formalize the endpoint lemma and constructor in Lean, and only then create any
authoritative proof-graph records.  Combining this result with the already routed
`q=3,4,5,6` spider certificates and the bound uniform short-arm reduction removes
the `S(2,2,2,3,q)` slice as a mathematical residual.  It does not solve the broader
two-parameter `S(2,2,2,p,q)` family for `p >= 4`.
