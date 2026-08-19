# Round-5 formalization: the top-five rooted path-cover reduction

Date: 2026-08-14 UTC

## Authority boundary

This report records an isolated Lean formalization of the proof-level
path-cover reduction in the hostile-reviewed round-five discovery report.  The
Lean files are mathematical artifacts only.  They do not create ProofGraph
evidence, validation, activation, closure, or claim-status authority.

In particular, this formalization does **not** prove that a top-five path cover
exists for every five-arm spider.  It therefore does not prove
`FiveArmHubZeroPremise`, and it does not prove the universal six-arm root.  The
982-case bounded search in the discovery report is not imported or represented
as a theorem.

## Frozen discovery input

The sole round-five discovery input formalized here is:

```text
runtime/spider_universal_round5/five_arm_core_frontier.md
  21,094 bytes
  sha256 f4c50273b8ef125fcadb39002a312a94cdfdf482d35d5a09d1608e7fae49d50e
```

The new Lean module reuses the already kernel-checked mathematical definitions
and representation bridge in `HubZeroReduction.lean`, `SafeZoneArithmetic.lean`,
`OneOutlierQ.lean`, and `WaleckiCuts.lean`.  It imports no ProofGraph authority
layer.

## Exact formalized predicate

For a project `FiveArmSpider` with edge count `M`,
`TopFivePathCoverData spider` contains five ordered lists `block0` through
`block4` and proves all of the following:

1. their lengths are exactly `spider.l0,...,spider.l4`;
2. their flattening is a `List.Perm` of `canonicalRange 1 M`;
3. the list of their five first labels is a `List.Perm` of
   `canonicalRange (M - 4) 5`; and
4. the flattening of their five within-block consecutive-difference lists is a
   `List.Perm` of `canonicalRange 1 (M - 5)`.

Thus the head condition is exactly a set/multiset condition.  It does not
assign `M-4,...,M` respectively to arms zero through four.

`TopFivePathCover spider` is the proposition that this concrete data is
nonempty.  `TopFivePathCoverData.certificate` deterministically emits the
existing project representation

```text
[0] ++ block0 ++ block1 ++ block2 ++ block3 ++ block4.
```

No alternate graph semantics or certificate convention was introduced.

## Kernel-checked reduction

The main theorem is:

```text
topFivePathCover_implies_hubZeroGraceful
  {spider : FiveArmSpider} (cover : TopFivePathCover spider) :
  exists certificate : GracefulCertificate,
    IsHubZeroGraceful spider certificate
```

Its witness-level core is
`TopFivePathCoverData.isHubZeroGraceful`.  The proof first establishes directly
from the five existing `2 <= li` fields that `10 <= M`.  This justifies both
natural-number subtraction seams `M-4` and `M-5`.  Each hub-to-head difference
is the corresponding head label because the hub label is zero.  A generic
interleaving-permutation lemma then separates those five differences from the
within-block differences.  The top interval and lower interval concatenate as

```text
[1,...,M-5] ++ [M-4,...,M] = [1,...,M].
```

Finally the existing `fiveBlockCertificate_hubZero` theorem transports these
two exact permutations to `FiveArmSpider.edges` in the project's deterministic
numeric order and proves the exact vertex-label and edge-difference ranges.

## Converse inside the normal form

The module also proves the tractable converse as

```text
fiveBlock_internalDifferences_perm_iff_hubZeroGraceful
```

For five supplied blocks with the exact arm lengths, nonzero-label
permutation, and top-five-head permutation already fixed, it proves that their
internal differences permute `1,...,M-5` if and only if their deterministic
five-block certificate is `IsHubZeroGraceful`.

The reverse direction uses multiset cancellation via `List.count`: full
graceful differences are separated into the supplied top-five heads and the
internal differences, then the known head multiset is cancelled.  This is an
equivalence restricted to the stated normal form, not a claim that the normal
form always exists.

## Three finite representation probes

The three exact rows printed in the discovery report are represented as
`TopFivePathCoverData` and pass the generic theorem:

| Profile | Edge count | Lean witness | Lean theorem |
|---|---:|---|---|
| `(2,2,3,3,4)` | 14 | `topFiveCoreCover14` | `topFiveCoreCover14_hubZeroGraceful` |
| `(3,4,5,6,7)` | 25 | `topFiveCoreCover25` | `topFiveCoreCover25_hubZeroGraceful` |
| `(5,6,6,6,7)` | 30 | `topFiveCoreCover30` | `topFiveCoreCover30_hubZeroGraceful` |

Their block rows are copied exactly from the report.  The structure fields use
ordinary kernel reduction (`by decide`) to check their finite list lengths and
permutations.  No `native_decide` or external certificate checker is used.

## Files and exact identities

```text
spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFivePathCover.lean
  16,044 bytes
  sha256 6351f068b77dd4daa7b808862c50103268fa4ee717e9f4e024bd582d53bac224

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFivePathCoverAudit.lean
  2,075 bytes
  sha256 cb9200178f2d34b882b436fa2a0d9a273f54012294fd694856b4eb6c11f37e20
```

No existing Lean module, test, runner, documentation file, campaign report, or
core ProofGraph file was edited by this formalization task.

## Clean build and axiom audit

Both source trees were copied without `.lake` or manifests to a fresh
`/tmp/topfive-clean.*` directory.  The dependency package and the Walecki import
chain were rebuilt there.  The following two commands then completed with
warnings treated as errors:

```text
lake env lean -DwarningAsError=true \
  -o .lake/build/lib/lean/ProofGraphSpiderUniversal/TopFivePathCover.olean \
  lean/ProofGraphSpiderUniversal/TopFivePathCover.lean

lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/TopFivePathCoverAudit.lean
```

The audit exposes the predicate, constructor, forward theorem, restricted
equivalence, and all three finite probes.  `#print axioms` reports only the
standard Lean foundations already present in the imported list-permutation
development:

```text
propext
Classical.choice
Quot.sound
```

There are no declarations of project axioms and no uses of `sorry`, `admit`,
`native_decide`, or `unsafe` in either new Lean file.

## Deliberate omissions and remaining frontier

The signed-sum/parity identity was optional and was not included: it is a
search filter rather than part of the soundness reduction, and formalizing it
would enlarge the module without strengthening the completed gate.  The
separate Walecki invariant-set classification in the discovery report is also
outside this narrowly assigned core reduction.

The exact successor remains an existence problem: prove `TopFivePathCover` on
the residual symbolic region (or find another construction proving the weaker
hub-zero premise).  `FiveArmHubZeroPremise` and the universal six-arm theorem
remain open.
