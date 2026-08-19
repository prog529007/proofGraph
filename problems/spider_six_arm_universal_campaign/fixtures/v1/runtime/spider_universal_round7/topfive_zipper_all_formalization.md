# Round-7 formalization: all low alpha-zippers and finite-word closure

Date: 2026-08-15 UTC

## Authority boundary

This is a formal research artifact, not a ProofGraph evidence receipt,
validation, activation, closure, or claim-status update.  The Lean modules
below are kernel-checked mathematical evidence, but no ProofGraph records are
created here.  Nothing in this node proves the five-arm premise, the residual
as a whole, or the universal six-arm theorem.

```text
authority=false
proofgraph_records=0
```

## Frozen inputs

The implementation imported the hostile-reviewed round-six zipper module and
did not edit it or its audit.  The exact inherited inputs were:

| Path | SHA-256 |
|---|---|
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipper.lean` | `8e5fc0b217b32122fc8e7cbad58f1330004521fa06e75eb2024cc62737126067` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipperAudit.lean` | `3cd2f186c0934ea8be8e8e9d4733127f9ee3b83c9330899f673ef7dea4a87ef3` |
| `runtime/spider_universal_round6/topfive_recurrence.md` | `a7a281f2f7ff94538049cdf2bfecc241e9545e334515c907a0be49eb3bc740c7` |
| `runtime/spider_universal_round6/topfive_zipper_formalization.md` | `ad6fdd20f42029d5e6127a22258b67b282d6925a572b2595cd8b1005eed2c966` |

The inherited module already proves the generic low/high zipper arithmetic,
the exact base `(2,4,6,8,11)` at cut `15` with seam vector
`(15,13,12,14,11)`, the high-seam generator on block four, and the fifth
simple ray.

## New files and exact surface

The new main module is
`spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipperAll.lean`.
It has five layers.

### 1. Four low-seam generators

For raw alpha data indexed by

```text
(a0,a1,a2,a3,a4 ; cut ; h0,h1,h2,h3,h4),
```

the module proves the four missing constructors

```text
alphaTopFive_step0
alphaTopFive_step1
alphaTopFive_step2
alphaTopFive_step3
```

and proposition wrappers `alphaTopFive_step0_exists` through
`alphaTopFive_step3_exists`.  Generator `i` has exactly the recurrence

```text
ai'  = ai + 2*hi,
cut' = cut + hi,
hi'  = hi,
hj'  = hj + hi  for j != i.
```

The block-zero proof assembles the low zipper directly.  Blocks one through
three are obtained by proved whole-block symmetries among the four low seams,
then conjugating the block-zero constructor.  Those symmetries preserve the
flattened label permutation, top-five heads, flattened internal differences,
crossing predicates, exact leaves, lengths, and all arithmetic bounds.

### 2. Exact simple-ray iteration

The definitions

```text
alphaTopFive_step0_iterate
alphaTopFive_step1_iterate
alphaTopFive_step2_iterate
alphaTopFive_step3_iterate
```

kernel-check arbitrary iteration counts.  Instantiating the checked base gives

```text
alphaTopFiveRay0Data : (2+30t, 4,     6,     8,      11)
alphaTopFiveRay1Data : (2,     4+26t,6,     8,      11)
alphaTopFiveRay2Data : (2,     4,     6+24t,8,      11)
alphaTopFiveRay3Data : (2,     4,     6,     8+28t, 11).
```

The inherited module supplies

```text
alphaTopFiveRay4Data : (2,4,6,8,11+22t).
```

### 3. Full raw finite-word recurrence

`AlphaZipperGenerator` has exactly five constructors, `arm0` through `arm4`.
`AlphaZipperState` existentially packages all ten numeric indices, individual
arm lower bounds, and exact `AlphaTopFivePathCoverData` at those indices.

```text
AlphaZipperState.step
alphaTopFiveBaseState
alphaTopFive_run
alphaTopFiveWordState
alphaTopFiveWordState_closed
```

therefore kernel-check the exact recurrence for every finite generator word,
including mixed and noncommuting words.  For example the audit checks

```text
word [arm0,arm4]
raw arms = (32,4,6,8,63)
cut      = 56
seams    = (41,54,53,55,26),
```

and obtains exact alpha-cover data at those indices.  Reversing the word gives
the distinct raw profile `(54,4,6,8,33)`.

This is the full branching recurrence at the raw ordered-block level, not a
bounded enumeration and not merely five rays.

### 4. Sound explicit sorting bridge

`AlphaZipperSortedInterpretation` records a sorted `FiveArmSpider`, an exact
permutation of the five whole blocks of a raw state, matching block lengths,
and the edge-count equality.  The module proves

```text
AlphaZipperSortedInterpretation.cover
AlphaZipperSortedInterpretation.topFivePathCover
AlphaZipperSortedInterpretation.hubZeroGraceful.
```

Thus any supplied whole-block sorting witness transports raw alpha data to the
existing sorted `TopFivePathCover` and hub-zero conclusions.  Labels inside a
block are never sorted or changed.

### 5. All five promoted simple rays

For the four new rays, the module supplies the sorting witness explicitly and
proves

```text
topFivePathCover_alphaRay0 ... topFivePathCover_alphaRay3
alphaRay0_hubZeroGraceful ... alphaRay3_hubZeroGraceful.
```

Together with the inherited ray-four theorems, the exact sorted profiles are

```text
t = 0:  (2,4,6,8,11) for every ray;

t > 0:
ray 0: (4,6,8,11,2+30t)
ray 1: (2,6,8,11,4+26t)
ray 2: (2,4,8,11,6+24t)
ray 3: (2,4,6,11,8+28t)
ray 4: (2,4,6,8,11+22t).
```

Every one of these five infinite families now has a kernel-checked exact
top-five cover and hence a hub-zero graceful labeling.

## Exact remaining formal gap

There is deliberately no theorem

```text
forall word,
  Nonempty (AlphaZipperSortedInterpretation (alphaTopFiveWordState word))
```

and consequently no `topFivePathCover_alphaWord` theorem.  Mathematically the
missing step is finite whole-block sorting.  A fixed sorting-network proof was
explored, but its dependent proof term exceeded the local elaboration budget
and was not retained.  The strongest clean result was frozen instead:

```text
every word -> exact raw alpha-cover state;
explicit sorted interpretation -> TopFivePathCover;
all five single-generator rays -> unconditional sorted TopFivePathCover.
```

This is a formal-engineering gap only; it must not be silently promoted into a
theorem about every sorted member of the branching family.  There is also no
formal statement here that the generated profiles lie in residual `R`, no
`F subset R` theorem, no coverage of `R \ F`, and no premise or universal-root
theorem.

## Audit and reproducibility

The direct audit is
`spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipperAllAudit.lean`.
It checks the entire public surface, exact base state, single-step metadata,
two mixed-word states, the raw closure theorem, all five sorted ray profiles,
representative top-five witnesses, and the axiom dependencies of every key
constructor and conclusion.

All builds passed:

```text
lake build ProofGraphSpiderUniversal.TopFiveZipperAll
lake build ProofGraphSpiderUniversal.TopFiveZipperAllAudit

lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/TopFiveZipperAll.lean
lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/TopFiveZipperAllAudit.lean
```

A fresh temporary copy of both `spider_pack` and
`spider_universal_lean_pack`, with all copied `.lake` directories removed,
also rebuilt `ProofGraphSpiderUniversal.TopFiveZipperAllAudit` successfully in
18 jobs.  This rules out reliance on stale local object files.

The audit reports only the standard foundations already used by the inherited
list-permutation development:

```text
propext
Classical.choice
Quot.sound
```

There is no `sorry`, `admit`, declared `axiom`, `native_decide`, or `unsafe`
declaration in either new Lean file.

Final exact identities:

| Path | Bytes | SHA-256 |
|---|---:|---|
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipperAll.lean` | 58,730 | `6c8386a707cd646452ffff4e861eed3fc9bca58f8fe112e0988865f12d9d99b3` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipperAllAudit.lean` | 5,753 | `43e568666e2190f3c68d9b72d2310205f3a0b2b42c327f0c418cb7d480327c1d` |

The report's own final identity is recorded by the campaign materializer after
this file is frozen.
