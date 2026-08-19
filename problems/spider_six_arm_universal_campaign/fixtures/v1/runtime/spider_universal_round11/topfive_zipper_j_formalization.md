# Round-11 authority-inert formalization: the terminal-boundary J ray

Date: 2026-08-15 UTC

## Authority boundary and result

This node formalizes exactly the reviewed paper-level family

```text
J_t = (2,2,3,3,24+32t),  t >= 0.
```

It adds a minimal single-low-seam alpha carrier, checks the exact total-34
base, iterates its seam of size 16, and promotes the resulting sorted profile
to `TopFivePathCover` and hub-zero gracefulness for every natural `t`.

This report is authority-inert.  It is not a ProofGraph evidence or validation
receipt, an activation, a closure, or a claim-status update.  This worker
created no ProofGraph records or attempts and edited no core, shared test,
umbrella, campaign, typed-frontier, or shared documentation file.

```text
authority=false
claim_status=null
proofgraph_records=0
proofgraph_attempts=0
```

Nothing in the new Lean modules proves that `J` is separated from the earlier
families, that complement refresh is obstructed, that the residual is
exhausted, `FiveArmHubZeroPremise`, or the universal six-arm theorem.  Those
discovery statements remain outside this theorem boundary.

## Frozen inputs

The mathematical input and inherited zipper implementation were read at these
exact byte identities:

| Path | Bytes | SHA-256 |
|---|---:|---|
| `runtime/spider_universal_round10/topfive_refresh_exhaustion.md` | 18,069 | `072fe4d8113dee5edd7b83981473005060f45a63fa773ceaee0a1e50eb1fe48c` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipper.lean` | 58,294 | `8e5fc0b217b32122fc8e7cbad58f1330004521fa06e75eb2024cc62737126067` |

The round-10 report is free-form discovery context, not imported proof
authority.  The new module imports the existing kernel-checked
`TopFiveZipper` module and reconstructs the missing single-low-seam assembly
inside its own private namespace surface.

## Why the older alpha carrier cannot be reused

The exact base blocks are

```text
[31,2]
[30,3]
[33,5,29]
[32,6,28]
[34,16,17,15,18,14,19,13,20,12,21,11,22,10,23,9,
 24,8,25,4,27,7,26,1].
```

At cut 16 their leaves are `(2,3,29,28,1)`.  Thus three leaves are low and
two are high.  The inherited `AlphaTopFivePathCoverData` deliberately records
four low seams followed by one high seam.  Reordering can put at most one of
the two high blocks into its high slot, so the J base cannot soundly inhabit
that stronger type.

The replacement carrier is not a retrofit or a weakening of the inherited
type.  `AlphaFixedLowPathCoverData a0 a1 a2 a3 a4 cut h` independently carries
only what this recurrence needs:

* five exact label blocks and their five raw lengths;
* nonemptiness of every block;
* the label permutation `1,...,M`;
* the head permutation `M-4,...,M`;
* the internal-difference permutation `1,...,M-5`;
* the arithmetic cut bounds;
* alpha crossing for every internal edge of every block; and
* only the designated block-four leaf equation
  `block4.getLast? = some (cut+1-h)` with `0<h<=cut`.

There is intentionally no field describing the leaf of block zero, one, two,
or three.  Their low/high orientations are genuinely unconstrained.

## The one-step theorem

The public constructor

```text
alphaFixedLow_step4 :
  AlphaFixedLowPathCoverData a0 a1 a2 a3 a4 cut h ->
  AlphaFixedLowPathCoverData a0 a1 a2 a3 (a4+2h) (cut+h) h
```

raises every old high-side label by `2h`, leaves every old low-side label
fixed, appends `alphaLowZipper cut h` only to block four, and proves all carrier
fields again.  The proof checks, rather than assumes, the following facts.

1. The shifted old labels and the `2h` new labels are disjoint and together
   permute `1,...,M+2h`.
2. Since `cut<=M-5`, all five old top heads lie above the cut and become the
   five new top heads.
3. Every old crossing difference rises by `2h`; the new zipper contributes
   exactly `1,...,2h`; hence the internal differences are exactly
   `1,...,M+2h-5`.
4. Alpha crossing is preserved on all shifted blocks and across the join to
   the appended zipper.
5. The appended low zipper ends at `cut+1`, which is exactly
   `(cut+h)+1-h`; the selected seam therefore remains `h`.

The iterator `alphaFixedLow_step4_iterate` repeats precisely this constructor.
No constructor for any other block or leaf orientation is exposed here.

## Exact J instantiation and promoted theorems

`alphaJBaseData` checks the five displayed blocks by reduction.  Its flattened
labels are exactly `1,...,34`, heads exactly `30,...,34`, internal differences
exactly `1,...,29`, every internal edge crosses cut 16, and the selected long
block ends at

```text
1 = 16+1-16.
```

Iteration produces the exact dependent type

```text
alphaJData t :
  AlphaFixedLowPathCoverData
    2 2 3 3 (24+32t) (16+16t) 16.
```

The lengths are already nondecreasing for every natural `t`, so no arm
permutation or tie convention is needed.  `alphaJSpider t` is exactly the
sorted five-arm spider `(2,2,3,3,24+32t)`.  Forgetting the alpha-only fields
gives the exact cover `alphaJCover t` and the quantified theorem surface

```text
topFivePathCover_J (t : Nat) :
  TopFivePathCover (alphaJSpider t)

J_hubZeroGraceful (t : Nat) :
  exists certificate,
    IsHubZeroGraceful (alphaJSpider t) certificate.
```

The second theorem uses the already reviewed
`topFivePathCover_implies_hubZeroGraceful` bridge.

## Audit and mutation probes

`TopFiveZipperJAudit.lean` checks all five raw blocks at `t=0`, `t=1`, and
`t=2`, not merely their lengths.  In particular it pins

```text
t=0: lengths (2,2,3,3,24), total 34, cut 16
t=1: lengths (2,2,3,3,56), total 66, cut 32
t=2: lengths (2,2,3,3,88), total 98, cut 48.
```

It separately checks the high leaves `29` and `28` in the base, so an auditor
can see directly why the four-low carrier was not used.  It quantifies the
long-block length and leaf equations for arbitrary `t`.

Two negative probes reject nearby corruptions by kernel reduction:

1. changing the final base label from `1` to `2` duplicates label `2`, loses
   label `1`, and fails the exact `1,...,34` permutation; and
2. changing the selected seam from 16 to 15 makes the exact final leaf fail
   `cut+1-h`.

The same two changes were also applied independently to copies of the main
module after the clean build.  Rebuilding `TopFiveZipperJ` returned status 1
for each copy.  The label mutation failed the reducible label, difference,
and leaf obligations; the seam-15 mutation failed the reducible leaf
obligation and the dependent J-iterator type.  These copy-only probes lived at
`/tmp/proofgraph-j-label-mutation-9IqxPS` and
`/tmp/proofgraph-j-seam-mutation-ZgwEpi`; neither touched the frozen source.

The complete `t=1` and `t=2` block probes also exercise both zipper seams:
the old/new join occurs respectively between `1,33` and `17,49`, while the
fixed selected leaf remains the expected low endpoint after each step.

## Clean build and axiom audit

Both source files first passed direct compilation with warnings promoted to
errors.  A separate source-only copy, excluding all inherited `.lake`
directories, then ran

```text
lake build -KwarningAsError=true ProofGraphSpiderUniversal.TopFiveZipperJAudit
```

from

```text
/tmp/proofgraph-j-lean-audit-W0BxuN/spider_universal_lean_pack
```

and completed successfully in 18 jobs.  This rebuilt the imported dependency
chain, the new main module, and the audit module from a clean cache.

The audit's `#print axioms` probes report:

```text
AlphaFixedLowPathCoverData: none
alphaFixedLow_step4:        propext, Classical.choice, Quot.sound
alphaFixedLow_step4_iterate: propext, Classical.choice, Quot.sound
alphaJBaseData:             propext, Classical.choice, Quot.sound
alphaJData:                 propext, Classical.choice, Quot.sound
alphaJCover:                propext, Classical.choice, Quot.sound
topFivePathCover_J:         propext, Classical.choice, Quot.sound
J_hubZeroGraceful:          propext, Classical.choice, Quot.sound
```

These are the same standard Lean axioms used by inherited list-permutation
proofs.  There is no `sorry`, `admit`, `axiom`, unsafe definition, native
oracle, external proof import, or authority-bearing declaration in either new
module.  `git diff --check` passes for both files.

## Frozen outputs

| Path | Bytes | SHA-256 |
|---|---:|---|
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipperJ.lean` | 28,276 | `4e010f2c6f2b2353efbd035ace32890d809c7baa4cbe728d53a1898c2654c798` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipperJAudit.lean` | 4,468 | `cf66846137235159bbfd903c3b47f8240158e51a6a6b6169b5baa0ae50a6d685` |

The exact hash of this report is intentionally recorded externally after the
report is frozen, avoiding a self-referential digest.
