# Round-13 authority-inert formalization: the terminal-J alpha forest

Date: 2026-08-15 UTC

## Authority boundary and exact outcome

This node formalizes the hostile-reviewed paper construction in
`runtime/spider_universal_round12/topfive_terminal_j_alpha_forest.md`.  It is
not a ProofGraph evidence receipt, validation receipt, activation, closure, or
claim-status update.  It created no ProofGraph records or attempts and did not
edit a typed frontier, umbrella module, shared test, or shared documentation
file.

```text
authority=false
claim_status=null
proofgraph_records=0
proofgraph_attempts=0
```

The promoted result is exactly:

```text
For every finite word over raw block selectors {1,2,3,4}, execute the
orientation-correct alpha zipper recurrence from the literal J_0 base and
then sort whole decorated arms.  The resulting five-arm spider has an exact
TopFivePathCover and therefore a hub-zero graceful labeling.
```

The source paper report was reread at 17,934 bytes with SHA-256
`abe797ec5258ef644730670900d5d72577f3a366cc73e73da4c0a233eabb6687`.

## Mixed-orientation carrier

`TopFiveTerminalJAlphaForest.lean` introduces
`AlphaLeafOrientation` with values `low` and `high`.  Its public primitives
give the exact oriented leaf value, zipper, extended block, and low-side
admissibility condition.  The structure `MixedAlphaPathCoverState` then
packages:

- five raw arm lengths, five seams, a cut, and five independently chosen leaf
  orientations;
- five exact label blocks and their length equations;
- the exact label, top-five-head, and internal-difference permutations;
- edge/cut/seam bounds, alpha crossing on every block, and all five
  orientation-indexed leaf equations.

Thus the carrier is not another hard-coded `LLLLH` carrier.  Its literal base
is the reviewed certificate

```text
B0 = [31,2]
B1 = [30,3]
B2 = [33,5,29]
B3 = [32,6,28]
B4 = [34,16,17,15,18,14,19,13,20,12,21,11,
      22,10,23,9,24,8,25,4,27,7,26,1]
```

at lengths `(2,2,3,3,24)`, cut `16`, seams `(15,14,13,12,16)`, and orientation
vector `LLHHL`.  Every literal permutation, crossing, bound, and leaf equation
is discharged in the kernel.

## One generic selected-block recurrence

The proof kernel constructs the selected block at raw index zero and derives
the other four indices by whole-arm rotations.  The public function

```text
MixedAlphaPathCoverState.stepAt
  (state : MixedAlphaPathCoverState) : Fin 5 -> MixedAlphaPathCoverState
```

therefore supports an arbitrary selected block and dispatches to the low or
high zipper from that block's stored orientation.  The public metadata
theorems state the recurrence without hiding it inside a dependent return
type:

```text
new.cut = old.cut + old.seam[selected]

new.length[j] =
  old.length[j] + 2*old.seam[selected]  if j=selected
  old.length[j]                         otherwise

new.seam[j] =
  old.seam[j]                           if j=selected
  old.seam[j] + old.seam[selected]      otherwise

new.orientation[j] = old.orientation[j].
```

The constructor proof uses the inherited alpha-shift and zipper identities,
but independently assembles the five-block label/head/difference ranges.  It
also proves the selected zipper bridge, crossing preservation, selected leaf
equation, and every unselected low/high leaf update.  The selected orientation
is not a proposition supplied by a caller: it is data retained by the state.

## Finite words, J ray, and canonical sorting

`TerminalJAlphaGenerator` has exactly four letters `arm1`, `arm2`, `arm3`, and
`arm4`; raw block zero has no generator.  `terminalJAlphaRun` reads a word
left to right, and `terminalJAlphaWordState` starts it at the checked LLHHL
base.  Every returned state carries its exact cover invariants by
construction.

Two length-level facts are promoted:

```text
(terminalJAlphaWordState word).a0 = 2

(terminalJAlphaWordState (replicate steps arm4)).armLengths
  = [2,2,3,3,24+32*steps].
```

The second equality identifies the pure fourth-generator words with the
already formalized `J` ray at raw-profile level.  A separate general theorem
turning syntactic occurrence of `arm1`, `arm2`, or `arm3` into old-family or
residual nonmembership was intentionally not added: that would exceed the
requested length-metadata boundary and the paper separations remain
authority-inert.

Raw word states need not be sorted.  `MixedAlphaArm` keeps each length paired
with its realizing block, `mergeSort` orders those decorated arms by length,
and `MixedAlphaSortedInterpretation` proves the sorted five-element shape and
whole-block permutation.  The final exported conclusions are:

```text
topFivePathCover_terminalJAlphaWord
  (word : List TerminalJAlphaGenerator) :
  TopFivePathCover (terminalJAlphaWordState word).sortedSpider

terminalJAlphaWord_hubZeroGraceful
  (word : List TerminalJAlphaGenerator) :
  exists certificate,
    IsHubZeroGraceful
      (terminalJAlphaWordState word).sortedSpider certificate.
```

These quantify over every finite generator order, not only four rays or the
fixed-order four-parameter slice.

## Audit and falsification probes

`TopFiveTerminalJAlphaForestAudit.lean` checks:

- the complete literal base, seam vector, and `LLHHL` orientation vector;
- all four singleton generators, with raw profiles
  `(2,30,3,3,24)`, `(2,2,29,3,24)`, `(2,2,3,27,24)`, and
  `(2,2,3,3,56)` and their exact cut/seam updates;
- the mixed words `12` and `4213`, whose raw/sorted profiles are respectively
  `(2,30,57,3,24)/(2,3,24,30,57)` and
  `(2,120,61,235,56)/(2,56,61,120,235)`;
- quantified sorted-cover and hub-zero theorem instances;
- five label-preserving final-pair mutations, one in each base block, all of
  which fail the combined top-five-head/internal-difference range; and
- the wrong high orientation on low block one and wrong low orientation on
  high block two, both of which fail their exact leaf equations.

The two concrete sorted-list probes are explicit kernel proofs.  Each combines
the checked raw-length equality with `sortedArms_perm`,
`sortedArms_pairwise`, a finite `List.Perm` proof, and antisymmetry of `Nat.le`.
They use neither native evaluation nor an external computation oracle.

## Clean builds and axiom audit

Both retained source files passed direct compilation with warnings promoted
to errors:

```text
lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/TopFiveTerminalJAlphaForest.lean

lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/TopFiveTerminalJAlphaForestAudit.lean
```

A separate source-only copy excluded every inherited `.lake` directory and
ran

```text
lake build -KwarningAsError=true \
  ProofGraphSpiderUniversal.TopFiveTerminalJAlphaForestAudit
```

from

```text
/tmp/proofgraph-terminal-j-forest-kernel-isolated-yaMZXX/
  spider_universal_lean_pack
```

It rebuilt all 18 jobs successfully.  SHA-256 comparison confirmed that both
Lean files in the isolated workspace were byte-identical to the retained
files.

The audit's `#print axioms` surface reports only the standard inherited Lean
dependencies `propext`, `Classical.choice`, and `Quot.sound`; the canonical
sorted interpretation itself does not require `Classical.choice`.  A source
scan of both retained Lean files found no `native_decide`, `sorry`, `admit`,
declared `axiom`, or `unsafe` definition.  The repository's exact isolated
source-surface and authority-boundary test passes, and `git diff --check`
passes for both new Lean files and this report.

## Exact nonclaims

No declaration mentions or proves membership in `R`, separation from
Walecki/`F`/`E`/`G`/`H`/`K`/`L`, a typed-frontier successor, an inverse normal
form, or exhaustion of either terminal stratum.  In particular, the forest
preserves its parity class and does not cover every profile with `a0=2` or
with `a0=a1=3`.  The five-arm hub-zero premise and universal six-arm theorem
remain open.

## Frozen outputs

| Path | Bytes | SHA-256 |
|---|---:|---|
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveTerminalJAlphaForest.lean` | 68,300 | `a20e9af11f79ef6f554621a34c45b53c8f955b2eacf06fb7b675cab5761cbef8` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveTerminalJAlphaForestAudit.lean` | 8,548 | `1919dfcaad9358d7b2e151095668dd6067f83c4b1bdddfb24a0dc8bac29e35e1` |

The report's own hash is recorded externally after freezing to avoid a
self-referential digest.
