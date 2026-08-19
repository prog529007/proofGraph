import ProofGraphSpiderUniversal.TopFiveZipperAll

/-!
# Generic sorted interpretation of every alpha-zipper word

The alpha recurrence is indexed by five raw arm slots.  A mixed generator
word need not leave those slots in nondecreasing length order.  This module
sorts *decorated arms*--each arm length travels together with its exact label
block--and promotes the resulting five blocks through the whole-block
reordering bridge from `TopFiveZipperAll`.

The result covers exactly the finite words generated from the checked alpha
base.  It does not identify those words with the full residual and does not
assert the universal spider theorem.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Decorated arms and whole-record sorting -/

/-- One raw alpha arm together with the exact block that realizes it. -/
structure AlphaZipperArm where
  length : Nat
  block : List Nat
  blockLength : block.length = length
  nontrivial : 2 ≤ length

/-- The five raw arms of a state, retaining the block/length dependency. -/
def AlphaZipperState.arms (state : AlphaZipperState) : List AlphaZipperArm :=
  [ { length := state.a0
      block := state.data.block0
      blockLength := state.data.length0
      nontrivial := state.nontrivial0 },
    { length := state.a1
      block := state.data.block1
      blockLength := state.data.length1
      nontrivial := state.nontrivial1 },
    { length := state.a2
      block := state.data.block2
      blockLength := state.data.length2
      nontrivial := state.nontrivial2 },
    { length := state.a3
      block := state.data.block3
      blockLength := state.data.length3
      nontrivial := state.nontrivial3 },
    { length := state.a4
      block := state.data.block4
      blockLength := state.data.length4
      nontrivial := state.nontrivial4 } ]

/-- Boolean nondecreasing comparison on decorated arm lengths. -/
def alphaZipperArmLE (left right : AlphaZipperArm) : Bool :=
  decide (left.length ≤ right.length)

/-- Sort the five decorated arms by length. -/
def AlphaZipperState.sortedArms (state : AlphaZipperState) :
    List AlphaZipperArm :=
  state.arms.mergeSort alphaZipperArmLE

/-- Sorting preserves exactly the five decorated arms. -/
theorem AlphaZipperState.sortedArms_perm (state : AlphaZipperState) :
    state.sortedArms.Perm state.arms := by
  exact List.mergeSort_perm state.arms alphaZipperArmLE

/-- The sorted decorated arms are pairwise nondecreasing in length. -/
theorem AlphaZipperState.sortedArms_pairwise (state : AlphaZipperState) :
    state.sortedArms.Pairwise
      (fun left right => left.length ≤ right.length) := by
  have sortedBoolean := List.pairwise_mergeSort
    (le := alphaZipperArmLE)
    (fun left middle right leftMiddle middleRight => by
      simp only [alphaZipperArmLE, decide_eq_true_eq] at leftMiddle middleRight ⊢
      exact Nat.le_trans leftMiddle middleRight)
    (fun left right => by
      simp only [alphaZipperArmLE, Bool.or_eq_true, decide_eq_true_eq]
      exact Nat.le_total left.length right.length)
    state.arms
  simpa [AlphaZipperState.sortedArms, alphaZipperArmLE] using sortedBoolean

private theorem alphaZipperSortedArms_length (state : AlphaZipperState) :
    state.sortedArms.length = 5 := by
  rw [state.sortedArms_perm.length_eq]
  rfl

/-! ## Dependent five-element extraction -/

private theorem alphaZipperArmBlocks_perm
    (state : AlphaZipperState) :
    (state.sortedArms.map AlphaZipperArm.block).Perm
      [state.data.block0, state.data.block1, state.data.block2,
        state.data.block3, state.data.block4] := by
  simpa [AlphaZipperState.arms] using
    state.sortedArms_perm.map AlphaZipperArm.block

private theorem alphaZipperSortedEdgeCount
    (state : AlphaZipperState)
    (arm0 arm1 arm2 arm3 arm4 : AlphaZipperArm)
    (sortedShape : state.sortedArms = [arm0, arm1, arm2, arm3, arm4]) :
    rawFiveEdgeCount arm0.length arm1.length arm2.length arm3.length
        arm4.length =
      rawFiveEdgeCount state.a0 state.a1 state.a2 state.a3 state.a4 := by
  have blockOrder := alphaZipperArmBlocks_perm state
  rw [sortedShape] at blockOrder
  simp only [List.map_cons, List.map_nil] at blockOrder
  have flattenedLength := blockOrder.flatten.length_eq
  simp only [List.flatten_cons, List.flatten_nil, List.append_nil,
    List.length_append] at flattenedLength
  have length0 := arm0.blockLength
  have length1 := arm1.blockLength
  have length2 := arm2.blockLength
  have length3 := arm3.blockLength
  have length4 := arm4.blockLength
  have rawLength0 := state.data.length0
  have rawLength1 := state.data.length1
  have rawLength2 := state.data.length2
  have rawLength3 := state.data.length3
  have rawLength4 := state.data.length4
  simp only [rawFiveEdgeCount]
  omega

private def alphaZipperInterpretationOfFive
    (state : AlphaZipperState)
    (arm0 arm1 arm2 arm3 arm4 : AlphaZipperArm)
    (sortedShape : state.sortedArms = [arm0, arm1, arm2, arm3, arm4])
    (ordered01 : arm0.length ≤ arm1.length)
    (ordered12 : arm1.length ≤ arm2.length)
    (ordered23 : arm2.length ≤ arm3.length)
    (ordered34 : arm3.length ≤ arm4.length) :
    AlphaZipperSortedInterpretation state := by
  let spider := alphaProfileSpider
    arm0.length arm1.length arm2.length arm3.length arm4.length
    arm0.nontrivial arm1.nontrivial arm2.nontrivial arm3.nontrivial
    arm4.nontrivial ordered01 ordered12 ordered23 ordered34
  refine {
    spider := spider
    block0 := arm0.block
    block1 := arm1.block
    block2 := arm2.block
    block3 := arm3.block
    block4 := arm4.block
    blockOrder := ?_
    edgeCount := ?_
    length0 := ?_
    length1 := ?_
    length2 := ?_
    length3 := ?_
    length4 := ?_
  }
  · have blocks := alphaZipperArmBlocks_perm state
    rw [sortedShape] at blocks
    simpa using blocks
  · have count := alphaZipperSortedEdgeCount state arm0 arm1 arm2 arm3 arm4
      sortedShape
    simpa [spider, alphaProfileSpider, FiveArmSpider.edgeCount,
      FiveArmSpider.armLengths, rawFiveEdgeCount] using count
  · simpa [spider, alphaProfileSpider] using arm0.blockLength
  · simpa [spider, alphaProfileSpider] using arm1.blockLength
  · simpa [spider, alphaProfileSpider] using arm2.blockLength
  · simpa [spider, alphaProfileSpider] using arm3.blockLength
  · simpa [spider, alphaProfileSpider] using arm4.blockLength

/-- Every raw alpha state has a canonical sorted whole-block interpretation. -/
def AlphaZipperState.sortedInterpretation (state : AlphaZipperState) :
    AlphaZipperSortedInterpretation state := by
  have lengthFive := alphaZipperSortedArms_length state
  have sorted := state.sortedArms_pairwise
  generalize shape : state.sortedArms = arms at lengthFive sorted
  cases arms with
  | nil => simp at lengthFive
  | cons arm0 tail0 =>
      cases tail0 with
      | nil => simp at lengthFive
      | cons arm1 tail1 =>
          cases tail1 with
          | nil => simp at lengthFive
          | cons arm2 tail2 =>
              cases tail2 with
              | nil => simp at lengthFive
              | cons arm3 tail3 =>
                  cases tail3 with
                  | nil => simp at lengthFive
                  | cons arm4 tail4 =>
                      cases tail4 with
                      | nil =>
                          simp only [List.pairwise_cons, List.mem_cons,
                            List.not_mem_nil,
                            or_false, forall_eq_or_imp, forall_eq] at sorted
                          exact alphaZipperInterpretationOfFive state
                            arm0 arm1 arm2 arm3 arm4 shape
                            sorted.1.1 sorted.2.1.1 sorted.2.2.1.1
                            sorted.2.2.2.1
                      | cons arm5 tail5 => simp at lengthFive

/-- The sorted spider canonically represented by a raw alpha state. -/
def AlphaZipperState.sortedSpider (state : AlphaZipperState) : FiveArmSpider :=
  state.sortedInterpretation.spider

/-- Exact top-five cover data for the canonical sorted interpretation. -/
def AlphaZipperState.sortedCover (state : AlphaZipperState) :
    TopFivePathCoverData state.sortedSpider :=
  state.sortedInterpretation.cover

/-- Every raw alpha state yields a top-five path cover after whole-arm sorting. -/
theorem AlphaZipperState.topFivePathCover_sorted (state : AlphaZipperState) :
    TopFivePathCover state.sortedSpider :=
  ⟨state.sortedCover⟩

/-- Every raw alpha state yields a hub-zero graceful sorted spider. -/
theorem AlphaZipperState.hubZeroGraceful_sorted (state : AlphaZipperState) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful state.sortedSpider certificate :=
  topFivePathCover_implies_hubZeroGraceful state.topFivePathCover_sorted

/-! ## Every finite generator word -/

/-- Every finite alpha-generator word has an exact sorted top-five cover. -/
theorem topFivePathCover_alphaWord (word : List AlphaZipperGenerator) :
    TopFivePathCover (alphaTopFiveWordState word).sortedSpider :=
  (alphaTopFiveWordState word).topFivePathCover_sorted

/-- Every finite alpha-generator word yields a hub-zero graceful sorted
five-arm spider. -/
theorem alphaWord_hubZeroGraceful (word : List AlphaZipperGenerator) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (alphaTopFiveWordState word).sortedSpider certificate :=
  (alphaTopFiveWordState word).hubZeroGraceful_sorted

end ProofGraphSpiderUniversal
