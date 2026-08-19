import ProofGraphSpiderUniversal.ShiftedThreeArmSixBlockPacking

/-!
# Audit surface for six-block shifted three-arm packing

The audit checks the public witness/transport API, reconstructs the reviewed
LOW and HIGH examples, and rejects independent label-packing,
difference-packing, and alpha-crossing mutations.  It creates no ProofGraph
authority.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

#check EndpointAlphaPathWitness
#check sixBlockTranslate
#check sixBlockTranslateArm
#check sixBlockOffset
#check sixBlockTranslateArm_head
#check EndpointAlphaPathWitness.translatedLabelsPerm
#check sixBlockTranslate_absDiff
#check sixBlockTranslate_consecutiveAbsDifferences
#check EndpointAlphaPathWitness.translatedInternalDifferencesPerm
#check sixBlockLabelIntervals
#check sixBlockDifferenceIntervals
#check SixBlockLabelPacking
#check SixBlockDifferencePacking
#check ShiftedThreeArmBlock
#check shiftedThreeArmBlock_of_sixBlockPacking
#check exists_shiftedThreeArmBlock_of_sixBlockPacking

/-! ## Reviewed LOW example `(4,6,8;0)` -/

def auditLowPath0 : EndpointAlphaPathWitness 4 2 1 where
  values := [1, 2, 0, 3]
  ellPositive := by decide
  ellLt := by decide
  length := rfl
  head := rfl
  labelsExact := checkExactRange_sound _ _ _ rfl
  acrossCut := by simp [AlphaAcrossCut, CrossesAlphaCut]
  internalDifferencesExact := checkExactRange_sound _ _ _ rfl

def auditLowPath1 : EndpointAlphaPathWitness 6 3 3 where
  values := [3, 2, 4, 1, 5, 0]
  ellPositive := by decide
  ellLt := by decide
  length := rfl
  head := rfl
  labelsExact := checkExactRange_sound _ _ _ rfl
  acrossCut := by simp [AlphaAcrossCut, CrossesAlphaCut]
  internalDifferencesExact := checkExactRange_sound _ _ _ rfl

def auditLowPath2 : EndpointAlphaPathWitness 8 4 7 where
  values := [7, 0, 6, 1, 5, 2, 4, 3]
  ellPositive := by decide
  ellLt := by decide
  length := rfl
  head := rfl
  labelsExact := checkExactRange_sound _ _ _ rfl
  acrossCut := by simp [AlphaAcrossCut, CrossesAlphaCut]
  internalDifferencesExact := checkExactRange_sound _ _ _ rfl

def auditLowBlock : ShiftedThreeArmBlock 4 6 8 0 :=
  shiftedThreeArmBlock_of_sixBlockPacking
    (low0 := 5) (high0 := 13)
    (low1 := 7) (high1 := 10)
    (low2 := 1) (high2 := 15)
    auditLowPath0 auditLowPath1 auditLowPath2
    (by decide) (by decide) (by decide)
    (by
      unfold SixBlockLabelPacking
      exact checkExactRange_sound _ _ _ rfl)
    (by
      unfold SixBlockDifferencePacking
      exact checkExactRange_sound _ _ _ rfl)

example : auditLowBlock.arm0 = [6, 13, 5, 14] := rfl
example : auditLowBlock.arm1 = [10, 9, 11, 8, 12, 7] := rfl
example : auditLowBlock.arm2 = [18, 1, 17, 2, 16, 3, 15, 4] := rfl

example :
    ExactRange
      ([auditLowBlock.arm0, auditLowBlock.arm1,
        auditLowBlock.arm2].flatten) 1 18 :=
  auditLowBlock.labelsExact

example :
    ExactRange
      ([pathDifferences 0 auditLowBlock.arm0,
        pathDifferences 0 auditLowBlock.arm1,
        pathDifferences 0 auditLowBlock.arm2].flatten) 1 18 :=
  auditLowBlock.differencesExact

/-! ## Reviewed HIGH example `(5,5,5;4)` -/

def auditHighPath0 : EndpointAlphaPathWitness 5 3 2 where
  values := [2, 3, 1, 4, 0]
  ellPositive := by decide
  ellLt := by decide
  length := rfl
  head := rfl
  labelsExact := checkExactRange_sound _ _ _ rfl
  acrossCut := by simp [AlphaAcrossCut, CrossesAlphaCut]
  internalDifferencesExact := checkExactRange_sound _ _ _ rfl

def auditHighPath1 : EndpointAlphaPathWitness 5 3 0 where
  values := [0, 4, 1, 3, 2]
  ellPositive := by decide
  ellLt := by decide
  length := rfl
  head := rfl
  labelsExact := checkExactRange_sound _ _ _ rfl
  acrossCut := by simp [AlphaAcrossCut, CrossesAlphaCut]
  internalDifferencesExact := checkExactRange_sound _ _ _ rfl

def auditHighPath2 : EndpointAlphaPathWitness 5 2 4 where
  values := [4, 0, 3, 1, 2]
  ellPositive := by decide
  ellLt := by decide
  length := rfl
  head := rfl
  labelsExact := checkExactRange_sound _ _ _ rfl
  acrossCut := by simp [AlphaAcrossCut, CrossesAlphaCut]
  internalDifferencesExact := checkExactRange_sound _ _ _ rfl

def auditHighBlock : ShiftedThreeArmBlock 5 5 5 4 :=
  shiftedThreeArmBlock_of_sixBlockPacking
    (low0 := 8) (high0 := 16)
    (low1 := 5) (high1 := 18)
    (low2 := 11) (high2 := 13)
    auditHighPath0 auditHighPath1 auditHighPath2
    (by decide) (by decide) (by decide)
    (by
      unfold SixBlockLabelPacking
      exact checkExactRange_sound _ _ _ rfl)
    (by
      unfold SixBlockDifferencePacking
      exact checkExactRange_sound _ _ _ rfl)

example : auditHighBlock.arm0 = [10, 16, 9, 17, 8] := rfl
example : auditHighBlock.arm1 = [5, 19, 6, 18, 7] := rfl
example : auditHighBlock.arm2 = [15, 11, 14, 12, 13] := rfl

example :
    ExactRange
      ([auditHighBlock.arm0, auditHighBlock.arm1,
        auditHighBlock.arm2].flatten) 5 15 :=
  auditHighBlock.labelsExact

example :
    ExactRange
      ([pathDifferences 0 auditHighBlock.arm0,
        pathDifferences 0 auditHighBlock.arm1,
        pathDifferences 0 auditHighBlock.arm2].flatten) 1 15 :=
  auditHighBlock.differencesExact

/-! ## Mutation probes -/

/- Moving one LOW-example high-block start down duplicates label `12` and
removes label `14`. -/
example :
    checkExactRange
      (sixBlockLabelIntervals
        4 2 5 12 6 3 7 10 8 4 1 15) 1 18 = false := rfl

/- Changing the first prescribed root from canonical label `1` to `0`
duplicates root difference `5` and removes root difference `6`. -/
example :
    checkExactRange
      (sixBlockDifferenceIntervals
        4 2 5 13 0 6 3 7 10 3 8 4 1 15 7) 1 18 = false := rfl

/- A label-preserving local permutation can destroy the alpha crossing
condition even though it keeps the same canonical labels. -/
example : ¬ AlphaAcrossCut 1 [1, 0, 2, 3] := by
  simp [AlphaAcrossCut, CrossesAlphaCut]

example :
    checkExactRange (consecutiveAbsDifferences [1, 0, 2, 3]) 1 3 = false :=
  rfl

#print axioms EndpointAlphaPathWitness.translatedLabelsPerm
#print axioms sixBlockTranslate_absDiff
#print axioms sixBlockTranslate_consecutiveAbsDifferences
#print axioms EndpointAlphaPathWitness.translatedInternalDifferencesPerm
#print axioms shiftedThreeArmBlock_of_sixBlockPacking
#print axioms exists_shiftedThreeArmBlock_of_sixBlockPacking

end ProofGraphSpiderUniversal
