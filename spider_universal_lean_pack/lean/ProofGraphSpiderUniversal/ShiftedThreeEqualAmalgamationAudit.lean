import ProofGraphSpiderUniversal.ShiftedThreeEqualAmalgamation

/-!
# Audit surface for shifted three-equal-arm amalgamation

This file checks the public API, exercises both endpoint boundaries, records
the depth-parity convention, and includes negative probes that reject a
one-position parity swap.  It creates no ProofGraph authority.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

#check ShiftedThreeEqualBlock
#check shiftedThreeArm0
#check shiftedThreeArm1
#check shiftedThreeArm2
#check shiftedThreeEqualBlock_of_endpoint
#check exists_shiftedThreeEqualBlock_of_endpoint
#check oddDepthLabels
#check evenDepthLabels
#check RootZeroAlphaTwoArmCarrier
#check alphaGapFiveArmSpider
#check alphaGapAmalgamationCertificate
#check rootZeroAlphaTwoArm_amalgamate_shiftedThree
#check endpointTwoBaseCertificate
#check endpointTwoBaseCertificate_isGraceful
#check endpointTwoGraceful_all
#check endpointNMinusThreeGraceful_all
#check diagonalP7Core
#check diagonalThreeSpider
#check diagonalThree_hubZero_all

example : oddDepthLabels [6, 1, 5] = [6, 5] := rfl
example : evenDepthLabels [6, 1, 5] = [1] := rfl
example : oddDepthLabels [3, 2, 4] = [3, 4] := rfl
example : evenDepthLabels [3, 2, 4] = [2] := rfl

/- A one-position parity swap on the first arm is rejected both by the
explicit low/high partitions and by the crossing predicate. -/
example :
    checkExactRange
      (0 :: (evenDepthLabels [1, 6, 5] ++ evenDepthLabels [3, 2, 4]))
      0 3 = false := rfl

example :
    checkExactRange
      (oddDepthLabels [1, 6, 5] ++ oddDepthLabels [3, 2, 4])
      3 4 = false := rfl

example : ¬ AlphaAcrossCut 2 (0 :: [1, 6, 5]) := by
  simp [AlphaAcrossCut, CrossesAlphaCut]

example :
    IsInteriorEndpointGracefulPermutation 5 2 [2, 1, 3, 0, 4] :=
  ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

def auditShiftedFiveThreeBlock : ShiftedThreeEqualBlock 5 3 :=
  shiftedThreeEqualBlock_of_endpoint (values := [2, 1, 3, 0, 4])
    5 3 (by decide) (by decide) (by decide)
    ⟨rfl, checkExactRange_sound _ _ _ rfl,
      checkExactRange_sound _ _ _ rfl⟩

example : auditShiftedFiveThreeBlock.arm0.length = 5 :=
  auditShiftedFiveThreeBlock.length0

example :
    ExactRange
      ([auditShiftedFiveThreeBlock.arm0, auditShiftedFiveThreeBlock.arm1,
        auditShiftedFiveThreeBlock.arm2].flatten) 3 15 :=
  auditShiftedFiveThreeBlock.labelsExact

example :
    ExactRange
      ([pathDifferences 0 auditShiftedFiveThreeBlock.arm0,
        pathDifferences 0 auditShiftedFiveThreeBlock.arm1,
        pathDifferences 0 auditShiftedFiveThreeBlock.arm2].flatten) 1 15 :=
  auditShiftedFiveThreeBlock.differencesExact

example :
    ∃ values : List Nat,
      IsInteriorEndpointGracefulPermutation 3 0 values :=
  endpointNMinusThreeGraceful_all 3 (by decide)

example :
    ∃ values : List Nat,
      IsInteriorEndpointGracefulPermutation 100 97 values :=
  endpointNMinusThreeGraceful_all 100 (by decide)

example :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (diagonalThreeSpider 3 (by decide)) certificate :=
  diagonalThree_hubZero_all 3 (by decide)

example :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (diagonalThreeSpider 100 (by decide)) certificate :=
  diagonalThree_hubZero_all 100 (by decide)

#print axioms shiftedThreeEqualBlock_of_endpoint
#print axioms exists_shiftedThreeEqualBlock_of_endpoint
#print axioms rootZeroAlphaTwoArm_amalgamate_shiftedThree
#print axioms endpointTwoGraceful_all
#print axioms endpointNMinusThreeGraceful_all
#print axioms diagonalThree_hubZero_all

end ProofGraphSpiderUniversal
