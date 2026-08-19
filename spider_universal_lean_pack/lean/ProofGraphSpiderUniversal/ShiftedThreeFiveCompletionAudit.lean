import ProofGraphSpiderUniversal.ShiftedThreeFiveCompletion

/-!
# Audit surface for shifted `(3,5,e)` completion
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

#check shiftedThreeFiveStartThreeFiniteBlock
#check shiftedThreeFiveStartThreeLowAlphaBase
#check shiftedThreeFive_startThree_all
#check twoThreeThreeFiveSpider
#check twoThreeThreeFiveSpider_armLengths
#check twoThreeThreeFiveSpider_edgeCount
#check twoThreeThreeFive_hubZero_all
#check alphaGapShiftedThreeArmCertificate
#check rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm
#check twoThreeAlphaCore

/-! ## Finite boundaries -/

example : Nonempty (ShiftedThreeArmBlock 3 5 5 2) :=
  shiftedThreeFive_startThree_all 5 (by decide)

example : Nonempty (ShiftedThreeArmBlock 3 5 14 2) :=
  shiftedThreeFive_startThree_all 14 (by decide)

example :
    (shiftedThreeFiveStartThreeFiniteBlock 5 (by decide) (by decide)).arm0 =
      [13,3,14] := rfl

example :
    (shiftedThreeFiveStartThreeFiniteBlock 14 (by decide) (by decide)).arm2 =
      [22,5,16,4,18,10,12,15,8,17,21,3,24,9] := rfl

/-! ## Exact first tail value `e=15` -/

def shiftedThreeFiveAuditEndpointSixSeven : List Nat :=
  interiorEndpointReflect 7 (endpointSixBaseCertificate 7)

theorem shiftedThreeFiveAuditEndpointSixSeven_isInterior :
    IsInteriorEndpointGracefulPermutation 7 0
      shiftedThreeFiveAuditEndpointSixSeven := by
  have fixed := endpointSixBaseCertificate_isGraceful 7
    (by decide) (by decide)
  have reflected := interiorEndpointReflect_isGraceful fixed
  simpa [shiftedThreeFiveAuditEndpointSixSeven] using reflected

def shiftedThreeFiveAuditFifteen : ShiftedThreeArmBlock 3 5 15 2 :=
  shiftedThreeFiveStartThreeLowAlphaBase.extendArm2Low
    (seam := 7) (extension := 7) (by decide) (by decide) (by decide)
    shiftedThreeFiveAuditEndpointSixSeven
    shiftedThreeFiveAuditEndpointSixSeven_isInterior (by rfl)

example : shiftedThreeFiveAuditEndpointSixSeven = [0,6,1,5,2,4,3] := rfl

example : shiftedThreeFiveAuditFifteen.arm0 = [22,5,25] := rfl

example : shiftedThreeFiveAuditFifteen.arm1 = [23,4,20,6,24] := rfl

example : shiftedThreeFiveAuditFifteen.arm2 =
    [21,8,19,7,17,9,18,3,10,16,11,15,12,14,13] := rfl

example :
    ExactRange
      ([shiftedThreeFiveAuditFifteen.arm0,
        shiftedThreeFiveAuditFifteen.arm1,
        shiftedThreeFiveAuditFifteen.arm2].flatten) 3 23 :=
  shiftedThreeFiveAuditFifteen.labelsExact

example :
    ExactRange
      ([pathDifferences 0 shiftedThreeFiveAuditFifteen.arm0,
        pathDifferences 0 shiftedThreeFiveAuditFifteen.arm1,
        pathDifferences 0 shiftedThreeFiveAuditFifteen.arm2].flatten) 1 23 :=
  shiftedThreeFiveAuditFifteen.differencesExact

/-! ## Full five-arm boundaries and large probe -/

example : (twoThreeThreeFiveSpider 5 (by decide)).armLengths =
    [2,3,3,5,5] := rfl

example : (twoThreeThreeFiveSpider 1000 (by decide)).armLengths =
    [2,3,3,5,1000] := rfl

example : (twoThreeThreeFiveSpider 5 (by decide)).edgeCount = 18 := by
  exact twoThreeThreeFiveSpider_edgeCount 5 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful (twoThreeThreeFiveSpider 5 (by decide)) certificate :=
  twoThreeThreeFive_hubZero_all 5 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful (twoThreeThreeFiveSpider 15 (by decide)) certificate :=
  twoThreeThreeFive_hubZero_all 15 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful
      (twoThreeThreeFiveSpider 1000 (by decide)) certificate :=
  twoThreeThreeFive_hubZero_all 1000 (by decide)

/-! ## Mutation probes -/

example :
    checkExactRange
      ([[13,3,14], [9,6,7,5,11], [12,4,8,15,15]].flatten) 3 13 =
      false := rfl

example :
    checkExactRange
      ([pathDifferences 0 [3,13,14],
        pathDifferences 0 [9,6,7,5,11],
        pathDifferences 0 [12,4,8,15,10]].flatten) 1 13 = false := rfl

example : ¬ AlphaAcrossCut 8 (0 :: [14,8,12,7,10,9,11,3]) := by
  simp [AlphaAcrossCut, CrossesAlphaCut]

example : ¬ AlphaAcrossCut 10 (0 :: [14,8,12,7,10,9,11,3]) := by
  simp [AlphaAcrossCut, CrossesAlphaCut]

example :
    absDiff (shiftedAlphaRaiseValue 9 7 3) (9 + 1 + 1) ≠ 7 := by
  decide

example :
    checkExactRange
      (consecutiveAbsDifferences [0,6,1,5,2,3,4]) 1 6 = false := rfl

#print axioms shiftedThreeFiveStartThreeFiniteBlock
#print axioms shiftedThreeFiveStartThreeLowAlphaBase
#print axioms shiftedThreeFive_startThree_all
#print axioms twoThreeThreeFiveSpider_armLengths
#print axioms twoThreeThreeFiveSpider_edgeCount
#print axioms twoThreeThreeFive_hubZero_all
#print axioms shiftedThreeFiveAuditFifteen

end ProofGraphSpiderUniversal
