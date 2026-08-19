import ProofGraphSpiderUniversal.ShiftedTwoSixAlternatingCompletion

/-! # Audit surface for the alternating start-four completion -/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

#check alphaGapAlternatingFiveArmSpider
#check alphaGapAlternatingCertificate
#check rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm_alternating
#check shiftedTwoSixStartFourFiniteBlock
#check shiftedTwoSixStartFourHighAlphaBase
#check shiftedTwoSix_startFour_all
#check twoTwoFourSixSpider
#check twoTwoFourSixSpider_armLengths
#check twoTwoFourSixSpider_edgeCount
#check twoTwoFourSix_hubZero_all

/-! ## Alternating order and finite boundaries -/

def shiftedTwoSixAlternatingAuditSix : ShiftedThreeArmBlock 2 6 6 3 :=
  shiftedTwoSixStartFourFiniteBlock 6 (by decide) (by decide)

example :
    (alphaGapAlternatingCertificate
      twoFourAlphaCore shiftedTwoSixAlternatingAuditSix).labels =
      [0,19,1,14,10,20,3,18,2,12,7,9,15,4,11,13,5,8,17,16,6] := rfl

example :
    (alphaGapAlternatingFiveArmSpider 2 2 4 6 6
      (by decide) (by decide) (by decide) (by decide) (by decide)).armLengths =
      [2,2,4,6,6] := rfl

example : Nonempty (ShiftedThreeArmBlock 2 6 6 3) :=
  shiftedTwoSix_startFour_all 6 (by decide)

example : Nonempty (ShiftedThreeArmBlock 2 6 29 3) :=
  shiftedTwoSix_startFour_all 29 (by decide)

example : shiftedTwoSixAlternatingAuditSix.arm0 = [14,10] := rfl

example :
    (shiftedTwoSixStartFourFiniteBlock 29 (by decide) (by decide)).arm2 =
      [36,5,33,18,20,26,12,31,7,34,4,38,9,29,19,23,16,27,11,
       32,6,39,40,8,30,13,25,17,22] := rfl

/-! ## Exact first tail e=30 -/

def shiftedTwoSixAuditEndpointTwelveThirteen : List Nat :=
  endpointTwelveBaseCertificate 13

theorem shiftedTwoSixAuditEndpointTwelveThirteen_isInterior :
    IsInteriorEndpointGracefulPermutation 13 12
      shiftedTwoSixAuditEndpointTwelveThirteen := by
  have graceful := endpointTwelveBaseCertificate_isGraceful 13
    (by decide) (by decide)
  simpa [shiftedTwoSixAuditEndpointTwelveThirteen,
    IsEndpointTwelveGracefulPermutation,
    IsInteriorEndpointGracefulPermutation] using graceful

def shiftedTwoSixAuditThirty : ShiftedThreeArmBlock 2 6 30 3 :=
  shiftedTwoSixStartFourHighAlphaBase.extendArm2High
    (seam := 13) (extension := 13) (by decide) (by decide)
    shiftedTwoSixAuditEndpointTwelveThirteen
    shiftedTwoSixAuditEndpointTwelveThirteen_isInterior (by rfl)

example : shiftedTwoSixAuditEndpointTwelveThirteen =
    [12,0,11,1,10,2,9,3,8,4,7,5,6] := rfl

example : shiftedTwoSixAuditThirty.arm0 = [35,5] := rfl

example : shiftedTwoSixAuditThirty.arm1 = [37,8,39,6,40,4] := rfl

example : shiftedTwoSixAuditThirty.arm2 =
    [38,10,30,13,34,11,33,7,32,14,29,15,31,12,36,9,41,
     28,16,27,17,26,18,25,19,24,20,23,21,22] := rfl

example :
    ExactRange
      ([shiftedTwoSixAuditThirty.arm0,
        shiftedTwoSixAuditThirty.arm1,
        shiftedTwoSixAuditThirty.arm2].flatten) 4 38 :=
  shiftedTwoSixAuditThirty.labelsExact

example :
    ExactRange
      ([pathDifferences 0 shiftedTwoSixAuditThirty.arm0,
        pathDifferences 0 shiftedTwoSixAuditThirty.arm1,
        pathDifferences 0 shiftedTwoSixAuditThirty.arm2].flatten) 1 38 :=
  shiftedTwoSixAuditThirty.differencesExact

/-! ## Complete five-arm ray -/

example : (twoTwoFourSixSpider 6 (by decide)).armLengths =
    [2,2,4,6,6] := rfl

example : (twoTwoFourSixSpider 1000 (by decide)).armLengths =
    [2,2,4,6,1000] := rfl

example : (twoTwoFourSixSpider 1000 (by decide)).edgeCount = 1014 := by
  exact twoTwoFourSixSpider_edgeCount 1000 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful (twoTwoFourSixSpider 6 (by decide)) certificate :=
  twoTwoFourSix_hubZero_all 6 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful (twoTwoFourSixSpider 30 (by decide)) certificate :=
  twoTwoFourSix_hubZero_all 30 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful
      (twoTwoFourSixSpider 1000 (by decide)) certificate :=
  twoTwoFourSix_hubZero_all 1000 (by decide)

/-! ## Mutation probes -/

example :
    checkExactRange
      ([[14,10], [12,7,9,15,4,11], [13,5,8,17,16,16]].flatten)
        4 14 = false := rfl

example :
    checkExactRange
      ([pathDifferences 0 [10,14],
        pathDifferences 0 [12,7,9,15,4,11],
        pathDifferences 0 [13,5,8,17,16,6]].flatten) 1 14 = false := rfl

example : ¬ AlphaAcrossCut 14
    (0 :: [25,10,17,13,21,11,20,7,19,14,16,15,18,12,23,9,28]) := by
  simp [AlphaAcrossCut, CrossesAlphaCut]

example : ¬ AlphaAcrossCut 16
    (0 :: [25,10,17,13,21,11,20,7,19,14,16,15,18,12,23,9,28]) := by
  simp [AlphaAcrossCut, CrossesAlphaCut]

example :
    absDiff (shiftedAlphaRaiseValue 15 13 28) (15 + 1 + 11) ≠ 13 := by
  decide

example :
    checkExactRange
      (consecutiveAbsDifferences [0,12,11,1,10,2,9,3,8,4,7,5,6])
        1 12 = false := rfl

example :
    [2,4,2,6,6] ≠
      (alphaGapAlternatingFiveArmSpider 2 2 4 6 6
        (by decide) (by decide) (by decide) (by decide) (by decide)).armLengths := by
  decide

#print axioms alphaGapAlternatingCertificate
#print axioms rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm_alternating
#print axioms shiftedTwoSixStartFourFiniteBlock
#print axioms shiftedTwoSixStartFourHighAlphaBase
#print axioms shiftedTwoSix_startFour_all
#print axioms twoTwoFourSix_hubZero_all
#print axioms shiftedTwoSixAuditThirty

end ProofGraphSpiderUniversal
