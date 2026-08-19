import ProofGraphSpiderUniversal.ShiftedFourFourStartFourCompletion

/-! # Audit surface for shifted (4,4,e) at start four -/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

#check shiftedFourFourStartFourFiniteBlock
#check shiftedFourFourStartFourHighAlphaBase
#check shiftedFourFour_startFour_all
#check twoFourFourFourSpider
#check twoFourFourFour_hubZero_all
#check threeFourFourFourSpider
#check threeFourFourFour_hubZero_all
#check endpointTwelveGracefulFamily_closed
#check twoFourAlphaCore
#check threeFourAlphaCore

/-! ## Finite boundaries -/

example : Nonempty (ShiftedThreeArmBlock 4 4 4 3) :=
  shiftedFourFour_startFour_all 4 (by decide)

example : Nonempty (ShiftedThreeArmBlock 4 4 29 3) :=
  shiftedFourFour_startFour_all 29 (by decide)

example :
    (shiftedFourFourStartFourFiniteBlock 4 (by decide) (by decide)).arm0 =
      [10,5,6,14] := rfl

example :
    (shiftedFourFourStartFourFiniteBlock 29 (by decide) (by decide)).arm2 =
      [35,10,28,15,23,21,16,27,11,32,6,39,40,8,30,13,
       25,19,22,29,9,38,4,34,7,31,12,26,17] := rfl

/-! ## Exact first tail e=30 -/

def shiftedFourFourStartFourAuditEndpointTwelveThirteen : List Nat :=
  endpointTwelveBaseCertificate 13

theorem shiftedFourFourStartFourAuditEndpointTwelveThirteen_isInterior :
    IsInteriorEndpointGracefulPermutation 13 12
      shiftedFourFourStartFourAuditEndpointTwelveThirteen := by
  have graceful := endpointTwelveBaseCertificate_isGraceful 13
    (by decide) (by decide)
  simpa [shiftedFourFourStartFourAuditEndpointTwelveThirteen,
    IsEndpointTwelveGracefulPermutation,
    IsInteriorEndpointGracefulPermutation] using graceful

def shiftedFourFourStartFourAuditThirty : ShiftedThreeArmBlock 4 4 30 3 :=
  shiftedFourFourStartFourHighAlphaBase.extendArm2High
    (seam := 13) (extension := 13) (by decide) (by decide)
    shiftedFourFourStartFourAuditEndpointTwelveThirteen
    shiftedFourFourStartFourAuditEndpointTwelveThirteen_isInterior (by rfl)

example : shiftedFourFourStartFourAuditEndpointTwelveThirteen =
    [12,0,11,1,10,2,9,3,8,4,7,5,6] := rfl

example : shiftedFourFourStartFourAuditThirty.arm0 = [34,9,40,4] := rfl

example : shiftedFourFourStartFourAuditThirty.arm1 = [37,8,35,5] := rfl

example : shiftedFourFourStartFourAuditThirty.arm2 =
    [38,10,36,13,29,15,30,12,32,11,33,14,31,7,39,6,41,
     28,16,27,17,26,18,25,19,24,20,23,21,22] := rfl

example :
    ExactRange
      ([shiftedFourFourStartFourAuditThirty.arm0,
        shiftedFourFourStartFourAuditThirty.arm1,
        shiftedFourFourStartFourAuditThirty.arm2].flatten) 4 38 :=
  shiftedFourFourStartFourAuditThirty.labelsExact

example :
    ExactRange
      ([pathDifferences 0 shiftedFourFourStartFourAuditThirty.arm0,
        pathDifferences 0 shiftedFourFourStartFourAuditThirty.arm1,
        pathDifferences 0 shiftedFourFourStartFourAuditThirty.arm2].flatten)
        1 38 :=
  shiftedFourFourStartFourAuditThirty.differencesExact

/-! ## Both five-arm rays -/

example : (twoFourFourFourSpider 4 (by decide)).armLengths =
    [2,4,4,4,4] := rfl

example : (threeFourFourFourSpider 4 (by decide)).armLengths =
    [3,4,4,4,4] := rfl

example : (twoFourFourFourSpider 1000 (by decide)).edgeCount = 1014 := by
  exact twoFourFourFourSpider_edgeCount 1000 (by decide)

example : (threeFourFourFourSpider 1000 (by decide)).edgeCount = 1015 := by
  exact threeFourFourFourSpider_edgeCount 1000 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful (twoFourFourFourSpider 4 (by decide)) certificate :=
  twoFourFourFour_hubZero_all 4 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful (twoFourFourFourSpider 30 (by decide)) certificate :=
  twoFourFourFour_hubZero_all 30 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful
      (twoFourFourFourSpider 1000 (by decide)) certificate :=
  twoFourFourFour_hubZero_all 1000 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful (threeFourFourFourSpider 4 (by decide)) certificate :=
  threeFourFourFour_hubZero_all 4 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful (threeFourFourFourSpider 30 (by decide)) certificate :=
  threeFourFourFour_hubZero_all 30 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful
      (threeFourFourFourSpider 1000 (by decide)) certificate :=
  threeFourFourFour_hubZero_all 1000 (by decide)

/-! ## Mutation probes -/

example :
    checkExactRange
      ([[10,5,6,14], [11,13,4,7], [12,8,15,15]].flatten)
        4 12 = false := rfl

example :
    checkExactRange
      ([pathDifferences 0 [5,10,6,14],
        pathDifferences 0 [11,13,4,7],
        pathDifferences 0 [12,8,15,9]].flatten) 1 12 = false := rfl

example : ¬ AlphaAcrossCut 14
    (0 :: [25,10,23,13,16,15,17,12,19,11,20,14,18,7,26,6,28]) := by
  simp [AlphaAcrossCut, CrossesAlphaCut]

example : ¬ AlphaAcrossCut 16
    (0 :: [25,10,23,13,16,15,17,12,19,11,20,14,18,7,26,6,28]) := by
  simp [AlphaAcrossCut, CrossesAlphaCut]

example :
    absDiff (shiftedAlphaRaiseValue 15 13 28) (15 + 1 + 11) ≠ 13 := by
  decide

example :
    checkExactRange
      (consecutiveAbsDifferences [0,12,11,1,10,2,9,3,8,4,7,5,6])
        1 12 = false := rfl

#print axioms shiftedFourFourStartFourFiniteBlock
#print axioms shiftedFourFourStartFourHighAlphaBase
#print axioms shiftedFourFour_startFour_all
#print axioms twoFourFourFour_hubZero_all
#print axioms threeFourFourFour_hubZero_all
#print axioms shiftedFourFourStartFourAuditThirty

end ProofGraphSpiderUniversal
