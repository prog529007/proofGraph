import ProofGraphSpiderUniversal.ShiftedFourFiveStartFourCompletion

/-! # Audit surface for shifted (4,5,e) at start four -/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

#check twoFourAlphaCore
#check threeFourAlphaCore
#check shiftedFourFiveStartFourFiniteBlock
#check shiftedFourFiveStartFourHighAlphaBase
#check shiftedFourFive_startFour_all
#check twoFourFourFiveSpider
#check twoFourFourFive_hubZero_all
#check threeFourFourFiveSpider
#check threeFourFourFive_hubZero_all
#check rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm

/-! ## Carrier literals -/

example : twoFourAlphaCore.arm0 = [5,1] := rfl
example : twoFourAlphaCore.arm1 = [6,3,4,2] := rfl
example : oddDepthLabels twoFourAlphaCore.arm0 = [5] := rfl
example : evenDepthLabels twoFourAlphaCore.arm0 = [1] := rfl
example : oddDepthLabels twoFourAlphaCore.arm1 = [6,4] := rfl
example : evenDepthLabels twoFourAlphaCore.arm1 = [3,2] := rfl

example : threeFourAlphaCore.arm0 = [7,1,6] := rfl
example : threeFourAlphaCore.arm1 = [4,3,5,2] := rfl
example : oddDepthLabels threeFourAlphaCore.arm0 = [7,6] := rfl
example : evenDepthLabels threeFourAlphaCore.arm0 = [1] := rfl
example : oddDepthLabels threeFourAlphaCore.arm1 = [4,5] := rfl
example : evenDepthLabels threeFourAlphaCore.arm1 = [3,2] := rfl

/-! ## Finite boundaries -/

example : Nonempty (ShiftedThreeArmBlock 4 5 5 3) :=
  shiftedFourFive_startFour_all 5 (by decide)

example : Nonempty (ShiftedThreeArmBlock 4 5 24 3) :=
  shiftedFourFive_startFour_all 24 (by decide)

example :
    (shiftedFourFiveStartFourFiniteBlock 5 (by decide) (by decide)).arm0 =
      [12,16,6,7] := rfl

example :
    (shiftedFourFiveStartFourFiniteBlock 24 (by decide) (by decide)).arm2 =
      [33,14,21,13,26,8,36,35,6,28,11,23,19,16,22,12,
       27,7,30,4,34,9,25,20] := rfl

/-! ## Exact first tail e=25 -/

def shiftedFourFiveAuditEndpointTenTwelve : List Nat :=
  endpointTenBaseCertificate 12

theorem shiftedFourFiveAuditEndpointTenTwelve_isInterior :
    IsInteriorEndpointGracefulPermutation 12 10
      shiftedFourFiveAuditEndpointTenTwelve := by
  have graceful := endpointTenBaseCertificate_isGraceful 12
    (by decide) (by decide)
  simpa [shiftedFourFiveAuditEndpointTenTwelve,
    IsEndpointTenGracefulPermutation,
    IsInteriorEndpointGracefulPermutation] using graceful

def shiftedFourFiveAuditTwentyFive : ShiftedThreeArmBlock 4 5 25 3 :=
  shiftedFourFiveStartFourHighAlphaBase.extendArm2High
    (seam := 11) (extension := 12) (by decide) (by decide)
    shiftedFourFiveAuditEndpointTenTwelve
    shiftedFourFiveAuditEndpointTenTwelve_isInterior (by rfl)

example : shiftedFourFiveAuditEndpointTenTwelve =
    [10,0,11,2,9,1,7,3,8,5,6,4] := rfl

example : shiftedFourFiveAuditTwentyFive.arm0 = [31,7,30,4] := rfl

example : shiftedFourFiveAuditTwentyFive.arm1 = [33,6,35,5,37] := rfl

example : shiftedFourFiveAuditTwentyFive.arm2 =
    [34,9,27,13,26,11,28,12,32,10,29,8,36,
     24,14,25,16,23,15,21,17,22,19,20,18] := rfl

example :
    ExactRange
      ([shiftedFourFiveAuditTwentyFive.arm0,
        shiftedFourFiveAuditTwentyFive.arm1,
        shiftedFourFiveAuditTwentyFive.arm2].flatten) 4 34 :=
  shiftedFourFiveAuditTwentyFive.labelsExact

example :
    ExactRange
      ([pathDifferences 0 shiftedFourFiveAuditTwentyFive.arm0,
        pathDifferences 0 shiftedFourFiveAuditTwentyFive.arm1,
        pathDifferences 0 shiftedFourFiveAuditTwentyFive.arm2].flatten) 1 34 :=
  shiftedFourFiveAuditTwentyFive.differencesExact

/-! ## Both five-arm rays -/

example : (twoFourFourFiveSpider 5 (by decide)).armLengths =
    [2,4,4,5,5] := rfl

example : (threeFourFourFiveSpider 5 (by decide)).armLengths =
    [3,4,4,5,5] := rfl

example : (twoFourFourFiveSpider 1000 (by decide)).edgeCount = 1015 := by
  exact twoFourFourFiveSpider_edgeCount 1000 (by decide)

example : (threeFourFourFiveSpider 1000 (by decide)).edgeCount = 1016 := by
  exact threeFourFourFiveSpider_edgeCount 1000 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful (twoFourFourFiveSpider 5 (by decide)) certificate :=
  twoFourFourFive_hubZero_all 5 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful (twoFourFourFiveSpider 25 (by decide)) certificate :=
  twoFourFourFive_hubZero_all 25 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful
      (twoFourFourFiveSpider 1000 (by decide)) certificate :=
  twoFourFourFive_hubZero_all 1000 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful (threeFourFourFiveSpider 5 (by decide)) certificate :=
  threeFourFourFive_hubZero_all 5 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful (threeFourFourFiveSpider 25 (by decide)) certificate :=
  threeFourFourFive_hubZero_all 25 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful
      (threeFourFourFiveSpider 1000 (by decide)) certificate :=
  threeFourFourFive_hubZero_all 1000 (by decide)

/-! ## Mutation probes -/

example :
    checkExactRange
      ([[12,16,6,7], [13,5,10,8,17], [14,11,4,15,15]].flatten)
        4 14 = false := rfl

example :
    checkExactRange
      ([pathDifferences 0 [16,12,6,7],
        pathDifferences 0 [13,5,10,8,17],
        pathDifferences 0 [14,11,4,15,9]].flatten) 1 14 = false := rfl

example : ¬ AlphaAcrossCut 12
    (0 :: [22,9,15,13,14,11,16,12,20,10,17,8,24]) := by
  simp [AlphaAcrossCut, CrossesAlphaCut]

example : ¬ AlphaAcrossCut 14
    (0 :: [22,9,15,13,14,11,16,12,20,10,17,8,24]) := by
  simp [AlphaAcrossCut, CrossesAlphaCut]

example :
    absDiff (shiftedAlphaRaiseValue 13 12 24) (13 + 1 + 9) ≠ 12 := by
  decide

example :
    checkExactRange
      (consecutiveAbsDifferences [0,10,11,2,9,1,7,3,8,5,6,4])
        1 11 = false := rfl

example :
    checkExactRange ([5,1] ++ [6,3,4,4]) 1 6 = false := rfl

#print axioms twoFourAlphaCore
#print axioms threeFourAlphaCore
#print axioms shiftedFourFiveStartFourFiniteBlock
#print axioms shiftedFourFiveStartFourHighAlphaBase
#print axioms shiftedFourFive_startFour_all
#print axioms twoFourFourFive_hubZero_all
#print axioms threeFourFourFive_hubZero_all
#print axioms shiftedFourFiveAuditTwentyFive

end ProofGraphSpiderUniversal
