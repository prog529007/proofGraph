import ProofGraphSpiderUniversal.ShiftedTwoTwoStartFiveCompletion

/-!
# Audit surface for the start-five `(2,2,e)` family and five rays

This file probes all five literal carriers, both sides of the finite/tail
boundary, the exact first tail certificate, every named lower boundary, large
symbolic values, and independent label, difference, alpha, endpoint, and
carrier mutations.  It creates no ProofGraph authority.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

#check shiftedTwoTwoStartFiveFiniteBlock
#check shiftedTwoTwoStartFiveLowAlphaBase
#check shiftedTwoTwo_startFive_all
#check twoTwoAlphaCarrier_startFive_hubZero
#check threeSixAlphaCore
#check threeSevenAlphaCore
#check fourFourAlphaCore
#check fourFiveAlphaCore
#check fiveFiveAlphaCore
#check twoTwoThreeSix_hubZero_all
#check twoTwoThreeSeven_hubZero_all
#check twoTwoFourFour_hubZero_all
#check twoTwoFourFive_hubZero_all
#check twoTwoFiveFive_hubZero_all

/-! ## Literal carriers and finite boundaries -/

example : threeSixAlphaCore.arm0 = [9,1,8] := rfl
example : threeSixAlphaCore.arm1 = [6,2,7,4,5,3] := rfl
example : threeSevenAlphaCore.arm0 = [10,1,9] := rfl
example : threeSevenAlphaCore.arm1 = [7,2,8,4,5,3,6] := rfl
example : fourFourAlphaCore.arm0 = [8,2,6,1] := rfl
example : fourFourAlphaCore.arm1 = [7,4,5,3] := rfl
example : fourFiveAlphaCore.arm0 = [8,1,6,2] := rfl
example : fourFiveAlphaCore.arm1 = [9,3,5,4,7] := rfl
example : fiveFiveAlphaCore.arm0 = [9,1,6,2,8] := rfl
example : fiveFiveAlphaCore.arm1 = [10,3,5,4,7] := rfl

example : Nonempty (ShiftedThreeArmBlock 2 2 5 4) :=
  shiftedTwoTwo_startFive_all 5 (by decide)

example : Nonempty (ShiftedThreeArmBlock 2 2 48 4) :=
  shiftedTwoTwo_startFive_all 48 (by decide)

example :
    (shiftedTwoTwoStartFiveFiniteBlock 5 (by decide) (by decide)).arm0 =
      [7,6] := rfl

example :
    (shiftedTwoTwoStartFiveFiniteBlock 48 (by decide) (by decide)).arm2 =
      [52,9,45,15,40,21,35,26,31,38,18,46,8,53,6,48,27,30,28,34,
       22,39,17,43,12,49,5,54,13,42,19,37,24,32,33,23,55,7,47,14,
       41,56,10,44,20,36,25,29] := rfl

/-! ## Exact first alpha-tail value `e=49` -/

def shiftedTwoTwoStartFiveAuditEndpointSeventeen : List Nat :=
  endpointSixteenReflect 17 (endpointSixteenBaseCertificate 17)

theorem shiftedTwoTwoStartFiveAuditEndpointSeventeen_isInterior :
    IsInteriorEndpointGracefulPermutation 17 0
      shiftedTwoTwoStartFiveAuditEndpointSeventeen := by
  have fixed := endpointSixteenBaseCertificate_isGraceful 17
    (by decide) (by decide)
  have interior :
      IsInteriorEndpointGracefulPermutation 17 16
        (endpointSixteenBaseCertificate 17) := by
    simpa [IsEndpointSixteenGracefulPermutation,
      IsInteriorEndpointGracefulPermutation] using fixed
  have reflected := interiorEndpointReflect_isGraceful interior
  simpa [shiftedTwoTwoStartFiveAuditEndpointSeventeen,
    endpointSixteenReflect, interiorEndpointReflect] using reflected

def shiftedTwoTwoStartFiveAuditFortyNine :
    ShiftedThreeArmBlock 2 2 49 4 :=
  shiftedTwoTwoStartFiveLowAlphaBase.extendArm2Low
    (seam := 17) (extension := 17) (by decide) (by decide) (by decide)
    shiftedTwoTwoStartFiveAuditEndpointSeventeen
    shiftedTwoTwoStartFiveAuditEndpointSeventeen_isInterior (by rfl)

example : shiftedTwoTwoStartFiveAuditEndpointSeventeen =
    [0,16,1,15,2,14,3,13,4,12,5,11,6,10,7,9,8] := rfl

example : shiftedTwoTwoStartFiveAuditFortyNine.arm0 = [51,7] := rfl

example : shiftedTwoTwoStartFiveAuditFortyNine.arm1 = [52,5] := rfl

example : shiftedTwoTwoStartFiveAuditFortyNine.arm2 =
    [53,19,45,22,40,21,41,20,42,18,43,16,44,15,46,14,47,17,55,13,
     48,12,49,10,50,9,54,11,57,8,56,6,
     23,39,24,38,25,37,26,36,27,35,28,34,29,33,30,32,31] := rfl

example :
    ExactRange
      ([shiftedTwoTwoStartFiveAuditFortyNine.arm0,
        shiftedTwoTwoStartFiveAuditFortyNine.arm1,
        shiftedTwoTwoStartFiveAuditFortyNine.arm2].flatten) 5 53 :=
  shiftedTwoTwoStartFiveAuditFortyNine.labelsExact

example :
    ExactRange
      ([pathDifferences 0 shiftedTwoTwoStartFiveAuditFortyNine.arm0,
        pathDifferences 0 shiftedTwoTwoStartFiveAuditFortyNine.arm1,
        pathDifferences 0 shiftedTwoTwoStartFiveAuditFortyNine.arm2].flatten)
        1 53 :=
  shiftedTwoTwoStartFiveAuditFortyNine.differencesExact

/-! ## Every named ray at its lower boundary and at a large value -/

example : (twoTwoThreeSixSpider 6 (by decide)).armLengths =
    [2,2,3,6,6] := rfl
example : (twoTwoThreeSevenSpider 7 (by decide)).armLengths =
    [2,2,3,7,7] := rfl
example : (twoTwoFourFourSpider 5 (by decide)).armLengths =
    [2,2,4,4,5] := rfl
example : (twoTwoFourFiveSpider 5 (by decide)).armLengths =
    [2,2,4,5,5] := rfl
example : (twoTwoFiveFiveSpider 5 (by decide)).armLengths =
    [2,2,5,5,5] := rfl

example : (twoTwoThreeSixSpider 1000 (by decide)).edgeCount = 1013 := by
  exact twoTwoThreeSixSpider_edgeCount 1000 (by decide)
example : (twoTwoThreeSevenSpider 1000 (by decide)).edgeCount = 1014 := by
  exact twoTwoThreeSevenSpider_edgeCount 1000 (by decide)
example : (twoTwoFourFourSpider 1000 (by decide)).edgeCount = 1012 := by
  exact twoTwoFourFourSpider_edgeCount 1000 (by decide)
example : (twoTwoFourFiveSpider 1000 (by decide)).edgeCount = 1013 := by
  exact twoTwoFourFiveSpider_edgeCount 1000 (by decide)
example : (twoTwoFiveFiveSpider 1000 (by decide)).edgeCount = 1014 := by
  exact twoTwoFiveFiveSpider_edgeCount 1000 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful (twoTwoThreeSixSpider 6 (by decide)) certificate :=
  twoTwoThreeSix_hubZero_all 6 (by decide)
example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful (twoTwoThreeSevenSpider 7 (by decide)) certificate :=
  twoTwoThreeSeven_hubZero_all 7 (by decide)
example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful (twoTwoFourFourSpider 5 (by decide)) certificate :=
  twoTwoFourFour_hubZero_all 5 (by decide)
example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful (twoTwoFourFiveSpider 5 (by decide)) certificate :=
  twoTwoFourFive_hubZero_all 5 (by decide)
example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful (twoTwoFiveFiveSpider 5 (by decide)) certificate :=
  twoTwoFiveFive_hubZero_all 5 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful
      (twoTwoThreeSixSpider 1000 (by decide)) certificate :=
  twoTwoThreeSix_hubZero_all 1000 (by decide)
example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful
      (twoTwoThreeSevenSpider 1000 (by decide)) certificate :=
  twoTwoThreeSeven_hubZero_all 1000 (by decide)
example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful
      (twoTwoFourFourSpider 1000 (by decide)) certificate :=
  twoTwoFourFour_hubZero_all 1000 (by decide)
example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful
      (twoTwoFourFiveSpider 1000 (by decide)) certificate :=
  twoTwoFourFive_hubZero_all 1000 (by decide)
example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful
      (twoTwoFiveFiveSpider 1000 (by decide)) certificate :=
  twoTwoFiveFive_hubZero_all 1000 (by decide)

/-! ## Independent mutation probes -/

/- Duplicating ten and deleting thirteen breaks the finite `e=5` labels. -/
example :
    checkExactRange ([[7,6], [8,12], [9,11,5,10,10]].flatten) 5 9 =
      false := rfl

/- Swapping the first arm preserves labels but breaks complete differences. -/
example :
    checkExactRange
      ([pathDifferences 0 [6,7], pathDifferences 0 [8,12],
        pathDifferences 0 [9,11,5,10,13]].flatten) 1 9 = false := rfl

/- Two consecutive high labels destroy alpha crossing at cut twenty-two. -/
example : ¬ AlphaAcrossCut 22 (0 :: [36,28]) := by
  simp [AlphaAcrossCut, CrossesAlphaCut]

/- Endpoint one gives seam eighteen, rather than the required seventeen. -/
example :
    absDiff (shiftedAlphaRaiseValue 22 17 6) (22 + 1 + 1) ≠ 17 := by
  decide

/- A duplicate in a carrier destroys its exact non-hub label interval. -/
example :
    checkExactRange ([9,1,8] ++ [6,2,7,4,5,5]) 1 9 = false := by
  rfl

/- A high-high first carrier step is not alpha crossing at cut four. -/
example : ¬ AlphaAcrossCut 4 (0 :: [9,8]) := by
  simp [AlphaAcrossCut, CrossesAlphaCut]

#print axioms shiftedTwoTwoStartFiveFiniteBlock
#print axioms shiftedTwoTwoStartFiveLowAlphaBase
#print axioms shiftedTwoTwo_startFive_all
#print axioms twoTwoAlphaCarrier_startFive_hubZero
#print axioms threeSixAlphaCore
#print axioms threeSevenAlphaCore
#print axioms fourFourAlphaCore
#print axioms fourFiveAlphaCore
#print axioms fiveFiveAlphaCore
#print axioms twoTwoThreeSix_hubZero_all
#print axioms twoTwoThreeSeven_hubZero_all
#print axioms twoTwoFourFour_hubZero_all
#print axioms twoTwoFourFive_hubZero_all
#print axioms twoTwoFiveFive_hubZero_all
#print axioms shiftedTwoTwoStartFiveAuditFortyNine

end ProofGraphSpiderUniversal
