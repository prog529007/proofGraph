import ProofGraphSpiderUniversal.ShiftedThreeSixFourFiveCompletion

/-!
# Audit surface for shifted `(3,6,e)` and `(4,5,e)` completion

The probes below cover both finite-table boundaries, the exact first tail,
full five-arm composites, `e = 1000`, and independent label, difference,
alpha-cut, endpoint, and seam mutations.  This file creates no ProofGraph
authority.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

#check shiftedThreeSixStartThreeFiniteBlock
#check shiftedFourFiveStartThreeFiniteBlock
#check shiftedThreeSixStartThreeHighAlphaBase
#check shiftedFourFiveStartThreeHighAlphaBase
#check shiftedThreeSix_startThree_all
#check shiftedFourFive_startThree_all
#check twoThreeThreeSixSpider
#check twoThreeThreeSixSpider_armLengths
#check twoThreeThreeSixSpider_edgeCount
#check twoThreeThreeSix_hubZero_all
#check twoThreeFourFiveSpider
#check twoThreeFourFiveSpider_armLengths
#check twoThreeFourFiveSpider_edgeCount
#check twoThreeFourFive_hubZero_all
#check threeThreeFourFiveSpider
#check threeThreeFourFiveSpider_armLengths
#check threeThreeFourFiveSpider_edgeCount
#check threeThreeFourFive_hubZero_all
#check alphaGapShiftedThreeArmCertificate
#check rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm
#check twoThreeAlphaCore
#check diagonalP7Core

/-! ## Finite boundaries and locked rows -/

example : Nonempty (ShiftedThreeArmBlock 3 6 6 2) :=
  shiftedThreeSix_startThree_all 6 (by decide)

example : Nonempty (ShiftedThreeArmBlock 3 6 14 2) :=
  shiftedThreeSix_startThree_all 14 (by decide)

example :
    (shiftedThreeSixStartThreeFiniteBlock 6 (by decide) (by decide)).arm0 =
      [15,7,9] := rfl

example :
    (shiftedThreeSixStartThreeFiniteBlock 14 (by decide) (by decide)).arm2 =
      [23,7,16,10,13,18,5,19,4,24,25,6,17,9] := rfl

example : Nonempty (ShiftedThreeArmBlock 4 5 5 2) :=
  shiftedFourFive_startThree_all 5 (by decide)

example : Nonempty (ShiftedThreeArmBlock 4 5 14 2) :=
  shiftedFourFive_startThree_all 14 (by decide)

example :
    (shiftedFourFiveStartThreeFiniteBlock 5 (by decide) (by decide)).arm0 =
      [13,15,4,10] := rfl

example :
    (shiftedFourFiveStartThreeFiniteBlock 14 (by decide) (by decide)).arm2 =
      [21,3,20,8,15,9,17,6,25,24,4,19,5,18] := rfl

example : shiftedThreeSixStartThreeHighAlphaBase.arm2 =
    [13,8,10,9,12,6,17] := rfl

example : shiftedFourFiveStartThreeHighAlphaBase.arm2 =
    [14,8,11,9,10,6,17] := rfl

/-! ## Exact first tail `e=15` -/

def shiftedThreeSixFourFiveAuditEndpointSevenEight : List Nat :=
  endpointSevenBaseCertificate 8

theorem shiftedThreeSixFourFiveAuditEndpointSevenEight_isGraceful :
    IsEndpointSevenGracefulPermutation 8
      shiftedThreeSixFourFiveAuditEndpointSevenEight :=
  endpointSevenBaseCertificate_isGraceful 8 (by decide) (by decide)

theorem shiftedThreeSixFourFiveAuditEndpointSevenEight_isInterior :
    IsInteriorEndpointGracefulPermutation 8 7
      shiftedThreeSixFourFiveAuditEndpointSevenEight := by
  simpa [IsEndpointSevenGracefulPermutation,
    IsInteriorEndpointGracefulPermutation] using
      shiftedThreeSixFourFiveAuditEndpointSevenEight_isGraceful

def shiftedThreeSixAuditFifteen : ShiftedThreeArmBlock 3 6 15 2 :=
  shiftedThreeSixStartThreeHighAlphaBase.extendArm2High
    (seam := 8) (extension := 8) (by decide) (by decide)
    shiftedThreeSixFourFiveAuditEndpointSevenEight
    shiftedThreeSixFourFiveAuditEndpointSevenEight_isInterior (by rfl)

def shiftedFourFiveAuditFifteen : ShiftedThreeArmBlock 4 5 15 2 :=
  shiftedFourFiveStartThreeHighAlphaBase.extendArm2High
    (seam := 8) (extension := 8) (by decide) (by decide)
    shiftedThreeSixFourFiveAuditEndpointSevenEight
    shiftedThreeSixFourFiveAuditEndpointSevenEight_isInterior (by rfl)

example : shiftedThreeSixFourFiveAuditEndpointSevenEight =
    [7,0,6,1,5,2,4,3] := rfl

example : shiftedThreeSixAuditFifteen.arm0 = [24,4,26] := rfl

example : shiftedThreeSixAuditFifteen.arm1 = [23,5,22,7,19,3] := rfl

example : shiftedThreeSixAuditFifteen.arm2 =
    [21,8,18,9,20,6,25,17,10,16,11,15,12,14,13] := rfl

example : shiftedFourFiveAuditFifteen.arm0 = [24,4,21,3] := rfl

example : shiftedFourFiveAuditFifteen.arm1 = [23,7,20,5,26] := rfl

example : shiftedFourFiveAuditFifteen.arm2 =
    [22,8,19,9,18,6,25,17,10,16,11,15,12,14,13] := rfl

example :
    ExactRange
      ([shiftedThreeSixAuditFifteen.arm0,
        shiftedThreeSixAuditFifteen.arm1,
        shiftedThreeSixAuditFifteen.arm2].flatten) 3 24 :=
  shiftedThreeSixAuditFifteen.labelsExact

example :
    ExactRange
      ([pathDifferences 0 shiftedThreeSixAuditFifteen.arm0,
        pathDifferences 0 shiftedThreeSixAuditFifteen.arm1,
        pathDifferences 0 shiftedThreeSixAuditFifteen.arm2].flatten) 1 24 :=
  shiftedThreeSixAuditFifteen.differencesExact

example :
    ExactRange
      ([shiftedFourFiveAuditFifteen.arm0,
        shiftedFourFiveAuditFifteen.arm1,
        shiftedFourFiveAuditFifteen.arm2].flatten) 3 24 :=
  shiftedFourFiveAuditFifteen.labelsExact

example :
    ExactRange
      ([pathDifferences 0 shiftedFourFiveAuditFifteen.arm0,
        pathDifferences 0 shiftedFourFiveAuditFifteen.arm1,
        pathDifferences 0 shiftedFourFiveAuditFifteen.arm2].flatten) 1 24 :=
  shiftedFourFiveAuditFifteen.differencesExact

/-! ## Full composites, boundaries, and large symbolic probes -/

def twoThreeThreeSixAuditFifteenCertificate : GracefulCertificate :=
  alphaGapShiftedThreeArmCertificate twoThreeAlphaCore
    shiftedThreeSixAuditFifteen

theorem twoThreeThreeSixAuditFifteen_isHubZero :
    IsHubZeroGraceful (twoThreeThreeSixSpider 15 (by decide))
      twoThreeThreeSixAuditFifteenCertificate := by
  have amalgamated := rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm
    (a := 2) (b := 3) (s := 3) (n0 := 3) (n1 := 6) (n2 := 15)
    (by decide) (by decide) (by decide) (by decide) (by decide)
    twoThreeAlphaCore shiftedThreeSixAuditFifteen
  simpa [twoThreeThreeSixSpider,
    twoThreeThreeSixAuditFifteenCertificate] using amalgamated

def twoThreeFourFiveAuditFifteenCertificate : GracefulCertificate :=
  alphaGapShiftedThreeArmCertificate twoThreeAlphaCore
    shiftedFourFiveAuditFifteen

theorem twoThreeFourFiveAuditFifteen_isHubZero :
    IsHubZeroGraceful (twoThreeFourFiveSpider 15 (by decide))
      twoThreeFourFiveAuditFifteenCertificate := by
  have amalgamated := rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm
    (a := 2) (b := 3) (s := 3) (n0 := 4) (n1 := 5) (n2 := 15)
    (by decide) (by decide) (by decide) (by decide) (by decide)
    twoThreeAlphaCore shiftedFourFiveAuditFifteen
  simpa [twoThreeFourFiveSpider,
    twoThreeFourFiveAuditFifteenCertificate] using amalgamated

def threeThreeFourFiveAuditFifteenCertificate : GracefulCertificate :=
  alphaGapShiftedThreeArmCertificate diagonalP7Core
    shiftedFourFiveAuditFifteen

theorem threeThreeFourFiveAuditFifteen_isHubZero :
    IsHubZeroGraceful (threeThreeFourFiveSpider 15 (by decide))
      threeThreeFourFiveAuditFifteenCertificate := by
  have amalgamated := rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm
    (a := 3) (b := 3) (s := 3) (n0 := 4) (n1 := 5) (n2 := 15)
    (by decide) (by decide) (by decide) (by decide) (by decide)
    diagonalP7Core shiftedFourFiveAuditFifteen
  simpa [threeThreeFourFiveSpider,
    threeThreeFourFiveAuditFifteenCertificate] using amalgamated

example : (twoThreeThreeSixSpider 6 (by decide)).armLengths =
    [2,3,3,6,6] := rfl

example : (twoThreeThreeSixSpider 1000 (by decide)).armLengths =
    [2,3,3,6,1000] := rfl

example : (twoThreeThreeSixSpider 1000 (by decide)).edgeCount = 1014 := by
  exact twoThreeThreeSixSpider_edgeCount 1000 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful (twoThreeThreeSixSpider 6 (by decide)) certificate :=
  twoThreeThreeSix_hubZero_all 6 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful
      (twoThreeThreeSixSpider 1000 (by decide)) certificate :=
  twoThreeThreeSix_hubZero_all 1000 (by decide)

example : (twoThreeFourFiveSpider 5 (by decide)).armLengths =
    [2,3,4,5,5] := rfl

example : (twoThreeFourFiveSpider 1000 (by decide)).armLengths =
    [2,3,4,5,1000] := rfl

example : (twoThreeFourFiveSpider 1000 (by decide)).edgeCount = 1014 := by
  exact twoThreeFourFiveSpider_edgeCount 1000 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful (twoThreeFourFiveSpider 5 (by decide)) certificate :=
  twoThreeFourFive_hubZero_all 5 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful
      (twoThreeFourFiveSpider 1000 (by decide)) certificate :=
  twoThreeFourFive_hubZero_all 1000 (by decide)

example : (threeThreeFourFiveSpider 5 (by decide)).armLengths =
    [3,3,4,5,5] := rfl

example : (threeThreeFourFiveSpider 1000 (by decide)).armLengths =
    [3,3,4,5,1000] := rfl

example : (threeThreeFourFiveSpider 1000 (by decide)).edgeCount = 1015 := by
  exact threeThreeFourFiveSpider_edgeCount 1000 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful (threeThreeFourFiveSpider 5 (by decide)) certificate :=
  threeThreeFourFive_hubZero_all 5 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful
      (threeThreeFourFiveSpider 1000 (by decide)) certificate :=
  threeThreeFourFive_hubZero_all 1000 (by decide)

/-! ## Independent mutation probes -/

/- Duplicating the final label breaks the `(3,6,6)` exact label interval. -/
example :
    checkExactRange
      ([[15,7,9], [13,3,12,11,4,16], [14,8,5,10,6,6]].flatten)
        3 15 = false := rfl

/- A label swap preserves the set but breaks the `(3,6,6)` differences. -/
example :
    checkExactRange
      ([pathDifferences 0 [7,15,9],
        pathDifferences 0 [13,3,12,11,4,16],
        pathDifferences 0 [14,8,5,10,6,17]].flatten) 1 15 = false := rfl

/- Duplicating the final label breaks the `(4,5,5)` exact label interval. -/
example :
    checkExactRange
      ([[13,15,4,10], [12,3,11,6,16], [14,7,8,5,5]].flatten)
        3 14 = false := rfl

/- A label swap preserves the set but breaks the `(4,5,5)` differences. -/
example :
    checkExactRange
      ([pathDifferences 0 [15,13,4,10],
        pathDifferences 0 [12,3,11,6,16],
        pathDifferences 0 [14,7,8,5,9]].flatten) 1 14 = false := rfl

/- The two adjacent cuts both destroy the locked `(3,6,7)` alpha block. -/
example : ¬ AlphaAcrossCut 8 (0 :: [13,8,10,9,12,6,17]) := by
  simp [AlphaAcrossCut, CrossesAlphaCut]

example : ¬ AlphaAcrossCut 10 (0 :: [13,8,10,9,12,6,17]) := by
  simp [AlphaAcrossCut, CrossesAlphaCut]

/- The two adjacent cuts both destroy the locked `(4,5,7)` alpha block. -/
example : ¬ AlphaAcrossCut 8 (0 :: [14,8,11,9,10,6,17]) := by
  simp [AlphaAcrossCut, CrossesAlphaCut]

example : ¬ AlphaAcrossCut 10 (0 :: [14,8,11,9,10,6,17]) := by
  simp [AlphaAcrossCut, CrossesAlphaCut]

/- Endpoint six gives joining difference nine rather than seam eight. -/
example :
    absDiff (shiftedAlphaRaiseValue 9 8 17) (9 + 1 + 6) ≠ 8 := by
  decide

/- Swapping the endpoint path's first two values breaks its differences. -/
example :
    checkExactRange
      (consecutiveAbsDifferences [0,7,6,1,5,2,4,3]) 1 7 = false := rfl

#print axioms shiftedThreeSixStartThreeFiniteBlock
#print axioms shiftedFourFiveStartThreeFiniteBlock
#print axioms shiftedThreeSixStartThreeHighAlphaBase
#print axioms shiftedFourFiveStartThreeHighAlphaBase
#print axioms shiftedThreeSix_startThree_all
#print axioms shiftedFourFive_startThree_all
#print axioms twoThreeThreeSixSpider_edgeCount
#print axioms twoThreeFourFiveSpider_edgeCount
#print axioms threeThreeFourFiveSpider_edgeCount
#print axioms twoThreeThreeSix_hubZero_all
#print axioms twoThreeFourFive_hubZero_all
#print axioms threeThreeFourFive_hubZero_all
#print axioms shiftedThreeSixAuditFifteen
#print axioms shiftedFourFiveAuditFifteen
#print axioms twoThreeThreeSixAuditFifteen_isHubZero
#print axioms twoThreeFourFiveAuditFifteen_isHubZero
#print axioms threeThreeFourFiveAuditFifteen_isHubZero

end ProofGraphSpiderUniversal
