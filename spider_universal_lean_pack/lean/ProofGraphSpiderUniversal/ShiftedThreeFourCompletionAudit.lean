import ProofGraphSpiderUniversal.ShiftedThreeFourCompletion

/-!
# Audit surface for shifted `(3,4,e)` completion

This file probes both sides of the finite/tail boundary, the exact first tail
certificate, the large symbolic theorem, the inherited alpha-gap bridge, and
independent label, difference, alpha, endpoint, and seam mutations.  It
creates no ProofGraph authority.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

#check shiftedThreeFourStartThreeFiniteBlock
#check shiftedThreeFourStartThreeHighAlphaBase
#check shiftedThreeFour_startThree_all
#check twoThreeThreeFourSpider
#check twoThreeThreeFourSpider_armLengths
#check twoThreeThreeFourSpider_edgeCount
#check twoThreeThreeFour_hubZero_all
#check alphaGapShiftedThreeArmCertificate
#check rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm
#check twoThreeAlphaCore

/-! ## Finite boundaries -/

example : Nonempty (ShiftedThreeArmBlock 3 4 4 2) :=
  shiftedThreeFour_startThree_all 4 (by decide)

example : Nonempty (ShiftedThreeArmBlock 3 4 16 2) :=
  shiftedThreeFour_startThree_all 16 (by decide)

example :
    (shiftedThreeFourStartThreeFiniteBlock 4 (by decide) (by decide)).arm0 =
      [6,9,7] := rfl

example :
    (shiftedThreeFourStartThreeFiniteBlock 16 (by decide) (by decide)).arm2 =
      [21,19,14,17,4,20,6,25,7,24,13,5,15,8,12,11] := rfl

/-! ## The first alpha-tail value -/

def shiftedThreeFourAuditEndpointSevenEight : List Nat :=
  endpointSevenBaseCertificate 8

theorem shiftedThreeFourAuditEndpointSevenEight_isGraceful :
    IsEndpointSevenGracefulPermutation 8
      shiftedThreeFourAuditEndpointSevenEight :=
  endpointSevenBaseCertificate_isGraceful 8 (by decide) (by decide)

theorem shiftedThreeFourAuditEndpointSevenEight_isInterior :
    IsInteriorEndpointGracefulPermutation 8 7
      shiftedThreeFourAuditEndpointSevenEight := by
  simpa [IsEndpointSevenGracefulPermutation,
    IsInteriorEndpointGracefulPermutation] using
      shiftedThreeFourAuditEndpointSevenEight_isGraceful

def shiftedThreeFourAuditSeventeen : ShiftedThreeArmBlock 3 4 17 2 :=
  shiftedThreeFourStartThreeHighAlphaBase.extendArm2High
    (seam := 8) (extension := 8) (by decide) (by decide)
    shiftedThreeFourAuditEndpointSevenEight
    shiftedThreeFourAuditEndpointSevenEight_isInterior (by rfl)

example : shiftedThreeFourAuditEndpointSevenEight = [7,0,6,1,5,2,4,3] :=
  rfl

example : shiftedThreeFourAuditSeventeen.arm0 = [21,4,26] := rfl

example : shiftedThreeFourAuditSeventeen.arm1 = [24,6,22,3] := rfl

example : shiftedThreeFourAuditSeventeen.arm2 =
    [23,8,20,7,18,9,19,5,25,17,10,16,11,15,12,14,13] := rfl

example :
    ExactRange
      ([shiftedThreeFourAuditSeventeen.arm0,
        shiftedThreeFourAuditSeventeen.arm1,
        shiftedThreeFourAuditSeventeen.arm2].flatten) 3 24 :=
  shiftedThreeFourAuditSeventeen.labelsExact

example :
    ExactRange
      ([pathDifferences 0 shiftedThreeFourAuditSeventeen.arm0,
        pathDifferences 0 shiftedThreeFourAuditSeventeen.arm1,
        pathDifferences 0 shiftedThreeFourAuditSeventeen.arm2].flatten)
        1 24 :=
  shiftedThreeFourAuditSeventeen.differencesExact

/-! ## Full five-arm boundaries and a large symbolic probe -/

example :
    (twoThreeThreeFourSpider 4 (by decide)).armLengths = [2,3,3,4,4] := rfl

example :
    (twoThreeThreeFourSpider 1000 (by decide)).armLengths =
      [2,3,3,4,1000] := rfl

example : (twoThreeThreeFourSpider 4 (by decide)).edgeCount = 16 := by
  exact twoThreeThreeFourSpider_edgeCount 4 (by decide)

example :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (twoThreeThreeFourSpider 4 (by decide)) certificate :=
  twoThreeThreeFour_hubZero_all 4 (by decide)

example :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (twoThreeThreeFourSpider 17 (by decide)) certificate :=
  twoThreeThreeFour_hubZero_all 17 (by decide)

example :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful
        (twoThreeThreeFourSpider 1000 (by decide)) certificate :=
  twoThreeThreeFour_hubZero_all 1000 (by decide)

/-! ## Independent mutation probes -/

/- Duplicating eight and deleting nine breaks the finite `e=5` label
interval. -/
example :
    checkExactRange
      ([[11,6,10], [12,3,5,13], [7,4,14,8,8]].flatten) 3 12 = false :=
  rfl

/- Swapping two labels preserves the `e=5` label set but breaks its complete
difference interval. -/
example :
    checkExactRange
      ([pathDifferences 0 [11,10,6], pathDifferences 0 [12,3,5,13],
        pathDifferences 0 [7,4,14,8,9]].flatten) 1 12 = false := rfl

/- Two consecutive labels above cut nine destroy alpha crossing. -/
example : ¬ AlphaAcrossCut 9 (0 :: [13,18,4]) := by
  simp [AlphaAcrossCut, CrossesAlphaCut]

/- The correct raised high leaf is twenty-five.  Translating endpoint six
instead of seven makes the seam difference nine, not eight. -/
example :
    absDiff (shiftedAlphaRaiseValue 9 8 17) (9 + 1 + 6) ≠ 8 := by decide

/- Swapping the first two values preserves the endpoint path's label set but
breaks its graceful difference set. -/
example :
    checkExactRange
      (consecutiveAbsDifferences [0,7,6,1,5,2,4,3]) 1 7 = false := rfl

#print axioms shiftedThreeFourStartThreeFiniteBlock
#print axioms shiftedThreeFourStartThreeHighAlphaBase
#print axioms shiftedThreeFour_startThree_all
#print axioms twoThreeThreeFourSpider_edgeCount
#print axioms twoThreeThreeFour_hubZero_all
#print axioms shiftedThreeFourAuditSeventeen

end ProofGraphSpiderUniversal
