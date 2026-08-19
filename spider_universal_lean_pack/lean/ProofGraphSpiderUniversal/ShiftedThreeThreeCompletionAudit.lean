import ProofGraphSpiderUniversal.ShiftedThreeThreeCompletion

/-!
# Audit surface for shifted `(3,3,e)` completion

This file probes the generic bridge, the literal carrier, both sides of the
finite/tail boundary, the large symbolic theorem, and independent label,
difference, alpha, and seam mutations.  It creates no ProofGraph authority.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

#check alphaGapShiftedThreeArmSpider
#check alphaGapShiftedThreeArmCertificate
#check rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm
#check twoThreeAlphaCore
#check shiftedThreeThreeStartThreeFiniteBlock
#check shiftedThreeThreeStartThreeLowAlphaBase
#check shiftedThreeThree_startThree_all
#check twoThreeThreeThreeSpider
#check twoThreeThreeThree_hubZero_all

/-! ## Literal carrier and finite boundaries -/

example : twoThreeAlphaCore.arm0 = [5,1] := rfl
example : twoThreeAlphaCore.arm1 = [3,2,4] := rfl
example : oddDepthLabels twoThreeAlphaCore.arm0 = [5] := rfl
example : evenDepthLabels twoThreeAlphaCore.arm0 = [1] := rfl
example : oddDepthLabels twoThreeAlphaCore.arm1 = [3,4] := rfl
example : evenDepthLabels twoThreeAlphaCore.arm1 = [2] := rfl

example : Nonempty (ShiftedThreeArmBlock 3 3 3 2) :=
  shiftedThreeThree_startThree_all 3 (by decide)

example : Nonempty (ShiftedThreeArmBlock 3 3 16 2) :=
  shiftedThreeThree_startThree_all 16 (by decide)

example :
    (shiftedThreeThreeStartThreeFiniteBlock 3 (by decide) (by decide)).arm0 =
      [5,4,10] := rfl

example :
    (shiftedThreeThreeStartThreeFiniteBlock 16 (by decide) (by decide)).arm2 =
      [22,8,23,7,17,4,21,3,24,5,13,12,9,15,10,19] := rfl

/-! ## The first alpha-tail value -/

def shiftedThreeThreeAuditEndpointSixSeven : List Nat :=
  endpointSixBaseCertificate 7

theorem shiftedThreeThreeAuditEndpointSixSeven_isGraceful :
    IsInteriorEndpointGracefulPermutation 7 6
      shiftedThreeThreeAuditEndpointSixSeven :=
  endpointSixBaseCertificate_isGraceful 7 (by decide) (by decide)

def shiftedThreeThreeAuditEndpointZeroSeven : List Nat :=
  interiorEndpointReflect 7 shiftedThreeThreeAuditEndpointSixSeven

theorem shiftedThreeThreeAuditEndpointZeroSeven_isGraceful :
    IsInteriorEndpointGracefulPermutation 7 0
      shiftedThreeThreeAuditEndpointZeroSeven := by
  simpa [shiftedThreeThreeAuditEndpointZeroSeven] using
    interiorEndpointReflect_isGraceful
      shiftedThreeThreeAuditEndpointSixSeven_isGraceful

def shiftedThreeThreeAuditSeventeen : ShiftedThreeArmBlock 3 3 17 2 :=
  shiftedThreeThreeStartThreeLowAlphaBase.extendArm2Low
    (seam := 7) (extension := 7) (by decide) (by decide) (by decide)
    shiftedThreeThreeAuditEndpointZeroSeven
    shiftedThreeThreeAuditEndpointZeroSeven_isGraceful (by rfl)

example : shiftedThreeThreeAuditEndpointZeroSeven = [0,6,1,5,2,4,3] := rfl
example : shiftedThreeThreeAuditSeventeen.arm0 = [21,7,25] := rfl
example : shiftedThreeThreeAuditSeventeen.arm1 = [23,4,24] := rfl
example : shiftedThreeThreeAuditSeventeen.arm2 =
    [22,6,19,8,18,9,17,5,20,3,10,16,11,15,12,14,13] := rfl

example :
    ExactRange
      ([shiftedThreeThreeAuditSeventeen.arm0,
        shiftedThreeThreeAuditSeventeen.arm1,
        shiftedThreeThreeAuditSeventeen.arm2].flatten) 3 23 :=
  shiftedThreeThreeAuditSeventeen.labelsExact

example :
    ExactRange
      ([pathDifferences 0 shiftedThreeThreeAuditSeventeen.arm0,
        pathDifferences 0 shiftedThreeThreeAuditSeventeen.arm1,
        pathDifferences 0 shiftedThreeThreeAuditSeventeen.arm2].flatten)
        1 23 :=
  shiftedThreeThreeAuditSeventeen.differencesExact

/-! ## Full five-arm boundaries and a large symbolic probe -/

example :
    (twoThreeThreeThreeSpider 3 (by decide)).armLengths = [2,3,3,3,3] := rfl

example :
    (twoThreeThreeThreeSpider 1000 (by decide)).armLengths =
      [2,3,3,3,1000] := rfl

example :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (twoThreeThreeThreeSpider 3 (by decide)) certificate :=
  twoThreeThreeThree_hubZero_all 3 (by decide)

example :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (twoThreeThreeThreeSpider 17 (by decide)) certificate :=
  twoThreeThreeThree_hubZero_all 17 (by decide)

example :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful
        (twoThreeThreeThreeSpider 1000 (by decide)) certificate :=
  twoThreeThreeThree_hubZero_all 1000 (by decide)

/-! ## Independent mutation probes -/

/- Duplicating twelve and deleting thirteen breaks the finite `e=5` label
interval. -/
example :
    checkExactRange
      ([[9,7,12], [11,4,12], [10,6,5,8,3]].flatten) 3 11 = false := rfl

/- Swapping two labels preserves the `e=5` label set but breaks its complete
difference interval. -/
example :
    checkExactRange
      ([pathDifferences 0 [9,13,7], pathDifferences 0 [11,4,12],
        pathDifferences 0 [10,6,5,8,3]].flatten) 1 11 = false := rfl

/- Two consecutive labels above cut nine destroy alpha crossing. -/
example : ¬ AlphaAcrossCut 9 (0 :: [14,18,7]) := by
  simp [AlphaAcrossCut, CrossesAlphaCut]

/- Raising the correct low leaf three but starting the translated tail at
endpoint one gives seam difference eight, not seven. -/
example :
    absDiff (shiftedAlphaRaiseValue 9 7 3) (9 + 1 + 1) ≠ 7 := by decide

#print axioms alphaGapShiftedThreeArmCertificate
#print axioms rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm
#print axioms twoThreeAlphaCore
#print axioms shiftedThreeThreeStartThreeFiniteBlock
#print axioms shiftedThreeThreeStartThreeLowAlphaBase
#print axioms shiftedThreeThree_startThree_all
#print axioms twoThreeThreeThree_hubZero_all
#print axioms shiftedThreeThreeAuditSeventeen

end ProofGraphSpiderUniversal
