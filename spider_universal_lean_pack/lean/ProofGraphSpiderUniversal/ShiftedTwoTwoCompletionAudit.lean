import ProofGraphSpiderUniversal.ShiftedTwoTwoCompletion

/-!
# Audit surface for shifted `S(2,2,e)` completion

This file exercises both tail orientations, the finite-table boundaries, the
unconditional start-two theorem, and the conditional start-three theorem.  It
also includes independent label, difference, alpha-crossing, and endpoint
mutations.  It creates no ProofGraph authority.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

#check ShiftedThreeArmAlphaBlock
#check shiftedAlphaRaiseValue
#check shiftedAlphaRaiseArm
#check shiftedAlphaTailTranslate
#check shiftedAlphaRaiseArm_pathDifferences
#check shiftedAlphaRaisedLabels_append_perm
#check ShiftedThreeArmAlphaBlock.extendArm2WithEndpoint
#check ShiftedThreeArmAlphaBlock.extendArm2Low
#check ShiftedThreeArmAlphaBlock.extendArm2High
#check shiftedTwoTwoStartTwoFiniteBlock
#check shiftedTwoTwoStartThreeFiniteBlock
#check shiftedTwoTwoStartTwoHighAlphaBase
#check shiftedTwoTwoStartThreeLowAlphaBase
#check EndpointNineGracefulPathFamily
#check interiorEndpointFamily_implies_endpointNineGracefulPathFamily
#check shiftedTwoTwo_startTwo_all
#check shiftedTwoTwo_startThree_all_of_endpointNineFamily
#check shiftedTwoTwo_startThree_all_of_interiorEndpointFamily

/-! ## High-leaf orientation at the first start-two tail value -/

def shiftedTwoTwoAuditEndpointSixSeven : List Nat :=
  endpointSixBaseCertificate 7

theorem shiftedTwoTwoAuditEndpointSixSeven_isGraceful :
    IsInteriorEndpointGracefulPermutation 7 6
      shiftedTwoTwoAuditEndpointSixSeven := by
  exact endpointSixBaseCertificate_isGraceful 7 (by decide) (by decide)

def shiftedTwoTwoAuditStartTwoSixteen :
    ShiftedThreeArmBlock 2 2 16 1 :=
  shiftedTwoTwoStartTwoHighAlphaBase.extendArm2High
    (seam := 7) (extension := 7) (by decide) (by decide)
    shiftedTwoTwoAuditEndpointSixSeven
    shiftedTwoTwoAuditEndpointSixSeven_isGraceful (by rfl)

example : shiftedTwoTwoAuditStartTwoSixteen.arm0 = [17,3] := rfl
example : shiftedTwoTwoAuditStartTwoSixteen.arm1 = [20,2] := rfl
example : shiftedTwoTwoAuditStartTwoSixteen.arm2 =
    [19,4,15,7,16,6,18,5,21,14,8,13,9,12,10,11] := rfl

example :
    ExactRange
      ([shiftedTwoTwoAuditStartTwoSixteen.arm0,
        shiftedTwoTwoAuditStartTwoSixteen.arm1,
        shiftedTwoTwoAuditStartTwoSixteen.arm2].flatten) 2 20 :=
  shiftedTwoTwoAuditStartTwoSixteen.labelsExact

example :
    ExactRange
      ([pathDifferences 0 shiftedTwoTwoAuditStartTwoSixteen.arm0,
        pathDifferences 0 shiftedTwoTwoAuditStartTwoSixteen.arm1,
        pathDifferences 0 shiftedTwoTwoAuditStartTwoSixteen.arm2].flatten)
        1 20 :=
  shiftedTwoTwoAuditStartTwoSixteen.differencesExact

/-! ## Low-leaf orientation at the first start-three tail value -/

def shiftedTwoTwoAuditEndpointNineTen : List Nat :=
  [9,0,8,1,7,2,6,3,5,4]

theorem shiftedTwoTwoAuditEndpointNineTen_isGraceful :
    IsInteriorEndpointGracefulPermutation 10 9
      shiftedTwoTwoAuditEndpointNineTen := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

def shiftedTwoTwoAuditEndpointZeroTen : List Nat :=
  interiorEndpointReflect 10 shiftedTwoTwoAuditEndpointNineTen

theorem shiftedTwoTwoAuditEndpointZeroTen_isGraceful :
    IsInteriorEndpointGracefulPermutation 10 0
      shiftedTwoTwoAuditEndpointZeroTen := by
  simpa [shiftedTwoTwoAuditEndpointZeroTen] using
    interiorEndpointReflect_isGraceful
      shiftedTwoTwoAuditEndpointNineTen_isGraceful

def shiftedTwoTwoAuditStartThreeThirty :
    ShiftedThreeArmBlock 2 2 30 2 :=
  shiftedTwoTwoStartThreeLowAlphaBase.extendArm2Low
    (seam := 10) (extension := 10) (by decide) (by decide) (by decide)
    shiftedTwoTwoAuditEndpointZeroTen
    shiftedTwoTwoAuditEndpointZeroTen_isGraceful (by rfl)

example : shiftedTwoTwoAuditStartThreeThirty.arm0 = [32,3] := rfl
example : shiftedTwoTwoAuditStartThreeThirty.arm1 = [34,4] := rfl
example : shiftedTwoTwoAuditStartThreeThirty.arm2 =
    [33,9,30,7,35,8,27,14,25,13,28,6,31,11,29,12,26,10,36,5,
      15,24,16,23,17,22,18,21,19,20] := rfl

example :
    ExactRange
      ([shiftedTwoTwoAuditStartThreeThirty.arm0,
        shiftedTwoTwoAuditStartThreeThirty.arm1,
        shiftedTwoTwoAuditStartThreeThirty.arm2].flatten) 3 34 :=
  shiftedTwoTwoAuditStartThreeThirty.labelsExact

example :
    ExactRange
      ([pathDifferences 0 shiftedTwoTwoAuditStartThreeThirty.arm0,
        pathDifferences 0 shiftedTwoTwoAuditStartThreeThirty.arm1,
        pathDifferences 0 shiftedTwoTwoAuditStartThreeThirty.arm2].flatten)
        1 34 :=
  shiftedTwoTwoAuditStartThreeThirty.differencesExact

/-! ## Boundary and large symbolic theorem probes -/

example : Nonempty (ShiftedThreeArmBlock 2 2 2 1) :=
  shiftedTwoTwo_startTwo_all 2 (by decide)

example : Nonempty (ShiftedThreeArmBlock 2 2 15 1) :=
  shiftedTwoTwo_startTwo_all 15 (by decide)

example : Nonempty (ShiftedThreeArmBlock 2 2 16 1) :=
  shiftedTwoTwo_startTwo_all 16 (by decide)

example : Nonempty (ShiftedThreeArmBlock 2 2 1000 1) :=
  shiftedTwoTwo_startTwo_all 1000 (by decide)

example (family : EndpointNineGracefulPathFamily) :
    Nonempty (ShiftedThreeArmBlock 2 2 2 2) :=
  shiftedTwoTwo_startThree_all_of_endpointNineFamily family 2 (by decide)

example (family : EndpointNineGracefulPathFamily) :
    Nonempty (ShiftedThreeArmBlock 2 2 29 2) :=
  shiftedTwoTwo_startThree_all_of_endpointNineFamily family 29 (by decide)

example (family : EndpointNineGracefulPathFamily) :
    Nonempty (ShiftedThreeArmBlock 2 2 30 2) :=
  shiftedTwoTwo_startThree_all_of_endpointNineFamily family 30 (by decide)

example (family : InteriorEndpointGracefulPathFamily) :
    Nonempty (ShiftedThreeArmBlock 2 2 1000 2) :=
  shiftedTwoTwo_startThree_all_of_interiorEndpointFamily family 1000
    (by decide)

/-! ## Independent mutation probes -/

/- Duplicating label thirteen and deleting fourteen breaks the start-two
alpha-base label interval. -/
example :
    checkExactRange
      ([[10,3], [13,2], [12,4,8,7,9,6,11,5,13]].flatten) 2 13 =
        false := rfl

/- A label-preserving swap in the long arm breaks the graceful difference
set. -/
example :
    checkExactRange
      ([pathDifferences 0 [10,3], pathDifferences 0 [13,2],
        pathDifferences 0 [12,4,7,8,9,6,11,5,14]].flatten) 1 13 =
        false := rfl

/- Putting two consecutive arm labels above cut seven destroys alpha
crossing. -/
example : ¬ AlphaAcrossCut 7 (0 :: [10,9]) := by
  simp [AlphaAcrossCut, CrossesAlphaCut]

/- Moving the endpoint-nine length-ten certificate's final label duplicates
three and destroys exact labels. -/
example :
    checkExactRange [9,0,8,1,7,2,6,3,5,3] 0 10 = false := rfl

#print axioms shiftedAlphaRaisedLabels_append_perm
#print axioms shiftedAlphaRaiseArm_pathDifferences
#print axioms ShiftedThreeArmAlphaBlock.extendArm2WithEndpoint
#print axioms ShiftedThreeArmAlphaBlock.extendArm2Low
#print axioms ShiftedThreeArmAlphaBlock.extendArm2High
#print axioms shiftedTwoTwoStartTwoHighAlphaBase
#print axioms shiftedTwoTwoStartThreeLowAlphaBase
#print axioms interiorEndpointFamily_implies_endpointNineGracefulPathFamily
#print axioms shiftedTwoTwo_startTwo_all
#print axioms shiftedTwoTwo_startThree_all_of_endpointNineFamily
#print axioms shiftedTwoTwo_startThree_all_of_interiorEndpointFamily
#print axioms shiftedTwoTwoAuditStartTwoSixteen
#print axioms shiftedTwoTwoAuditStartThreeThirty

end ProofGraphSpiderUniversal
