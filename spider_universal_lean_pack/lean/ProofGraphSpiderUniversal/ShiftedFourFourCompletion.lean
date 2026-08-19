import ProofGraphSpiderUniversal.EndpointNineFamily
import ProofGraphSpiderUniversal.ShiftedThreeThreeCompletion

/-!
# The shifted `(4,4,e)` start-three family and `S(2,3,4,4,e)`

This isolated module gives a checked finite table for shifted `(4,4,e)`
blocks at start three and a high-leaf alpha tail using the already closed
endpoint-nine family.  The frozen `(2,3)` carrier and round-29 bridge then give
hub-zero graceful labelings of `S(2,3,4,4,e)` for every `e >= 4`.

No exhaustion, universal five-arm or six-arm, solver-status, campaign, or
ProofGraph authority claim is asserted here.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Checked finite table -/

private def shiftedFourFourStartThreeFiniteArms :
    Nat → List Nat × List Nat × List Nat
  | 4 => ([11,3,13,4], [12,5,9,14], [6,8,7,10])
  | 5 => ([8,6,15,5], [13,7,3,14], [12,9,4,11,10])
  | 6 => ([7,13,5,8], [14,9,11,12], [10,6,15,4,16,3])
  | 7 => ([13,7,4,6], [14,3,12,8], [15,5,17,9,16,11,10])
  | 8 => ([14,4,17,13], [16,8,5,10], [15,3,12,6,7,18,11,9])
  | 9 => ([16,10,8,15], [17,5,13,9], [14,4,7,18,3,12,11,6,19])
  | 10 => ([15,14,3,20], [16,6,12,8],
      [18,9,17,4,11,13,10,5,19,7])
  | 11 => ([18,6,16,3], [19,5,20,4],
      [17,8,15,7,13,9,14,11,12,10,21])
  | 12 => ([13,10,22,7], [19,15,17,6],
      [20,3,21,5,14,8,18,4,12,11,16,9])
  | 13 => ([15,14,9,17], [21,3,22,8],
      [20,4,16,13,23,6,19,10,12,5,11,7,18])
  | 14 => ([20,8,15,16], [21,11,7,18],
      [22,5,24,6,14,23,9,3,19,4,17,12,10,13])
  | 15 => ([18,12,5,10], [21,7,22,13],
      [23,6,25,3,14,11,24,4,20,8,16,17,15,19,9])
  | 16 => ([21,11,19,5], [24,8,20,3],
      [23,12,15,14,16,10,17,13,18,9,22,7,25,6,26,4])
  | 17 => ([23,6,20,4], [25,5,27,3],
      [21,9,19,10,18,12,17,13,16,14,15,8,26,7,22,11,24])
  | 18 => ([24,9,28,3], [26,12,22,6],
      [23,5,27,7,19,13,17,14,16,15,20,11,18,10,21,8,25,4])
  | 19 => ([24,4,29,3], [27,6,28,5],
      [19,10,18,13,20,14,17,15,16,12,23,7,25,8,22,9,21,11,26])
  | 20 => ([25,12,22,3], [27,9,26,5],
      [28,4,30,10,17,16,18,15,19,14,20,11,23,8,24,13,21,7,29,6])
  | _ => ([], [], [])

private def shiftedFourFourStartThreeFiniteArm0 (e : Nat) : List Nat :=
  (shiftedFourFourStartThreeFiniteArms e).1

private def shiftedFourFourStartThreeFiniteArm1 (e : Nat) : List Nat :=
  (shiftedFourFourStartThreeFiniteArms e).2.1

private def shiftedFourFourStartThreeFiniteArm2 (e : Nat) : List Nat :=
  (shiftedFourFourStartThreeFiniteArms e).2.2

private theorem shiftedFourFourStartThreeFinite_spec
    (e : Nat) (lower : 4 ≤ e) (upper : e ≤ 20) :
    (shiftedFourFourStartThreeFiniteArm0 e).length = 4 ∧
    (shiftedFourFourStartThreeFiniteArm1 e).length = 4 ∧
    (shiftedFourFourStartThreeFiniteArm2 e).length = e ∧
    ExactRange
      ([shiftedFourFourStartThreeFiniteArm0 e,
        shiftedFourFourStartThreeFiniteArm1 e,
        shiftedFourFourStartThreeFiniteArm2 e].flatten) 3 (4 + 4 + e) ∧
    ExactRange
      ([pathDifferences 0 (shiftedFourFourStartThreeFiniteArm0 e),
        pathDifferences 0 (shiftedFourFourStartThreeFiniteArm1 e),
        pathDifferences 0 (shiftedFourFourStartThreeFiniteArm2 e)].flatten)
        1 (4 + 4 + e) := by
  have cases :
      e = 4 ∨ e = 5 ∨ e = 6 ∨ e = 7 ∨ e = 8 ∨ e = 9 ∨
      e = 10 ∨ e = 11 ∨ e = 12 ∨ e = 13 ∨ e = 14 ∨ e = 15 ∨
      e = 16 ∨ e = 17 ∨ e = 18 ∨ e = 19 ∨ e = 20 := by
    omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    exact ⟨rfl, rfl, rfl, checkExactRange_sound _ _ _ rfl,
      checkExactRange_sound _ _ _ rfl⟩

/-- The checked start-three finite table, exactly `4 ≤ e ≤ 20`. -/
def shiftedFourFourStartThreeFiniteBlock
    (e : Nat) (lower : 4 ≤ e) (upper : e ≤ 20) :
    ShiftedThreeArmBlock 4 4 e 2 := by
  have spec := shiftedFourFourStartThreeFinite_spec e lower upper
  exact {
    arm0 := shiftedFourFourStartThreeFiniteArm0 e
    arm1 := shiftedFourFourStartThreeFiniteArm1 e
    arm2 := shiftedFourFourStartThreeFiniteArm2 e
    length0 := spec.1
    length1 := spec.2.1
    length2 := spec.2.2.1
    labelsExact := spec.2.2.2.1
    differencesExact := spec.2.2.2.2 }

/-! ## High-alpha tail and complete shifted family -/

/-- The start-three `(4,4,11)` alpha base, with cut eleven, high leaf
twenty-one, and seam ten. -/
def shiftedFourFourStartThreeHighAlphaBase :
    ShiftedThreeArmAlphaBlock 4 4 11 2 11 where
  toShiftedThreeArmBlock := {
    arm0 := [18,6,16,3]
    arm1 := [19,5,20,4]
    arm2 := [17,8,15,7,13,9,14,11,12,10,21]
    length0 := rfl
    length1 := rfl
    length2 := rfl
    labelsExact := checkExactRange_sound _ _ _ rfl
    differencesExact := checkExactRange_sound _ _ _ rfl }
  startLeCut := by decide
  cutLtTop := by decide
  crossing0 := by simp [AlphaAcrossCut, CrossesAlphaCut]
  crossing1 := by simp [AlphaAcrossCut, CrossesAlphaCut]
  crossing2 := by simp [AlphaAcrossCut, CrossesAlphaCut]

/-- Every shifted `(4,4,e)` block at start three exists for `e ≥ 4`. -/
theorem shiftedFourFour_startThree_all (e : Nat) (lower : 4 ≤ e) :
    Nonempty (ShiftedThreeArmBlock 4 4 e 2) := by
  by_cases finite : e ≤ 20
  · exact ⟨shiftedFourFourStartThreeFiniteBlock e lower finite⟩
  · let extension := e - 11
    have extensionLower : 10 ≤ extension := by
      simp [extension]
      omega
    obtain ⟨values, graceful⟩ :=
      endpointNineGracefulPathFamily_closed extension extensionLower
    have extended := shiftedFourFourStartThreeHighAlphaBase.extendArm2High
      (seam := 10) (extension := extension) (by decide) extensionLower
      values graceful (by rfl)
    have reconstruct : 11 + extension = e := by
      simp [extension]
      omega
    rw [reconstruct] at extended
    exact ⟨extended⟩

/-! ## Complete five-arm ray -/

/-- The sorted five-arm spider `S(2,3,4,4,e)`. -/
def twoThreeFourFourSpider (e : Nat) (lower : 4 ≤ e) : FiveArmSpider :=
  alphaGapShiftedThreeArmSpider 2 3 4 4 e
    (by decide) (by decide) (by decide) (by decide) lower

@[simp] theorem twoThreeFourFourSpider_armLengths
    (e : Nat) (lower : 4 ≤ e) :
    (twoThreeFourFourSpider e lower).armLengths = [2,3,4,4,e] := rfl

@[simp] theorem twoThreeFourFourSpider_edgeCount
    (e : Nat) (lower : 4 ≤ e) :
    (twoThreeFourFourSpider e lower).edgeCount = e + 13 := by
  simp [twoThreeFourFourSpider, alphaGapShiftedThreeArmSpider,
    FiveArmSpider.edgeCount, FiveArmSpider.armLengths]
  omega

/-- Hub-zero gracefulness of `S(2,3,4,4,e)` for every `e ≥ 4`. -/
theorem twoThreeFourFour_hubZero_all (e : Nat) (lower : 4 ≤ e) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (twoThreeFourFourSpider e lower) certificate := by
  obtain ⟨block⟩ := shiftedFourFour_startThree_all e lower
  let certificate :=
    alphaGapShiftedThreeArmCertificate twoThreeAlphaCore block
  refine ⟨certificate, ?_⟩
  have amalgamated := rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm
    (a := 2) (b := 3) (s := 3) (n0 := 4) (n1 := 4) (n2 := e)
    (by decide) (by decide) (by decide) (by decide) lower
    twoThreeAlphaCore block
  simpa [twoThreeFourFourSpider, certificate] using amalgamated

end ProofGraphSpiderUniversal
