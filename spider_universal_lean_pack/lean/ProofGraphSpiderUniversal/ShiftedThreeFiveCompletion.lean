import ProofGraphSpiderUniversal.ShiftedThreeThreeCompletion

/-!
# The shifted `(3,5,e)` start-three family and `S(2,3,3,5,e)`

This isolated module gives a checked finite table for shifted `(3,5,e)`
blocks at start three and a low-leaf alpha tail using the already closed
endpoint-six family.  The frozen `(2,3)` carrier and round-29 bridge then give
hub-zero graceful labelings of `S(2,3,3,5,e)` for every `e >= 5`.

No exhaustion, universal five-arm or six-arm, solver-status, campaign, or
ProofGraph authority claim is asserted here.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Checked finite table -/

private def shiftedThreeFiveStartThreeFiniteArms :
    Nat → List Nat × List Nat × List Nat
  | 5 => ([13,3,14], [9,6,7,5,11], [12,4,8,15,10])
  | 6 => ([13,12,7], [9,3,15,5,16], [14,6,10,8,11,4])
  | 7 => ([15,9,17], [14,4,13,8,10], [12,5,16,3,6,7,11])
  | 8 => ([15,5,18], [16,4,13,6,17], [14,8,12,7,10,9,11,3])
  | 9 => ([17,6,10], [14,12,7,15,5], [13,19,3,18,9,8,11,4,16])
  | 10 => ([15,5,9], [11,8,10,17,12],
      [18,4,16,7,13,14,6,19,3,20])
  | 11 => ([18,12,11], [17,13,8,21,9],
      [19,5,20,4,7,15,6,16,14,3,10])
  | 12 => ([20,5,10], [17,13,4,22,11],
      [19,3,16,15,8,18,12,14,6,9,21,7])
  | 13 => ([14,9,10], [19,8,15,18,16],
      [21,6,23,3,12,22,4,20,7,11,17,5,13])
  | 14 => ([19,6,11], [20,14,13,23,7],
      [22,5,16,4,18,10,12,15,8,17,21,3,24,9])
  | _ => ([], [], [])

private def shiftedThreeFiveStartThreeFiniteArm0 (e : Nat) : List Nat :=
  (shiftedThreeFiveStartThreeFiniteArms e).1

private def shiftedThreeFiveStartThreeFiniteArm1 (e : Nat) : List Nat :=
  (shiftedThreeFiveStartThreeFiniteArms e).2.1

private def shiftedThreeFiveStartThreeFiniteArm2 (e : Nat) : List Nat :=
  (shiftedThreeFiveStartThreeFiniteArms e).2.2

private theorem shiftedThreeFiveStartThreeFinite_spec
    (e : Nat) (lower : 5 ≤ e) (upper : e ≤ 14) :
    (shiftedThreeFiveStartThreeFiniteArm0 e).length = 3 ∧
    (shiftedThreeFiveStartThreeFiniteArm1 e).length = 5 ∧
    (shiftedThreeFiveStartThreeFiniteArm2 e).length = e ∧
    ExactRange
      ([shiftedThreeFiveStartThreeFiniteArm0 e,
        shiftedThreeFiveStartThreeFiniteArm1 e,
        shiftedThreeFiveStartThreeFiniteArm2 e].flatten) 3 (3 + 5 + e) ∧
    ExactRange
      ([pathDifferences 0 (shiftedThreeFiveStartThreeFiniteArm0 e),
        pathDifferences 0 (shiftedThreeFiveStartThreeFiniteArm1 e),
        pathDifferences 0 (shiftedThreeFiveStartThreeFiniteArm2 e)].flatten)
        1 (3 + 5 + e) := by
  have cases :
      e = 5 ∨ e = 6 ∨ e = 7 ∨ e = 8 ∨ e = 9 ∨ e = 10 ∨
      e = 11 ∨ e = 12 ∨ e = 13 ∨ e = 14 := by
    omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl <;>
    exact ⟨rfl, rfl, rfl, checkExactRange_sound _ _ _ rfl,
      checkExactRange_sound _ _ _ rfl⟩

/-- The checked start-three finite table, exactly `5 ≤ e ≤ 14`. -/
def shiftedThreeFiveStartThreeFiniteBlock
    (e : Nat) (lower : 5 ≤ e) (upper : e ≤ 14) :
    ShiftedThreeArmBlock 3 5 e 2 := by
  have spec := shiftedThreeFiveStartThreeFinite_spec e lower upper
  exact {
    arm0 := shiftedThreeFiveStartThreeFiniteArm0 e
    arm1 := shiftedThreeFiveStartThreeFiniteArm1 e
    arm2 := shiftedThreeFiveStartThreeFiniteArm2 e
    length0 := spec.1
    length1 := spec.2.1
    length2 := spec.2.2.1
    labelsExact := spec.2.2.2.1
    differencesExact := spec.2.2.2.2 }

/-! ## Low-alpha tail and complete shifted family -/

/-- The start-three `(3,5,8)` alpha base, with cut nine, low leaf three,
and seam seven. -/
def shiftedThreeFiveStartThreeLowAlphaBase :
    ShiftedThreeArmAlphaBlock 3 5 8 2 9 where
  toShiftedThreeArmBlock := {
    arm0 := [15,5,18]
    arm1 := [16,4,13,6,17]
    arm2 := [14,8,12,7,10,9,11,3]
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

/-- Every shifted `(3,5,e)` block at start three exists for `e ≥ 5`. -/
theorem shiftedThreeFive_startThree_all (e : Nat) (lower : 5 ≤ e) :
    Nonempty (ShiftedThreeArmBlock 3 5 e 2) := by
  by_cases finite : e ≤ 14
  · exact ⟨shiftedThreeFiveStartThreeFiniteBlock e lower finite⟩
  · let extension := e - 8
    have extensionLower : 7 ≤ extension := by
      simp [extension]
      omega
    obtain ⟨values, graceful⟩ :=
      endpointSixReflectedGracefulFamily_closed extension extensionLower
    have extended := shiftedThreeFiveStartThreeLowAlphaBase.extendArm2Low
      (seam := 7) (extension := extension) (by decide) (by decide)
      extensionLower values graceful (by rfl)
    have reconstruct : 8 + extension = e := by
      simp [extension]
      omega
    rw [reconstruct] at extended
    exact ⟨extended⟩

/-! ## Complete five-arm ray -/

/-- The sorted five-arm spider `S(2,3,3,5,e)`. -/
def twoThreeThreeFiveSpider (e : Nat) (lower : 5 ≤ e) : FiveArmSpider :=
  alphaGapShiftedThreeArmSpider 2 3 3 5 e
    (by decide) (by decide) (by decide) (by decide) lower

@[simp] theorem twoThreeThreeFiveSpider_armLengths
    (e : Nat) (lower : 5 ≤ e) :
    (twoThreeThreeFiveSpider e lower).armLengths = [2,3,3,5,e] := rfl

@[simp] theorem twoThreeThreeFiveSpider_edgeCount
    (e : Nat) (lower : 5 ≤ e) :
    (twoThreeThreeFiveSpider e lower).edgeCount = e + 13 := by
  simp [twoThreeThreeFiveSpider, alphaGapShiftedThreeArmSpider,
    FiveArmSpider.edgeCount, FiveArmSpider.armLengths]
  omega

/-- Hub-zero gracefulness of `S(2,3,3,5,e)` for every `e ≥ 5`. -/
theorem twoThreeThreeFive_hubZero_all (e : Nat) (lower : 5 ≤ e) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (twoThreeThreeFiveSpider e lower) certificate := by
  obtain ⟨block⟩ := shiftedThreeFive_startThree_all e lower
  let certificate :=
    alphaGapShiftedThreeArmCertificate twoThreeAlphaCore block
  refine ⟨certificate, ?_⟩
  have amalgamated := rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm
    (a := 2) (b := 3) (s := 3) (n0 := 3) (n1 := 5) (n2 := e)
    (by decide) (by decide) (by decide) (by decide) lower
    twoThreeAlphaCore block
  simpa [twoThreeThreeFiveSpider, certificate] using amalgamated

end ProofGraphSpiderUniversal
