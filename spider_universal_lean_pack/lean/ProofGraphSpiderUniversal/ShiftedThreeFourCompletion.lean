import ProofGraphSpiderUniversal.ShiftedThreeThreeCompletion

/-!
# The shifted `(3,4,e)` start-three family and `S(2,3,3,4,e)`

This isolated module gives a checked finite table for shifted `(3,4,e)`
blocks at start three and one reusable high-leaf alpha tail.  It then applies
the already formalized `(2,3)` alpha carrier and generic alpha-gap bridge to
close the sorted five-arm family `S(2,3,3,4,e)` for every `e >= 4`.

No solver result, unproved path-existence premise, universal five-arm premise, or
six-arm closure theorem is asserted here.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Checked shifted `(3,4,e)` table -/

private def shiftedThreeFourStartThreeFiniteArms :
    Nat → List Nat × List Nat × List Nat
  | 4 => ([6,9,7], [11,4,5,10], [8,12,3,13])
  | 5 => ([11,6,10], [12,3,5,13], [7,4,14,8,9])
  | 6 => ([13,7,5], [8,9,6,11], [12,3,10,14,4,15])
  | 7 => ([14,13,6], [11,5,15,10], [8,12,3,16,4,7,9])
  | 8 => ([13,14,11], [15,3,17,7], [9,16,5,10,4,12,8,6])
  | 9 => ([9,17,6], [16,12,14,7], [13,8,11,10,4,18,3,15,5])
  | 10 => ([16,6,11], [17,3,12,14], [13,9,15,8,5,4,19,7,18,10])
  | 11 => ([17,8,12], [16,19,11,10],
      [18,5,20,6,13,7,9,14,4,15,3])
  | 12 => ([19,3,21], [17,4,16,7],
      [14,12,6,9,20,5,13,18,8,15,11,10])
  | 13 => ([17,12,9], [20,11,18,7],
      [19,15,3,16,10,8,22,4,14,13,5,21,6])
  | 14 => ([21,4,11], [20,6,18,14],
      [15,9,10,8,19,16,3,22,13,5,23,7,17,12])
  | 15 => ([11,18,10], [21,7,20,17],
      [22,4,16,12,6,23,3,19,9,24,5,14,15,13,8])
  | 16 => ([22,10,16], [23,3,18,9],
      [21,19,14,17,4,20,6,25,7,24,13,5,15,8,12,11])
  | _ => ([], [], [])

private def shiftedThreeFourStartThreeFiniteArm0 (e : Nat) : List Nat :=
  (shiftedThreeFourStartThreeFiniteArms e).1

private def shiftedThreeFourStartThreeFiniteArm1 (e : Nat) : List Nat :=
  (shiftedThreeFourStartThreeFiniteArms e).2.1

private def shiftedThreeFourStartThreeFiniteArm2 (e : Nat) : List Nat :=
  (shiftedThreeFourStartThreeFiniteArms e).2.2

private theorem shiftedThreeFourStartThreeFinite_cases
    (e : Nat) (lower : 4 ≤ e) (upper : e ≤ 16) :
    e = 4 ∨ e = 5 ∨ e = 6 ∨ e = 7 ∨ e = 8 ∨ e = 9 ∨
      e = 10 ∨ e = 11 ∨ e = 12 ∨ e = 13 ∨ e = 14 ∨
      e = 15 ∨ e = 16 := by
  omega

private theorem shiftedThreeFourStartThreeFinite_length0
    (e : Nat) (lower : 4 ≤ e) (upper : e ≤ 16) :
    (shiftedThreeFourStartThreeFiniteArm0 e).length = 3 := by
  rcases shiftedThreeFourStartThreeFinite_cases e lower upper with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl <;> rfl

private theorem shiftedThreeFourStartThreeFinite_length1
    (e : Nat) (lower : 4 ≤ e) (upper : e ≤ 16) :
    (shiftedThreeFourStartThreeFiniteArm1 e).length = 4 := by
  rcases shiftedThreeFourStartThreeFinite_cases e lower upper with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl <;> rfl

private theorem shiftedThreeFourStartThreeFinite_length2
    (e : Nat) (lower : 4 ≤ e) (upper : e ≤ 16) :
    (shiftedThreeFourStartThreeFiniteArm2 e).length = e := by
  rcases shiftedThreeFourStartThreeFinite_cases e lower upper with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl <;> rfl

private theorem shiftedThreeFourStartThreeFinite_labelsExact
    (e : Nat) (lower : 4 ≤ e) (upper : e ≤ 16) :
    ExactRange
      ([shiftedThreeFourStartThreeFiniteArm0 e,
        shiftedThreeFourStartThreeFiniteArm1 e,
        shiftedThreeFourStartThreeFiniteArm2 e].flatten) 3 (3 + 4 + e) := by
  rcases shiftedThreeFourStartThreeFinite_cases e lower upper with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl <;>
    exact checkExactRange_sound _ _ _ rfl

private theorem shiftedThreeFourStartThreeFinite_differencesExact
    (e : Nat) (lower : 4 ≤ e) (upper : e ≤ 16) :
    ExactRange
      ([pathDifferences 0 (shiftedThreeFourStartThreeFiniteArm0 e),
        pathDifferences 0 (shiftedThreeFourStartThreeFiniteArm1 e),
        pathDifferences 0 (shiftedThreeFourStartThreeFiniteArm2 e)].flatten)
        1 (3 + 4 + e) := by
  rcases shiftedThreeFourStartThreeFinite_cases e lower upper with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl <;>
    exact checkExactRange_sound _ _ _ rfl

/-- The checked start-three finite table, exactly `4 ≤ e ≤ 16`. -/
def shiftedThreeFourStartThreeFiniteBlock
    (e : Nat) (lower : 4 ≤ e) (upper : e ≤ 16) :
    ShiftedThreeArmBlock 3 4 e 2 where
  arm0 := shiftedThreeFourStartThreeFiniteArm0 e
  arm1 := shiftedThreeFourStartThreeFiniteArm1 e
  arm2 := shiftedThreeFourStartThreeFiniteArm2 e
  length0 := shiftedThreeFourStartThreeFinite_length0 e lower upper
  length1 := shiftedThreeFourStartThreeFinite_length1 e lower upper
  length2 := shiftedThreeFourStartThreeFinite_length2 e lower upper
  labelsExact := shiftedThreeFourStartThreeFinite_labelsExact e lower upper
  differencesExact :=
    shiftedThreeFourStartThreeFinite_differencesExact e lower upper

/-! ## One high-alpha base and the complete shifted ray -/

/-- A start-three alpha base for `(3,4,9)`, with cut nine and long-arm
high leaf seventeen (seam eight). -/
def shiftedThreeFourStartThreeHighAlphaBase :
    ShiftedThreeArmAlphaBlock 3 4 9 2 9 where
  toShiftedThreeArmBlock := {
    arm0 := [13,4,18]
    arm1 := [16,6,14,3]
    arm2 := [15,8,12,7,10,9,11,5,17]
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

/-- Every shifted `(3,4,e)` block at start three exists for `e ≥ 4`.
The finite table handles `e ≤ 16`; the alpha base and the already closed
endpoint-seven family handle every larger value. -/
theorem shiftedThreeFour_startThree_all (e : Nat) (lower : 4 ≤ e) :
    Nonempty (ShiftedThreeArmBlock 3 4 e 2) := by
  by_cases finite : e ≤ 16
  · exact ⟨shiftedThreeFourStartThreeFiniteBlock e lower finite⟩
  · let extension := e - 9
    have extensionLower : 8 ≤ extension := by
      simp [extension]
      omega
    obtain ⟨values, graceful⟩ :=
      endpointSevenGracefulFamily_closed extension extensionLower
    have interiorGraceful :
        IsInteriorEndpointGracefulPermutation extension 7 values := by
      simpa [IsEndpointSevenGracefulPermutation,
        IsInteriorEndpointGracefulPermutation] using graceful
    have extended := shiftedThreeFourStartThreeHighAlphaBase.extendArm2High
      (seam := 8) (extension := extension) (by decide) extensionLower
      values interiorGraceful (by rfl)
    have reconstruct : 9 + extension = e := by
      simp [extension]
      omega
    rw [reconstruct] at extended
    exact ⟨extended⟩

/-! ## The complete five-arm ray -/

/-- The sorted five-arm spider `S(2,3,3,4,e)`. -/
def twoThreeThreeFourSpider (e : Nat) (lower : 4 ≤ e) : FiveArmSpider :=
  alphaGapShiftedThreeArmSpider 2 3 3 4 e
    (by decide) (by decide) (by decide) (by decide) lower

@[simp] theorem twoThreeThreeFourSpider_armLengths
    (e : Nat) (lower : 4 ≤ e) :
    (twoThreeThreeFourSpider e lower).armLengths = [2,3,3,4,e] := rfl

@[simp] theorem twoThreeThreeFourSpider_edgeCount
    (e : Nat) (lower : 4 ≤ e) :
    (twoThreeThreeFourSpider e lower).edgeCount = e + 12 := by
  simp [twoThreeThreeFourSpider, alphaGapShiftedThreeArmSpider,
    FiveArmSpider.edgeCount, FiveArmSpider.armLengths]
  omega

/-- Unconditional hub-zero gracefulness of `S(2,3,3,4,e)` for every
`e ≥ 4`. -/
theorem twoThreeThreeFour_hubZero_all (e : Nat) (lower : 4 ≤ e) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (twoThreeThreeFourSpider e lower) certificate := by
  obtain ⟨block⟩ := shiftedThreeFour_startThree_all e lower
  let certificate :=
    alphaGapShiftedThreeArmCertificate twoThreeAlphaCore block
  refine ⟨certificate, ?_⟩
  have amalgamated := rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm
    (a := 2) (b := 3) (s := 3) (n0 := 3) (n1 := 4) (n2 := e)
    (by decide) (by decide) (by decide) (by decide) lower
    twoThreeAlphaCore block
  simpa [twoThreeThreeFourSpider, certificate] using amalgamated

end ProofGraphSpiderUniversal
