import ProofGraphSpiderUniversal.ShiftedThreeThreeCompletion

/-!
# Shifted `(3,6,e)` and `(4,5,e)` start-three completion

This isolated module gives checked finite tables through `e = 14`, then uses
two cut-nine, high-leaf alpha bases and the already closed endpoint-seven
family to extend the long arm.  The existing `(2,3)` carrier and standard
round-29 bridge close `S(2,3,3,6,e)` for every `e >= 6` and
`S(2,3,4,5,e)` for every `e >= 5`.  Reusing the existing diagonal `P_7`
carrier also closes `S(3,3,4,5,e)` for every `e >= 5`.

No new endpoint theorem, generic splice theorem, universal premise, six-arm
closure, campaign result, or ProofGraph authority claim is introduced here.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Checked shifted `(3,6,e)` table -/

private def shiftedThreeSixStartThreeFiniteArms :
    Nat → List Nat × List Nat × List Nat
  | 6 => ([15,7,9], [13,3,12,11,4,16], [14,8,5,10,6,17])
  | 7 => ([15,18,6], [14,3,13,8,10,9], [16,7,11,5,12,4,17])
  | 8 => ([17,7,10], [16,12,5,13,4,18], [15,3,14,8,9,11,6,19])
  | 9 => ([18,7,11], [17,20,6,12,10,9], [16,3,15,8,13,5,14,4,19])
  | 10 => ([19,7,11], [18,21,6,12,10,9],
      [17,3,16,8,13,20,4,15,5,14])
  | 11 => ([20,7,13], [19,12,9,14,6,22],
      [18,3,17,8,10,11,15,5,16,4,21])
  | 12 => ([20,12,10], [21,7,13,9,14,11],
      [19,3,18,8,15,6,23,22,4,17,5,16])
  | 13 => ([21,12,14], [20,3,19,8,13,10],
      [22,7,15,11,17,5,18,4,23,24,6,16,9])
  | 14 => ([22,12,14], [21,3,20,8,15,11],
      [23,7,16,10,13,18,5,19,4,24,25,6,17,9])
  | _ => ([], [], [])

private def shiftedThreeSixStartThreeFiniteArm0 (e : Nat) : List Nat :=
  (shiftedThreeSixStartThreeFiniteArms e).1

private def shiftedThreeSixStartThreeFiniteArm1 (e : Nat) : List Nat :=
  (shiftedThreeSixStartThreeFiniteArms e).2.1

private def shiftedThreeSixStartThreeFiniteArm2 (e : Nat) : List Nat :=
  (shiftedThreeSixStartThreeFiniteArms e).2.2

private theorem shiftedThreeSixStartThreeFinite_spec
    (e : Nat) (lower : 6 ≤ e) (upper : e ≤ 14) :
    (shiftedThreeSixStartThreeFiniteArm0 e).length = 3 ∧
    (shiftedThreeSixStartThreeFiniteArm1 e).length = 6 ∧
    (shiftedThreeSixStartThreeFiniteArm2 e).length = e ∧
    ExactRange
      ([shiftedThreeSixStartThreeFiniteArm0 e,
        shiftedThreeSixStartThreeFiniteArm1 e,
        shiftedThreeSixStartThreeFiniteArm2 e].flatten) 3 (3 + 6 + e) ∧
    ExactRange
      ([pathDifferences 0 (shiftedThreeSixStartThreeFiniteArm0 e),
        pathDifferences 0 (shiftedThreeSixStartThreeFiniteArm1 e),
        pathDifferences 0 (shiftedThreeSixStartThreeFiniteArm2 e)].flatten)
        1 (3 + 6 + e) := by
  have cases :
      e = 6 ∨ e = 7 ∨ e = 8 ∨ e = 9 ∨ e = 10 ∨ e = 11 ∨
      e = 12 ∨ e = 13 ∨ e = 14 := by
    omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl <;>
    exact ⟨rfl, rfl, rfl, checkExactRange_sound _ _ _ rfl,
      checkExactRange_sound _ _ _ rfl⟩

/-- The checked start-three `(3,6,e)` table, exactly `6 ≤ e ≤ 14`. -/
def shiftedThreeSixStartThreeFiniteBlock
    (e : Nat) (lower : 6 ≤ e) (upper : e ≤ 14) :
    ShiftedThreeArmBlock 3 6 e 2 := by
  have spec := shiftedThreeSixStartThreeFinite_spec e lower upper
  exact {
    arm0 := shiftedThreeSixStartThreeFiniteArm0 e
    arm1 := shiftedThreeSixStartThreeFiniteArm1 e
    arm2 := shiftedThreeSixStartThreeFiniteArm2 e
    length0 := spec.1
    length1 := spec.2.1
    length2 := spec.2.2.1
    labelsExact := spec.2.2.2.1
    differencesExact := spec.2.2.2.2 }

/-! ## Checked shifted `(4,5,e)` table -/

private def shiftedFourFiveStartThreeFiniteArms :
    Nat → List Nat × List Nat × List Nat
  | 5 => ([13,15,4,10], [12,3,11,6,16], [14,7,8,5,9])
  | 6 => ([14,8,6,17], [15,7,10,5,9], [13,3,12,11,4,16])
  | 7 => ([15,18,6,10], [14,3,13,8,9], [16,7,5,12,4,17,11])
  | 8 => ([15,3,14,8], [17,7,11,6,19], [16,18,4,13,5,12,9,10])
  | 9 => ([17,20,6,12], [18,7,11,9,10], [16,3,15,8,13,5,14,4,19])
  | 10 => ([17,3,16,8], [18,11,9,13,10],
      [19,7,12,6,21,20,4,15,5,14])
  | 11 => ([20,7,13,9], [18,3,17,8,11],
      [19,12,10,15,5,16,4,21,22,6,14])
  | 12 => ([21,7,13,11], [20,12,9,14,10],
      [19,3,18,8,15,6,23,22,4,17,5,16])
  | 13 => ([22,7,15,10], [20,3,19,8,14],
      [21,12,9,16,6,24,23,4,18,5,17,13,11])
  | 14 => ([23,7,16,11], [22,12,14,10,13],
      [21,3,20,8,15,9,17,6,25,24,4,19,5,18])
  | _ => ([], [], [])

private def shiftedFourFiveStartThreeFiniteArm0 (e : Nat) : List Nat :=
  (shiftedFourFiveStartThreeFiniteArms e).1

private def shiftedFourFiveStartThreeFiniteArm1 (e : Nat) : List Nat :=
  (shiftedFourFiveStartThreeFiniteArms e).2.1

private def shiftedFourFiveStartThreeFiniteArm2 (e : Nat) : List Nat :=
  (shiftedFourFiveStartThreeFiniteArms e).2.2

private theorem shiftedFourFiveStartThreeFinite_spec
    (e : Nat) (lower : 5 ≤ e) (upper : e ≤ 14) :
    (shiftedFourFiveStartThreeFiniteArm0 e).length = 4 ∧
    (shiftedFourFiveStartThreeFiniteArm1 e).length = 5 ∧
    (shiftedFourFiveStartThreeFiniteArm2 e).length = e ∧
    ExactRange
      ([shiftedFourFiveStartThreeFiniteArm0 e,
        shiftedFourFiveStartThreeFiniteArm1 e,
        shiftedFourFiveStartThreeFiniteArm2 e].flatten) 3 (4 + 5 + e) ∧
    ExactRange
      ([pathDifferences 0 (shiftedFourFiveStartThreeFiniteArm0 e),
        pathDifferences 0 (shiftedFourFiveStartThreeFiniteArm1 e),
        pathDifferences 0 (shiftedFourFiveStartThreeFiniteArm2 e)].flatten)
        1 (4 + 5 + e) := by
  have cases :
      e = 5 ∨ e = 6 ∨ e = 7 ∨ e = 8 ∨ e = 9 ∨ e = 10 ∨
      e = 11 ∨ e = 12 ∨ e = 13 ∨ e = 14 := by
    omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl <;>
    exact ⟨rfl, rfl, rfl, checkExactRange_sound _ _ _ rfl,
      checkExactRange_sound _ _ _ rfl⟩

/-- The checked start-three `(4,5,e)` table, exactly `5 ≤ e ≤ 14`. -/
def shiftedFourFiveStartThreeFiniteBlock
    (e : Nat) (lower : 5 ≤ e) (upper : e ≤ 14) :
    ShiftedThreeArmBlock 4 5 e 2 := by
  have spec := shiftedFourFiveStartThreeFinite_spec e lower upper
  exact {
    arm0 := shiftedFourFiveStartThreeFiniteArm0 e
    arm1 := shiftedFourFiveStartThreeFiniteArm1 e
    arm2 := shiftedFourFiveStartThreeFiniteArm2 e
    length0 := spec.1
    length1 := spec.2.1
    length2 := spec.2.2.1
    labelsExact := spec.2.2.2.1
    differencesExact := spec.2.2.2.2 }

/-! ## Two high-alpha bases and the complete shifted families -/

/-- A start-three `(3,6,7)` alpha base at cut nine, with high leaf
seventeen and seam eight. -/
def shiftedThreeSixStartThreeHighAlphaBase :
    ShiftedThreeArmAlphaBlock 3 6 7 2 9 where
  toShiftedThreeArmBlock := {
    arm0 := [16,4,18]
    arm1 := [15,5,14,7,11,3]
    arm2 := [13,8,10,9,12,6,17]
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

/-- A start-three `(4,5,7)` alpha base at cut nine, with high leaf
seventeen and seam eight. -/
def shiftedFourFiveStartThreeHighAlphaBase :
    ShiftedThreeArmAlphaBlock 4 5 7 2 9 where
  toShiftedThreeArmBlock := {
    arm0 := [16,4,13,3]
    arm1 := [15,7,12,5,18]
    arm2 := [14,8,11,9,10,6,17]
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

/-- Every shifted `(3,6,e)` block at start three exists for `e ≥ 6`. -/
theorem shiftedThreeSix_startThree_all (e : Nat) (lower : 6 ≤ e) :
    Nonempty (ShiftedThreeArmBlock 3 6 e 2) := by
  by_cases finite : e ≤ 14
  · exact ⟨shiftedThreeSixStartThreeFiniteBlock e lower finite⟩
  · let extension := e - 7
    have extensionLower : 8 ≤ extension := by
      simp [extension]
      omega
    obtain ⟨values, graceful⟩ :=
      endpointSevenGracefulFamily_closed extension extensionLower
    have interiorGraceful :
        IsInteriorEndpointGracefulPermutation extension 7 values := by
      simpa [IsEndpointSevenGracefulPermutation,
        IsInteriorEndpointGracefulPermutation] using graceful
    have extended := shiftedThreeSixStartThreeHighAlphaBase.extendArm2High
      (seam := 8) (extension := extension) (by decide) extensionLower
      values interiorGraceful (by rfl)
    have reconstruct : 7 + extension = e := by
      simp [extension]
      omega
    rw [reconstruct] at extended
    exact ⟨extended⟩

/-- Every shifted `(4,5,e)` block at start three exists for `e ≥ 5`. -/
theorem shiftedFourFive_startThree_all (e : Nat) (lower : 5 ≤ e) :
    Nonempty (ShiftedThreeArmBlock 4 5 e 2) := by
  by_cases finite : e ≤ 14
  · exact ⟨shiftedFourFiveStartThreeFiniteBlock e lower finite⟩
  · let extension := e - 7
    have extensionLower : 8 ≤ extension := by
      simp [extension]
      omega
    obtain ⟨values, graceful⟩ :=
      endpointSevenGracefulFamily_closed extension extensionLower
    have interiorGraceful :
        IsInteriorEndpointGracefulPermutation extension 7 values := by
      simpa [IsEndpointSevenGracefulPermutation,
        IsInteriorEndpointGracefulPermutation] using graceful
    have extended := shiftedFourFiveStartThreeHighAlphaBase.extendArm2High
      (seam := 8) (extension := extension) (by decide) extensionLower
      values interiorGraceful (by rfl)
    have reconstruct : 7 + extension = e := by
      simp [extension]
      omega
    rw [reconstruct] at extended
    exact ⟨extended⟩

/-! ## Complete five-arm rays -/

/-- The sorted five-arm spider `S(2,3,3,6,e)`. -/
def twoThreeThreeSixSpider (e : Nat) (lower : 6 ≤ e) : FiveArmSpider :=
  alphaGapShiftedThreeArmSpider 2 3 3 6 e
    (by decide) (by decide) (by decide) (by decide) lower

@[simp] theorem twoThreeThreeSixSpider_armLengths
    (e : Nat) (lower : 6 ≤ e) :
    (twoThreeThreeSixSpider e lower).armLengths = [2,3,3,6,e] := rfl

@[simp] theorem twoThreeThreeSixSpider_edgeCount
    (e : Nat) (lower : 6 ≤ e) :
    (twoThreeThreeSixSpider e lower).edgeCount = e + 14 := by
  simp [twoThreeThreeSixSpider, alphaGapShiftedThreeArmSpider,
    FiveArmSpider.edgeCount, FiveArmSpider.armLengths]
  omega

/-- Hub-zero gracefulness of `S(2,3,3,6,e)` for every `e ≥ 6`. -/
theorem twoThreeThreeSix_hubZero_all (e : Nat) (lower : 6 ≤ e) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (twoThreeThreeSixSpider e lower) certificate := by
  obtain ⟨block⟩ := shiftedThreeSix_startThree_all e lower
  let certificate :=
    alphaGapShiftedThreeArmCertificate twoThreeAlphaCore block
  refine ⟨certificate, ?_⟩
  have amalgamated := rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm
    (a := 2) (b := 3) (s := 3) (n0 := 3) (n1 := 6) (n2 := e)
    (by decide) (by decide) (by decide) (by decide) lower
    twoThreeAlphaCore block
  simpa [twoThreeThreeSixSpider, certificate] using amalgamated

/-- The sorted five-arm spider `S(2,3,4,5,e)`. -/
def twoThreeFourFiveSpider (e : Nat) (lower : 5 ≤ e) : FiveArmSpider :=
  alphaGapShiftedThreeArmSpider 2 3 4 5 e
    (by decide) (by decide) (by decide) (by decide) lower

@[simp] theorem twoThreeFourFiveSpider_armLengths
    (e : Nat) (lower : 5 ≤ e) :
    (twoThreeFourFiveSpider e lower).armLengths = [2,3,4,5,e] := rfl

@[simp] theorem twoThreeFourFiveSpider_edgeCount
    (e : Nat) (lower : 5 ≤ e) :
    (twoThreeFourFiveSpider e lower).edgeCount = e + 14 := by
  simp [twoThreeFourFiveSpider, alphaGapShiftedThreeArmSpider,
    FiveArmSpider.edgeCount, FiveArmSpider.armLengths]
  omega

/-- Hub-zero gracefulness of `S(2,3,4,5,e)` for every `e ≥ 5`. -/
theorem twoThreeFourFive_hubZero_all (e : Nat) (lower : 5 ≤ e) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (twoThreeFourFiveSpider e lower) certificate := by
  obtain ⟨block⟩ := shiftedFourFive_startThree_all e lower
  let certificate :=
    alphaGapShiftedThreeArmCertificate twoThreeAlphaCore block
  refine ⟨certificate, ?_⟩
  have amalgamated := rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm
    (a := 2) (b := 3) (s := 3) (n0 := 4) (n1 := 5) (n2 := e)
    (by decide) (by decide) (by decide) (by decide) lower
    twoThreeAlphaCore block
  simpa [twoThreeFourFiveSpider, certificate] using amalgamated

/-! ## Diagonal-carrier amplification -/

/-- The sorted five-arm spider `S(3,3,4,5,e)`. -/
def threeThreeFourFiveSpider (e : Nat) (lower : 5 ≤ e) : FiveArmSpider :=
  alphaGapShiftedThreeArmSpider 3 3 4 5 e
    (by decide) (by decide) (by decide) (by decide) lower

@[simp] theorem threeThreeFourFiveSpider_armLengths
    (e : Nat) (lower : 5 ≤ e) :
    (threeThreeFourFiveSpider e lower).armLengths = [3,3,4,5,e] := rfl

@[simp] theorem threeThreeFourFiveSpider_edgeCount
    (e : Nat) (lower : 5 ≤ e) :
    (threeThreeFourFiveSpider e lower).edgeCount = e + 15 := by
  simp [threeThreeFourFiveSpider, alphaGapShiftedThreeArmSpider,
    FiveArmSpider.edgeCount, FiveArmSpider.armLengths]
  omega

/-- Hub-zero gracefulness of `S(3,3,4,5,e)` for every `e ≥ 5`. -/
theorem threeThreeFourFive_hubZero_all (e : Nat) (lower : 5 ≤ e) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (threeThreeFourFiveSpider e lower) certificate := by
  obtain ⟨block⟩ := shiftedFourFive_startThree_all e lower
  let certificate :=
    alphaGapShiftedThreeArmCertificate diagonalP7Core block
  refine ⟨certificate, ?_⟩
  have amalgamated := rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm
    (a := 3) (b := 3) (s := 3) (n0 := 4) (n1 := 5) (n2 := e)
    (by decide) (by decide) (by decide) (by decide) lower
    diagonalP7Core block
  simpa [threeThreeFourFiveSpider, certificate] using amalgamated

end ProofGraphSpiderUniversal
