import ProofGraphSpiderUniversal.EndpointTenFamily
import ProofGraphSpiderUniversal.ShiftedThreeThreeCompletion

/-!
# Shifted (4,5,e) at start four

This isolated module checks the finite shifted table, extends a high-leaf
alpha base with the closed endpoint-ten family, and applies two literal
start-four carriers.  It proves the two sorted five-arm rays
S(2,4,4,5,e) and S(3,4,4,5,e).

No exhaustion, root, campaign, solver-status, or ProofGraph authority claim
is asserted here.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Start-four carriers -/

/-- The root-zero alpha carrier on arm lengths (2,4), with start four. -/
def twoFourAlphaCore : RootZeroAlphaTwoArmCarrier 2 4 4 where
  arm0 := [5,1]
  arm1 := [6,3,4,2]
  length0 := rfl
  length1 := rfl
  sPositive := by decide
  sAtMostVertices := by decide
  labelsExact := checkExactRange_sound _ _ _ rfl
  lowDepthLabelsExact := checkExactRange_sound _ _ _ rfl
  highDepthLabelsExact := checkExactRange_sound _ _ _ rfl
  arm0AcrossCut := by simp [AlphaAcrossCut, CrossesAlphaCut]
  arm1AcrossCut := by simp [AlphaAcrossCut, CrossesAlphaCut]
  differencesExact := checkExactRange_sound _ _ _ rfl

/-- The root-zero alpha carrier on arm lengths (3,4), with start four. -/
def threeFourAlphaCore : RootZeroAlphaTwoArmCarrier 3 4 4 where
  arm0 := [7,1,6]
  arm1 := [4,3,5,2]
  length0 := rfl
  length1 := rfl
  sPositive := by decide
  sAtMostVertices := by decide
  labelsExact := checkExactRange_sound _ _ _ rfl
  lowDepthLabelsExact := checkExactRange_sound _ _ _ rfl
  highDepthLabelsExact := checkExactRange_sound _ _ _ rfl
  arm0AcrossCut := by simp [AlphaAcrossCut, CrossesAlphaCut]
  arm1AcrossCut := by simp [AlphaAcrossCut, CrossesAlphaCut]
  differencesExact := checkExactRange_sound _ _ _ rfl

/-! ## Checked finite table -/

private def shiftedFourFiveStartFourFiniteArms :
    Nat → List Nat × List Nat × List Nat
  | 5 => ([12,16,6,7], [13,5,10,8,17], [14,11,4,15,9])
  | 6 => ([15,10,6,17], [14,5,11,8,18], [13,12,4,16,9,7])
  | 7 => ([16,10,7,11], [14,19,8,6,18], [15,5,12,13,4,17,9])
  | 8 => ([17,19,6,12], [15,10,11,8,20], [16,5,13,9,18,4,14,7])
  | 9 => ([16,21,8,10], [18,12,13,6,20], [17,5,14,11,7,15,4,19,9])
  | 10 => ([19,21,6,14], [17,10,13,8,22],
      [18,5,15,9,20,4,16,7,11,12])
  | 11 => ([20,22,6,15], [19,5,16,11,12],
      [18,10,13,9,21,4,17,7,14,8,23])
  | 12 => ([19,10,8,24], [21,13,16,6,23],
      [20,5,17,12,11,15,9,22,4,18,7,14])
  | 13 => ([21,5,18,12], [22,14,17,6,24],
      [20,10,11,16,7,19,4,23,9,13,15,8,25])
  | 14 => ([22,5,19,13], [23,14,16,8,26],
      [21,10,9,24,4,20,7,17,12,15,11,18,6,25])
  | 15 => ([22,10,15,13], [24,14,17,8,27],
      [23,5,20,16,9,25,4,21,7,18,12,11,19,6,26])
  | 16 => ([23,10,13,15], [25,14,18,8,28],
      [24,5,21,27,6,20,11,16,17,9,26,4,22,7,19,12])
  | 17 => ([25,5,22,13], [24,10,16,12,15],
      [26,14,19,8,29,28,6,21,11,18,20,7,23,4,27,9,17])
  | 18 => ([25,10,18,13], [27,14,20,8,30],
      [26,5,23,16,17,19,9,28,4,24,7,21,12,15,11,22,6,29])
  | 19 => ([26,10,18,15], [27,5,24,13,17],
      [28,14,12,19,9,29,4,25,7,22,16,21,8,31,30,6,23,11,20])
  | 20 => ([27,10,20,16], [28,5,25,17,15],
      [29,14,19,13,22,8,32,31,6,24,11,18,21,9,30,4,26,7,23,12])
  | 21 => ([29,5,26,15], [28,10,20,13,17],
      [30,14,16,22,9,31,4,27,7,24,12,21,18,23,8,33,32,6,25,11,19])
  | 22 => ([29,10,22,15], [30,5,27,18,16],
      [31,14,19,13,24,8,34,33,6,26,11,21,17,20,12,25,7,28,4,32,9,23])
  | 23 => ([31,5,28,17], [30,10,23,18,16],
      [32,14,20,11,27,6,34,35,8,25,13,21,24,9,33,4,29,7,26,12,22,15,19])
  | 24 => ([32,5,29,18], [31,10,24,15,17],
      [33,14,21,13,26,8,36,35,6,28,11,23,19,16,22,12,27,7,30,4,34,9,25,20])
  | _ => ([], [], [])

private def shiftedFourFiveStartFourFiniteArm0 (e : Nat) : List Nat :=
  (shiftedFourFiveStartFourFiniteArms e).1

private def shiftedFourFiveStartFourFiniteArm1 (e : Nat) : List Nat :=
  (shiftedFourFiveStartFourFiniteArms e).2.1

private def shiftedFourFiveStartFourFiniteArm2 (e : Nat) : List Nat :=
  (shiftedFourFiveStartFourFiniteArms e).2.2

private theorem shiftedFourFiveStartFourFinite_spec
    (e : Nat) (lower : 5 ≤ e) (upper : e ≤ 24) :
    (shiftedFourFiveStartFourFiniteArm0 e).length = 4 ∧
    (shiftedFourFiveStartFourFiniteArm1 e).length = 5 ∧
    (shiftedFourFiveStartFourFiniteArm2 e).length = e ∧
    ExactRange
      ([shiftedFourFiveStartFourFiniteArm0 e,
        shiftedFourFiveStartFourFiniteArm1 e,
        shiftedFourFiveStartFourFiniteArm2 e].flatten) 4 (4 + 5 + e) ∧
    ExactRange
      ([pathDifferences 0 (shiftedFourFiveStartFourFiniteArm0 e),
        pathDifferences 0 (shiftedFourFiveStartFourFiniteArm1 e),
        pathDifferences 0 (shiftedFourFiveStartFourFiniteArm2 e)].flatten)
        1 (4 + 5 + e) := by
  have cases :
      e = 5 ∨ e = 6 ∨ e = 7 ∨ e = 8 ∨ e = 9 ∨ e = 10 ∨
      e = 11 ∨ e = 12 ∨ e = 13 ∨ e = 14 ∨ e = 15 ∨ e = 16 ∨
      e = 17 ∨ e = 18 ∨ e = 19 ∨ e = 20 ∨ e = 21 ∨ e = 22 ∨
      e = 23 ∨ e = 24 := by
    omega
  rcases cases with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    exact ⟨rfl, rfl, rfl, checkExactRange_sound _ _ _ rfl,
      checkExactRange_sound _ _ _ rfl⟩

/-- The checked start-four finite table, exactly 5 <= e <= 24. -/
def shiftedFourFiveStartFourFiniteBlock
    (e : Nat) (lower : 5 ≤ e) (upper : e ≤ 24) :
    ShiftedThreeArmBlock 4 5 e 3 := by
  have spec := shiftedFourFiveStartFourFinite_spec e lower upper
  exact {
    arm0 := shiftedFourFiveStartFourFiniteArm0 e
    arm1 := shiftedFourFiveStartFourFiniteArm1 e
    arm2 := shiftedFourFiveStartFourFiniteArm2 e
    length0 := spec.1
    length1 := spec.2.1
    length2 := spec.2.2.1
    labelsExact := spec.2.2.2.1
    differencesExact := spec.2.2.2.2 }

/-! ## High-alpha tail -/

/-- A start-four (4,5,13) alpha base at cut thirteen, with high leaf
twenty-four and seam eleven. -/
def shiftedFourFiveStartFourHighAlphaBase :
    ShiftedThreeArmAlphaBlock 4 5 13 3 13 where
  toShiftedThreeArmBlock := {
    arm0 := [19,7,18,4]
    arm1 := [21,6,23,5,25]
    arm2 := [22,9,15,13,14,11,16,12,20,10,17,8,24]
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

/-- Every shifted (4,5,e) block at start four exists for e >= 5. -/
theorem shiftedFourFive_startFour_all (e : Nat) (lower : 5 ≤ e) :
    Nonempty (ShiftedThreeArmBlock 4 5 e 3) := by
  by_cases finite : e ≤ 24
  · exact ⟨shiftedFourFiveStartFourFiniteBlock e lower finite⟩
  · let extension := e - 13
    have extensionLower : 12 ≤ extension := by
      simp [extension]
      omega
    obtain ⟨values, graceful⟩ :=
      endpointTenGracefulFamily_closed extension extensionLower
    have interior :
        IsInteriorEndpointGracefulPermutation extension 10 values := by
      simpa [IsEndpointTenGracefulPermutation,
        IsInteriorEndpointGracefulPermutation] using graceful
    have extended := shiftedFourFiveStartFourHighAlphaBase.extendArm2High
      (seam := 11) (extension := extension) (by decide) (by omega)
      values interior (by rfl)
    have reconstruct : 13 + extension = e := by
      simp [extension]
      omega
    rw [reconstruct] at extended
    exact ⟨extended⟩

/-! ## Two complete five-arm rays -/

/-- The sorted five-arm spider S(2,4,4,5,e). -/
def twoFourFourFiveSpider (e : Nat) (lower : 5 ≤ e) : FiveArmSpider :=
  alphaGapShiftedThreeArmSpider 2 4 4 5 e
    (by decide) (by decide) (by decide) (by decide) lower

@[simp] theorem twoFourFourFiveSpider_armLengths
    (e : Nat) (lower : 5 ≤ e) :
    (twoFourFourFiveSpider e lower).armLengths = [2,4,4,5,e] := rfl

@[simp] theorem twoFourFourFiveSpider_edgeCount
    (e : Nat) (lower : 5 ≤ e) :
    (twoFourFourFiveSpider e lower).edgeCount = e + 15 := by
  simp [twoFourFourFiveSpider, alphaGapShiftedThreeArmSpider,
    FiveArmSpider.edgeCount, FiveArmSpider.armLengths]
  omega

/-- Hub-zero gracefulness of S(2,4,4,5,e) for every e >= 5. -/
theorem twoFourFourFive_hubZero_all (e : Nat) (lower : 5 ≤ e) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (twoFourFourFiveSpider e lower) certificate := by
  obtain ⟨block⟩ := shiftedFourFive_startFour_all e lower
  let certificate := alphaGapShiftedThreeArmCertificate twoFourAlphaCore block
  refine ⟨certificate, ?_⟩
  have amalgamated := rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm
    (a := 2) (b := 4) (s := 4) (n0 := 4) (n1 := 5) (n2 := e)
    (by decide) (by decide) (by decide) (by decide) lower
    twoFourAlphaCore block
  simpa [twoFourFourFiveSpider, certificate] using amalgamated

/-- The sorted five-arm spider S(3,4,4,5,e). -/
def threeFourFourFiveSpider (e : Nat) (lower : 5 ≤ e) : FiveArmSpider :=
  alphaGapShiftedThreeArmSpider 3 4 4 5 e
    (by decide) (by decide) (by decide) (by decide) lower

@[simp] theorem threeFourFourFiveSpider_armLengths
    (e : Nat) (lower : 5 ≤ e) :
    (threeFourFourFiveSpider e lower).armLengths = [3,4,4,5,e] := rfl

@[simp] theorem threeFourFourFiveSpider_edgeCount
    (e : Nat) (lower : 5 ≤ e) :
    (threeFourFourFiveSpider e lower).edgeCount = e + 16 := by
  simp [threeFourFourFiveSpider, alphaGapShiftedThreeArmSpider,
    FiveArmSpider.edgeCount, FiveArmSpider.armLengths]
  omega

/-- Hub-zero gracefulness of S(3,4,4,5,e) for every e >= 5. -/
theorem threeFourFourFive_hubZero_all (e : Nat) (lower : 5 ≤ e) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (threeFourFourFiveSpider e lower) certificate := by
  obtain ⟨block⟩ := shiftedFourFive_startFour_all e lower
  let certificate :=
    alphaGapShiftedThreeArmCertificate threeFourAlphaCore block
  refine ⟨certificate, ?_⟩
  have amalgamated := rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm
    (a := 3) (b := 4) (s := 4) (n0 := 4) (n1 := 5) (n2 := e)
    (by decide) (by decide) (by decide) (by decide) lower
    threeFourAlphaCore block
  simpa [threeFourFourFiveSpider, certificate] using amalgamated

end ProofGraphSpiderUniversal
