import ProofGraphSpiderUniversal.EndpointTwelveFamily
import ProofGraphSpiderUniversal.ShiftedFourFiveStartFourCompletion

/-!
# Shifted (4,4,e) at start four

This isolated module checks the finite shifted table, extends a high-leaf
alpha base with the closed endpoint-twelve family, and reuses the two
start-four carriers to prove S(2,4,4,4,e) and S(3,4,4,4,e).

No exhaustion, root, campaign, solver-status, or ProofGraph authority claim
is asserted here.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Checked finite table -/

private def shiftedFourFourStartFourFiniteArms :
    Nat → List Nat × List Nat × List Nat
  | 4 => ([10,5,6,14], [11,13,4,7], [12,8,15,9])
  | 5 => ([12,5,9,7], [13,10,4,14], [11,6,15,16,8])
  | 6 => ([12,7,6,16], [14,17,8,10], [13,5,9,15,4,11])
  | 7 => ([14,5,11,7], [15,10,8,18], [13,12,4,16,9,6,17])
  | 8 => ([14,19,8,11], [16,10,6,18], [15,5,12,13,4,17,9,7])
  | 9 => ([16,5,13,10], [17,12,6,19], [15,11,9,18,4,14,7,8,20])
  | 10 => ([17,5,14,12], [18,13,6,20],
      [16,10,9,19,4,15,7,11,8,21])
  | 11 => ([17,10,11,13], [19,22,8,12],
      [18,5,15,21,6,14,9,20,4,16,7])
  | 12 => ([18,10,12,11], [20,15,6,22],
      [19,5,16,13,9,21,4,17,7,14,8,23])
  | 13 => ([19,10,15,12], [20,5,17,11],
      [21,13,9,22,4,18,7,14,16,6,23,24,8])
  | 14 => ([20,10,15,12], [22,14,8,25],
      [21,5,18,11,13,9,23,4,19,7,16,17,6,24])
  | 15 => ([21,10,13,15], [22,5,19,12],
      [23,14,18,6,25,26,8,16,11,17,7,20,4,24,9])
  | 16 => ([22,10,16,12], [23,5,20,13],
      [24,14,9,25,4,21,7,18,15,17,8,27,26,6,19,11])
  | 17 => ([23,10,13,15], [24,5,21,16],
      [25,14,18,8,28,27,6,20,11,17,9,26,4,22,7,19,12])
  | 18 => ([24,10,16,12], [25,5,22,13],
      [26,14,19,8,29,28,6,21,11,18,15,17,9,27,4,23,7,20])
  | 19 => ([25,10,18,16], [26,5,23,17],
      [27,14,19,9,28,4,24,7,21,12,15,11,22,6,29,30,8,20,13])
  | 20 => ([26,10,18,15], [27,5,24,13],
      [28,14,16,22,7,25,4,29,9,19,12,17,21,8,31,30,6,23,11,20])
  | 21 => ([27,10,20,16], [28,5,25,18],
      [29,14,17,12,23,7,26,4,30,9,21,15,13,22,8,32,31,6,24,11,19])
  | 22 => ([28,10,20,13], [29,5,26,15],
      [30,14,17,21,12,24,7,27,4,31,9,22,16,18,23,8,33,32,6,25,11,19])
  | 23 => ([29,10,22,15], [30,5,27,18],
      [31,14,17,19,13,24,8,34,33,6,26,11,21,16,20,12,25,7,28,4,32,9,23])
  | 24 => ([30,10,23,19], [31,5,28,17],
      [32,14,20,11,27,6,34,35,8,25,13,21,16,18,15,22,12,26,7,29,4,33,9,24])
  | 25 => ([31,10,24,15], [32,5,29,18],
      [33,14,20,25,9,34,4,30,7,27,12,22,19,17,21,13,26,8,36,35,6,28,11,23,16])
  | 26 => ([33,5,30,18], [34,14,21,19],
      [32,10,25,15,20,17,23,12,28,7,31,4,35,9,26,22,13,27,8,37,36,6,29,11,24,16])
  | 27 => ([34,5,31,18], [35,14,22,19],
      [33,10,26,15,20,16,25,11,30,6,37,38,8,28,13,23,21,27,9,36,4,32,7,29,12,24,17])
  | 28 => ([35,5,32,18], [36,14,23,20],
      [34,10,27,15,22,16,26,11,31,6,38,39,8,29,13,24,19,21,17,25,12,30,7,33,4,37,9,28])
  | 29 => ([36,5,33,18], [37,14,24,20],
      [35,10,28,15,23,21,16,27,11,32,6,39,40,8,30,13,25,19,22,29,9,38,4,34,7,31,12,26,17])
  | _ => ([], [], [])

private def shiftedFourFourStartFourFiniteArm0 (e : Nat) : List Nat :=
  (shiftedFourFourStartFourFiniteArms e).1

private def shiftedFourFourStartFourFiniteArm1 (e : Nat) : List Nat :=
  (shiftedFourFourStartFourFiniteArms e).2.1

private def shiftedFourFourStartFourFiniteArm2 (e : Nat) : List Nat :=
  (shiftedFourFourStartFourFiniteArms e).2.2

private theorem shiftedFourFourStartFourFinite_spec
    (e : Nat) (lower : 4 ≤ e) (upper : e ≤ 29) :
    (shiftedFourFourStartFourFiniteArm0 e).length = 4 ∧
    (shiftedFourFourStartFourFiniteArm1 e).length = 4 ∧
    (shiftedFourFourStartFourFiniteArm2 e).length = e ∧
    ExactRange
      ([shiftedFourFourStartFourFiniteArm0 e,
        shiftedFourFourStartFourFiniteArm1 e,
        shiftedFourFourStartFourFiniteArm2 e].flatten) 4 (4 + 4 + e) ∧
    ExactRange
      ([pathDifferences 0 (shiftedFourFourStartFourFiniteArm0 e),
        pathDifferences 0 (shiftedFourFourStartFourFiniteArm1 e),
        pathDifferences 0 (shiftedFourFourStartFourFiniteArm2 e)].flatten)
        1 (4 + 4 + e) := by
  have cases :
      e = 4 ∨ e = 5 ∨ e = 6 ∨ e = 7 ∨ e = 8 ∨ e = 9 ∨
      e = 10 ∨ e = 11 ∨ e = 12 ∨ e = 13 ∨ e = 14 ∨ e = 15 ∨
      e = 16 ∨ e = 17 ∨ e = 18 ∨ e = 19 ∨ e = 20 ∨ e = 21 ∨
      e = 22 ∨ e = 23 ∨ e = 24 ∨ e = 25 ∨ e = 26 ∨ e = 27 ∨
      e = 28 ∨ e = 29 := by
    omega
  rcases cases with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl <;>
    exact ⟨rfl, rfl, rfl, checkExactRange_sound _ _ _ rfl,
      checkExactRange_sound _ _ _ rfl⟩

/-- The checked start-four finite table, exactly 4 <= e <= 29. -/
def shiftedFourFourStartFourFiniteBlock
    (e : Nat) (lower : 4 ≤ e) (upper : e ≤ 29) :
    ShiftedThreeArmBlock 4 4 e 3 := by
  have spec := shiftedFourFourStartFourFinite_spec e lower upper
  exact {
    arm0 := shiftedFourFourStartFourFiniteArm0 e
    arm1 := shiftedFourFourStartFourFiniteArm1 e
    arm2 := shiftedFourFourStartFourFiniteArm2 e
    length0 := spec.1
    length1 := spec.2.1
    length2 := spec.2.2.1
    labelsExact := spec.2.2.2.1
    differencesExact := spec.2.2.2.2 }

/-! ## High-alpha tail -/

/-- A start-four (4,4,17) alpha base at cut fifteen, with high leaf
twenty-eight and seam thirteen. -/
def shiftedFourFourStartFourHighAlphaBase :
    ShiftedThreeArmAlphaBlock 4 4 17 3 15 where
  toShiftedThreeArmBlock := {
    arm0 := [21,9,27,4]
    arm1 := [24,8,22,5]
    arm2 := [25,10,23,13,16,15,17,12,19,11,20,14,18,7,26,6,28]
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

/-- Every shifted (4,4,e) block at start four exists for e >= 4. -/
theorem shiftedFourFour_startFour_all (e : Nat) (lower : 4 ≤ e) :
    Nonempty (ShiftedThreeArmBlock 4 4 e 3) := by
  by_cases finite : e ≤ 29
  · exact ⟨shiftedFourFourStartFourFiniteBlock e lower finite⟩
  · let extension := e - 17
    have extensionLower : 13 ≤ extension := by
      simp [extension]
      omega
    obtain ⟨values, graceful⟩ :=
      endpointTwelveGracefulFamily_closed extension extensionLower
    have interior :
        IsInteriorEndpointGracefulPermutation extension 12 values := by
      simpa [IsEndpointTwelveGracefulPermutation,
        IsInteriorEndpointGracefulPermutation] using graceful
    have extended := shiftedFourFourStartFourHighAlphaBase.extendArm2High
      (seam := 13) (extension := extension) (by decide) extensionLower
      values interior (by rfl)
    have reconstruct : 17 + extension = e := by
      simp [extension]
      omega
    rw [reconstruct] at extended
    exact ⟨extended⟩

/-! ## Two complete five-arm rays -/

/-- The sorted five-arm spider S(2,4,4,4,e). -/
def twoFourFourFourSpider (e : Nat) (lower : 4 ≤ e) : FiveArmSpider :=
  alphaGapShiftedThreeArmSpider 2 4 4 4 e
    (by decide) (by decide) (by decide) (by decide) lower

@[simp] theorem twoFourFourFourSpider_armLengths
    (e : Nat) (lower : 4 ≤ e) :
    (twoFourFourFourSpider e lower).armLengths = [2,4,4,4,e] := rfl

@[simp] theorem twoFourFourFourSpider_edgeCount
    (e : Nat) (lower : 4 ≤ e) :
    (twoFourFourFourSpider e lower).edgeCount = e + 14 := by
  simp [twoFourFourFourSpider, alphaGapShiftedThreeArmSpider,
    FiveArmSpider.edgeCount, FiveArmSpider.armLengths]
  omega

/-- Hub-zero gracefulness of S(2,4,4,4,e) for every e >= 4. -/
theorem twoFourFourFour_hubZero_all (e : Nat) (lower : 4 ≤ e) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (twoFourFourFourSpider e lower) certificate := by
  obtain ⟨block⟩ := shiftedFourFour_startFour_all e lower
  let certificate := alphaGapShiftedThreeArmCertificate twoFourAlphaCore block
  refine ⟨certificate, ?_⟩
  have amalgamated := rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm
    (a := 2) (b := 4) (s := 4) (n0 := 4) (n1 := 4) (n2 := e)
    (by decide) (by decide) (by decide) (by decide) lower
    twoFourAlphaCore block
  simpa [twoFourFourFourSpider, certificate] using amalgamated

/-- The sorted five-arm spider S(3,4,4,4,e). -/
def threeFourFourFourSpider (e : Nat) (lower : 4 ≤ e) : FiveArmSpider :=
  alphaGapShiftedThreeArmSpider 3 4 4 4 e
    (by decide) (by decide) (by decide) (by decide) lower

@[simp] theorem threeFourFourFourSpider_armLengths
    (e : Nat) (lower : 4 ≤ e) :
    (threeFourFourFourSpider e lower).armLengths = [3,4,4,4,e] := rfl

@[simp] theorem threeFourFourFourSpider_edgeCount
    (e : Nat) (lower : 4 ≤ e) :
    (threeFourFourFourSpider e lower).edgeCount = e + 15 := by
  simp [threeFourFourFourSpider, alphaGapShiftedThreeArmSpider,
    FiveArmSpider.edgeCount, FiveArmSpider.armLengths]
  omega

/-- Hub-zero gracefulness of S(3,4,4,4,e) for every e >= 4. -/
theorem threeFourFourFour_hubZero_all (e : Nat) (lower : 4 ≤ e) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (threeFourFourFourSpider e lower) certificate := by
  obtain ⟨block⟩ := shiftedFourFour_startFour_all e lower
  let certificate :=
    alphaGapShiftedThreeArmCertificate threeFourAlphaCore block
  refine ⟨certificate, ?_⟩
  have amalgamated := rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm
    (a := 3) (b := 4) (s := 4) (n0 := 4) (n1 := 4) (n2 := e)
    (by decide) (by decide) (by decide) (by decide) lower
    threeFourAlphaCore block
  simpa [threeFourFourFourSpider, certificate] using amalgamated

end ProofGraphSpiderUniversal
