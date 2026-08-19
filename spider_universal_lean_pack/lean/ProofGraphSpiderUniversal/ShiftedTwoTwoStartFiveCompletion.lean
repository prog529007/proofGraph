import ProofGraphSpiderUniversal.EndpointSixteenFamily
import ProofGraphSpiderUniversal.ShiftedTwoTwoThreeFiveCompletion

/-!
# The shifted `(2,2,e)` start-five family and five exact five-arm rays

This isolated module proves a checked finite table and an endpoint-sixteen
alpha tail for shifted `(2,2,e)` blocks at start five.  A generic interleaved
splice then combines that family with any supplied start-five root-zero alpha
two-arm carrier.  Five literal carriers yield five exact five-arm rays.

No exhaustion theorem, universal five- or six-arm theorem, solver result,
campaign status, or ProofGraph authority claim is asserted here.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Checked start-five finite table -/

private def shiftedTwoTwoStartFiveFiniteArms :
    Nat → List Nat × List Nat × List Nat
  | 5 => ([7,6], [8,12], [9,11,5,10,13])
  | 6 => ([9,14], [10,6], [8,11,12,5,7,13])
  | 7 => ([10,15], [11,8], [9,13,5,6,12,14,7])
  | 8 => ([11,16], [12,9], [10,6,13,15,7,8,14,5])
  | 9 => ([12,9], [13,8], [11,5,15,17,10,14,6,7,16])
  | 10 => ([13,11], [14,9], [12,18,10,6,15,8,5,16,17,7])
  | 11 => ([13,11], [15,9], [14,17,5,12,7,18,19,10,6,16,8])
  | 12 => ([15,11], [16,9], [14,12,6,17,8,13,5,18,19,7,10,20])
  | 13 => ([16,12], [17,9], [15,20,7,13,6,18,8,11,10,21,19,5,14])
  | 14 => ([17,11], [18,9], [16,14,6,19,8,12,7,21,22,10,13,20,5,15])
  | 15 => ([17,11], [19,9], [18,14,7,22,23,10,12,15,6,20,8,13,21,5,16])
  | 16 => ([18,11], [20,9], [19,23,7,15,14,8,21,6,16,13,22,5,17,12,10,24])
  | 17 => ([19,11], [21,9], [20,16,7,24,25,10,15,8,22,6,17,14,12,18,5,23,13])
  | 18 => ([20,11], [21,14], [22,9,15,12,16,8,23,6,18,13,24,5,19,17,7,25,26,10])
  | 19 => ([21,11], [22,15], [23,9,14,12,20,5,25,13,17,8,24,6,19,16,10,27,26,7,18])
  | 20 => ([22,11], [23,16], [24,9,17,13,26,5,21,12,14,20,6,25,8,18,15,10,28,27,7,19])
  | 21 => ([23,11], [24,16], [25,9,18,21,6,26,8,19,15,13,27,5,22,12,17,10,29,28,7,20,14])
  | 22 => ([24,11], [25,16], [26,9,19,22,6,27,8,20,15,17,13,28,5,23,12,18,10,30,29,7,21,14])
  | 23 => ([25,11], [26,16], [27,9,20,17,15,21,8,28,6,23,18,14,22,7,30,31,10,19,12,24,5,29,13])
  | 24 => ([26,11], [27,16], [28,9,21,19,15,22,8,29,6,24,18,13,30,5,25,12,20,10,32,31,7,23,14,17])
  | 25 => ([27,11], [28,16], [29,9,22,18,25,6,30,8,23,15,20,17,19,13,31,5,26,12,21,10,33,32,7,24,14])
  | 26 => ([28,11], [29,16], [30,9,23,18,15,24,8,31,6,26,19,17,21,13,32,5,27,12,22,10,34,33,7,25,14,20])
  | 27 => ([29,11], [30,16], [31,9,24,18,20,15,25,8,32,6,27,19,22,13,33,5,28,12,23,10,35,34,7,26,14,21,17])
  | 28 => ([30,11], [31,16], [32,9,25,22,15,26,8,33,6,28,36,10,24,19,18,20,14,27,7,35,23,13,34,5,29,12,21,17])
  | 29 => ([31,11], [32,16], [33,9,26,15,20,21,14,28,7,36,23,19,17,27,8,34,6,29,37,10,25,22,13,35,5,30,12,24,18])
  | 30 => ([32,11], [33,16], [34,9,27,15,22,14,29,7,37,23,20,25,12,31,5,36,13,24,30,6,35,8,28,18,19,21,17,26,10,38])
  | 31 => ([33,11], [34,16], [35,9,28,15,22,17,26,12,32,5,37,13,25,31,6,36,8,29,18,21,23,38,7,30,14,24,20,19,27,10,39])
  | 32 => ([34,11], [35,16], [36,9,29,15,24,23,39,7,31,14,25,20,22,28,10,40,32,6,37,8,30,18,21,17,27,12,33,5,38,13,26,19])
  | 33 => ([35,11], [36,16], [37,9,30,15,25,19,23,40,7,32,14,26,24,17,28,12,34,5,39,13,27,22,21,18,31,8,38,6,33,41,10,29,20])
  | 34 => ([36,11], [37,16], [38,9,31,15,26,21,22,19,28,13,40,5,35,12,29,17,25,23,41,7,33,14,27,34,6,39,8,32,18,24,20,30,10,42])
  | 35 => ([37,11], [38,16], [39,9,32,15,27,21,22,25,18,33,8,40,6,35,43,10,31,20,24,19,29,13,41,5,36,12,30,17,26,28,14,34,7,42,23])
  | 36 => ([38,11], [39,16], [40,9,33,15,28,21,26,24,20,32,10,44,36,6,41,8,34,18,27,17,31,12,37,5,42,13,30,19,25,22,23,43,7,35,14,29])
  | 37 => ([39,11], [40,16], [41,9,34,15,29,25,20,33,10,45,37,6,42,8,35,18,28,17,32,12,38,5,43,13,31,19,26,24,27,21,30,14,36,7,44,23,22])
  | 38 => ([40,11], [41,16], [42,9,35,15,30,21,25,28,18,36,8,43,6,38,27,19,32,13,44,5,39,12,33,17,29,22,24,23,45,7,37,14,31,26,20,34,10,46])
  | 39 => ([41,11], [42,16], [43,9,36,15,31,21,22,30,17,34,12,40,5,45,13,33,19,28,25,32,14,38,7,46,23,27,39,6,44,8,37,18,29,24,26,20,35,10,47])
  | 40 => ([42,11], [43,16], [44,9,37,15,32,22,27,28,21,33,14,39,7,47,23,26,24,30,19,34,13,46,5,41,12,35,17,31,18,38,8,45,6,40,48,10,36,20,29,25])
  | 41 => ([43,11], [44,16], [45,9,38,15,33,22,29,27,24,28,23,48,7,40,14,34,21,30,20,37,10,49,41,6,46,8,39,18,32,17,36,12,42,5,47,13,35,19,31,25,26])
  | 42 => ([44,11], [45,16], [46,9,39,15,34,21,29,25,26,35,14,41,7,49,23,28,22,33,17,37,12,43,5,48,13,36,19,31,24,27,42,6,47,8,40,18,32,30,20,38,10,50])
  | 43 => ([45,11], [46,16], [47,9,40,15,35,21,29,32,19,37,13,49,5,44,12,38,17,34,22,31,27,43,6,48,8,41,18,33,26,28,23,50,7,42,14,36,25,24,30,20,39,10,51])
  | 44 => ([46,11], [47,16], [48,9,41,15,36,32,20,40,10,52,37,14,43,7,51,23,31,26,24,30,21,34,18,42,8,49,6,44,27,28,25,35,17,39,12,45,5,50,13,38,19,33,22,29])
  | 45 => ([47,11], [48,16], [49,9,42,15,37,21,34,24,29,28,36,17,40,12,46,5,51,13,39,19,33,22,31,25,27,45,6,50,8,43,18,35,32,20,41,10,53,38,14,44,7,52,23,30,26])
  | 46 => ([48,11], [49,16], [50,9,43,15,38,21,33,28,26,39,14,45,7,53,23,31,32,22,37,17,41,12,47,5,52,13,40,19,35,24,30,27,46,6,51,8,44,18,36,29,25,34,20,42,10,54])
  | 47 => ([49,11], [50,16], [51,9,44,15,39,21,33,31,24,35,22,38,17,42,12,48,5,53,13,41,19,36,26,30,25,40,14,46,7,54,23,32,29,37,18,45,8,52,6,47,27,28,34,20,43,10,55])
  | 48 => ([50,11], [51,16], [52,9,45,15,40,21,35,26,31,38,18,46,8,53,6,48,27,30,28,34,22,39,17,43,12,49,5,54,13,42,19,37,24,32,33,23,55,7,47,14,41,56,10,44,20,36,25,29])
  | _ => ([], [], [])

private def shiftedTwoTwoStartFiveFiniteArm0 (e : Nat) : List Nat :=
  (shiftedTwoTwoStartFiveFiniteArms e).1

private def shiftedTwoTwoStartFiveFiniteArm1 (e : Nat) : List Nat :=
  (shiftedTwoTwoStartFiveFiniteArms e).2.1

private def shiftedTwoTwoStartFiveFiniteArm2 (e : Nat) : List Nat :=
  (shiftedTwoTwoStartFiveFiniteArms e).2.2

private theorem shiftedTwoTwoStartFiveFinite_spec
    (e : Nat) (lower : 5 ≤ e) (upper : e ≤ 48) :
    (shiftedTwoTwoStartFiveFiniteArm0 e).length = 2 ∧
    (shiftedTwoTwoStartFiveFiniteArm1 e).length = 2 ∧
    (shiftedTwoTwoStartFiveFiniteArm2 e).length = e ∧
    ExactRange
      ([shiftedTwoTwoStartFiveFiniteArm0 e,
        shiftedTwoTwoStartFiveFiniteArm1 e,
        shiftedTwoTwoStartFiveFiniteArm2 e].flatten) 5 (2 + 2 + e) ∧
    ExactRange
      ([pathDifferences 0 (shiftedTwoTwoStartFiveFiniteArm0 e),
        pathDifferences 0 (shiftedTwoTwoStartFiveFiniteArm1 e),
        pathDifferences 0 (shiftedTwoTwoStartFiveFiniteArm2 e)].flatten)
        1 (2 + 2 + e) := by
  have cases :
      e = 5 ∨ e = 6 ∨ e = 7 ∨ e = 8 ∨ e = 9 ∨ e = 10 ∨
      e = 11 ∨ e = 12 ∨ e = 13 ∨ e = 14 ∨ e = 15 ∨ e = 16 ∨
      e = 17 ∨ e = 18 ∨ e = 19 ∨ e = 20 ∨ e = 21 ∨ e = 22 ∨
      e = 23 ∨ e = 24 ∨ e = 25 ∨ e = 26 ∨ e = 27 ∨ e = 28 ∨
      e = 29 ∨ e = 30 ∨ e = 31 ∨ e = 32 ∨ e = 33 ∨ e = 34 ∨
      e = 35 ∨ e = 36 ∨ e = 37 ∨ e = 38 ∨ e = 39 ∨ e = 40 ∨
      e = 41 ∨ e = 42 ∨ e = 43 ∨ e = 44 ∨ e = 45 ∨ e = 46 ∨
      e = 47 ∨ e = 48 := by
    omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl <;>
    exact ⟨rfl, rfl, rfl, checkExactRange_sound _ _ _ rfl,
      checkExactRange_sound _ _ _ rfl⟩

/-- The checked start-five finite table, exactly `5 ≤ e ≤ 48`. -/
def shiftedTwoTwoStartFiveFiniteBlock
    (e : Nat) (lower : 5 ≤ e) (upper : e ≤ 48) :
    ShiftedThreeArmBlock 2 2 e 4 := by
  have spec := shiftedTwoTwoStartFiveFinite_spec e lower upper
  exact {
    arm0 := shiftedTwoTwoStartFiveFiniteArm0 e
    arm1 := shiftedTwoTwoStartFiveFiniteArm1 e
    arm2 := shiftedTwoTwoStartFiveFiniteArm2 e
    length0 := spec.1
    length1 := spec.2.1
    length2 := spec.2.2.1
    labelsExact := spec.2.2.2.1
    differencesExact := spec.2.2.2.2 }

/-! ## Seam-seventeen alpha base and complete shifted ray -/

/-- The start-five `(2,2,32)` low-leaf alpha base, with cut twenty-two and
long-arm seam seventeen. -/
def shiftedTwoTwoStartFiveLowAlphaBase :
    ShiftedThreeArmAlphaBlock 2 2 32 4 22 where
  toShiftedThreeArmBlock := {
    arm0 := [34,7]
    arm1 := [35,5]
    arm2 := [36,19,28,22,23,21,24,20,25,18,26,16,27,15,29,14,
      30,17,38,13,31,12,32,10,33,9,37,11,40,8,39,6]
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

/-- Every shifted `(2,2,e)` block at start five exists for `e ≥ 5`.
The finite table handles `e ≤ 48`; the seam-seventeen alpha base and the
closed reflected endpoint-sixteen family handle every larger value. -/
theorem shiftedTwoTwo_startFive_all (e : Nat) (lower : 5 ≤ e) :
    Nonempty (ShiftedThreeArmBlock 2 2 e 4) := by
  by_cases finite : e ≤ 48
  · exact ⟨shiftedTwoTwoStartFiveFiniteBlock e lower finite⟩
  · let extension := e - 32
    have extensionLower : 17 ≤ extension := by
      simp [extension]
      omega
    obtain ⟨values, graceful⟩ :=
      endpointSixteenReflectedGracefulFamily_closed extension extensionLower
    have extended := shiftedTwoTwoStartFiveLowAlphaBase.extendArm2Low
      (seam := 17) (extension := extension) (by decide) (by decide)
      extensionLower values graceful (by rfl)
    have reconstruct : 32 + extension = e := by
      simp [extension]
      omega
    rw [reconstruct] at extended
    exact ⟨extended⟩

/-! ## Reusable start-five carrier splice -/

/-- Any sorted start-five two-arm alpha carrier gives a complete ray after
interleaving it with the shifted `(2,2,e)` family. -/
theorem twoTwoAlphaCarrier_startFive_hubZero
    {a b e : Nat}
    (aNontrivial : 2 ≤ a) (aAtMostB : a ≤ b) (bAtMostE : b ≤ e)
    (eLower : 5 ≤ e) (core : RootZeroAlphaTwoArmCarrier a b 5) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful
        (alphaGapInterleavedFiveArmSpider 2 2 a b e
          (by decide) (by decide) aNontrivial aAtMostB bAtMostE)
        certificate := by
  obtain ⟨block⟩ := shiftedTwoTwo_startFive_all e eLower
  let certificate := alphaGapInterleavedCertificate core block
  refine ⟨certificate, ?_⟩
  have amalgamated :=
    rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm_interleaved
      (a := a) (b := b) (s := 5) (n0 := 2) (n1 := 2) (n2 := e)
      (by decide) (by decide) aNontrivial aAtMostB bAtMostE core block
  simpa [certificate] using amalgamated

/-! ## Five literal start-five alpha carriers -/

def threeSixAlphaCore : RootZeroAlphaTwoArmCarrier 3 6 5 where
  arm0 := [9,1,8]
  arm1 := [6,2,7,4,5,3]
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

def threeSevenAlphaCore : RootZeroAlphaTwoArmCarrier 3 7 5 where
  arm0 := [10,1,9]
  arm1 := [7,2,8,4,5,3,6]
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

def fourFourAlphaCore : RootZeroAlphaTwoArmCarrier 4 4 5 where
  arm0 := [8,2,6,1]
  arm1 := [7,4,5,3]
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

def fourFiveAlphaCore : RootZeroAlphaTwoArmCarrier 4 5 5 where
  arm0 := [8,1,6,2]
  arm1 := [9,3,5,4,7]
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

def fiveFiveAlphaCore : RootZeroAlphaTwoArmCarrier 5 5 5 where
  arm0 := [9,1,6,2,8]
  arm1 := [10,3,5,4,7]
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

/-! ## Five explicit five-arm rays -/

def twoTwoThreeSixSpider (e : Nat) (lower : 6 ≤ e) : FiveArmSpider :=
  alphaGapInterleavedFiveArmSpider 2 2 3 6 e
    (by decide) (by decide) (by decide) (by decide) lower

@[simp] theorem twoTwoThreeSixSpider_armLengths
    (e : Nat) (lower : 6 ≤ e) :
    (twoTwoThreeSixSpider e lower).armLengths = [2,2,3,6,e] := rfl

@[simp] theorem twoTwoThreeSixSpider_edgeCount
    (e : Nat) (lower : 6 ≤ e) :
    (twoTwoThreeSixSpider e lower).edgeCount = e + 13 := by
  simp [twoTwoThreeSixSpider, alphaGapInterleavedFiveArmSpider,
    FiveArmSpider.edgeCount, FiveArmSpider.armLengths]
  omega

theorem twoTwoThreeSix_hubZero_all (e : Nat) (lower : 6 ≤ e) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (twoTwoThreeSixSpider e lower) certificate := by
  simpa [twoTwoThreeSixSpider] using
    twoTwoAlphaCarrier_startFive_hubZero
      (a := 3) (b := 6) (e := e) (by decide) (by decide) lower
      (by omega) threeSixAlphaCore

def twoTwoThreeSevenSpider (e : Nat) (lower : 7 ≤ e) : FiveArmSpider :=
  alphaGapInterleavedFiveArmSpider 2 2 3 7 e
    (by decide) (by decide) (by decide) (by decide) lower

@[simp] theorem twoTwoThreeSevenSpider_armLengths
    (e : Nat) (lower : 7 ≤ e) :
    (twoTwoThreeSevenSpider e lower).armLengths = [2,2,3,7,e] := rfl

@[simp] theorem twoTwoThreeSevenSpider_edgeCount
    (e : Nat) (lower : 7 ≤ e) :
    (twoTwoThreeSevenSpider e lower).edgeCount = e + 14 := by
  simp [twoTwoThreeSevenSpider, alphaGapInterleavedFiveArmSpider,
    FiveArmSpider.edgeCount, FiveArmSpider.armLengths]
  omega

theorem twoTwoThreeSeven_hubZero_all (e : Nat) (lower : 7 ≤ e) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (twoTwoThreeSevenSpider e lower) certificate := by
  simpa [twoTwoThreeSevenSpider] using
    twoTwoAlphaCarrier_startFive_hubZero
      (a := 3) (b := 7) (e := e) (by decide) (by decide) lower
      (by omega) threeSevenAlphaCore

def twoTwoFourFourSpider (e : Nat) (lower : 5 ≤ e) : FiveArmSpider :=
  alphaGapInterleavedFiveArmSpider 2 2 4 4 e
    (by decide) (by decide) (by decide) (by decide) (by omega)

@[simp] theorem twoTwoFourFourSpider_armLengths
    (e : Nat) (lower : 5 ≤ e) :
    (twoTwoFourFourSpider e lower).armLengths = [2,2,4,4,e] := rfl

@[simp] theorem twoTwoFourFourSpider_edgeCount
    (e : Nat) (lower : 5 ≤ e) :
    (twoTwoFourFourSpider e lower).edgeCount = e + 12 := by
  simp [twoTwoFourFourSpider, alphaGapInterleavedFiveArmSpider,
    FiveArmSpider.edgeCount, FiveArmSpider.armLengths]
  omega

theorem twoTwoFourFour_hubZero_all (e : Nat) (lower : 5 ≤ e) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (twoTwoFourFourSpider e lower) certificate := by
  simpa [twoTwoFourFourSpider] using
    twoTwoAlphaCarrier_startFive_hubZero
      (a := 4) (b := 4) (e := e) (by decide) (by decide) (by omega)
      lower fourFourAlphaCore

def twoTwoFourFiveSpider (e : Nat) (lower : 5 ≤ e) : FiveArmSpider :=
  alphaGapInterleavedFiveArmSpider 2 2 4 5 e
    (by decide) (by decide) (by decide) (by decide) lower

@[simp] theorem twoTwoFourFiveSpider_armLengths
    (e : Nat) (lower : 5 ≤ e) :
    (twoTwoFourFiveSpider e lower).armLengths = [2,2,4,5,e] := rfl

@[simp] theorem twoTwoFourFiveSpider_edgeCount
    (e : Nat) (lower : 5 ≤ e) :
    (twoTwoFourFiveSpider e lower).edgeCount = e + 13 := by
  simp [twoTwoFourFiveSpider, alphaGapInterleavedFiveArmSpider,
    FiveArmSpider.edgeCount, FiveArmSpider.armLengths]
  omega

theorem twoTwoFourFive_hubZero_all (e : Nat) (lower : 5 ≤ e) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (twoTwoFourFiveSpider e lower) certificate := by
  simpa [twoTwoFourFiveSpider] using
    twoTwoAlphaCarrier_startFive_hubZero
      (a := 4) (b := 5) (e := e) (by decide) (by decide) lower
      lower fourFiveAlphaCore

def twoTwoFiveFiveSpider (e : Nat) (lower : 5 ≤ e) : FiveArmSpider :=
  alphaGapInterleavedFiveArmSpider 2 2 5 5 e
    (by decide) (by decide) (by decide) (by decide) lower

@[simp] theorem twoTwoFiveFiveSpider_armLengths
    (e : Nat) (lower : 5 ≤ e) :
    (twoTwoFiveFiveSpider e lower).armLengths = [2,2,5,5,e] := rfl

@[simp] theorem twoTwoFiveFiveSpider_edgeCount
    (e : Nat) (lower : 5 ≤ e) :
    (twoTwoFiveFiveSpider e lower).edgeCount = e + 14 := by
  simp [twoTwoFiveFiveSpider, alphaGapInterleavedFiveArmSpider,
    FiveArmSpider.edgeCount, FiveArmSpider.armLengths]
  omega

theorem twoTwoFiveFive_hubZero_all (e : Nat) (lower : 5 ≤ e) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (twoTwoFiveFiveSpider e lower) certificate := by
  simpa [twoTwoFiveFiveSpider] using
    twoTwoAlphaCarrier_startFive_hubZero
      (a := 5) (b := 5) (e := e) (by decide) (by decide) lower
      lower fiveFiveAlphaCore

end ProofGraphSpiderUniversal
