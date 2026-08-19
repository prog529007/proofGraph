import ProofGraphSpiderUniversal.EndpointTwelveFamily
import ProofGraphSpiderUniversal.ShiftedThreeThreeCompletion

/-!
# The shifted `(2,2,e)` start-four family and `S(2,2,3,5,e)`

This isolated module adds an interleaved form of the root-zero alpha-gap
bridge, one literal `(3,5)` carrier, a checked finite table for shifted
`(2,2,e)` blocks at start four, and one endpoint-twelve alpha tail.  Together
they prove the positive five-arm ray `S(2,2,3,5,e)` for every `e >= 5`.

No residual-exhaustion theorem, universal five- or six-arm theorem, solver
result, campaign status, or ProofGraph authority claim is asserted here.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Interleaved alpha-gap amalgamation -/

/-- The sorted five-arm spider obtained when the two shortest shifted arms
precede the two-arm alpha carrier in sorted order. -/
def alphaGapInterleavedFiveArmSpider
    (n0 n1 a b n2 : Nat)
    (n0Nontrivial : 2 ≤ n0) (n0AtMostN1 : n0 ≤ n1)
    (n1AtMostA : n1 ≤ a) (aAtMostB : a ≤ b) (bAtMostN2 : b ≤ n2) :
    FiveArmSpider where
  l0 := n0
  l1 := n1
  l2 := a
  l3 := b
  l4 := n2
  l0_nontrivial := n0Nontrivial
  l1_nontrivial := by omega
  l2_nontrivial := by omega
  l3_nontrivial := by omega
  l4_nontrivial := by omega
  ordered01 := n0AtMostN1
  ordered12 := n1AtMostA
  ordered23 := aAtMostB
  ordered34 := bAtMostN2

/-- Concrete certificate for the interleaved alpha-gap bridge. -/
def alphaGapInterleavedCertificate
    {a b s n0 n1 n2 : Nat}
    (core : RootZeroAlphaTwoArmCarrier a b s)
    (block : ShiftedThreeArmBlock n0 n1 n2 (s - 1)) :
    GracefulCertificate :=
  fiveBlockCertificate block.arm0 block.arm1
    (alphaGapLiftArm s (n0 + n1 + n2) core.arm0)
    (alphaGapLiftArm s (n0 + n1 + n2) core.arm1)
    block.arm2

private theorem alphaGapInterleaved_core_nonhub_perm
    {a b s : Nat} (core : RootZeroAlphaTwoArmCarrier a b s) :
    (core.arm0 ++ core.arm1).Perm (canonicalRange 1 (a + b)) := by
  have allPerm := exactRange_perm_canonical core.labelsExact
  have targetShape :
      canonicalRange 0 (a + b + 1) = 0 :: canonicalRange 1 (a + b) := by
    have joined := canonicalRange_append 0 1 (a + b)
    rw [show canonicalRange 0 1 = [0] by rfl] at joined
    have count : 1 + (a + b) = a + b + 1 := by omega
    rw [count] at joined
    exact joined.symm
  rw [targetShape] at allPerm
  exact List.Perm.cons_inv allPerm

private theorem alphaGapInterleaved_lifted_labels_perm
    {a b s n0 n1 n2 : Nat}
    (core : RootZeroAlphaTwoArmCarrier a b s)
    (block : ShiftedThreeArmBlock n0 n1 n2 (s - 1)) :
    (block.arm0 ++ block.arm1 ++
        alphaGapLiftArm s (n0 + n1 + n2) core.arm0 ++
        alphaGapLiftArm s (n0 + n1 + n2) core.arm1 ++ block.arm2).Perm
      (canonicalRange 1 (a + b + (n0 + n1 + n2))) := by
  let old := core.arm0 ++ core.arm1
  let fresh := [block.arm0, block.arm1, block.arm2].flatten
  have oldPerm : old.Perm (canonicalRange 1 (a + b)) :=
    alphaGapInterleaved_core_nonhub_perm core
  have freshPerm : fresh.Perm (canonicalRange s (n0 + n1 + n2)) := by
    have exact := exactRange_perm_canonical block.labelsExact
    have positive := core.sPositive
    have startIdentity : s - 1 + 1 = s := by omega
    simpa [fresh, startIdentity] using exact
  have cutBound : s - 1 ≤ a + b := by
    have bound := core.sAtMostVertices
    omega
  have inserted := terminalThreeShiftedLabels_append_perm
    (a + b) (s - 1) (n0 + n1 + n2) cutBound oldPerm (by
      have positive := core.sPositive
      have startIdentity : s - 1 + 1 = s := by omega
      simpa [startIdentity] using freshPerm)
  let lifted :=
    alphaGapLiftArm s (n0 + n1 + n2) core.arm0 ++
      alphaGapLiftArm s (n0 + n1 + n2) core.arm1
  let front := block.arm0 ++ block.arm1
  have reordered :
      (front ++ lifted ++ block.arm2).Perm
        (lifted ++ front ++ block.arm2) := by
    exact (List.perm_append_comm : (front ++ lifted).Perm (lifted ++ front))
      |>.append_right block.arm2
  have inserted' :
      (lifted ++ front ++ block.arm2).Perm
        (canonicalRange 1 (a + b + (n0 + n1 + n2))) := by
    simpa [old, fresh, lifted, front, alphaGapLiftArm,
      terminalThreeShiftBlock, List.map_append, List.append_assoc] using inserted
  simpa [lifted, front, List.append_assoc] using reordered.trans inserted'

private theorem alphaGapInterleaved_core_differences_exact
    {a b s n0 n1 n2 : Nat}
    (core : RootZeroAlphaTwoArmCarrier a b s) :
    ExactRange
      (pathDifferences 0
          (alphaGapLiftArm s (n0 + n1 + n2) core.arm0) ++
        pathDifferences 0
          (alphaGapLiftArm s (n0 + n1 + n2) core.arm1))
      (n0 + n1 + n2 + 1) (a + b) := by
  let total := n0 + n1 + n2
  have shifted0 := terminalThreeShift_pathDifferences
    (s - 1) total core.arm0 core.arm0AcrossCut
  have shifted1 := terminalThreeShift_pathDifferences
    (s - 1) total core.arm1 core.arm1AcrossCut
  have mapped := (exactRange_perm_canonical core.differencesExact).map
    (fun difference => difference + total)
  rw [canonicalRange_map_add total 1 (a + b)] at mapped
  have mappedExact :
      ExactRange
        ((pathDifferences 0 core.arm0 ++ pathDifferences 0 core.arm1).map
          (fun difference => difference + total))
        (total + 1) (a + b) := by
    apply exactRange_iff_perm_canonical.mpr
    simpa [Nat.add_comm] using mapped
  rw [List.map_append] at mappedExact
  simpa [total, alphaGapLiftArm] using (by
    rw [shifted0, shifted1]
    exact mappedExact)

private theorem alphaGapInterleaved_all_differences_perm
    {a b s n0 n1 n2 : Nat}
    (core : RootZeroAlphaTwoArmCarrier a b s)
    (block : ShiftedThreeArmBlock n0 n1 n2 (s - 1)) :
    (pathDifferences 0 block.arm0 ++ pathDifferences 0 block.arm1 ++
        pathDifferences 0
          (alphaGapLiftArm s (n0 + n1 + n2) core.arm0) ++
        pathDifferences 0
          (alphaGapLiftArm s (n0 + n1 + n2) core.arm1) ++
        pathDifferences 0 block.arm2).Perm
      (canonicalRange 1 (a + b + (n0 + n1 + n2))) := by
  let total := n0 + n1 + n2
  let coreDifferences :=
    pathDifferences 0 (alphaGapLiftArm s total core.arm0) ++
      pathDifferences 0 (alphaGapLiftArm s total core.arm1)
  let frontDifferences :=
    pathDifferences 0 block.arm0 ++ pathDifferences 0 block.arm1
  let blockDifferences :=
    [pathDifferences 0 block.arm0, pathDifferences 0 block.arm1,
      pathDifferences 0 block.arm2].flatten
  have coreExact : ExactRange coreDifferences (1 + total) (a + b) := by
    have exact := alphaGapInterleaved_core_differences_exact
      (n0 := n0) (n1 := n1) (n2 := n2) core
    simpa [coreDifferences, total, Nat.add_comm] using exact
  have blockExact : ExactRange blockDifferences 1 total := by
    simpa [blockDifferences, total] using block.differencesExact
  have orderedExact := exactRange_append_consecutive blockExact coreExact
  have orderedPerm := exactRange_perm_canonical orderedExact
  have sourcePerm :
      (frontDifferences ++ coreDifferences ++ pathDifferences 0 block.arm2).Perm
        (blockDifferences ++ coreDifferences) := by
    have moved :
        (frontDifferences ++ coreDifferences ++ pathDifferences 0 block.arm2).Perm
          (frontDifferences ++ pathDifferences 0 block.arm2 ++ coreDifferences) := by
      simpa [List.append_assoc] using
        (List.Perm.refl frontDifferences).append
          (List.perm_append_comm :
            (coreDifferences ++ pathDifferences 0 block.arm2).Perm
              (pathDifferences 0 block.arm2 ++ coreDifferences))
    simpa [frontDifferences, blockDifferences, List.append_assoc] using moved
  simpa [frontDifferences, coreDifferences, total, List.append_assoc,
    Nat.add_comm, Nat.add_left_comm] using sourcePerm.trans orderedPerm

/-- Generic alpha-gap bridge when two shifted arms precede the two carrier
arms in the sorted five-arm profile. -/
theorem rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm_interleaved
    {a b s n0 n1 n2 : Nat}
    (n0Nontrivial : 2 ≤ n0) (n0AtMostN1 : n0 ≤ n1)
    (n1AtMostA : n1 ≤ a) (aAtMostB : a ≤ b) (bAtMostN2 : b ≤ n2)
    (core : RootZeroAlphaTwoArmCarrier a b s)
    (block : ShiftedThreeArmBlock n0 n1 n2 (s - 1)) :
    IsHubZeroGraceful
      (alphaGapInterleavedFiveArmSpider n0 n1 a b n2 n0Nontrivial
        n0AtMostN1 n1AtMostA aAtMostB bAtMostN2)
      (alphaGapInterleavedCertificate core block) := by
  let spider := alphaGapInterleavedFiveArmSpider n0 n1 a b n2
    n0Nontrivial n0AtMostN1 n1AtMostA aAtMostB bAtMostN2
  apply fiveBlockCertificate_hubZero spider
  · exact block.length0
  · exact block.length1
  · change (alphaGapLiftArm s (n0 + n1 + n2) core.arm0).length = a
    simpa [alphaGapLiftArm, terminalThreeShiftBlock] using core.length0
  · change (alphaGapLiftArm s (n0 + n1 + n2) core.arm1).length = b
    simpa [alphaGapLiftArm, terminalThreeShiftBlock] using core.length1
  · exact block.length2
  · have labels := alphaGapInterleaved_lifted_labels_perm core block
    have countIdentity :
        n0 + (n1 + (a + (b + n2))) = a + b + (n0 + n1 + n2) := by
      omega
    simpa [spider, alphaGapInterleavedFiveArmSpider,
      FiveArmSpider.edgeCount, FiveArmSpider.armLengths,
      List.append_assoc, countIdentity] using labels
  · have differences := alphaGapInterleaved_all_differences_perm core block
    have countIdentity :
        n0 + (n1 + (a + (b + n2))) = a + b + (n0 + n1 + n2) := by
      omega
    simpa [spider, alphaGapInterleavedFiveArmSpider,
      FiveArmSpider.edgeCount, FiveArmSpider.armLengths,
      List.append_assoc, countIdentity] using differences

/-! ## Literal `(3,5)` carrier -/

/-- A depth-parity root-zero alpha carrier on arm lengths `(3,5)`, with
cut three and start parameter four. -/
def threeFiveAlphaCore : RootZeroAlphaTwoArmCarrier 3 5 4 where
  arm0 := [6,2,7]
  arm1 := [8,1,4,3,5]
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

/-! ## Checked start-four finite table -/

private def shiftedTwoTwoStartFourFiniteArms :
    Nat → List Nat × List Nat × List Nat
  | 5 => ([8,12], [7,5], [9,6,11,10,4])
  | 6 => ([10,5], [9,13], [8,6,12,11,4,7])
  | 7 => ([11,7], [10,5], [9,12,4,6,13,14,8])
  | 8 => ([12,7], [11,5], [10,8,15,14,6,9,13,4])
  | 9 => ([12,5], [11,7], [13,8,16,14,4,10,9,6,15])
  | 10 => ([13,5], [12,7], [14,16,6,10,9,15,4,11,8,17])
  | 11 => ([15,11], [13,7], [14,5,10,8,18,17,6,9,16,4,12])
  | 12 => ([15,5], [14,7], [16,19,8,13,4,17,9,11,10,6,18,12])
  | 13 => ([17,12], [15,11], [16,5,13,7,14,4,18,9,6,19,20,8,10])
  | 14 => ([18,11], [16,13], [17,5,14,10,8,21,20,6,12,7,15,4,19,9])
  | 15 => ([19,13], [17,10], [18,5,15,11,8,22,21,6,14,12,7,16,4,20,9])
  | 16 => ([20,13], [18,10], [19,5,16,12,7,17,4,21,9,11,14,8,23,22,6,15])
  | 17 => ([21,13], [19,10], [20,5,17,15,9,22,4,18,7,14,11,16,6,23,24,8,12])
  | 18 => ([22,14], [20,10], [21,5,18,12,17,6,24,25,8,15,11,9,23,4,19,7,16,13])
  | 19 => ([23,14], [21,10], [22,5,19,25,6,18,11,13,9,24,4,20,7,17,12,15,16,8,26])
  | 20 => ([24,14], [22,10], [23,5,20,13,17,8,27,26,6,19,11,16,18,7,21,4,25,9,15,12])
  | 21 => ([25,14], [23,10], [24,5,21,17,9,26,4,22,7,19,12,18,8,28,27,6,20,11,16,13,15])
  | 22 => ([26,14], [24,10], [25,5,22,13,16,12,18,11,21,6,28,29,8,19,17,9,27,4,23,7,20,15])
  | 23 => ([27,14], [25,10], [26,5,23,15,17,12,21,7,24,4,28,9,19,13,16,20,8,30,29,6,22,11,18])
  | 24 => ([28,14], [26,10], [27,5,24,13,17,19,9,29,4,25,7,22,15,18,12,20,11,23,6,30,31,8,21,16])
  | 25 => ([29,14], [27,10], [28,5,25,15,19,12,23,7,26,4,30,9,21,13,18,16,22,8,32,31,6,24,11,20,17])
  | 26 => ([30,14], [28,10], [29,5,26,15,18,22,9,31,4,27,7,24,12,20,13,19,17,16,21,11,25,6,32,23,8,33])
  | 27 => ([31,14], [29,10], [30,5,27,15,20,18,17,21,13,23,9,32,4,28,7,25,12,19,16,22,11,26,6,33,24,8,34])
  | 28 => ([32,14], [30,10], [31,5,28,15,20,18,17,21,13,22,12,26,7,29,4,33,9,24,35,8,25,19,16,23,11,27,6,34])
  | 29 => ([33,14], [31,10], [32,5,29,15,18,16,23,35,6,28,11,24,19,20,26,8,36,25,9,34,4,30,7,27,12,22,13,21,17])
  | 30 => ([34,14], [32,10], [33,5,30,15,21,16,24,36,6,29,11,25,18,19,23,12,28,7,31,4,35,9,26,13,22,20,17,27,8,37])
  | 31 => ([35,14], [33,10], [34,5,31,15,23,18,21,17,24,13,27,9,36,4,32,7,29,12,25,37,6,30,11,26,16,22,20,19,28,8,38])
  | 32 => ([36,14], [34,10], [35,5,32,15,23,21,16,26,12,30,7,33,4,37,9,28,13,24,17,20,29,8,39,27,11,31,6,38,25,19,18,22])
  | 33 => ([37,14], [35,10], [36,5,33,15,25,22,17,26,39,6,32,11,28,40,8,30,16,23,19,27,12,31,7,34,4,38,9,29,13,24,18,20,21])
  | _ => ([], [], [])

private def shiftedTwoTwoStartFourFiniteArm0 (e : Nat) : List Nat :=
  (shiftedTwoTwoStartFourFiniteArms e).1

private def shiftedTwoTwoStartFourFiniteArm1 (e : Nat) : List Nat :=
  (shiftedTwoTwoStartFourFiniteArms e).2.1

private def shiftedTwoTwoStartFourFiniteArm2 (e : Nat) : List Nat :=
  (shiftedTwoTwoStartFourFiniteArms e).2.2

private theorem shiftedTwoTwoStartFourFinite_cases
    (e : Nat) (lower : 5 ≤ e) (upper : e ≤ 33) :
    e = 5 ∨ e = 6 ∨ e = 7 ∨ e = 8 ∨ e = 9 ∨ e = 10 ∨
      e = 11 ∨ e = 12 ∨ e = 13 ∨ e = 14 ∨ e = 15 ∨ e = 16 ∨
      e = 17 ∨ e = 18 ∨ e = 19 ∨ e = 20 ∨ e = 21 ∨ e = 22 ∨
      e = 23 ∨ e = 24 ∨ e = 25 ∨ e = 26 ∨ e = 27 ∨ e = 28 ∨
      e = 29 ∨ e = 30 ∨ e = 31 ∨ e = 32 ∨ e = 33 := by
  omega

private theorem shiftedTwoTwoStartFourFinite_length0
    (e : Nat) (lower : 5 ≤ e) (upper : e ≤ 33) :
    (shiftedTwoTwoStartFourFiniteArm0 e).length = 2 := by
  rcases shiftedTwoTwoStartFourFinite_cases e lower upper with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> rfl

private theorem shiftedTwoTwoStartFourFinite_length1
    (e : Nat) (lower : 5 ≤ e) (upper : e ≤ 33) :
    (shiftedTwoTwoStartFourFiniteArm1 e).length = 2 := by
  rcases shiftedTwoTwoStartFourFinite_cases e lower upper with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> rfl

private theorem shiftedTwoTwoStartFourFinite_length2
    (e : Nat) (lower : 5 ≤ e) (upper : e ≤ 33) :
    (shiftedTwoTwoStartFourFiniteArm2 e).length = e := by
  rcases shiftedTwoTwoStartFourFinite_cases e lower upper with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> rfl

private theorem shiftedTwoTwoStartFourFinite_labelsExact
    (e : Nat) (lower : 5 ≤ e) (upper : e ≤ 33) :
    ExactRange
      ([shiftedTwoTwoStartFourFiniteArm0 e,
        shiftedTwoTwoStartFourFiniteArm1 e,
        shiftedTwoTwoStartFourFiniteArm2 e].flatten) 4 (2 + 2 + e) := by
  rcases shiftedTwoTwoStartFourFinite_cases e lower upper with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    exact checkExactRange_sound _ _ _ rfl

private theorem shiftedTwoTwoStartFourFinite_differencesExact
    (e : Nat) (lower : 5 ≤ e) (upper : e ≤ 33) :
    ExactRange
      ([pathDifferences 0 (shiftedTwoTwoStartFourFiniteArm0 e),
        pathDifferences 0 (shiftedTwoTwoStartFourFiniteArm1 e),
        pathDifferences 0 (shiftedTwoTwoStartFourFiniteArm2 e)].flatten)
        1 (2 + 2 + e) := by
  rcases shiftedTwoTwoStartFourFinite_cases e lower upper with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    exact checkExactRange_sound _ _ _ rfl

/-- The checked start-four finite table, exactly `5 ≤ e ≤ 33`. -/
def shiftedTwoTwoStartFourFiniteBlock
    (e : Nat) (lower : 5 ≤ e) (upper : e ≤ 33) :
    ShiftedThreeArmBlock 2 2 e 3 where
  arm0 := shiftedTwoTwoStartFourFiniteArm0 e
  arm1 := shiftedTwoTwoStartFourFiniteArm1 e
  arm2 := shiftedTwoTwoStartFourFiniteArm2 e
  length0 := shiftedTwoTwoStartFourFinite_length0 e lower upper
  length1 := shiftedTwoTwoStartFourFinite_length1 e lower upper
  length2 := shiftedTwoTwoStartFourFinite_length2 e lower upper
  labelsExact := shiftedTwoTwoStartFourFinite_labelsExact e lower upper
  differencesExact := shiftedTwoTwoStartFourFinite_differencesExact e lower upper

/-! ## Seam-thirteen alpha base and complete shifted ray -/

/-- The start-four `(2,2,21)` high-leaf alpha base, with cut fifteen and
long-arm seam thirteen. -/
def shiftedTwoTwoStartFourHighAlphaBase :
    ShiftedThreeArmAlphaBlock 2 2 21 3 15 where
  toShiftedThreeArmBlock := {
    arm0 := [23,4]
    arm1 := [25,5]
    arm2 := [24,12,21,13,16,15,17,11,18,14,19,9,20,7,22,8,26,10,27,6,28]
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

/-- Every shifted `(2,2,e)` block at start four exists for `e ≥ 5`.
The finite table handles `e ≤ 33`; the seam-thirteen alpha base and the
closed endpoint-twelve family handle every larger value. -/
theorem shiftedTwoTwo_startFour_all (e : Nat) (lower : 5 ≤ e) :
    Nonempty (ShiftedThreeArmBlock 2 2 e 3) := by
  by_cases finite : e ≤ 33
  · exact ⟨shiftedTwoTwoStartFourFiniteBlock e lower finite⟩
  · let extension := e - 21
    have extensionLower : 13 ≤ extension := by
      simp [extension]
      omega
    obtain ⟨values, graceful⟩ :=
      endpointTwelveGracefulFamily_closed extension extensionLower
    have interior :
        IsInteriorEndpointGracefulPermutation extension 12 values := by
      simpa [IsEndpointTwelveGracefulPermutation,
        IsInteriorEndpointGracefulPermutation] using graceful
    have extended := shiftedTwoTwoStartFourHighAlphaBase.extendArm2High
      (seam := 13) (extension := extension) (by decide) extensionLower
      values interior (by rfl)
    have reconstruct : 21 + extension = e := by
      simp [extension]
      omega
    rw [reconstruct] at extended
    exact ⟨extended⟩

/-! ## The complete five-arm ray -/

/-- The sorted five-arm spider `S(2,2,3,5,e)`. -/
def twoTwoThreeFiveSpider (e : Nat) (lower : 5 ≤ e) : FiveArmSpider :=
  alphaGapInterleavedFiveArmSpider 2 2 3 5 e
    (by decide) (by decide) (by decide) (by decide) lower

@[simp] theorem twoTwoThreeFiveSpider_armLengths
    (e : Nat) (lower : 5 ≤ e) :
    (twoTwoThreeFiveSpider e lower).armLengths = [2,2,3,5,e] := rfl

@[simp] theorem twoTwoThreeFiveSpider_edgeCount
    (e : Nat) (lower : 5 ≤ e) :
    (twoTwoThreeFiveSpider e lower).edgeCount = e + 12 := by
  simp [twoTwoThreeFiveSpider, alphaGapInterleavedFiveArmSpider,
    FiveArmSpider.edgeCount, FiveArmSpider.armLengths]
  omega

/-- Unconditional hub-zero gracefulness of `S(2,2,3,5,e)` for every
`e ≥ 5`. -/
theorem twoTwoThreeFive_hubZero_all (e : Nat) (lower : 5 ≤ e) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (twoTwoThreeFiveSpider e lower) certificate := by
  obtain ⟨block⟩ := shiftedTwoTwo_startFour_all e lower
  let certificate := alphaGapInterleavedCertificate threeFiveAlphaCore block
  refine ⟨certificate, ?_⟩
  have amalgamated :=
    rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm_interleaved
      (a := 3) (b := 5) (s := 4) (n0 := 2) (n1 := 2) (n2 := e)
      (by decide) (by decide) (by decide) (by decide) lower
      threeFiveAlphaCore block
  simpa [twoTwoThreeFiveSpider, certificate] using amalgamated

end ProofGraphSpiderUniversal
