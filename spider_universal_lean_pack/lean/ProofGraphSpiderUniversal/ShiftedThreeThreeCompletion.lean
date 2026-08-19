import ProofGraphSpiderUniversal.ShiftedThreeEqualAmalgamation
import ProofGraphSpiderUniversal.ShiftedTwoTwoCompletion

/-!
# The shifted `(3,3,e)` start-three family and `S(2,3,3,3,e)`

This module first proves the generic alpha-gap bridge from a root-zero
two-arm alpha carrier to an arbitrary shifted three-arm block.  It then gives
one literal `(2,3)` carrier, a checked finite table for shifted `(3,3,e)`
blocks at start three, and one reusable low-leaf alpha tail.  Together these
close the sorted five-arm family `S(2,3,3,3,e)` for every `e >= 3`.

No solver result, path-existence assumption, universal five-arm premise, or
six-arm closure theorem is asserted here.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Generic alpha-gap amalgamation -/

/-- The sorted five-arm spider obtained by adjoining an ordered shifted
three-arm block to an ordered two-arm core. -/
def alphaGapShiftedThreeArmSpider
    (a b n0 n1 n2 : Nat)
    (aNontrivial : 2 ≤ a) (aAtMostB : a ≤ b)
    (bAtMostN0 : b ≤ n0) (n0AtMostN1 : n0 ≤ n1)
    (n1AtMostN2 : n1 ≤ n2) : FiveArmSpider where
  l0 := a
  l1 := b
  l2 := n0
  l3 := n1
  l4 := n2
  l0_nontrivial := aNontrivial
  l1_nontrivial := by omega
  l2_nontrivial := by omega
  l3_nontrivial := by omega
  l4_nontrivial := by omega
  ordered01 := aAtMostB
  ordered12 := bAtMostN0
  ordered23 := n0AtMostN1
  ordered34 := n1AtMostN2

/-- Concrete hub-first certificate for the generic alpha-gap bridge. -/
def alphaGapShiftedThreeArmCertificate
    {a b s n0 n1 n2 : Nat}
    (core : RootZeroAlphaTwoArmCarrier a b s)
    (block : ShiftedThreeArmBlock n0 n1 n2 (s - 1)) :
    GracefulCertificate :=
  fiveBlockCertificate
    (alphaGapLiftArm s (n0 + n1 + n2) core.arm0)
    (alphaGapLiftArm s (n0 + n1 + n2) core.arm1)
    block.arm0 block.arm1 block.arm2

private theorem alphaGapShifted_core_nonhub_perm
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

private theorem alphaGapShifted_lifted_labels_perm
    {a b s n0 n1 n2 : Nat}
    (core : RootZeroAlphaTwoArmCarrier a b s)
    (block : ShiftedThreeArmBlock n0 n1 n2 (s - 1)) :
    (alphaGapLiftArm s (n0 + n1 + n2) core.arm0 ++
        alphaGapLiftArm s (n0 + n1 + n2) core.arm1 ++
        block.arm0 ++ block.arm1 ++ block.arm2).Perm
      (canonicalRange 1 (a + b + (n0 + n1 + n2))) := by
  let old := core.arm0 ++ core.arm1
  let fresh := [block.arm0, block.arm1, block.arm2].flatten
  have oldPerm : old.Perm (canonicalRange 1 (a + b)) :=
    alphaGapShifted_core_nonhub_perm core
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
  simpa [old, fresh, alphaGapLiftArm, terminalThreeShiftBlock,
    List.map_append, List.append_assoc] using inserted

private theorem alphaGapShifted_core_differences_exact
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

private theorem alphaGapShifted_all_differences_perm
    {a b s n0 n1 n2 : Nat}
    (core : RootZeroAlphaTwoArmCarrier a b s)
    (block : ShiftedThreeArmBlock n0 n1 n2 (s - 1)) :
    (pathDifferences 0
          (alphaGapLiftArm s (n0 + n1 + n2) core.arm0) ++
        pathDifferences 0
          (alphaGapLiftArm s (n0 + n1 + n2) core.arm1) ++
        pathDifferences 0 block.arm0 ++ pathDifferences 0 block.arm1 ++
        pathDifferences 0 block.arm2).Perm
      (canonicalRange 1 (a + b + (n0 + n1 + n2))) := by
  let total := n0 + n1 + n2
  let coreDifferences :=
    pathDifferences 0 (alphaGapLiftArm s total core.arm0) ++
      pathDifferences 0 (alphaGapLiftArm s total core.arm1)
  let blockDifferences :=
    [pathDifferences 0 block.arm0, pathDifferences 0 block.arm1,
      pathDifferences 0 block.arm2].flatten
  have coreExact : ExactRange coreDifferences (1 + total) (a + b) := by
    have exact := alphaGapShifted_core_differences_exact
      (n0 := n0) (n1 := n1) (n2 := n2) core
    simpa [coreDifferences, total, Nat.add_comm] using exact
  have blockExact : ExactRange blockDifferences 1 total := by
    simpa [blockDifferences, total] using block.differencesExact
  have orderedExact := exactRange_append_consecutive blockExact coreExact
  have orderedPerm := exactRange_perm_canonical orderedExact
  have swap : (coreDifferences ++ blockDifferences).Perm
      (blockDifferences ++ coreDifferences) := List.perm_append_comm
  simpa [coreDifferences, blockDifferences, total, List.append_assoc,
    Nat.add_comm, Nat.add_left_comm] using swap.trans orderedPerm

/-- Generic alpha-gap bridge: lift the high side of a root-zero two-arm alpha
carrier over any shifted three-arm block whose start is the carrier cut plus
one. -/
theorem rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm
    {a b s n0 n1 n2 : Nat}
    (aNontrivial : 2 ≤ a) (aAtMostB : a ≤ b)
    (bAtMostN0 : b ≤ n0) (n0AtMostN1 : n0 ≤ n1)
    (n1AtMostN2 : n1 ≤ n2)
    (core : RootZeroAlphaTwoArmCarrier a b s)
    (block : ShiftedThreeArmBlock n0 n1 n2 (s - 1)) :
    IsHubZeroGraceful
      (alphaGapShiftedThreeArmSpider a b n0 n1 n2 aNontrivial aAtMostB
        bAtMostN0 n0AtMostN1 n1AtMostN2)
      (alphaGapShiftedThreeArmCertificate core block) := by
  let spider := alphaGapShiftedThreeArmSpider a b n0 n1 n2
    aNontrivial aAtMostB bAtMostN0 n0AtMostN1 n1AtMostN2
  apply fiveBlockCertificate_hubZero spider
  · change (alphaGapLiftArm s (n0 + n1 + n2) core.arm0).length = a
    simpa [alphaGapLiftArm, terminalThreeShiftBlock] using core.length0
  · change (alphaGapLiftArm s (n0 + n1 + n2) core.arm1).length = b
    simpa [alphaGapLiftArm, terminalThreeShiftBlock] using core.length1
  · exact block.length0
  · exact block.length1
  · exact block.length2
  · have labels := alphaGapShifted_lifted_labels_perm core block
    have countIdentity :
        a + (b + (n0 + (n1 + n2))) = a + b + (n0 + n1 + n2) := by
      omega
    simpa [spider, alphaGapShiftedThreeArmSpider,
      FiveArmSpider.edgeCount, FiveArmSpider.armLengths,
      List.append_assoc, countIdentity] using labels
  · have differences := alphaGapShifted_all_differences_perm core block
    have countIdentity :
        a + (b + (n0 + (n1 + n2))) = a + b + (n0 + n1 + n2) := by
      omega
    simpa [spider, alphaGapShiftedThreeArmSpider,
      FiveArmSpider.edgeCount, FiveArmSpider.armLengths,
      List.append_assoc, countIdentity] using differences

/-! ## Literal `(2,3)` carrier -/

/-- The literal reviewed depth-parity carrier used here: the hub-zero path
`[1,5,0,3,2,4]`, split into outward arms `[5,1]` and `[3,2,4]`. -/
def twoThreeAlphaCore : RootZeroAlphaTwoArmCarrier 2 3 3 where
  arm0 := [5, 1]
  arm1 := [3, 2, 4]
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

/-! ## Checked shifted `(3,3,e)` table -/

private def shiftedThreeThreeStartThreeFiniteArms :
    Nat → List Nat × List Nat × List Nat
  | 3 => ([5,4,10], [9,6,8], [7,3,11])
  | 4 => ([5,8,9], [10,4,6], [7,11,3,12])
  | 5 => ([9,7,13], [11,4,12], [10,6,5,8,3])
  | 6 => ([5,13,7], [12,8,11], [9,10,3,14,4,6])
  | 7 => ([8,12,10], [9,6,11], [13,7,14,3,15,5,4])
  | 8 => ([9,13,11], [14,6,12], [5,15,4,16,3,10,7,8])
  | 9 => ([14,3,9], [15,5,10], [12,4,17,16,7,11,8,6,13])
  | 10 => ([14,8,5], [16,6,15], [12,7,18,3,10,11,13,9,17,4])
  | 11 => ([15,3,19], [17,4,10], [14,9,13,5,12,11,8,6,16,7,18])
  | 12 => ([14,7,11], [16,4,15], [18,10,9,12,6,19,17,8,13,3,20,5])
  | 13 => ([15,10,14], [19,12,13], [8,11,17,4,16,6,20,3,21,5,7,18,9])
  | 14 => ([19,3,21], [20,10,11], [14,6,9,13,8,15,4,17,5,22,7,16,18,12])
  | 15 => ([9,11,18], [19,5,15], [21,8,16,4,22,7,23,3,20,14,10,13,12,17,6])
  | 16 => ([11,18,6], [20,16,14], [22,8,23,7,17,4,21,3,24,5,13,12,9,15,10,19])
  | _ => ([], [], [])

private def shiftedThreeThreeStartThreeFiniteArm0 (e : Nat) : List Nat :=
  (shiftedThreeThreeStartThreeFiniteArms e).1

private def shiftedThreeThreeStartThreeFiniteArm1 (e : Nat) : List Nat :=
  (shiftedThreeThreeStartThreeFiniteArms e).2.1

private def shiftedThreeThreeStartThreeFiniteArm2 (e : Nat) : List Nat :=
  (shiftedThreeThreeStartThreeFiniteArms e).2.2

private theorem shiftedThreeThreeStartThreeFinite_cases
    (e : Nat) (lower : 3 ≤ e) (upper : e ≤ 16) :
    e = 3 ∨ e = 4 ∨ e = 5 ∨ e = 6 ∨ e = 7 ∨ e = 8 ∨
      e = 9 ∨ e = 10 ∨ e = 11 ∨ e = 12 ∨ e = 13 ∨
      e = 14 ∨ e = 15 ∨ e = 16 := by
  omega

private theorem shiftedThreeThreeStartThreeFinite_length0
    (e : Nat) (lower : 3 ≤ e) (upper : e ≤ 16) :
    (shiftedThreeThreeStartThreeFiniteArm0 e).length = 3 := by
  rcases shiftedThreeThreeStartThreeFinite_cases e lower upper with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl <;> rfl

private theorem shiftedThreeThreeStartThreeFinite_length1
    (e : Nat) (lower : 3 ≤ e) (upper : e ≤ 16) :
    (shiftedThreeThreeStartThreeFiniteArm1 e).length = 3 := by
  rcases shiftedThreeThreeStartThreeFinite_cases e lower upper with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl <;> rfl

private theorem shiftedThreeThreeStartThreeFinite_length2
    (e : Nat) (lower : 3 ≤ e) (upper : e ≤ 16) :
    (shiftedThreeThreeStartThreeFiniteArm2 e).length = e := by
  rcases shiftedThreeThreeStartThreeFinite_cases e lower upper with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl <;> rfl

private theorem shiftedThreeThreeStartThreeFinite_labelsExact
    (e : Nat) (lower : 3 ≤ e) (upper : e ≤ 16) :
    ExactRange
      ([shiftedThreeThreeStartThreeFiniteArm0 e,
        shiftedThreeThreeStartThreeFiniteArm1 e,
        shiftedThreeThreeStartThreeFiniteArm2 e].flatten) 3 (3 + 3 + e) := by
  rcases shiftedThreeThreeStartThreeFinite_cases e lower upper with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl <;>
    exact checkExactRange_sound _ _ _ rfl

private theorem shiftedThreeThreeStartThreeFinite_differencesExact
    (e : Nat) (lower : 3 ≤ e) (upper : e ≤ 16) :
    ExactRange
      ([pathDifferences 0 (shiftedThreeThreeStartThreeFiniteArm0 e),
        pathDifferences 0 (shiftedThreeThreeStartThreeFiniteArm1 e),
        pathDifferences 0 (shiftedThreeThreeStartThreeFiniteArm2 e)].flatten)
        1 (3 + 3 + e) := by
  rcases shiftedThreeThreeStartThreeFinite_cases e lower upper with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl <;>
    exact checkExactRange_sound _ _ _ rfl

/-- The checked start-three finite table, exactly `3 ≤ e ≤ 16`. -/
def shiftedThreeThreeStartThreeFiniteBlock
    (e : Nat) (lower : 3 ≤ e) (upper : e ≤ 16) :
    ShiftedThreeArmBlock 3 3 e 2 where
  arm0 := shiftedThreeThreeStartThreeFiniteArm0 e
  arm1 := shiftedThreeThreeStartThreeFiniteArm1 e
  arm2 := shiftedThreeThreeStartThreeFiniteArm2 e
  length0 := shiftedThreeThreeStartThreeFinite_length0 e lower upper
  length1 := shiftedThreeThreeStartThreeFinite_length1 e lower upper
  length2 := shiftedThreeThreeStartThreeFinite_length2 e lower upper
  labelsExact := shiftedThreeThreeStartThreeFinite_labelsExact e lower upper
  differencesExact :=
    shiftedThreeThreeStartThreeFinite_differencesExact e lower upper

/-! ## One low-alpha base and the complete shifted ray -/

/-- A start-three alpha base for `(3,3,10)`, with cut nine and long-arm
low leaf three (seam seven). -/
def shiftedThreeThreeStartThreeLowAlphaBase :
    ShiftedThreeArmAlphaBlock 3 3 10 2 9 where
  toShiftedThreeArmBlock := {
    arm0 := [14,7,18]
    arm1 := [16,4,17]
    arm2 := [15,6,12,8,11,9,10,5,13,3]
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

/-- Every shifted `(3,3,e)` block at start three exists for `e ≥ 3`.
The finite table handles `e ≤ 16`; the alpha base and the closed reflected
endpoint-six family handle every larger value. -/
theorem shiftedThreeThree_startThree_all (e : Nat) (lower : 3 ≤ e) :
    Nonempty (ShiftedThreeArmBlock 3 3 e 2) := by
  by_cases finite : e ≤ 16
  · exact ⟨shiftedThreeThreeStartThreeFiniteBlock e lower finite⟩
  · let extension := e - 10
    have extensionLower : 7 ≤ extension := by
      simp [extension]
      omega
    obtain ⟨values, graceful⟩ :=
      endpointSixReflectedGracefulFamily_closed extension extensionLower
    have extended := shiftedThreeThreeStartThreeLowAlphaBase.extendArm2Low
      (seam := 7) (extension := extension) (by decide) (by decide)
      extensionLower values graceful (by rfl)
    have reconstruct : 10 + extension = e := by
      simp [extension]
      omega
    rw [reconstruct] at extended
    exact ⟨extended⟩

/-! ## The complete five-arm ray -/

/-- The sorted five-arm spider `S(2,3,3,3,e)`. -/
def twoThreeThreeThreeSpider (e : Nat) (lower : 3 ≤ e) : FiveArmSpider :=
  alphaGapShiftedThreeArmSpider 2 3 3 3 e
    (by decide) (by decide) (by decide) (by decide) lower

@[simp] theorem twoThreeThreeThreeSpider_armLengths
    (e : Nat) (lower : 3 ≤ e) :
    (twoThreeThreeThreeSpider e lower).armLengths = [2,3,3,3,e] := rfl

@[simp] theorem twoThreeThreeThreeSpider_edgeCount
    (e : Nat) (lower : 3 ≤ e) :
    (twoThreeThreeThreeSpider e lower).edgeCount = e + 11 := by
  simp [twoThreeThreeThreeSpider, alphaGapShiftedThreeArmSpider,
    FiveArmSpider.edgeCount, FiveArmSpider.armLengths]
  omega

/-- Unconditional hub-zero gracefulness of `S(2,3,3,3,e)` for every
`e ≥ 3`. -/
theorem twoThreeThreeThree_hubZero_all (e : Nat) (lower : 3 ≤ e) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (twoThreeThreeThreeSpider e lower) certificate := by
  obtain ⟨block⟩ := shiftedThreeThree_startThree_all e lower
  let certificate :=
    alphaGapShiftedThreeArmCertificate twoThreeAlphaCore block
  refine ⟨certificate, ?_⟩
  have amalgamated := rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm
    (a := 2) (b := 3) (s := 3) (n0 := 3) (n1 := 3) (n2 := e)
    (by decide) (by decide) (by decide) (by decide) lower
    twoThreeAlphaCore block
  simpa [twoThreeThreeThreeSpider, certificate] using amalgamated

end ProofGraphSpiderUniversal
