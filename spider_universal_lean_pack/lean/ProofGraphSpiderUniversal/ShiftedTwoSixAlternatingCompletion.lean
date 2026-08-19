import ProofGraphSpiderUniversal.ShiftedFourFourStartFourCompletion

/-!
# Alternating start-four bridge and shifted (2,6,e)

This isolated module adds the one required alternating arm-order form of the
root-zero alpha-gap bridge.  A checked shifted (2,6,e) table and an
endpoint-twelve high-leaf tail then prove S(2,2,4,6,e).

No general ordering classification, exhaustion, root, campaign,
solver-status, or ProofGraph authority claim is asserted here.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Alternating alpha-gap amalgamation -/

/-- The sorted five-arm spider whose arm order alternates carrier arm zero,
shifted arm zero, carrier arm one, shifted arm one, and the long arm. -/
def alphaGapAlternatingFiveArmSpider
    (a n0 b n1 n2 : Nat)
    (aNontrivial : 2 ≤ a) (aAtMostN0 : a ≤ n0)
    (n0AtMostB : n0 ≤ b) (bAtMostN1 : b ≤ n1)
    (n1AtMostN2 : n1 ≤ n2) :
    FiveArmSpider where
  l0 := a
  l1 := n0
  l2 := b
  l3 := n1
  l4 := n2
  l0_nontrivial := aNontrivial
  l1_nontrivial := by omega
  l2_nontrivial := by omega
  l3_nontrivial := by omega
  l4_nontrivial := by omega
  ordered01 := aAtMostN0
  ordered12 := n0AtMostB
  ordered23 := bAtMostN1
  ordered34 := n1AtMostN2

/-- Concrete certificate for the alternating alpha-gap bridge. -/
def alphaGapAlternatingCertificate
    {a b s n0 n1 n2 : Nat}
    (core : RootZeroAlphaTwoArmCarrier a b s)
    (block : ShiftedThreeArmBlock n0 n1 n2 (s - 1)) :
    GracefulCertificate :=
  fiveBlockCertificate
    (alphaGapLiftArm s (n0 + n1 + n2) core.arm0)
    block.arm0
    (alphaGapLiftArm s (n0 + n1 + n2) core.arm1)
    block.arm1
    block.arm2

private theorem alphaGapAlternating_core_nonhub_perm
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

private theorem alphaGapAlternating_lifted_labels_perm
    {a b s n0 n1 n2 : Nat}
    (core : RootZeroAlphaTwoArmCarrier a b s)
    (block : ShiftedThreeArmBlock n0 n1 n2 (s - 1)) :
    (alphaGapLiftArm s (n0 + n1 + n2) core.arm0 ++ block.arm0 ++
        alphaGapLiftArm s (n0 + n1 + n2) core.arm1 ++ block.arm1 ++
        block.arm2).Perm
      (canonicalRange 1 (a + b + (n0 + n1 + n2))) := by
  let old := core.arm0 ++ core.arm1
  let fresh := [block.arm0, block.arm1, block.arm2].flatten
  have oldPerm : old.Perm (canonicalRange 1 (a + b)) :=
    alphaGapAlternating_core_nonhub_perm core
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
  let lifted0 := alphaGapLiftArm s (n0 + n1 + n2) core.arm0
  let lifted1 := alphaGapLiftArm s (n0 + n1 + n2) core.arm1
  have reordered :
      (lifted0 ++ block.arm0 ++ lifted1 ++ block.arm1 ++ block.arm2).Perm
        (lifted0 ++ lifted1 ++ block.arm0 ++ block.arm1 ++ block.arm2) := by
    have swapped :
        (lifted0 ++ (block.arm0 ++ lifted1)).Perm
          (lifted0 ++ (lifted1 ++ block.arm0)) :=
      (List.Perm.refl lifted0).append
        (List.perm_append_comm :
          (block.arm0 ++ lifted1).Perm (lifted1 ++ block.arm0))
    simpa [List.append_assoc] using
      swapped.append_right (block.arm1 ++ block.arm2)
  have inserted' :
      (lifted0 ++ lifted1 ++ block.arm0 ++ block.arm1 ++ block.arm2).Perm
        (canonicalRange 1 (a + b + (n0 + n1 + n2))) := by
    simpa [old, fresh, lifted0, lifted1, alphaGapLiftArm,
      terminalThreeShiftBlock, List.map_append, List.append_assoc] using inserted
  exact reordered.trans inserted'

private theorem alphaGapAlternating_core_differences_exact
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

private theorem alphaGapAlternating_all_differences_perm
    {a b s n0 n1 n2 : Nat}
    (core : RootZeroAlphaTwoArmCarrier a b s)
    (block : ShiftedThreeArmBlock n0 n1 n2 (s - 1)) :
    (pathDifferences 0
          (alphaGapLiftArm s (n0 + n1 + n2) core.arm0) ++
        pathDifferences 0 block.arm0 ++
        pathDifferences 0
          (alphaGapLiftArm s (n0 + n1 + n2) core.arm1) ++
        pathDifferences 0 block.arm1 ++
        pathDifferences 0 block.arm2).Perm
      (canonicalRange 1 (a + b + (n0 + n1 + n2))) := by
  let total := n0 + n1 + n2
  let core0 :=
    pathDifferences 0 (alphaGapLiftArm s total core.arm0)
  let core1 :=
    pathDifferences 0 (alphaGapLiftArm s total core.arm1)
  let block0 := pathDifferences 0 block.arm0
  let block1 := pathDifferences 0 block.arm1
  let block2 := pathDifferences 0 block.arm2
  let coreDifferences := core0 ++ core1
  let blockDifferences := [block0, block1, block2].flatten
  have coreExact : ExactRange coreDifferences (1 + total) (a + b) := by
    have exact := alphaGapAlternating_core_differences_exact
      (n0 := n0) (n1 := n1) (n2 := n2) core
    simpa [coreDifferences, core0, core1, total, Nat.add_comm] using exact
  have blockExact : ExactRange blockDifferences 1 total := by
    simpa [blockDifferences, block0, block1, block2, total] using
      block.differencesExact
  have orderedExact := exactRange_append_consecutive blockExact coreExact
  have orderedPerm := exactRange_perm_canonical orderedExact
  have alternatingToOrdered :
      (core0 ++ block0 ++ core1 ++ block1 ++ block2).Perm
        (block0 ++ block1 ++ block2 ++ core0 ++ core1) := by
    have swapFirst :
        (core0 ++ block0 ++ core1 ++ block1 ++ block2).Perm
          (block0 ++ core0 ++ core1 ++ block1 ++ block2) := by
      have swap :
          (core0 ++ block0).Perm (block0 ++ core0) :=
        List.perm_append_comm
      simpa [List.append_assoc] using
        swap.append_right (core1 ++ block1 ++ block2)
    have swapTail :
        (block0 ++ core0 ++ core1 ++ block1 ++ block2).Perm
          (block0 ++ block1 ++ block2 ++ core0 ++ core1) := by
      have swap :
          ((core0 ++ core1) ++ (block1 ++ block2)).Perm
            ((block1 ++ block2) ++ (core0 ++ core1)) :=
        List.perm_append_comm
      simpa [List.append_assoc] using
        (List.Perm.refl block0).append swap
    exact swapFirst.trans swapTail
  have countIdentity : total + (a + b) = a + b + total := by
    omega
  rw [countIdentity] at orderedPerm
  have orderedSource :
      (block0 ++ block1 ++ block2 ++ core0 ++ core1).Perm
        (canonicalRange 1 (a + b + total)) := by
    simpa [blockDifferences, coreDifferences, List.append_assoc] using
      orderedPerm
  simpa [core0, core1, block0, block1, block2, total,
    List.append_assoc, Nat.add_comm, Nat.add_left_comm] using
      alternatingToOrdered.trans orderedSource

/-- Generic root-zero bridge for sorted arm order (a,n0,b,n1,n2). -/
theorem rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm_alternating
    {a b s n0 n1 n2 : Nat}
    (aNontrivial : 2 ≤ a) (aAtMostN0 : a ≤ n0)
    (n0AtMostB : n0 ≤ b) (bAtMostN1 : b ≤ n1)
    (n1AtMostN2 : n1 ≤ n2)
    (core : RootZeroAlphaTwoArmCarrier a b s)
    (block : ShiftedThreeArmBlock n0 n1 n2 (s - 1)) :
    IsHubZeroGraceful
      (alphaGapAlternatingFiveArmSpider a n0 b n1 n2 aNontrivial
        aAtMostN0 n0AtMostB bAtMostN1 n1AtMostN2)
      (alphaGapAlternatingCertificate core block) := by
  let spider := alphaGapAlternatingFiveArmSpider a n0 b n1 n2
    aNontrivial aAtMostN0 n0AtMostB bAtMostN1 n1AtMostN2
  apply fiveBlockCertificate_hubZero spider
  · change (alphaGapLiftArm s (n0 + n1 + n2) core.arm0).length = a
    simpa [alphaGapLiftArm, terminalThreeShiftBlock] using core.length0
  · exact block.length0
  · change (alphaGapLiftArm s (n0 + n1 + n2) core.arm1).length = b
    simpa [alphaGapLiftArm, terminalThreeShiftBlock] using core.length1
  · exact block.length1
  · exact block.length2
  · have labels := alphaGapAlternating_lifted_labels_perm core block
    have countIdentity :
        a + (n0 + (b + (n1 + n2))) = a + b + (n0 + n1 + n2) := by
      omega
    simpa [spider, alphaGapAlternatingFiveArmSpider,
      FiveArmSpider.edgeCount, FiveArmSpider.armLengths,
      List.append_assoc, countIdentity] using labels
  · have differences := alphaGapAlternating_all_differences_perm core block
    have countIdentity :
        a + (n0 + (b + (n1 + n2))) = a + b + (n0 + n1 + n2) := by
      omega
    simpa [spider, alphaGapAlternatingFiveArmSpider,
      FiveArmSpider.edgeCount, FiveArmSpider.armLengths,
      List.append_assoc, countIdentity] using differences

/-! ## Checked shifted (2,6,e) table -/

private def shiftedTwoSixStartFourFiniteArms :
    Nat → List Nat × List Nat × List Nat
  | 6 => ([14,10], [12,7,9,15,4,11], [13,5,8,17,16,6])
  | 7 => ([13,7], [15,11,8,18,17,6], [14,5,10,12,4,16,9])
  | 8 => ([14,11], [16,10,6,18,19,8], [15,5,12,7,9,17,4,13])
  | 9 => ([17,11], [15,20,8,10,6,19], [16,5,13,12,9,18,4,14,7])
  | 10 => ([16,10], [18,21,8,13,6,20],
      [17,5,14,12,11,7,15,4,19,9])
  | 11 => ([19,13], [18,5,15,11,8,22],
      [17,10,9,20,4,16,7,12,14,6,21])
  | 12 => ([18,10], [19,5,16,22,6,15],
      [20,23,8,13,9,21,4,17,7,14,12,11])
  | 13 => ([19,10], [20,5,17,12,8,24],
      [21,13,11,14,7,18,4,22,9,15,16,6,23])
  | 14 => ([22,14], [21,5,18,15,8,25],
      [20,10,12,13,9,23,4,19,7,16,11,17,6,24])
  | 15 => ([23,14], [21,10,15,16,8,26],
      [22,5,19,25,6,18,11,13,17,7,20,4,24,9,12])
  | 16 => ([24,14], [22,10,12,17,8,27],
      [23,5,20,26,6,19,11,18,7,21,4,25,9,13,16,15])
  | 17 => ([25,14], [23,10,11,20,6,27],
      [24,5,21,15,17,9,26,4,22,7,19,12,16,13,18,8,28])
  | 18 => ([26,14], [25,5,22,13,15,18],
      [24,10,16,20,7,23,4,27,9,17,12,19,8,29,28,6,21,11])
  | 19 => ([27,14], [26,5,23,15,13,18],
      [25,10,17,11,22,6,29,30,8,20,16,19,9,28,4,24,7,21,12])
  | 20 => ([28,14], [27,5,24,13,17,12],
      [26,10,18,16,19,9,29,4,25,7,22,15,21,8,31,30,6,23,11,20])
  | 21 => ([29,14], [27,10,20,16,15,17],
      [28,5,25,31,6,24,11,19,12,23,7,26,4,30,9,21,18,13,22,8,32])
  | 22 => ([30,14], [28,10,20,13,16,18],
      [29,5,26,15,19,11,25,6,32,33,8,23,17,22,9,31,4,27,7,24,12,21])
  | 23 => ([31,14], [30,5,27,18,16,19],
      [29,10,22,15,20,12,25,7,28,4,32,9,23,17,13,24,8,34,33,6,26,11,21])
  | 24 => ([32,14], [30,10,23,16,19,15],
      [31,5,28,17,22,12,26,7,29,4,33,9,24,18,20,11,27,6,34,35,8,25,13,21])
  | 25 => ([33,14], [31,10,24,15,20,17],
      [32,5,29,18,22,12,27,7,30,4,34,9,25,19,21,13,26,8,36,35,6,28,11,23,16])
  | 26 => ([34,14], [32,10,25,15,21,17],
      [33,5,30,18,23,12,28,7,31,4,35,9,26,19,16,24,11,29,6,36,37,8,27,13,22,20])
  | 27 => ([35,14], [34,5,31,18,21,17],
      [33,10,26,15,23,13,28,8,38,37,6,30,11,25,16,22,20,27,9,36,4,32,7,29,12,24,19])
  | 28 => ([36,14], [34,10,27,15,23,21],
      [35,5,32,18,22,16,26,11,31,6,38,39,8,29,13,24,17,20,25,12,30,7,33,4,37,9,28,19])
  | 29 => ([37,14], [35,10,28,15,24,21],
      [36,5,33,18,20,26,12,31,7,34,4,38,9,29,19,23,16,27,11,32,6,39,40,8,30,13,25,17,22])
  | _ => ([], [], [])

private def shiftedTwoSixStartFourFiniteArm0 (e : Nat) : List Nat :=
  (shiftedTwoSixStartFourFiniteArms e).1

private def shiftedTwoSixStartFourFiniteArm1 (e : Nat) : List Nat :=
  (shiftedTwoSixStartFourFiniteArms e).2.1

private def shiftedTwoSixStartFourFiniteArm2 (e : Nat) : List Nat :=
  (shiftedTwoSixStartFourFiniteArms e).2.2

private theorem shiftedTwoSixStartFourFinite_spec
    (e : Nat) (lower : 6 ≤ e) (upper : e ≤ 29) :
    (shiftedTwoSixStartFourFiniteArm0 e).length = 2 ∧
    (shiftedTwoSixStartFourFiniteArm1 e).length = 6 ∧
    (shiftedTwoSixStartFourFiniteArm2 e).length = e ∧
    ExactRange
      ([shiftedTwoSixStartFourFiniteArm0 e,
        shiftedTwoSixStartFourFiniteArm1 e,
        shiftedTwoSixStartFourFiniteArm2 e].flatten) 4 (2 + 6 + e) ∧
    ExactRange
      ([pathDifferences 0 (shiftedTwoSixStartFourFiniteArm0 e),
        pathDifferences 0 (shiftedTwoSixStartFourFiniteArm1 e),
        pathDifferences 0 (shiftedTwoSixStartFourFiniteArm2 e)].flatten)
        1 (2 + 6 + e) := by
  have cases :
      e = 6 ∨ e = 7 ∨ e = 8 ∨ e = 9 ∨ e = 10 ∨ e = 11 ∨
      e = 12 ∨ e = 13 ∨ e = 14 ∨ e = 15 ∨ e = 16 ∨ e = 17 ∨
      e = 18 ∨ e = 19 ∨ e = 20 ∨ e = 21 ∨ e = 22 ∨ e = 23 ∨
      e = 24 ∨ e = 25 ∨ e = 26 ∨ e = 27 ∨ e = 28 ∨ e = 29 := by
    omega
  rcases cases with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl <;>
    exact ⟨rfl, rfl, rfl, checkExactRange_sound _ _ _ rfl,
      checkExactRange_sound _ _ _ rfl⟩

/-- The checked start-four finite table, exactly 6 <= e <= 29. -/
def shiftedTwoSixStartFourFiniteBlock
    (e : Nat) (lower : 6 ≤ e) (upper : e ≤ 29) :
    ShiftedThreeArmBlock 2 6 e 3 := by
  have spec := shiftedTwoSixStartFourFinite_spec e lower upper
  exact {
    arm0 := shiftedTwoSixStartFourFiniteArm0 e
    arm1 := shiftedTwoSixStartFourFiniteArm1 e
    arm2 := shiftedTwoSixStartFourFiniteArm2 e
    length0 := spec.1
    length1 := spec.2.1
    length2 := spec.2.2.1
    labelsExact := spec.2.2.2.1
    differencesExact := spec.2.2.2.2 }

/-! ## High-alpha tail -/

/-- A start-four (2,6,17) alpha base at cut fifteen, with high leaf
twenty-eight and seam thirteen. -/
def shiftedTwoSixStartFourHighAlphaBase :
    ShiftedThreeArmAlphaBlock 2 6 17 3 15 where
  toShiftedThreeArmBlock := {
    arm0 := [22,5]
    arm1 := [24,8,26,6,27,4]
    arm2 := [25,10,17,13,21,11,20,7,19,14,16,15,18,12,23,9,28]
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

/-- Every shifted (2,6,e) block at start four exists for e >= 6. -/
theorem shiftedTwoSix_startFour_all (e : Nat) (lower : 6 ≤ e) :
    Nonempty (ShiftedThreeArmBlock 2 6 e 3) := by
  by_cases finite : e ≤ 29
  · exact ⟨shiftedTwoSixStartFourFiniteBlock e lower finite⟩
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
    have extended := shiftedTwoSixStartFourHighAlphaBase.extendArm2High
      (seam := 13) (extension := extension) (by decide) extensionLower
      values interior (by rfl)
    have reconstruct : 17 + extension = e := by
      simp [extension]
      omega
    rw [reconstruct] at extended
    exact ⟨extended⟩

/-! ## Complete alternating five-arm ray -/

/-- The sorted five-arm spider S(2,2,4,6,e). -/
def twoTwoFourSixSpider (e : Nat) (lower : 6 ≤ e) : FiveArmSpider :=
  alphaGapAlternatingFiveArmSpider 2 2 4 6 e
    (by decide) (by decide) (by decide) (by decide) lower

@[simp] theorem twoTwoFourSixSpider_armLengths
    (e : Nat) (lower : 6 ≤ e) :
    (twoTwoFourSixSpider e lower).armLengths = [2,2,4,6,e] := rfl

@[simp] theorem twoTwoFourSixSpider_edgeCount
    (e : Nat) (lower : 6 ≤ e) :
    (twoTwoFourSixSpider e lower).edgeCount = e + 14 := by
  simp [twoTwoFourSixSpider, alphaGapAlternatingFiveArmSpider,
    FiveArmSpider.edgeCount, FiveArmSpider.armLengths]
  omega

/-- Hub-zero gracefulness of S(2,2,4,6,e) for every e >= 6. -/
theorem twoTwoFourSix_hubZero_all (e : Nat) (lower : 6 ≤ e) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (twoTwoFourSixSpider e lower) certificate := by
  obtain ⟨block⟩ := shiftedTwoSix_startFour_all e lower
  let certificate := alphaGapAlternatingCertificate twoFourAlphaCore block
  refine ⟨certificate, ?_⟩
  have amalgamated :=
    rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm_alternating
      (a := 2) (b := 4) (s := 4) (n0 := 2) (n1 := 6) (n2 := e)
      (by decide) (by decide) (by decide) (by decide) lower
      twoFourAlphaCore block
  simpa [twoTwoFourSixSpider, certificate] using amalgamated

end ProofGraphSpiderUniversal
