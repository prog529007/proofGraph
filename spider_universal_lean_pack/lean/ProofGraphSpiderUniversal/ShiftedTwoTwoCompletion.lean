import ProofGraphSpiderUniversal.ShiftedThreeArmSixBlockPacking

/-!
# Shifted `S(2,2,e)` blocks at starts two and three

This module formalizes the reusable shifted-alpha tail constructor and the
reviewed finite certificates at starts two and three.  The start-two result is
unconditional, using the already kernel-checked endpoint-six path family.  The
start-three result is deliberately conditional on a narrowly scoped
endpoint-nine family; an adapter from the project's broader interior-endpoint
premise is provided, but that premise is not asserted here.

Nothing in this module is a five-arm or six-arm closure theorem, and no
literature existence statement is introduced as an axiom.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Shifted-alpha blocks and gap transport -/

/-- A shifted three-arm block whose three hub-to-leaf paths all cross the
same alpha cut.  The two bounds say that the cut lies inside the shifted
nonhub-label interval. -/
structure ShiftedThreeArmAlphaBlock
    (n0 n1 n2 gap cut : Nat)
    extends ShiftedThreeArmBlock n0 n1 n2 gap where
  startLeCut : gap + 1 ≤ cut
  cutLtTop : cut < gap + 1 + (n0 + n1 + n2)
  crossing0 : AlphaAcrossCut cut (0 :: arm0)
  crossing1 : AlphaAcrossCut cut (0 :: arm1)
  crossing2 : AlphaAcrossCut cut (0 :: arm2)

/-- Insert `extension` unused labels immediately above `cut`. -/
def shiftedAlphaRaiseValue (cut extension value : Nat) : Nat :=
  if value ≤ cut then value else value + extension

/-- Raise the high side of one alpha-crossing arm. -/
def shiftedAlphaRaiseArm (cut extension : Nat) (arm : List Nat) : List Nat :=
  arm.map (shiftedAlphaRaiseValue cut extension)

/-- Translate a graceful endpoint path into the newly opened label interval. -/
def shiftedAlphaTailTranslate (cut : Nat) (values : List Nat) : List Nat :=
  values.map (fun value => value + (cut + 1))

@[simp] theorem shiftedAlphaRaiseValue_low
    {cut extension value : Nat} (low : value ≤ cut) :
    shiftedAlphaRaiseValue cut extension value = value := by
  simp [shiftedAlphaRaiseValue, low]

@[simp] theorem shiftedAlphaRaiseValue_high
    {cut extension value : Nat} (high : cut < value) :
    shiftedAlphaRaiseValue cut extension value = value + extension := by
  simp [shiftedAlphaRaiseValue, Nat.not_le.mpr high]

@[simp] theorem shiftedAlphaRaiseArm_length
    (cut extension : Nat) (arm : List Nat) :
    (shiftedAlphaRaiseArm cut extension arm).length = arm.length := by
  simp [shiftedAlphaRaiseArm]

@[simp] theorem shiftedAlphaTailTranslate_length
    (cut : Nat) (values : List Nat) :
    (shiftedAlphaTailTranslate cut values).length = values.length := by
  simp [shiftedAlphaTailTranslate]

theorem shiftedAlphaRaiseArm_getLast?
    {cut extension leaf : Nat} {arm : List Nat}
    (lastValue : arm.getLast? = some leaf) :
    (shiftedAlphaRaiseArm cut extension arm).getLast? =
      some (shiftedAlphaRaiseValue cut extension leaf) := by
  rw [shiftedAlphaRaiseArm, List.getLast?_map, lastValue]
  rfl

theorem shiftedAlphaTailTranslate_head?
    {cut endpoint : Nat} {values : List Nat}
    (headValue : values.head? = some endpoint) :
    (shiftedAlphaTailTranslate cut values).head? =
      some (cut + 1 + endpoint) := by
  simp [shiftedAlphaTailTranslate, headValue, Nat.add_comm]

private theorem shiftedAlphaRaiseValue_eq_terminal
    (cut extension value : Nat) :
    shiftedAlphaRaiseValue cut extension value =
      terminalThreeShiftValue cut extension value := by
  rfl

private theorem shiftedAlphaRaiseArm_eq_terminal
    (cut extension : Nat) (arm : List Nat) :
    shiftedAlphaRaiseArm cut extension arm =
      terminalThreeShiftBlock cut extension arm := by
  rfl

/-- On an alpha-crossing hub-to-leaf path, opening a gap raises every old
edge difference by exactly the gap width. -/
theorem shiftedAlphaRaiseArm_pathDifferences
    (cut extension : Nat) (arm : List Nat)
    (crossing : AlphaAcrossCut cut (0 :: arm)) :
    pathDifferences 0 (shiftedAlphaRaiseArm cut extension arm) =
      (pathDifferences 0 arm).map
        (fun difference => difference + extension) := by
  simpa [shiftedAlphaRaiseArm_eq_terminal] using
    terminalThreeShift_pathDifferences cut extension arm crossing

private theorem shiftedAlphaRaiseValue_injective (cut extension : Nat) :
    Function.Injective (shiftedAlphaRaiseValue cut extension) := by
  intro left right equal
  by_cases leftLow : left ≤ cut
  · rw [shiftedAlphaRaiseValue_low leftLow] at equal
    by_cases rightLow : right ≤ cut
    · simpa [shiftedAlphaRaiseValue_low rightLow] using equal
    · rw [shiftedAlphaRaiseValue_high (Nat.lt_of_not_ge rightLow)] at equal
      omega
  · rw [shiftedAlphaRaiseValue_high (Nat.lt_of_not_ge leftLow)] at equal
    by_cases rightLow : right ≤ cut
    · rw [shiftedAlphaRaiseValue_low rightLow] at equal
      omega
    · rw [shiftedAlphaRaiseValue_high (Nat.lt_of_not_ge rightLow)] at equal
      omega

private theorem shiftedAlphaPermOfNodupSubsetLength :
    ∀ {left right : List Nat},
      left.Nodup → right.Nodup → left ⊆ right →
      left.length = right.length → left.Perm right
  | [], right, _, _, _, sameLength => by
      have : right = [] := List.eq_nil_of_length_eq_zero sameLength.symm
      subst right
      exact .nil
  | head :: tail, right, leftNodup, rightNodup, subset, sameLength => by
      have headInRight : head ∈ right := subset List.mem_cons_self
      have tailNodup : tail.Nodup := (List.nodup_cons.mp leftNodup).2
      have headNotInTail : head ∉ tail := (List.nodup_cons.mp leftNodup).1
      have erasedNodup : (right.erase head).Nodup := rightNodup.erase head
      have tailSubset : tail ⊆ right.erase head := by
        intro value valueInTail
        have valueInRight : value ∈ right :=
          subset (List.mem_cons_of_mem head valueInTail)
        have valueNeHead : value ≠ head := by
          intro equal
          subst value
          exact headNotInTail valueInTail
        exact (List.mem_erase_of_ne valueNeHead).2 valueInRight
      have erasedLength : (right.erase head).length = tail.length := by
        rw [List.length_erase_of_mem headInRight]
        have rightLength : right.length = tail.length + 1 := by
          simpa using sameLength.symm
        rw [rightLength]
        simp
      have tailPermutation : tail.Perm (right.erase head) :=
        shiftedAlphaPermOfNodupSubsetLength tailNodup erasedNodup
          tailSubset erasedLength.symm
      exact (tailPermutation.cons head).trans
        (List.perm_cons_erase headInRight).symm

/-- The shifted old labels and the freshly translated path exactly fill the
enlarged shifted interval. -/
theorem shiftedAlphaRaisedLabels_append_perm
    (start count cut extension : Nat)
    (cutLower : start ≤ cut) (cutUpper : cut < start + count)
    {old fresh : List Nat}
    (oldPerm : old.Perm (canonicalRange start count))
    (freshPerm : fresh.Perm (canonicalRange (cut + 1) extension)) :
    (old.map (shiftedAlphaRaiseValue cut extension) ++ fresh).Perm
      (canonicalRange start (count + extension)) := by
  have oldNodup : old.Nodup :=
    (oldPerm.nodup_iff).mpr (canonicalRange_nodup start count)
  have shiftedNodup :
      (old.map (shiftedAlphaRaiseValue cut extension)).Nodup :=
    List.Pairwise.map (shiftedAlphaRaiseValue cut extension)
      (fun left right notEqual equal =>
        notEqual (shiftedAlphaRaiseValue_injective cut extension equal))
      oldNodup
  have freshNodup : fresh.Nodup :=
    (freshPerm.nodup_iff).mpr
      (canonicalRange_nodup (cut + 1) extension)
  have disjoint : ∀ value ∈ old.map (shiftedAlphaRaiseValue cut extension),
      ∀ inserted ∈ fresh, value ≠ inserted := by
    intro value valueIn inserted insertedIn equal
    obtain ⟨original, _originalIn, rfl⟩ := List.mem_map.mp valueIn
    have insertedCanonical := freshPerm.mem_iff.mp insertedIn
    have insertedBounds := exactRange_value_bounds
      (canonicalRange_exact (cut + 1) extension) insertedCanonical
    by_cases low : original ≤ cut
    · rw [shiftedAlphaRaiseValue_low low] at equal
      omega
    · rw [shiftedAlphaRaiseValue_high (Nat.lt_of_not_ge low)] at equal
      omega
  have constructedNodup :
      (old.map (shiftedAlphaRaiseValue cut extension) ++ fresh).Nodup :=
    List.nodup_append.mpr ⟨shiftedNodup, freshNodup, disjoint⟩
  apply shiftedAlphaPermOfNodupSubsetLength constructedNodup
    (canonicalRange_nodup start (count + extension))
  · intro value valueIn
    simp only [List.mem_append, List.mem_map] at valueIn
    simp only [canonicalRange, List.mem_map, List.mem_range]
    rcases valueIn with ⟨original, originalIn, rfl⟩ | freshIn
    · have originalCanonical := oldPerm.mem_iff.mp originalIn
      have originalBounds := exactRange_value_bounds
        (canonicalRange_exact start count) originalCanonical
      by_cases low : original ≤ cut
      · rw [shiftedAlphaRaiseValue_low low]
        exact ⟨original - start, by omega, by omega⟩
      · rw [shiftedAlphaRaiseValue_high (Nat.lt_of_not_ge low)]
        exact ⟨original + extension - start, by omega, by omega⟩
    · have freshCanonical := freshPerm.mem_iff.mp freshIn
      have freshBounds := exactRange_value_bounds
        (canonicalRange_exact (cut + 1) extension) freshCanonical
      exact ⟨value - start, by omega, by omega⟩
  · simp only [List.length_append, List.length_map]
    rw [oldPerm.length_eq, freshPerm.length_eq, canonicalRange_length,
      canonicalRange_length, canonicalRange_length]

private theorem shiftedAlphaTailTranslate_perm
    {cut extension endpoint : Nat} {values : List Nat}
    (graceful :
      IsInteriorEndpointGracefulPermutation extension endpoint values) :
    (shiftedAlphaTailTranslate cut values).Perm
      (canonicalRange (cut + 1) extension) := by
  have mapped := (exactRange_perm_canonical graceful.2.1).map
    (fun value => value + (cut + 1))
  rw [canonicalRange_map_add (cut + 1) 0 extension] at mapped
  simpa [shiftedAlphaTailTranslate] using mapped

private theorem shiftedAlphaTailTranslate_differences
    (cut : Nat) (values : List Nat) :
    consecutiveAbsDifferences (shiftedAlphaTailTranslate cut values) =
      consecutiveAbsDifferences values := by
  simpa [shiftedAlphaTailTranslate, Nat.add_assoc] using
    consecutiveAbsDifferences_map_add (cut + 1) values

private theorem shiftedAlpha_pathDifferences_append_of_ends
    {left right : List Nat} {last first : Nat}
    (leftLast : left.getLast? = some last)
    (rightHead : right.head? = some first) :
    pathDifferences 0 (left ++ right) =
      pathDifferences 0 left ++ [absDiff last first] ++
        consecutiveAbsDifferences right := by
  rw [pathDifferences_eq_consecutiveAbsDifferencesFrom,
    endpointTenDifferencesFrom_append]
  have endpointIdentity : left.getLast?.getD 0 = last := by
    have mapped := congrArg (fun value : Option Nat => value.getD 0) leftLast
    simpa using mapped
  rw [endpointIdentity]
  have rightDecomposition :=
    pathDifferences_eq_cons_consecutive last first rightHead
  simpa [pathDifferences_eq_consecutiveAbsDifferencesFrom] using
    rightDecomposition

private theorem shiftedAlphaRaisedDifferences_append_perm
    (count extension : Nat) {old fresh : List Nat}
    (oldPerm : old.Perm (canonicalRange 1 count))
    (freshPerm : fresh.Perm (canonicalRange 1 extension)) :
    (old.map (fun difference => difference + extension) ++ fresh).Perm
      (canonicalRange 1 (count + extension)) := by
  have raised := oldPerm.map (fun difference => difference + extension)
  rw [canonicalRange_map_add extension 1 count] at raised
  have combined := raised.append freshPerm
  have swapped :
      (canonicalRange (1 + extension) count ++
          canonicalRange 1 extension).Perm
        (canonicalRange 1 extension ++
          canonicalRange (1 + extension) count) :=
    List.perm_append_comm
  have joined := canonicalRange_append 1 extension count
  exact combined.trans <| swapped.trans <| by
    simpa [Nat.add_comm, Nat.add_left_comm, Nat.add_assoc] using
      List.Perm.of_eq joined

/-! ## Generic extension of arm two -/

/-- Append an endpoint-controlled graceful path to arm two after opening a
label gap above the alpha cut.  `joinDifference` is the single seam equation;
the low/high wrappers below discharge it arithmetically. -/
def ShiftedThreeArmAlphaBlock.extendArm2WithEndpoint
    {n0 n1 n2 gap cut extension endpoint leaf : Nat}
    (base : ShiftedThreeArmAlphaBlock n0 n1 n2 gap cut)
    (values : List Nat)
    (graceful :
      IsInteriorEndpointGracefulPermutation extension endpoint values)
    (leafAt : base.arm2.getLast? = some leaf)
    (joinDifference :
      absDiff (shiftedAlphaRaiseValue cut extension leaf)
        (cut + 1 + endpoint) = extension) :
    ShiftedThreeArmBlock n0 n1 (n2 + extension) gap := by
  let raised0 := shiftedAlphaRaiseArm cut extension base.arm0
  let raised1 := shiftedAlphaRaiseArm cut extension base.arm1
  let raised2 := shiftedAlphaRaiseArm cut extension base.arm2
  let fresh := shiftedAlphaTailTranslate cut values
  refine {
    arm0 := raised0
    arm1 := raised1
    arm2 := raised2 ++ fresh
    length0 := ?_
    length1 := ?_
    length2 := ?_
    labelsExact := ?_
    differencesExact := ?_ }
  · simpa [raised0] using base.length0
  · simpa [raised1] using base.length1
  · simp [raised2, fresh, base.length2, graceful.2.1.1]
  · have oldPerm := exactRange_perm_canonical base.labelsExact
    have freshPerm := shiftedAlphaTailTranslate_perm (cut := cut) graceful
    have assembled := shiftedAlphaRaisedLabels_append_perm
      (gap + 1) (n0 + n1 + n2) cut extension base.startLeCut
      (by simpa [Nat.add_assoc] using base.cutLtTop) oldPerm freshPerm
    have actualIdentity :
        [raised0, raised1, raised2 ++ fresh].flatten =
          ([base.arm0, base.arm1, base.arm2].flatten.map
              (shiftedAlphaRaiseValue cut extension)) ++ fresh := by
      simp [raised0, raised1, raised2, shiftedAlphaRaiseArm,
        List.map_append, List.append_assoc]
    rw [actualIdentity]
    simpa [Nat.add_assoc] using
      (exactRange_of_perm assembled.symm
        (canonicalRange_exact (gap + 1)
          (n0 + n1 + n2 + extension)))
  · have difference0 := shiftedAlphaRaiseArm_pathDifferences
      cut extension base.arm0 base.crossing0
    have difference1 := shiftedAlphaRaiseArm_pathDifferences
      cut extension base.arm1 base.crossing1
    have difference2 := shiftedAlphaRaiseArm_pathDifferences
      cut extension base.arm2 base.crossing2
    have raisedLast := shiftedAlphaRaiseArm_getLast?
      (cut := cut) (extension := extension) leafAt
    have freshHead := shiftedAlphaTailTranslate_head?
      (cut := cut) graceful.1
    have appended := shiftedAlpha_pathDifferences_append_of_ends
      raisedLast freshHead
    rw [joinDifference, shiftedAlphaTailTranslate_differences] at appended
    have oldPerm := exactRange_perm_canonical base.differencesExact
    have internalPerm := exactRange_perm_canonical graceful.2.2
    have freshDifferencePerm :
        (extension :: consecutiveAbsDifferences values).Perm
          (canonicalRange 1 extension) := by
      have moved :
          (extension :: consecutiveAbsDifferences values).Perm
            (consecutiveAbsDifferences values ++ [extension]) := by
        simpa using
          (List.perm_append_comm :
            ([extension] ++ consecutiveAbsDifferences values).Perm
              (consecutiveAbsDifferences values ++ [extension]))
      have withLast := internalPerm.append_right [extension]
      have joined := canonicalRange_append 1 (extension - 1) 1
      exact moved.trans <| withLast.trans <| by
        have extensionPositive : 1 ≤ extension := by
          have valuesNonempty : values ≠ [] := by
            intro empty
            rw [empty] at graceful
            simp [IsInteriorEndpointGracefulPermutation] at graceful
          have lengthNe : values.length ≠ 0 := by
            intro zeroLength
            exact valuesNonempty (List.eq_nil_of_length_eq_zero zeroLength)
          have lengthPositive : 0 < values.length := Nat.pos_of_ne_zero lengthNe
          rw [graceful.2.1.1] at lengthPositive
          omega
        have startIdentity : 1 + (extension - 1) = extension := by omega
        have countIdentity : extension - 1 + 1 = extension := by omega
        rw [startIdentity, countIdentity] at joined
        have singleton : canonicalRange extension 1 = [extension] := by
          simp [canonicalRange]
        rw [singleton] at joined
        exact List.Perm.of_eq joined
    have allRaised :
        [pathDifferences 0 raised0, pathDifferences 0 raised1,
          pathDifferences 0 raised2].flatten =
          ([pathDifferences 0 base.arm0, pathDifferences 0 base.arm1,
            pathDifferences 0 base.arm2].flatten.map
              (fun difference => difference + extension)) := by
      dsimp only [raised0, raised1, raised2]
      rw [difference0, difference1, difference2]
      simp [List.map_append]
    have assembled := shiftedAlphaRaisedDifferences_append_perm
      (n0 + n1 + n2) extension oldPerm freshDifferencePerm
    have actualIdentity :
        [pathDifferences 0 raised0, pathDifferences 0 raised1,
          pathDifferences 0 (raised2 ++ fresh)].flatten =
          [pathDifferences 0 raised0, pathDifferences 0 raised1,
            pathDifferences 0 raised2].flatten ++
              (extension :: consecutiveAbsDifferences values) := by
      dsimp only [raised0, raised1, raised2, fresh]
      rw [appended]
      simp [List.append_assoc]
    rw [actualIdentity, allRaised]
    simpa [Nat.add_assoc] using
      (exactRange_of_perm assembled.symm
        (canonicalRange_exact 1 (n0 + n1 + n2 + extension)))

/-- Low-leaf orientation of the generic tail construction. -/
def ShiftedThreeArmAlphaBlock.extendArm2Low
    {n0 n1 n2 gap cut seam extension : Nat}
    (base : ShiftedThreeArmAlphaBlock n0 n1 n2 gap cut)
    (seamPositive : 1 ≤ seam) (seamLeCut : seam ≤ cut)
    (extensionLarge : seam ≤ extension)
    (values : List Nat)
    (graceful : IsInteriorEndpointGracefulPermutation extension
      (extension - seam) values)
    (leafAt : base.arm2.getLast? = some (cut + 1 - seam)) :
    ShiftedThreeArmBlock n0 n1 (n2 + extension) gap := by
  apply base.extendArm2WithEndpoint values graceful leafAt
  rw [shiftedAlphaRaiseValue_low (by omega)]
  simp [absDiff]
  omega

/-- High-leaf orientation of the generic tail construction. -/
def ShiftedThreeArmAlphaBlock.extendArm2High
    {n0 n1 n2 gap cut seam extension : Nat}
    (base : ShiftedThreeArmAlphaBlock n0 n1 n2 gap cut)
    (seamPositive : 1 ≤ seam) (extensionLarge : seam ≤ extension)
    (values : List Nat)
    (graceful : IsInteriorEndpointGracefulPermutation extension
      (seam - 1) values)
    (leafAt : base.arm2.getLast? = some (cut + seam)) :
    ShiftedThreeArmBlock n0 n1 (n2 + extension) gap := by
  apply base.extendArm2WithEndpoint values graceful leafAt
  rw [shiftedAlphaRaiseValue_high (by omega)]
  simp [absDiff]
  omega

/-! ## Checked finite tables -/

private def shiftedTwoTwoStartTwoFiniteArms :
    Nat → List Nat × List Nat × List Nat
  | 2 => ([6,2], [5,7], [3,4])
  | 3 => ([6,8], [5,2], [7,3,4])
  | 4 => ([8,5], [6,2], [7,9,4,3])
  | 5 => ([9,5], [7,2], [8,6,3,4,10])
  | 6 => ([9,6], [8,2], [10,5,7,3,4,11])
  | 7 => ([11,7], [10,5], [9,2,8,6,3,4,12])
  | 8 => ([12,7], [11,5], [10,2,9,13,4,3,6,8])
  | 9 => ([10,3], [13,2], [12,4,8,7,9,6,11,5,14])
  | 10 => ([14,9], [13,7], [12,2,11,3,10,6,8,5,4,15])
  | 11 => ([15,9], [14,7], [13,2,12,3,11,8,6,10,5,4,16])
  | 12 => ([16,10], [15,7], [14,2,13,3,12,17,4,11,8,6,5,9])
  | 13 => ([17,10], [16,7], [15,2,14,3,13,8,6,9,5,11,12,4,18])
  | 14 => ([14,4], [17,2], [18,5,16,9,13,8,11,10,12,6,15,7,19,3])
  | 15 => ([19,11], [18,7], [17,2,16,3,15,12,6,13,8,10,9,5,14,4,20])
  | _ => ([], [], [])

private def shiftedTwoTwoStartTwoFiniteArm0 (e : Nat) : List Nat :=
  (shiftedTwoTwoStartTwoFiniteArms e).1

private def shiftedTwoTwoStartTwoFiniteArm1 (e : Nat) : List Nat :=
  (shiftedTwoTwoStartTwoFiniteArms e).2.1

private def shiftedTwoTwoStartTwoFiniteArm2 (e : Nat) : List Nat :=
  (shiftedTwoTwoStartTwoFiniteArms e).2.2

private theorem shiftedTwoTwoStartTwoFinite_cases
    (e : Nat) (lower : 2 ≤ e) (upper : e ≤ 15) :
    e = 2 ∨ e = 3 ∨ e = 4 ∨ e = 5 ∨ e = 6 ∨ e = 7 ∨
      e = 8 ∨ e = 9 ∨ e = 10 ∨ e = 11 ∨ e = 12 ∨ e = 13 ∨
      e = 14 ∨ e = 15 := by
  omega

private theorem shiftedTwoTwoStartTwoFinite_length0
    (e : Nat) (lower : 2 ≤ e) (upper : e ≤ 15) :
    (shiftedTwoTwoStartTwoFiniteArm0 e).length = 2 := by
  rcases shiftedTwoTwoStartTwoFinite_cases e lower upper with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl <;> rfl

private theorem shiftedTwoTwoStartTwoFinite_length1
    (e : Nat) (lower : 2 ≤ e) (upper : e ≤ 15) :
    (shiftedTwoTwoStartTwoFiniteArm1 e).length = 2 := by
  rcases shiftedTwoTwoStartTwoFinite_cases e lower upper with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl <;> rfl

private theorem shiftedTwoTwoStartTwoFinite_length2
    (e : Nat) (lower : 2 ≤ e) (upper : e ≤ 15) :
    (shiftedTwoTwoStartTwoFiniteArm2 e).length = e := by
  rcases shiftedTwoTwoStartTwoFinite_cases e lower upper with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl <;> rfl

private theorem shiftedTwoTwoStartTwoFinite_labelsExact
    (e : Nat) (lower : 2 ≤ e) (upper : e ≤ 15) :
    ExactRange
      ([shiftedTwoTwoStartTwoFiniteArm0 e,
        shiftedTwoTwoStartTwoFiniteArm1 e,
        shiftedTwoTwoStartTwoFiniteArm2 e].flatten) 2 (2 + 2 + e) := by
  rcases shiftedTwoTwoStartTwoFinite_cases e lower upper with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl <;>
    exact checkExactRange_sound _ _ _ rfl

private theorem shiftedTwoTwoStartTwoFinite_differencesExact
    (e : Nat) (lower : 2 ≤ e) (upper : e ≤ 15) :
    ExactRange
      ([pathDifferences 0 (shiftedTwoTwoStartTwoFiniteArm0 e),
        pathDifferences 0 (shiftedTwoTwoStartTwoFiniteArm1 e),
        pathDifferences 0 (shiftedTwoTwoStartTwoFiniteArm2 e)].flatten)
        1 (2 + 2 + e) := by
  rcases shiftedTwoTwoStartTwoFinite_cases e lower upper with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl <;>
    exact checkExactRange_sound _ _ _ rfl

/-- The checked start-two finite table, exactly `2 ≤ e ≤ 15`. -/
def shiftedTwoTwoStartTwoFiniteBlock
    (e : Nat) (lower : 2 ≤ e) (upper : e ≤ 15) :
    ShiftedThreeArmBlock 2 2 e 1 where
  arm0 := shiftedTwoTwoStartTwoFiniteArm0 e
  arm1 := shiftedTwoTwoStartTwoFiniteArm1 e
  arm2 := shiftedTwoTwoStartTwoFiniteArm2 e
  length0 := shiftedTwoTwoStartTwoFinite_length0 e lower upper
  length1 := shiftedTwoTwoStartTwoFinite_length1 e lower upper
  length2 := shiftedTwoTwoStartTwoFinite_length2 e lower upper
  labelsExact := shiftedTwoTwoStartTwoFinite_labelsExact e lower upper
  differencesExact :=
    shiftedTwoTwoStartTwoFinite_differencesExact e lower upper

private def shiftedTwoTwoStartThreeFiniteArms :
    Nat → List Nat × List Nat × List Nat
  | 2 => ([6,8], [5,4], [3,7])
  | 3 => ([7,9], [6,3], [5,4,8])
  | 4 => ([8,5], [7,3], [6,4,9,10])
  | 5 => ([8,5], [7,3], [9,10,4,6,11])
  | 6 => ([9,5], [8,3], [10,12,6,7,4,11])
  | 7 => ([10,5], [9,3], [11,7,4,12,13,6,8])
  | 8 => ([12,8], [11,5], [10,3,6,14,13,4,9,7])
  | 9 => ([13,9], [12,7], [11,3,10,4,14,15,6,8,5])
  | 10 => ([14,7], [13,9], [12,3,11,8,6,16,15,4,10,5])
  | 11 => ([15,7], [14,8], [13,3,12,10,5,9,6,17,16,4,11])
  | 12 => ([16,7], [15,9], [14,3,13,17,4,12,5,10,11,8,6,18])
  | 13 => ([17,7], [16,11], [15,3,14,8,10,6,19,18,4,13,5,12,9])
  | 14 => ([18,7], [17,10], [16,3,15,11,9,12,6,20,19,4,14,5,13,8])
  | 15 => ([19,7], [18,11], [17,3,16,8,10,13,9,14,5,15,4,20,21,6,12])
  | 16 => ([20,7], [19,12], [18,3,17,8,13,10,14,6,22,21,4,16,5,15,9,11])
  | 17 => ([21,7], [20,12], [19,3,18,8,14,11,13,9,16,5,17,4,22,23,6,15,10])
  | 18 => ([22,7], [21,12], [20,3,19,8,15,11,13,10,16,6,24,23,4,18,5,17,9,14])
  | 19 => ([23,7], [22,12], [21,3,20,8,16,11,14,10,17,6,25,24,4,19,5,18,9,15,13])
  | 20 => ([22,3], [24,4], [23,9,20,7,25,8,17,14,15,13,18,6,21,11,19,12,16,10,26,5])
  | 21 => ([25,7], [24,12], [23,3,22,8,18,27,6,19,15,13,14,11,16,10,17,9,20,5,21,4,26])
  | 22 => ([26,7], [25,12], [24,3,23,8,19,27,4,22,5,21,9,18,11,17,13,16,14,15,10,20,6,28])
  | 23 => ([27,7], [26,12], [25,3,24,8,20,16,11,18,28,4,23,5,22,9,17,14,15,13,19,10,21,6,29])
  | 24 => ([28,7], [27,12], [26,3,25,8,21,15,16,14,17,13,18,11,19,10,22,6,30,20,9,23,5,24,4,29])
  | 25 => ([29,7], [28,12], [27,3,26,8,22,31,6,23,10,20,14,15,17,21,9,24,5,25,4,30,19,11,18,13,16])
  | 26 => ([30,7], [29,12], [28,3,27,8,23,11,21,13,18,14,20,31,4,26,5,25,9,22,15,17,16,19,10,24,6,32])
  | 27 => ([31,7], [30,12], [29,3,28,8,24,11,20,17,16,18,14,19,13,21,32,4,27,5,26,9,23,33,6,25,10,22,15])
  | 28 => ([32,7], [31,12], [30,3,29,8,25,11,22,13,20,14,19,16,18,17,21,33,4,28,5,27,9,24,34,6,26,10,23,15])
  | 29 => ([33,7], [32,12], [31,3,30,8,26,11,23,16,17,19,15,20,14,22,13,24,10,27,6,35,25,9,28,5,29,4,34,21,18])
  | _ => ([], [], [])

private def shiftedTwoTwoStartThreeFiniteArm0 (e : Nat) : List Nat :=
  (shiftedTwoTwoStartThreeFiniteArms e).1

private def shiftedTwoTwoStartThreeFiniteArm1 (e : Nat) : List Nat :=
  (shiftedTwoTwoStartThreeFiniteArms e).2.1

private def shiftedTwoTwoStartThreeFiniteArm2 (e : Nat) : List Nat :=
  (shiftedTwoTwoStartThreeFiniteArms e).2.2

private theorem shiftedTwoTwoStartThreeFinite_cases
    (e : Nat) (lower : 2 ≤ e) (upper : e ≤ 29) :
    e = 2 ∨ e = 3 ∨ e = 4 ∨ e = 5 ∨ e = 6 ∨ e = 7 ∨
      e = 8 ∨ e = 9 ∨ e = 10 ∨ e = 11 ∨ e = 12 ∨ e = 13 ∨
      e = 14 ∨ e = 15 ∨ e = 16 ∨ e = 17 ∨ e = 18 ∨ e = 19 ∨
      e = 20 ∨ e = 21 ∨ e = 22 ∨ e = 23 ∨ e = 24 ∨ e = 25 ∨
      e = 26 ∨ e = 27 ∨ e = 28 ∨ e = 29 := by
  omega

private theorem shiftedTwoTwoStartThreeFinite_length0
    (e : Nat) (lower : 2 ≤ e) (upper : e ≤ 29) :
    (shiftedTwoTwoStartThreeFiniteArm0 e).length = 2 := by
  rcases shiftedTwoTwoStartThreeFinite_cases e lower upper with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl | rfl | rfl | rfl <;> rfl

private theorem shiftedTwoTwoStartThreeFinite_length1
    (e : Nat) (lower : 2 ≤ e) (upper : e ≤ 29) :
    (shiftedTwoTwoStartThreeFiniteArm1 e).length = 2 := by
  rcases shiftedTwoTwoStartThreeFinite_cases e lower upper with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl | rfl | rfl | rfl <;> rfl

private theorem shiftedTwoTwoStartThreeFinite_length2
    (e : Nat) (lower : 2 ≤ e) (upper : e ≤ 29) :
    (shiftedTwoTwoStartThreeFiniteArm2 e).length = e := by
  rcases shiftedTwoTwoStartThreeFinite_cases e lower upper with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl | rfl | rfl | rfl <;> rfl

private theorem shiftedTwoTwoStartThreeFinite_labelsExact
    (e : Nat) (lower : 2 ≤ e) (upper : e ≤ 29) :
    ExactRange
      ([shiftedTwoTwoStartThreeFiniteArm0 e,
        shiftedTwoTwoStartThreeFiniteArm1 e,
        shiftedTwoTwoStartThreeFiniteArm2 e].flatten) 3 (2 + 2 + e) := by
  rcases shiftedTwoTwoStartThreeFinite_cases e lower upper with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl | rfl | rfl | rfl <;>
    exact checkExactRange_sound _ _ _ rfl

private theorem shiftedTwoTwoStartThreeFinite_differencesExact
    (e : Nat) (lower : 2 ≤ e) (upper : e ≤ 29) :
    ExactRange
      ([pathDifferences 0 (shiftedTwoTwoStartThreeFiniteArm0 e),
        pathDifferences 0 (shiftedTwoTwoStartThreeFiniteArm1 e),
        pathDifferences 0 (shiftedTwoTwoStartThreeFiniteArm2 e)].flatten)
        1 (2 + 2 + e) := by
  rcases shiftedTwoTwoStartThreeFinite_cases e lower upper with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl | rfl | rfl | rfl <;>
    exact checkExactRange_sound _ _ _ rfl

/-- The checked start-three finite table, exactly `2 ≤ e ≤ 29`. -/
def shiftedTwoTwoStartThreeFiniteBlock
    (e : Nat) (lower : 2 ≤ e) (upper : e ≤ 29) :
    ShiftedThreeArmBlock 2 2 e 2 where
  arm0 := shiftedTwoTwoStartThreeFiniteArm0 e
  arm1 := shiftedTwoTwoStartThreeFiniteArm1 e
  arm2 := shiftedTwoTwoStartThreeFiniteArm2 e
  length0 := shiftedTwoTwoStartThreeFinite_length0 e lower upper
  length1 := shiftedTwoTwoStartThreeFinite_length1 e lower upper
  length2 := shiftedTwoTwoStartThreeFinite_length2 e lower upper
  labelsExact := shiftedTwoTwoStartThreeFinite_labelsExact e lower upper
  differencesExact :=
    shiftedTwoTwoStartThreeFinite_differencesExact e lower upper

/-! ## The two exact shifted-alpha bases -/

/-- The reviewed high-leaf alpha base at start two, `e=9`, cut seven. -/
def shiftedTwoTwoStartTwoHighAlphaBase :
    ShiftedThreeArmAlphaBlock 2 2 9 1 7 where
  toShiftedThreeArmBlock := {
    arm0 := [10,3]
    arm1 := [13,2]
    arm2 := [12,4,8,7,9,6,11,5,14]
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

/-- The reviewed low-leaf alpha base at start three, `e=20`, cut fourteen. -/
def shiftedTwoTwoStartThreeLowAlphaBase :
    ShiftedThreeArmAlphaBlock 2 2 20 2 14 where
  toShiftedThreeArmBlock := {
    arm0 := [22,3]
    arm1 := [24,4]
    arm2 := [23,9,20,7,25,8,17,14,15,13,18,6,21,11,19,12,16,10,26,5]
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

/-! ## Endpoint-nine boundary and complete rays -/

/-- The exact endpoint input needed by the start-three low-leaf tail.  Length
ten is included, where endpoint nine is a boundary endpoint. -/
def EndpointNineGracefulPathFamily : Prop :=
  ∀ n : Nat, 10 ≤ n →
    ∃ values : List Nat,
      IsInteriorEndpointGracefulPermutation n 9 values

/-- The broader strict-interior family implies the endpoint-nine family;
the boundary length ten is discharged by one literal Walecki certificate. -/
theorem interiorEndpointFamily_implies_endpointNineGracefulPathFamily
    (family : InteriorEndpointGracefulPathFamily) :
    EndpointNineGracefulPathFamily := by
  intro n lower
  by_cases boundary : n = 10
  · subst n
    exact ⟨[9,0,8,1,7,2,6,3,5,4],
      ⟨rfl, checkExactRange_sound _ _ _ rfl,
        checkExactRange_sound _ _ _ rfl⟩⟩
  · exact family n 9 (by decide) (by omega)

/-- Every `S(2,2,e)` with `e ≥ 2` has a start-two shifted block.  The finite
table handles `e ≤ 15`; the high-leaf alpha base and endpoint-six family
handle every larger value. -/
theorem shiftedTwoTwo_startTwo_all (e : Nat) (lower : 2 ≤ e) :
    Nonempty (ShiftedThreeArmBlock 2 2 e 1) := by
  by_cases finite : e ≤ 15
  · exact ⟨shiftedTwoTwoStartTwoFiniteBlock e lower finite⟩
  · let extension := e - 9
    have extensionLower : 7 ≤ extension := by
      simp [extension]
      omega
    obtain ⟨values, graceful⟩ :=
      endpointSixGracefulFamily_closed extension extensionLower
    have extended := shiftedTwoTwoStartTwoHighAlphaBase.extendArm2High
      (seam := 7) (extension := extension) (by decide) extensionLower
      values graceful (by rfl)
    have reconstruct : 9 + extension = e := by
      simp [extension]
      omega
    rw [reconstruct] at extended
    exact ⟨extended⟩

/-- Conditional completion of the start-three family.  The finite table
handles `e ≤ 29`; the low-leaf alpha base uses a reflected endpoint-nine path
for every larger value. -/
theorem shiftedTwoTwo_startThree_all_of_endpointNineFamily
    (family : EndpointNineGracefulPathFamily)
    (e : Nat) (lower : 2 ≤ e) :
    Nonempty (ShiftedThreeArmBlock 2 2 e 2) := by
  by_cases finite : e ≤ 29
  · exact ⟨shiftedTwoTwoStartThreeFiniteBlock e lower finite⟩
  · let extension := e - 20
    have extensionLower : 10 ≤ extension := by
      simp [extension]
      omega
    obtain ⟨values, graceful⟩ := family extension extensionLower
    let reflected := interiorEndpointReflect extension values
    have reflectedGraceful := interiorEndpointReflect_isGraceful graceful
    have endpointIdentity : extension - 1 - 9 = extension - 10 := by omega
    rw [endpointIdentity] at reflectedGraceful
    have extended := shiftedTwoTwoStartThreeLowAlphaBase.extendArm2Low
      (seam := 10) (extension := extension) (by decide) (by decide)
      extensionLower reflected reflectedGraceful (by rfl)
    have reconstruct : 20 + extension = e := by
      simp [extension]
      omega
    rw [reconstruct] at extended
    exact ⟨extended⟩

/-- Adapter exposing the start-three result under the project's existing
strict-interior endpoint-family premise. -/
theorem shiftedTwoTwo_startThree_all_of_interiorEndpointFamily
    (family : InteriorEndpointGracefulPathFamily)
    (e : Nat) (lower : 2 ≤ e) :
    Nonempty (ShiftedThreeArmBlock 2 2 e 2) :=
  shiftedTwoTwo_startThree_all_of_endpointNineFamily
    (interiorEndpointFamily_implies_endpointNineGracefulPathFamily family)
    e lower

end ProofGraphSpiderUniversal
