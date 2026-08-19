import ProofGraphSpiderUniversal.TopFivePathCover

/-!
# The alpha zipper for exact top-five path covers

This module formalizes the recurrence isolated by the authority-inert round-six
research report.  It proves only the alpha-strengthened recurrence and the
families generated from one checked base.  It does not assert an alpha cover,
a top-five cover, or hub-zero gracefulness for every five-arm spider.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Raw five-arm bookkeeping and the exact alpha hypothesis -/

/-- Edge count of a five-arm profile before imposing sortedness. -/
def rawFiveEdgeCount (a0 a1 a2 a3 a4 : Nat) : Nat :=
  a0 + (a1 + (a2 + (a3 + a4)))

/-- Two labels lie on opposite sides of the inclusive-low cut. -/
def CrossesAlphaCut (cut left right : Nat) : Prop :=
  (left ≤ cut ∧ cut < right) ∨ (right ≤ cut ∧ cut < left)

/-- Every consecutive edge of a block crosses the cut. -/
def AlphaAcrossCut (cut : Nat) : List Nat → Prop
  | [] => True
  | [_] => True
  | left :: right :: rest =>
      CrossesAlphaCut cut left right ∧
        AlphaAcrossCut cut (right :: rest)

/-- Raise precisely the old high side by `2 * half`. -/
def alphaShiftValue (cut half value : Nat) : Nat :=
  if value ≤ cut then value else value + 2 * half

/-- Alternating pairs `high, low`, with both endpoints moving outward. -/
def alphaLowOffsetPairs : Nat → Nat → Nat → List Nat
  | _, _, 0 => []
  | low, high, count + 1 =>
      high :: low :: alphaLowOffsetPairs (low - 1) (high + 1) count

/-- Alternating pairs `low, high`, with both endpoints moving outward. -/
def alphaHighOffsetPairs : Nat → Nat → Nat → List Nat
  | _, _, 0 => []
  | low, high, count + 1 =>
      low :: high :: alphaHighOffsetPairs (low - 1) (high + 1) count

/-- Offsets `[h+1,h,h+2,h-1,...,2h,1]`. -/
def alphaLowOffsets (half : Nat) : List Nat :=
  alphaLowOffsetPairs half (half + 1) half

/-- Offsets `[h,h+1,h-1,h+2,...,1,2h]`. -/
def alphaHighOffsets (half : Nat) : List Nat :=
  alphaHighOffsetPairs half (half + 1) half

/-- The `2h` labels inserted at a low leaf. -/
def alphaLowZipper (cut half : Nat) : List Nat :=
  (alphaLowOffsets half).map fun offset => cut + offset

/-- The `2h` labels inserted at a high leaf. -/
def alphaHighZipper (cut half : Nat) : List Nat :=
  (alphaHighOffsets half).map fun offset => cut + offset

/-- Shift an old block without extending it. -/
def alphaShiftBlock (cut half : Nat) (block : List Nat) : List Nat :=
  block.map (alphaShiftValue cut half)

/-- Shift an old block and append the low zipper. -/
def alphaLowExtendBlock (cut half : Nat) (block : List Nat) : List Nat :=
  alphaShiftBlock cut half block ++ alphaLowZipper cut half

/-- Shift an old block and append the high zipper. -/
def alphaHighExtendBlock (cut half : Nat) (block : List Nat) : List Nat :=
  alphaShiftBlock cut half block ++ alphaHighZipper cut half

/-! ## Generic list lemmas used by both zippers -/

private theorem alphaPermOfNodupSubsetLength :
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
        alphaPermOfNodupSubsetLength tailNodup erasedNodup tailSubset
          erasedLength.symm
      exact (tailPermutation.cons head).trans
        (List.perm_cons_erase headInRight).symm

private theorem alphaLowOffsetPairs_length (low high count : Nat) :
    (alphaLowOffsetPairs low high count).length = 2 * count := by
  induction count generalizing low high with
  | zero => rfl
  | succ count inductionHypothesis =>
      simp [alphaLowOffsetPairs, inductionHypothesis]
      omega

private theorem alphaHighOffsetPairs_length (low high count : Nat) :
    (alphaHighOffsetPairs low high count).length = 2 * count := by
  induction count generalizing low high with
  | zero => rfl
  | succ count inductionHypothesis =>
      simp [alphaHighOffsetPairs, inductionHypothesis]
      omega

private theorem alphaLowOffsetPairs_mem_iff
    (low high count value : Nat) (countLe : count ≤ low) :
    value ∈ alphaLowOffsetPairs low high count ↔
      (low - count < value ∧ value ≤ low) ∨
        (high ≤ value ∧ value < high + count) := by
  induction count generalizing low high with
  | zero => simp [alphaLowOffsetPairs]
  | succ count inductionHypothesis =>
      have countLePred : count ≤ low - 1 := by omega
      rw [alphaLowOffsetPairs]
      simp only [List.mem_cons]
      rw [inductionHypothesis (low - 1) (high + 1) countLePred]
      omega

private theorem alphaHighOffsetPairs_mem_iff
    (low high count value : Nat) (countLe : count ≤ low) :
    value ∈ alphaHighOffsetPairs low high count ↔
      (low - count < value ∧ value ≤ low) ∨
        (high ≤ value ∧ value < high + count) := by
  induction count generalizing low high with
  | zero => simp [alphaHighOffsetPairs]
  | succ count inductionHypothesis =>
      have countLePred : count ≤ low - 1 := by omega
      rw [alphaHighOffsetPairs]
      simp only [List.mem_cons]
      rw [inductionHypothesis (low - 1) (high + 1) countLePred]
      omega

private theorem alphaLowOffsetPairs_nodup
    (low high count : Nat) (countLe : count ≤ low) (separated : low < high) :
    (alphaLowOffsetPairs low high count).Nodup := by
  induction count generalizing low high with
  | zero => simp [alphaLowOffsetPairs]
  | succ count inductionHypothesis =>
      have countLePred : count ≤ low - 1 := by omega
      have tailNodup := inductionHypothesis (low - 1) (high + 1)
        countLePred (by omega)
      have highNotTail : high ∉
          alphaLowOffsetPairs (low - 1) (high + 1) count := by
        rw [alphaLowOffsetPairs_mem_iff _ _ _ _ countLePred]
        omega
      have lowNotTail : low ∉
          alphaLowOffsetPairs (low - 1) (high + 1) count := by
        rw [alphaLowOffsetPairs_mem_iff _ _ _ _ countLePred]
        omega
      simp only [alphaLowOffsetPairs, List.nodup_cons, List.mem_cons]
      refine ⟨?_, lowNotTail, tailNodup⟩
      intro member
      rcases member with equal | member
      · omega
      · exact highNotTail member

private theorem alphaHighOffsetPairs_nodup
    (low high count : Nat) (countLe : count ≤ low) (separated : low < high) :
    (alphaHighOffsetPairs low high count).Nodup := by
  induction count generalizing low high with
  | zero => simp [alphaHighOffsetPairs]
  | succ count inductionHypothesis =>
      have countLePred : count ≤ low - 1 := by omega
      have tailNodup := inductionHypothesis (low - 1) (high + 1)
        countLePred (by omega)
      have lowNotTail : low ∉
          alphaHighOffsetPairs (low - 1) (high + 1) count := by
        rw [alphaHighOffsetPairs_mem_iff _ _ _ _ countLePred]
        omega
      have highNotTail : high ∉
          alphaHighOffsetPairs (low - 1) (high + 1) count := by
        rw [alphaHighOffsetPairs_mem_iff _ _ _ _ countLePred]
        omega
      simp only [alphaHighOffsetPairs, List.nodup_cons, List.mem_cons]
      refine ⟨?_, highNotTail, tailNodup⟩
      intro member
      rcases member with equal | member
      · omega
      · exact lowNotTail member

theorem alphaLowOffsets_perm (half : Nat) :
    (alphaLowOffsets half).Perm (canonicalRange 1 (2 * half)) := by
  apply alphaPermOfNodupSubsetLength
  · exact alphaLowOffsetPairs_nodup half (half + 1) half (by omega) (by omega)
  · exact canonicalRange_nodup 1 (2 * half)
  · intro value valueIn
    unfold alphaLowOffsets at valueIn
    rw [alphaLowOffsetPairs_mem_iff half (half + 1) half value (by omega)]
      at valueIn
    simp only [canonicalRange, List.mem_map, List.mem_range]
    rcases valueIn with bounds | bounds
    · exact ⟨value - 1, by omega, by omega⟩
    · exact ⟨value - 1, by omega, by omega⟩
  · unfold alphaLowOffsets
    rw [alphaLowOffsetPairs_length, canonicalRange_length]

theorem alphaHighOffsets_perm (half : Nat) :
    (alphaHighOffsets half).Perm (canonicalRange 1 (2 * half)) := by
  apply alphaPermOfNodupSubsetLength
  · exact alphaHighOffsetPairs_nodup half (half + 1) half (by omega) (by omega)
  · exact canonicalRange_nodup 1 (2 * half)
  · intro value valueIn
    unfold alphaHighOffsets at valueIn
    rw [alphaHighOffsetPairs_mem_iff half (half + 1) half value (by omega)]
      at valueIn
    simp only [canonicalRange, List.mem_map, List.mem_range]
    rcases valueIn with bounds | bounds
    · exact ⟨value - 1, by omega, by omega⟩
    · exact ⟨value - 1, by omega, by omega⟩
  · unfold alphaHighOffsets
    rw [alphaHighOffsetPairs_length, canonicalRange_length]

theorem alphaLowZipper_perm (cut half : Nat) :
    (alphaLowZipper cut half).Perm
      (canonicalRange (cut + 1) (2 * half)) := by
  have mapped := (alphaLowOffsets_perm half).map (fun value => cut + value)
  simpa [alphaLowZipper, canonicalRange, List.map_map, Function.comp_def,
    Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using mapped

theorem alphaHighZipper_perm (cut half : Nat) :
    (alphaHighZipper cut half).Perm
      (canonicalRange (cut + 1) (2 * half)) := by
  have mapped := (alphaHighOffsets_perm half).map (fun value => cut + value)
  simpa [alphaHighZipper, canonicalRange, List.map_map, Function.comp_def,
    Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using mapped

private theorem alphaLowOffsetPairs_differences
    (low high count : Nat) (countLe : count ≤ low) (separated : low < high) :
    consecutiveAbsDifferencesFrom (low + 1)
        (alphaLowOffsetPairs low high count) =
      canonicalRange (high - low - 1) (2 * count) := by
  induction count generalizing low high with
  | zero => rfl
  | succ count inductionHypothesis =>
      have countLePred : count ≤ low - 1 := by omega
      have tail := inductionHypothesis (low - 1) (high + 1)
        countLePred (by omega)
      have tail' :
          consecutiveAbsDifferencesFrom low
              (alphaLowOffsetPairs (low - 1) (high + 1) count) =
            canonicalRange (high - low + 1) (2 * count) := by
        have predecessor : low - 1 + 1 = low := by omega
        have nextStart : high + 1 - (low - 1) - 1 = high - low + 1 := by
          omega
        rw [predecessor, nextStart] at tail
        exact tail
      rw [alphaLowOffsetPairs, consecutiveAbsDifferencesFrom,
        consecutiveAbsDifferencesFrom, tail']
      have firstDifference : absDiff (low + 1) high = high - low - 1 := by
        simp [absDiff]
        omega
      have secondDifference : absDiff high low = high - low := by
        simp [absDiff]
        omega
      rw [firstDifference, secondDifference]
      have joined := canonicalRange_append (high - low - 1) 2 (2 * count)
      have nextStart : high - low + 1 = high - low - 1 + 2 := by omega
      have nextCount : 2 * (count + 1) = 2 + 2 * count := by omega
      have secondStart : high - low = high - low - 1 + 1 := by omega
      have firstRange : canonicalRange (high - low - 1) 2 =
          [high - low - 1, high - low - 1 + 1] := by
        rfl
      rw [nextStart, nextCount]
      have leftNormalize :
          (high - low - 1) :: (high - low) ::
              canonicalRange (high - low - 1 + 2) (2 * count) =
            (high - low - 1) :: (high - low - 1 + 1) ::
              canonicalRange (high - low - 1 + 2) (2 * count) :=
        congrArg
          (fun value => (high - low - 1) :: value ::
            canonicalRange (high - low - 1 + 2) (2 * count)) secondStart
      rw [leftNormalize]
      rw [firstRange] at joined
      simpa only [List.cons_append, List.nil_append] using joined

private theorem alphaHighOffsetPairs_differences
    (low high count : Nat) (countLe : count ≤ low) (separated : low < high) :
    consecutiveAbsDifferencesFrom (high - 1)
        (alphaHighOffsetPairs low high count) =
      canonicalRange (high - low - 1) (2 * count) := by
  induction count generalizing low high with
  | zero => rfl
  | succ count inductionHypothesis =>
      have countLePred : count ≤ low - 1 := by omega
      have tail := inductionHypothesis (low - 1) (high + 1)
        countLePred (by omega)
      have tail' :
          consecutiveAbsDifferencesFrom high
              (alphaHighOffsetPairs (low - 1) (high + 1) count) =
            canonicalRange (high - low + 1) (2 * count) := by
        have predecessor : high + 1 - 1 = high := by omega
        have nextStart : high + 1 - (low - 1) - 1 = high - low + 1 := by
          omega
        rw [predecessor, nextStart] at tail
        exact tail
      rw [alphaHighOffsetPairs, consecutiveAbsDifferencesFrom,
        consecutiveAbsDifferencesFrom, tail']
      have firstDifference : absDiff (high - 1) low = high - low - 1 := by
        simp [absDiff]
        omega
      have secondDifference : absDiff low high = high - low := by
        simp [absDiff]
        omega
      rw [firstDifference, secondDifference]
      have joined := canonicalRange_append (high - low - 1) 2 (2 * count)
      have nextStart : high - low + 1 = high - low - 1 + 2 := by omega
      have nextCount : 2 * (count + 1) = 2 + 2 * count := by omega
      have secondStart : high - low = high - low - 1 + 1 := by omega
      have firstRange : canonicalRange (high - low - 1) 2 =
          [high - low - 1, high - low - 1 + 1] := by
        rfl
      rw [nextStart, nextCount]
      have leftNormalize :
          (high - low - 1) :: (high - low) ::
              canonicalRange (high - low - 1 + 2) (2 * count) =
            (high - low - 1) :: (high - low - 1 + 1) ::
              canonicalRange (high - low - 1 + 2) (2 * count) :=
        congrArg
          (fun value => (high - low - 1) :: value ::
            canonicalRange (high - low - 1 + 2) (2 * count)) secondStart
      rw [leftNormalize]
      rw [firstRange] at joined
      simpa only [List.cons_append, List.nil_append] using joined

theorem alphaLowOffsets_differences (half : Nat) :
    consecutiveAbsDifferencesFrom (half + 1) (alphaLowOffsets half) =
      canonicalRange 0 (2 * half) := by
  simpa [alphaLowOffsets] using
    alphaLowOffsetPairs_differences half (half + 1) half (by omega) (by omega)

theorem alphaHighOffsets_differences (half : Nat) :
    consecutiveAbsDifferencesFrom half (alphaHighOffsets half) =
      canonicalRange 0 (2 * half) := by
  simpa [alphaHighOffsets] using
    alphaHighOffsetPairs_differences half (half + 1) half (by omega) (by omega)

private theorem canonicalRange_zero_cons (count : Nat) (positive : 0 < count) :
    canonicalRange 0 count = 0 :: canonicalRange 1 (count - 1) := by
  have joined := canonicalRange_append 0 1 (count - 1)
  simpa [canonicalRange, show 1 + (count - 1) = count by omega] using joined.symm

private theorem replace_zero_difference
    {previous first : Nat} {rest : List Nat} {count : Nat}
    (positive : 0 < count)
    (zeroDifferences :
      consecutiveAbsDifferencesFrom first (first :: rest) =
        canonicalRange 0 count)
    (bridge : absDiff previous first = count) :
    consecutiveAbsDifferencesFrom previous (first :: rest) =
      count :: canonicalRange 1 (count - 1) := by
  rw [canonicalRange_zero_cons count positive] at zeroDifferences
  simp only [consecutiveAbsDifferencesFrom] at zeroDifferences ⊢
  have tail := List.cons.inj zeroDifferences
  rw [bridge, tail.2]

theorem alphaLowZipper_differences
    (cut half : Nat) (positive : 0 < half) (bounded : half ≤ cut) :
    consecutiveAbsDifferencesFrom (cut + 1 - half)
        (alphaLowZipper cut half) =
      2 * half :: canonicalRange 1 (2 * half - 1) := by
  cases half with
  | zero => omega
  | succ half =>
      have translated := consecutiveAbsDifferencesFrom_map_add cut
        (Nat.succ half + 1) (alphaLowOffsets (Nat.succ half))
      rw [alphaLowOffsets_differences] at translated
      have zipperShape :
          alphaLowZipper cut (Nat.succ half) =
            (cut + (Nat.succ half + 1)) ::
              (cut + Nat.succ half) ::
                (alphaLowOffsetPairs half (Nat.succ half + 2) half).map
                  (fun value => cut + value) := by
        simp [alphaLowZipper, alphaLowOffsets, alphaLowOffsetPairs]
      rw [zipperShape]
      apply replace_zero_difference (by omega)
      · simpa [alphaLowOffsets, alphaLowOffsetPairs, Nat.add_comm,
          Nat.add_left_comm, Nat.add_assoc] using translated
      · simp [absDiff]
        omega

theorem alphaHighZipper_differences
    (cut half : Nat) (positive : 0 < half) :
    consecutiveAbsDifferencesFrom (cut + 3 * half)
        (alphaHighZipper cut half) =
      2 * half :: canonicalRange 1 (2 * half - 1) := by
  cases half with
  | zero => omega
  | succ half =>
      have translated := consecutiveAbsDifferencesFrom_map_add cut
        (Nat.succ half) (alphaHighOffsets (Nat.succ half))
      rw [alphaHighOffsets_differences] at translated
      have zipperShape :
          alphaHighZipper cut (Nat.succ half) =
            (cut + Nat.succ half) ::
              (cut + (Nat.succ half + 1)) ::
                (alphaHighOffsetPairs half (Nat.succ half + 2) half).map
                  (fun value => cut + value) := by
        simp [alphaHighZipper, alphaHighOffsets, alphaHighOffsetPairs]
      rw [zipperShape]
      apply replace_zero_difference (by omega)
      · simpa [alphaHighOffsets, alphaHighOffsetPairs, Nat.add_comm,
          Nat.add_left_comm, Nat.add_assoc] using translated
      · simp [absDiff]
        omega

theorem alphaLowZipper_differences_perm
    (cut half : Nat) (positive : 0 < half) (bounded : half ≤ cut) :
    (consecutiveAbsDifferencesFrom (cut + 1 - half)
      (alphaLowZipper cut half)).Perm (canonicalRange 1 (2 * half)) := by
  rw [alphaLowZipper_differences cut half positive bounded]
  have joined := canonicalRange_append 1 (2 * half - 1) 1
  have moved :
      (2 * half :: canonicalRange 1 (2 * half - 1)).Perm
        (canonicalRange 1 (2 * half - 1) ++ [2 * half]) := by
    simpa only [List.append_nil] using (List.perm_middle
      (l₁ := canonicalRange 1 (2 * half - 1)) (l₂ := [])
      (a := 2 * half)).symm
  exact moved.trans (by
    simpa [canonicalRange, show 1 + (2 * half - 1) = 2 * half by omega,
      show 2 * half - 1 + 1 = 2 * half by omega] using List.Perm.of_eq joined)

theorem alphaHighZipper_differences_perm
    (cut half : Nat) (positive : 0 < half) :
    (consecutiveAbsDifferencesFrom (cut + 3 * half)
      (alphaHighZipper cut half)).Perm (canonicalRange 1 (2 * half)) := by
  rw [alphaHighZipper_differences cut half positive]
  have joined := canonicalRange_append 1 (2 * half - 1) 1
  have moved :
      (2 * half :: canonicalRange 1 (2 * half - 1)).Perm
        (canonicalRange 1 (2 * half - 1) ++ [2 * half]) := by
    simpa only [List.append_nil] using (List.perm_middle
      (l₁ := canonicalRange 1 (2 * half - 1)) (l₂ := [])
      (a := 2 * half)).symm
  exact moved.trans (by
    simpa [canonicalRange, show 1 + (2 * half - 1) = 2 * half by omega,
      show 2 * half - 1 + 1 = 2 * half by omega] using List.Perm.of_eq joined)

private theorem alphaShiftValue_low (cut half value : Nat)
    (low : value ≤ cut) : alphaShiftValue cut half value = value := by
  simp [alphaShiftValue, low]

private theorem alphaShiftValue_high (cut half value : Nat)
    (high : cut < value) : alphaShiftValue cut half value = value + 2 * half := by
  simp [alphaShiftValue, Nat.not_le.mpr high]

private theorem alphaShift_crosses (cut half left right : Nat)
    (crosses : CrossesAlphaCut cut left right) :
    CrossesAlphaCut (cut + half) (alphaShiftValue cut half left)
      (alphaShiftValue cut half right) := by
  rcases crosses with ⟨leftLow, rightHigh⟩ | ⟨rightLow, leftHigh⟩
  · rw [alphaShiftValue_low cut half left leftLow,
      alphaShiftValue_high cut half right rightHigh]
    exact Or.inl (by omega)
  · rw [alphaShiftValue_low cut half right rightLow,
      alphaShiftValue_high cut half left leftHigh]
    exact Or.inr (by omega)

theorem alphaShift_preserves_crossing (cut half : Nat) :
    ∀ (block : List Nat), AlphaAcrossCut cut block →
      AlphaAcrossCut (cut + half) (alphaShiftBlock cut half block)
  | [], _ => trivial
  | [_], _ => trivial
  | left :: right :: rest, crossing => by
      simp only [AlphaAcrossCut] at crossing ⊢
      exact ⟨alphaShift_crosses cut half left right crossing.1,
        alphaShift_preserves_crossing cut half (right :: rest) crossing.2⟩

private theorem alphaShift_absDiff (cut half left right : Nat)
    (crosses : CrossesAlphaCut cut left right) :
    absDiff (alphaShiftValue cut half left) (alphaShiftValue cut half right) =
      absDiff left right + 2 * half := by
  rcases crosses with ⟨leftLow, rightHigh⟩ | ⟨rightLow, leftHigh⟩
  · rw [alphaShiftValue_low cut half left leftLow,
      alphaShiftValue_high cut half right rightHigh]
    simp [absDiff]
    omega
  · rw [alphaShiftValue_low cut half right rightLow,
      alphaShiftValue_high cut half left leftHigh]
    simp [absDiff]
    omega

private theorem alphaShift_differencesFrom (cut half : Nat) :
    ∀ (previous : Nat) (rest : List Nat),
      AlphaAcrossCut cut (previous :: rest) →
      consecutiveAbsDifferencesFrom (alphaShiftValue cut half previous)
          (rest.map (alphaShiftValue cut half)) =
        (consecutiveAbsDifferencesFrom previous rest).map
          (fun difference => difference + 2 * half)
  | _, [], _ => rfl
  | previous, next :: rest, crossing => by
      simp only [AlphaAcrossCut] at crossing
      simp only [List.map_cons, consecutiveAbsDifferencesFrom,
        List.map_cons, List.cons.injEq]
      exact ⟨alphaShift_absDiff cut half previous next crossing.1,
        alphaShift_differencesFrom cut half next rest crossing.2⟩

theorem alphaShift_differences (cut half : Nat) (block : List Nat)
    (crossing : AlphaAcrossCut cut block) :
    consecutiveAbsDifferences (alphaShiftBlock cut half block) =
      (consecutiveAbsDifferences block).map
        (fun difference => difference + 2 * half) := by
  cases block with
  | nil => rfl
  | cons first rest =>
      exact alphaShift_differencesFrom cut half first rest crossing

private theorem alphaLowOffsetPairs_crossing
    (cut center low high count : Nat) (lowSide : low ≤ center)
    (highSide : center < high) :
    AlphaAcrossCut (cut + center)
      ((alphaLowOffsetPairs low high count).map (fun value => cut + value)) := by
  induction count generalizing low high with
  | zero => trivial
  | succ count inductionHypothesis =>
      cases count with
      | zero =>
          simp [alphaLowOffsetPairs, AlphaAcrossCut, CrossesAlphaCut]
          omega
      | succ count =>
          have tail := inductionHypothesis (low - 1) (high + 1)
            (by omega) (by omega)
          simp only [alphaLowOffsetPairs, List.map_cons, AlphaAcrossCut]
          refine ⟨Or.inr (by omega), Or.inl (by omega), ?_⟩
          exact tail

private theorem alphaHighOffsetPairs_crossing
    (cut center low high count : Nat) (lowSide : low ≤ center)
    (highSide : center < high) :
    AlphaAcrossCut (cut + center)
      ((alphaHighOffsetPairs low high count).map (fun value => cut + value)) := by
  induction count generalizing low high with
  | zero => trivial
  | succ count inductionHypothesis =>
      cases count with
      | zero =>
          simp [alphaHighOffsetPairs, AlphaAcrossCut, CrossesAlphaCut]
          omega
      | succ count =>
          have tail := inductionHypothesis (low - 1) (high + 1)
            (by omega) (by omega)
          simp only [alphaHighOffsetPairs, List.map_cons, AlphaAcrossCut]
          refine ⟨Or.inl (by omega), Or.inr (by omega), ?_⟩
          exact tail

theorem alphaLowZipper_crossing (cut half : Nat) :
    AlphaAcrossCut (cut + half) (alphaLowZipper cut half) := by
  exact alphaLowOffsetPairs_crossing cut half half (half + 1) half
    (by omega) (by omega)

theorem alphaHighZipper_crossing (cut half : Nat) :
    AlphaAcrossCut (cut + half) (alphaHighZipper cut half) := by
  exact alphaHighOffsetPairs_crossing cut half half (half + 1) half
    (by omega) (by omega)

private theorem alphaShiftValue_injective (cut half : Nat) :
    Function.Injective (alphaShiftValue cut half) := by
  intro left right equal
  by_cases leftLow : left ≤ cut
  · rw [alphaShiftValue_low cut half left leftLow] at equal
    by_cases rightLow : right ≤ cut
    · simpa [alphaShiftValue_low cut half right rightLow] using equal
    · rw [alphaShiftValue_high cut half right (Nat.lt_of_not_ge rightLow)]
        at equal
      omega
  · rw [alphaShiftValue_high cut half left (Nat.lt_of_not_ge leftLow)]
      at equal
    by_cases rightLow : right ≤ cut
    · rw [alphaShiftValue_low cut half right rightLow] at equal
      omega
    · rw [alphaShiftValue_high cut half right (Nat.lt_of_not_ge rightLow)]
        at equal
      omega

private theorem alphaShiftedLabels_append_perm
    (M cut half : Nat) (cutBound : cut ≤ M)
    {old zipper : List Nat}
    (oldPerm : old.Perm (canonicalRange 1 M))
    (zipperPerm : zipper.Perm (canonicalRange (cut + 1) (2 * half))) :
    (old.map (alphaShiftValue cut half) ++ zipper).Perm
      (canonicalRange 1 (M + 2 * half)) := by
  have oldNodup : old.Nodup :=
    (oldPerm.nodup_iff).mpr (canonicalRange_nodup 1 M)
  have shiftedNodup : (old.map (alphaShiftValue cut half)).Nodup :=
    List.Pairwise.map (alphaShiftValue cut half)
      (fun left right notEqual equal =>
        notEqual (alphaShiftValue_injective cut half equal)) oldNodup
  have zipperNodup : zipper.Nodup :=
    (zipperPerm.nodup_iff).mpr
      (canonicalRange_nodup (cut + 1) (2 * half))
  have disjoint : ∀ value ∈ old.map (alphaShiftValue cut half),
      ∀ fresh ∈ zipper, value ≠ fresh := by
    intro value valueIn fresh freshIn equal
    obtain ⟨original, _originalIn, rfl⟩ := List.mem_map.mp valueIn
    have freshCanonical := zipperPerm.mem_iff.mp freshIn
    have freshBounds := exactRange_value_bounds
      (canonicalRange_exact (cut + 1) (2 * half)) freshCanonical
    by_cases low : original ≤ cut
    · rw [alphaShiftValue_low cut half original low] at equal
      omega
    · rw [alphaShiftValue_high cut half original (Nat.lt_of_not_ge low)]
        at equal
      omega
  have constructedNodup :
      (old.map (alphaShiftValue cut half) ++ zipper).Nodup :=
    List.nodup_append.mpr ⟨shiftedNodup, zipperNodup, disjoint⟩
  apply alphaPermOfNodupSubsetLength constructedNodup
    (canonicalRange_nodup 1 (M + 2 * half))
  · intro value valueIn
    simp only [List.mem_append, List.mem_map] at valueIn
    simp only [canonicalRange, List.mem_map, List.mem_range]
    rcases valueIn with ⟨original, originalIn, rfl⟩ | freshIn
    · have originalCanonical := oldPerm.mem_iff.mp originalIn
      have originalBounds := exactRange_value_bounds
        (canonicalRange_exact 1 M) originalCanonical
      by_cases low : original ≤ cut
      · rw [alphaShiftValue_low cut half original low]
        exact ⟨original - 1, by omega, by omega⟩
      · rw [alphaShiftValue_high cut half original (Nat.lt_of_not_ge low)]
        exact ⟨original + 2 * half - 1, by omega, by omega⟩
    · have freshCanonical := zipperPerm.mem_iff.mp freshIn
      have freshBounds := exactRange_value_bounds
        (canonicalRange_exact (cut + 1) (2 * half)) freshCanonical
      exact ⟨value - 1, by omega, by omega⟩
  · simp only [List.length_append, List.length_map]
    rw [oldPerm.length_eq, zipperPerm.length_eq, canonicalRange_length,
      canonicalRange_length, canonicalRange_length]

private theorem alphaShift_heads_perm
    (M cut half : Nat) (edgeLower : 10 ≤ M) (cutBound : cut ≤ M - 5)
    {heads : List Nat}
    (headsPerm : heads.Perm (canonicalRange (M - 4) 5)) :
    (heads.map (alphaShiftValue cut half)).Perm
      (canonicalRange (M + 2 * half - 4) 5) := by
  have headsNodup : heads.Nodup :=
    (headsPerm.nodup_iff).mpr (canonicalRange_nodup (M - 4) 5)
  have mappedNodup : (heads.map (alphaShiftValue cut half)).Nodup :=
    List.Pairwise.map (alphaShiftValue cut half)
      (fun left right notEqual equal =>
        notEqual (alphaShiftValue_injective cut half equal)) headsNodup
  apply alphaPermOfNodupSubsetLength mappedNodup
    (canonicalRange_nodup (M + 2 * half - 4) 5)
  · intro value valueIn
    obtain ⟨head, headIn, rfl⟩ := List.mem_map.mp valueIn
    have headCanonical := headsPerm.mem_iff.mp headIn
    have headBounds := exactRange_value_bounds
      (canonicalRange_exact (M - 4) 5) headCanonical
    rw [alphaShiftValue_high cut half head (by omega)]
    simp only [canonicalRange, List.mem_map, List.mem_range]
    exact ⟨head + 2 * half - (M + 2 * half - 4), by omega, by omega⟩
  · simp only [List.length_map]
    rw [headsPerm.length_eq, canonicalRange_length, canonicalRange_length]

private theorem alphaRaisedDifferences_append_perm
    (M half : Nat) (edgeLower : 10 ≤ M)
    {old fresh : List Nat}
    (oldPerm : old.Perm (canonicalRange 1 (M - 5)))
    (freshPerm : fresh.Perm (canonicalRange 1 (2 * half))) :
    (old.map (fun difference => difference + 2 * half) ++ fresh).Perm
      (canonicalRange 1 (M + 2 * half - 5)) := by
  have raised := oldPerm.map (fun difference => difference + 2 * half)
  rw [canonicalRange_map_add (2 * half) 1 (M - 5)] at raised
  have combined := raised.append freshPerm
  have swapped :
      (canonicalRange (1 + 2 * half) (M - 5) ++
          canonicalRange 1 (2 * half)).Perm
        (canonicalRange 1 (2 * half) ++
          canonicalRange (1 + 2 * half) (M - 5)) :=
    List.perm_append_comm
  have joined := canonicalRange_append 1 (2 * half) (M - 5)
  exact combined.trans <| swapped.trans <| by
    simpa [show 1 + 2 * half = 1 + 2 * half by rfl,
      show 2 * half + (M - 5) = M + 2 * half - 5 by omega] using
        List.Perm.of_eq joined

private theorem alphaInsertFreshPerm (before fresh after : List Nat) :
    (before ++ fresh ++ after).Perm ((before ++ after) ++ fresh) := by
  have swapped := List.perm_append_comm (l₁ := fresh) (l₂ := after)
  simpa [List.append_assoc] using swapped.append_left before

private theorem alphaDifferencesFrom_append (previous : Nat) :
    ∀ left right : List Nat,
      consecutiveAbsDifferencesFrom previous (left ++ right) =
        consecutiveAbsDifferencesFrom previous left ++
          consecutiveAbsDifferencesFrom (left.getLast?.getD previous) right
  | [], right => by simp [consecutiveAbsDifferencesFrom]
  | next :: rest, right => by
      simp only [List.cons_append, consecutiveAbsDifferencesFrom,
        List.cons_append]
      rw [alphaDifferencesFrom_append next rest right]
      cases rest with
      | nil => simp [consecutiveAbsDifferencesFrom]
      | cons head tail =>
          have endpointIdentity :
              (next :: head :: tail).getLast?.getD previous =
                tail.getLast?.getD head := by
            rw [List.getLast?_cons_cons, List.getLast?_cons]
            simp
          have innerIdentity :
              (head :: tail).getLast?.getD next =
                tail.getLast?.getD head := by
            rw [List.getLast?_cons]
            simp
          rw [innerIdentity, endpointIdentity]

private theorem alphaDifferences_append_from_last
    {left : List Nat} (right : List Nat) {last : Nat}
    (leftLast : left.getLast? = some last) :
    consecutiveAbsDifferences (left ++ right) =
      consecutiveAbsDifferences left ++
        consecutiveAbsDifferencesFrom last right := by
  cases left with
  | nil => simp at leftLast
  | cons head tail =>
      simp only [consecutiveAbsDifferences, List.cons_append]
      rw [alphaDifferencesFrom_append]
      simp only [List.getLast?_cons] at leftLast
      have endpointIdentity : tail.getLast?.getD head = last :=
        Option.some.inj leftLast
      rw [endpointIdentity]

private theorem alphaAcrossCut_append_of_ends
    (cut : Nat) : ∀ {left right : List Nat} {last first : Nat},
      AlphaAcrossCut cut left → AlphaAcrossCut cut right →
      left.getLast? = some last → right.head? = some first →
      CrossesAlphaCut cut last first →
      AlphaAcrossCut cut (left ++ right)
  | [], _, _, _, _, _, leftLast, _, _ => by simp at leftLast
  | _ :: _, [], _, _, _, _, _, rightHead, _ => by simp at rightHead
  | [left], first :: rest, last, _, _, rightCrossing, leftLast, rightHead,
      bridge => by
      simp only [List.getLast?_singleton, Option.some.injEq] at leftLast
      simp only [List.head?_cons, Option.some.injEq] at rightHead
      subst last
      subst first
      simpa [AlphaAcrossCut] using ⟨bridge, rightCrossing⟩
  | left :: next :: rest, first :: rightRest, last, _, leftCrossing,
      rightCrossing, leftLast, rightHead, bridge => by
      simp only [AlphaAcrossCut] at leftCrossing ⊢
      exact ⟨leftCrossing.1,
        alphaAcrossCut_append_of_ends cut leftCrossing.2 rightCrossing
          leftLast rightHead bridge⟩

private theorem alphaLowZipper_head (cut half : Nat) (positive : 0 < half) :
    (alphaLowZipper cut half).head? = some (cut + half + 1) := by
  cases half with
  | zero => omega
  | succ half =>
      simp [alphaLowZipper, alphaLowOffsets, alphaLowOffsetPairs]
      omega

private theorem alphaHighZipper_head (cut half : Nat) (positive : 0 < half) :
    (alphaHighZipper cut half).head? = some (cut + half) := by
  cases half with
  | zero => omega
  | succ half => simp [alphaHighZipper, alphaHighOffsets, alphaHighOffsetPairs]

private theorem alphaLowOffsetPairs_last
    (low high count : Nat) (positive : 0 < count) (countLe : count ≤ low) :
    (alphaLowOffsetPairs low high count).getLast? =
      some (low - count + 1) := by
  induction count generalizing low high with
  | zero => omega
  | succ count inductionHypothesis =>
      by_cases countZero : count = 0
      · subst count
        simp [alphaLowOffsetPairs]
        omega
      · have countPositive : 0 < count := Nat.pos_of_ne_zero countZero
        have countLePred : count ≤ low - 1 := by omega
        have tail := inductionHypothesis (low - 1) (high + 1)
          countPositive countLePred
        have tailNonempty :
            alphaLowOffsetPairs (low - 1) (high + 1) count ≠ [] := by
          cases count with
          | zero => omega
          | succ count => simp [alphaLowOffsetPairs]
        rw [alphaLowOffsetPairs, List.getLast?_cons_cons,
          List.getLast?_cons_of_ne_nil tailNonempty, tail]
        congr 1
        omega

private theorem alphaHighOffsetPairs_last
    (low high count : Nat) (positive : 0 < count) :
    (alphaHighOffsetPairs low high count).getLast? =
      some (high + count - 1) := by
  induction count generalizing low high with
  | zero => omega
  | succ count inductionHypothesis =>
      by_cases countZero : count = 0
      · subst count
        simp [alphaHighOffsetPairs]
      · have countPositive : 0 < count := Nat.pos_of_ne_zero countZero
        have tail := inductionHypothesis (low - 1) (high + 1) countPositive
        have tailNonempty :
            alphaHighOffsetPairs (low - 1) (high + 1) count ≠ [] := by
          cases count with
          | zero => omega
          | succ count => simp [alphaHighOffsetPairs]
        rw [alphaHighOffsetPairs, List.getLast?_cons_cons,
          List.getLast?_cons_of_ne_nil tailNonempty, tail]
        congr 1
        omega

private theorem alphaLowZipper_last (cut half : Nat) (positive : 0 < half) :
    (alphaLowZipper cut half).getLast? = some (cut + 1) := by
  rw [alphaLowZipper, alphaLowOffsets, List.getLast?_map,
    alphaLowOffsetPairs_last half (half + 1) half positive (by omega)]
  simp

private theorem alphaHighZipper_last (cut half : Nat) (positive : 0 < half) :
    (alphaHighZipper cut half).getLast? = some (cut + 2 * half) := by
  rw [alphaHighZipper, alphaHighOffsets, List.getLast?_map,
    alphaHighOffsetPairs_last half (half + 1) half positive]
  simp
  omega

private theorem alphaShiftBlock_last {cut half last : Nat} {block : List Nat}
    (lastValue : block.getLast? = some last) :
    (alphaShiftBlock cut half block).getLast? =
      some (alphaShiftValue cut half last) := by
  rw [alphaShiftBlock, List.getLast?_map, lastValue]
  rfl

private theorem natAt_alphaShiftBlock_zero
    (cut half : Nat) {block : List Nat} (nonempty : block ≠ []) :
    natAt (alphaShiftBlock cut half block) 0 =
      alphaShiftValue cut half (natAt block 0) := by
  cases block with
  | nil => exact (nonempty rfl).elim
  | cons head tail => rfl

private theorem natAt_alphaLowExtendBlock_zero
    (cut half : Nat) {block : List Nat} (nonempty : block ≠ []) :
    natAt (alphaLowExtendBlock cut half block) 0 =
      alphaShiftValue cut half (natAt block 0) := by
  cases block with
  | nil => exact (nonempty rfl).elim
  | cons head tail => rfl

private theorem natAt_alphaHighExtendBlock_zero
    (cut half : Nat) {block : List Nat} (nonempty : block ≠ []) :
    natAt (alphaHighExtendBlock cut half block) 0 =
      alphaShiftValue cut half (natAt block 0) := by
  cases block with
  | nil => exact (nonempty rfl).elim
  | cons head tail => rfl

private theorem alphaShiftBlock_length (cut half : Nat) (block : List Nat) :
    (alphaShiftBlock cut half block).length = block.length := by
  simp [alphaShiftBlock]

private theorem alphaLowExtendBlock_length (cut half : Nat) (block : List Nat) :
    (alphaLowExtendBlock cut half block).length = block.length + 2 * half := by
  have zipperLength := (alphaLowZipper_perm cut half).length_eq
  simp only [alphaLowExtendBlock, List.length_append, alphaShiftBlock_length]
  rw [zipperLength, canonicalRange_length]

private theorem alphaHighExtendBlock_length (cut half : Nat) (block : List Nat) :
    (alphaHighExtendBlock cut half block).length = block.length + 2 * half := by
  have zipperLength := (alphaHighZipper_perm cut half).length_eq
  simp only [alphaHighExtendBlock, List.length_append, alphaShiftBlock_length]
  rw [zipperLength, canonicalRange_length]

private theorem alphaLowExtendBlock_differences
    (cut half : Nat) {block : List Nat}
    (positive : 0 < half) (bounded : half ≤ cut)
    (crossing : AlphaAcrossCut cut block)
    (leaf : block.getLast? = some (cut + 1 - half)) :
    consecutiveAbsDifferences (alphaLowExtendBlock cut half block) =
      (consecutiveAbsDifferences block).map
          (fun difference => difference + 2 * half) ++
        consecutiveAbsDifferencesFrom (cut + 1 - half)
          (alphaLowZipper cut half) := by
  have leafLow : cut + 1 - half ≤ cut := by omega
  have shiftedLast : (alphaShiftBlock cut half block).getLast? =
      some (cut + 1 - half) := by
    rw [alphaShiftBlock_last leaf,
      alphaShiftValue_low cut half (cut + 1 - half) leafLow]
  rw [alphaLowExtendBlock,
    alphaDifferences_append_from_last (alphaLowZipper cut half) shiftedLast,
    alphaShift_differences cut half block crossing]

private theorem alphaHighExtendBlock_differences
    (cut half : Nat) {block : List Nat}
    (positive : 0 < half) (crossing : AlphaAcrossCut cut block)
    (leaf : block.getLast? = some (cut + half)) :
    consecutiveAbsDifferences (alphaHighExtendBlock cut half block) =
      (consecutiveAbsDifferences block).map
          (fun difference => difference + 2 * half) ++
        consecutiveAbsDifferencesFrom (cut + 3 * half)
          (alphaHighZipper cut half) := by
  have shiftedLast : (alphaShiftBlock cut half block).getLast? =
      some (cut + 3 * half) := by
    rw [alphaShiftBlock_last leaf,
      alphaShiftValue_high cut half (cut + half) (by omega)]
    congr 1
    omega
  rw [alphaHighExtendBlock,
    alphaDifferences_append_from_last (alphaHighZipper cut half) shiftedLast,
    alphaShift_differences cut half block crossing]

private theorem alphaLowExtendBlock_crossing
    (cut half : Nat) {block : List Nat}
    (positive : 0 < half) (bounded : half ≤ cut)
    (crossing : AlphaAcrossCut cut block)
    (leaf : block.getLast? = some (cut + 1 - half)) :
    AlphaAcrossCut (cut + half) (alphaLowExtendBlock cut half block) := by
  have leafLow : cut + 1 - half ≤ cut := by omega
  have shiftedLast : (alphaShiftBlock cut half block).getLast? =
      some (cut + 1 - half) := by
    rw [alphaShiftBlock_last leaf,
      alphaShiftValue_low cut half (cut + 1 - half) leafLow]
  exact alphaAcrossCut_append_of_ends (cut + half)
    (alphaShift_preserves_crossing cut half block crossing)
    (alphaLowZipper_crossing cut half) shiftedLast
    (alphaLowZipper_head cut half positive) (Or.inl (by omega))

private theorem alphaHighExtendBlock_crossing
    (cut half : Nat) {block : List Nat}
    (positive : 0 < half) (crossing : AlphaAcrossCut cut block)
    (leaf : block.getLast? = some (cut + half)) :
    AlphaAcrossCut (cut + half) (alphaHighExtendBlock cut half block) := by
  have shiftedLast : (alphaShiftBlock cut half block).getLast? =
      some (cut + 3 * half) := by
    rw [alphaShiftBlock_last leaf,
      alphaShiftValue_high cut half (cut + half) (by omega)]
    congr 1
    omega
  exact alphaAcrossCut_append_of_ends (cut + half)
    (alphaShift_preserves_crossing cut half block crossing)
    (alphaHighZipper_crossing cut half) shiftedLast
    (alphaHighZipper_head cut half positive) (Or.inr (by omega))

/-! ## Five-block alpha data -/

/--
An exact top-five path cover over a raw (not necessarily sorted) five-arm
profile, strengthened by the four low seams and one high seam carried by the
reviewed threshold base.
-/
structure AlphaTopFivePathCoverData
    (a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 : Nat) where
  block0 : List Nat
  block1 : List Nat
  block2 : List Nat
  block3 : List Nat
  block4 : List Nat
  length0 : block0.length = a0
  length1 : block1.length = a1
  length2 : block2.length = a2
  length3 : block3.length = a3
  length4 : block4.length = a4
  labelsPerm :
    [block0, block1, block2, block3, block4].flatten.Perm
      (canonicalRange 1 (rawFiveEdgeCount a0 a1 a2 a3 a4))
  headsPerm :
    (fiveBlockHeads block0 block1 block2 block3 block4).Perm
      (canonicalRange (rawFiveEdgeCount a0 a1 a2 a3 a4 - 4) 5)
  internalDifferencesPerm :
    (fiveBlockInternalDifferences block0 block1 block2 block3 block4).flatten.Perm
      (canonicalRange 1 (rawFiveEdgeCount a0 a1 a2 a3 a4 - 5))
  edgeLower : 10 ≤ rawFiveEdgeCount a0 a1 a2 a3 a4
  cutPositive : 1 ≤ cut
  cutBound : cut ≤ rawFiveEdgeCount a0 a1 a2 a3 a4 - 5
  seamPositive0 : 0 < h0
  seamPositive1 : 0 < h1
  seamPositive2 : 0 < h2
  seamPositive3 : 0 < h3
  seamPositive4 : 0 < h4
  lowBound0 : h0 ≤ cut
  lowBound1 : h1 ≤ cut
  lowBound2 : h2 ≤ cut
  lowBound3 : h3 ≤ cut
  crossing0 : AlphaAcrossCut cut block0
  crossing1 : AlphaAcrossCut cut block1
  crossing2 : AlphaAcrossCut cut block2
  crossing3 : AlphaAcrossCut cut block3
  crossing4 : AlphaAcrossCut cut block4
  leaf0 : block0.getLast? = some (cut + 1 - h0)
  leaf1 : block1.getLast? = some (cut + 1 - h1)
  leaf2 : block2.getLast? = some (cut + 1 - h2)
  leaf3 : block3.getLast? = some (cut + 1 - h3)
  leaf4 : block4.getLast? = some (cut + h4)

private theorem AlphaTopFivePathCoverData.block0_nonempty
    {a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 : Nat}
    (data : AlphaTopFivePathCoverData a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4) :
    data.block0 ≠ [] := by
  intro empty
  have leaf := data.leaf0
  rw [empty] at leaf
  simp at leaf

private theorem AlphaTopFivePathCoverData.block1_nonempty
    {a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 : Nat}
    (data : AlphaTopFivePathCoverData a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4) :
    data.block1 ≠ [] := by
  intro empty
  have leaf := data.leaf1
  rw [empty] at leaf
  simp at leaf

private theorem AlphaTopFivePathCoverData.block2_nonempty
    {a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 : Nat}
    (data : AlphaTopFivePathCoverData a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4) :
    data.block2 ≠ [] := by
  intro empty
  have leaf := data.leaf2
  rw [empty] at leaf
  simp at leaf

private theorem AlphaTopFivePathCoverData.block3_nonempty
    {a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 : Nat}
    (data : AlphaTopFivePathCoverData a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4) :
    data.block3 ≠ [] := by
  intro empty
  have leaf := data.leaf3
  rw [empty] at leaf
  simp at leaf

private theorem AlphaTopFivePathCoverData.block4_nonempty
    {a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 : Nat}
    (data : AlphaTopFivePathCoverData a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4) :
    data.block4 ≠ [] := by
  intro empty
  have leaf := data.leaf4
  rw [empty] at leaf
  simp at leaf

/-! ## The high-seam generator -/

/--
Append the exact high zipper to block four.  The selected seam `h4` survives;
each unselected seam grows by `h4`, exactly as in the reviewed recurrence.
-/
def alphaTopFive_step4
    {a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 : Nat}
    (data : AlphaTopFivePathCoverData
      a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4) :
    AlphaTopFivePathCoverData
      a0 a1 a2 a3 (a4 + 2 * h4) (cut + h4)
      (h0 + h4) (h1 + h4) (h2 + h4) (h3 + h4) h4 := by
  let M := rawFiveEdgeCount a0 a1 a2 a3 a4
  let shifted0 := alphaShiftBlock cut h4 data.block0
  let shifted1 := alphaShiftBlock cut h4 data.block1
  let shifted2 := alphaShiftBlock cut h4 data.block2
  let shifted3 := alphaShiftBlock cut h4 data.block3
  let extended4 := alphaHighExtendBlock cut h4 data.block4
  have totalStep :
      rawFiveEdgeCount a0 a1 a2 a3 (a4 + 2 * h4) = M + 2 * h4 := by
    simp [M, rawFiveEdgeCount]
    omega
  have labelsAssembled := alphaShiftedLabels_append_perm M cut h4
    (by
      have bound := data.cutBound
      dsimp [M]
      omega)
    data.labelsPerm (alphaHighZipper_perm cut h4)
  have headsAssembled := alphaShift_heads_perm M cut h4
    (by simpa [M] using data.edgeLower) (by simpa [M] using data.cutBound)
    data.headsPerm
  have difference0 := alphaShift_differences cut h4 data.block0 data.crossing0
  have difference1 := alphaShift_differences cut h4 data.block1 data.crossing1
  have difference2 := alphaShift_differences cut h4 data.block2 data.crossing2
  have difference3 := alphaShift_differences cut h4 data.block3 data.crossing3
  have difference4 := alphaHighExtendBlock_differences cut h4
    data.seamPositive4 data.crossing4 data.leaf4
  have freshDifferences := alphaHighZipper_differences_perm cut h4
    data.seamPositive4
  have differencesAssembled := alphaRaisedDifferences_append_perm M h4
    (by simpa [M] using data.edgeLower) data.internalDifferencesPerm
    freshDifferences
  refine {
    block0 := shifted0
    block1 := shifted1
    block2 := shifted2
    block3 := shifted3
    block4 := extended4
    length0 := ?_
    length1 := ?_
    length2 := ?_
    length3 := ?_
    length4 := ?_
    labelsPerm := ?_
    headsPerm := ?_
    internalDifferencesPerm := ?_
    edgeLower := ?_
    cutPositive := ?_
    cutBound := ?_
    seamPositive0 := ?_
    seamPositive1 := ?_
    seamPositive2 := ?_
    seamPositive3 := ?_
    seamPositive4 := data.seamPositive4
    lowBound0 := ?_
    lowBound1 := ?_
    lowBound2 := ?_
    lowBound3 := ?_
    crossing0 := alphaShift_preserves_crossing cut h4 data.block0 data.crossing0
    crossing1 := alphaShift_preserves_crossing cut h4 data.block1 data.crossing1
    crossing2 := alphaShift_preserves_crossing cut h4 data.block2 data.crossing2
    crossing3 := alphaShift_preserves_crossing cut h4 data.block3 data.crossing3
    crossing4 := alphaHighExtendBlock_crossing cut h4 data.seamPositive4
      data.crossing4 data.leaf4
    leaf0 := ?_
    leaf1 := ?_
    leaf2 := ?_
    leaf3 := ?_
    leaf4 := ?_
  }
  · simpa [shifted0, alphaShiftBlock_length] using data.length0
  · simpa [shifted1, alphaShiftBlock_length] using data.length1
  · simpa [shifted2, alphaShiftBlock_length] using data.length2
  · simpa [shifted3, alphaShiftBlock_length] using data.length3
  · simpa [extended4, alphaHighExtendBlock_length] using
      congrArg (fun length => length + 2 * h4) data.length4
  · rw [totalStep]
    simpa [shifted0, shifted1, shifted2, shifted3, extended4,
      alphaShiftBlock, alphaHighExtendBlock, List.map_append,
      List.append_assoc] using labelsAssembled
  · rw [totalStep]
    have headIdentity :
        fiveBlockHeads shifted0 shifted1 shifted2 shifted3 extended4 =
          (fiveBlockHeads data.block0 data.block1 data.block2 data.block3
            data.block4).map (alphaShiftValue cut h4) := by
      simp only [fiveBlockHeads, List.map_cons, List.map_nil, shifted0, shifted1,
        shifted2, shifted3, extended4]
      rw [natAt_alphaShiftBlock_zero cut h4 data.block0_nonempty,
        natAt_alphaShiftBlock_zero cut h4 data.block1_nonempty,
        natAt_alphaShiftBlock_zero cut h4 data.block2_nonempty,
        natAt_alphaShiftBlock_zero cut h4 data.block3_nonempty,
        natAt_alphaHighExtendBlock_zero cut h4 data.block4_nonempty]
    rw [headIdentity]
    exact headsAssembled
  · rw [totalStep]
    rw [fiveBlockInternalDifferences, difference0, difference1, difference2,
      difference3, difference4]
    simp only [fiveBlockInternalDifferences, List.flatten_cons,
      List.flatten_nil, List.map_append, List.append_nil,
      List.append_assoc] at differencesAssembled
    simpa only [List.flatten_cons, List.flatten_nil, List.map_append,
      List.map_nil, List.nil_append, List.append_nil, List.append_assoc] using
        differencesAssembled
  · rw [totalStep]
    exact Nat.le_add_right_of_le data.edgeLower
  · exact Nat.le_add_right_of_le data.cutPositive
  · rw [totalStep]
    have bound := data.cutBound
    change cut ≤ M - 5 at bound
    have lower := data.edgeLower
    change 10 ≤ M at lower
    omega
  · exact Nat.add_pos_left data.seamPositive0 h4
  · exact Nat.add_pos_left data.seamPositive1 h4
  · exact Nat.add_pos_left data.seamPositive2 h4
  · exact Nat.add_pos_left data.seamPositive3 h4
  · exact Nat.add_le_add_right data.lowBound0 h4
  · exact Nat.add_le_add_right data.lowBound1 h4
  · exact Nat.add_le_add_right data.lowBound2 h4
  · exact Nat.add_le_add_right data.lowBound3 h4
  · have leafLow : cut + 1 - h0 ≤ cut := by
      have := data.seamPositive0
      omega
    simp only [shifted0]
    rw [alphaShiftBlock_last data.leaf0,
      alphaShiftValue_low cut h4 (cut + 1 - h0) leafLow]
    congr 1
    have := data.lowBound0
    omega
  · have leafLow : cut + 1 - h1 ≤ cut := by
      have := data.seamPositive1
      omega
    simp only [shifted1]
    rw [alphaShiftBlock_last data.leaf1,
      alphaShiftValue_low cut h4 (cut + 1 - h1) leafLow]
    congr 1
    have := data.lowBound1
    omega
  · have leafLow : cut + 1 - h2 ≤ cut := by
      have := data.seamPositive2
      omega
    simp only [shifted2]
    rw [alphaShiftBlock_last data.leaf2,
      alphaShiftValue_low cut h4 (cut + 1 - h2) leafLow]
    congr 1
    have := data.lowBound2
    omega
  · have leafLow : cut + 1 - h3 ≤ cut := by
      have := data.seamPositive3
      omega
    simp only [shifted3]
    rw [alphaShiftBlock_last data.leaf3,
      alphaShiftValue_low cut h4 (cut + 1 - h3) leafLow]
    congr 1
    have := data.lowBound3
    omega
  · simp only [extended4]
    rw [alphaHighExtendBlock, List.getLast?_append,
      alphaHighZipper_last cut h4 data.seamPositive4]
    simp only [Option.some_or]
    congr 1
    omega

/-- Proposition-level one-step preservation wrapper for the high generator. -/
theorem alphaTopFive_step4_exists
    {a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 : Nat}
    (data : AlphaTopFivePathCoverData
      a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4) :
    Nonempty (AlphaTopFivePathCoverData
      a0 a1 a2 a3 (a4 + 2 * h4) (cut + h4)
      (h0 + h4) (h1 + h4) (h2 + h4) (h3 + h4) h4) :=
  ⟨alphaTopFive_step4 data⟩

/-! ## Checked threshold base and the repeatable fifth ray -/

/-- The exact `(2,4,6,8,11)` alpha base at cut `15`. -/
def alphaTopFiveBaseData :
    AlphaTopFivePathCoverData 2 4 6 8 11 15 15 13 12 14 11 where
  block0 := [27, 1]
  block1 := [31, 7, 25, 3]
  block2 := [29, 6, 21, 8, 24, 4]
  block3 := [28, 9, 20, 10, 19, 11, 23, 2]
  block4 := [30, 5, 22, 15, 16, 14, 17, 13, 18, 12, 26]
  length0 := by decide
  length1 := by decide
  length2 := by decide
  length3 := by decide
  length4 := by decide
  labelsPerm := by decide
  headsPerm := by decide
  internalDifferencesPerm := by decide
  edgeLower := by decide
  cutPositive := by decide
  cutBound := by decide
  seamPositive0 := by decide
  seamPositive1 := by decide
  seamPositive2 := by decide
  seamPositive3 := by decide
  seamPositive4 := by decide
  lowBound0 := by decide
  lowBound1 := by decide
  lowBound2 := by decide
  lowBound3 := by decide
  crossing0 := by simp [AlphaAcrossCut, CrossesAlphaCut]
  crossing1 := by simp [AlphaAcrossCut, CrossesAlphaCut]
  crossing2 := by simp [AlphaAcrossCut, CrossesAlphaCut]
  crossing3 := by simp [AlphaAcrossCut, CrossesAlphaCut]
  crossing4 := by simp [AlphaAcrossCut, CrossesAlphaCut]
  leaf0 := by decide
  leaf1 := by decide
  leaf2 := by decide
  leaf3 := by decide
  leaf4 := by decide

/-- Iterate the high-seam generator without changing its selected seam. -/
def alphaTopFive_step4_iterate
    {a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 : Nat} :
    (steps : Nat) →
    AlphaTopFivePathCoverData a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 →
    AlphaTopFivePathCoverData
      a0 a1 a2 a3 (a4 + steps * (2 * h4)) (cut + steps * h4)
      (h0 + steps * h4) (h1 + steps * h4) (h2 + steps * h4)
      (h3 + steps * h4) h4
  | 0, data => by simpa using data
  | steps + 1, data => by
      have next := alphaTopFive_step4 (alphaTopFive_step4_iterate steps data)
      simpa [Nat.succ_mul, Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using
        next

/-- The fifth one-generator state after `steps` repetitions. -/
def alphaTopFiveRay4Data (steps : Nat) :
    AlphaTopFivePathCoverData
      2 4 6 8 (11 + 22 * steps) (15 + 11 * steps)
      (15 + 11 * steps) (13 + 11 * steps) (12 + 11 * steps)
      (14 + 11 * steps) 11 := by
  simpa [Nat.mul_comm, Nat.mul_left_comm, Nat.mul_assoc] using
    alphaTopFive_step4_iterate steps alphaTopFiveBaseData

/-- Build the sorted spider represented by raw alpha data. -/
def alphaProfileSpider (a0 a1 a2 a3 a4 : Nat)
    (nontrivial0 : 2 ≤ a0) (nontrivial1 : 2 ≤ a1)
    (nontrivial2 : 2 ≤ a2) (nontrivial3 : 2 ≤ a3)
    (nontrivial4 : 2 ≤ a4)
    (ordered01 : a0 ≤ a1) (ordered12 : a1 ≤ a2)
    (ordered23 : a2 ≤ a3) (ordered34 : a3 ≤ a4) : FiveArmSpider where
  l0 := a0
  l1 := a1
  l2 := a2
  l3 := a3
  l4 := a4
  l0_nontrivial := nontrivial0
  l1_nontrivial := nontrivial1
  l2_nontrivial := nontrivial2
  l3_nontrivial := nontrivial3
  l4_nontrivial := nontrivial4
  ordered01 := ordered01
  ordered12 := ordered12
  ordered23 := ordered23
  ordered34 := ordered34

/-- Forget the alpha invariants after the raw profile is known to be sorted. -/
def AlphaTopFivePathCoverData.toTopFivePathCoverData
    {a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 : Nat}
    (data : AlphaTopFivePathCoverData
      a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4)
    (nontrivial0 : 2 ≤ a0) (nontrivial1 : 2 ≤ a1)
    (nontrivial2 : 2 ≤ a2) (nontrivial3 : 2 ≤ a3)
    (nontrivial4 : 2 ≤ a4)
    (ordered01 : a0 ≤ a1) (ordered12 : a1 ≤ a2)
    (ordered23 : a2 ≤ a3) (ordered34 : a3 ≤ a4) :
    TopFivePathCoverData
      (alphaProfileSpider a0 a1 a2 a3 a4 nontrivial0 nontrivial1
        nontrivial2 nontrivial3 nontrivial4 ordered01 ordered12 ordered23
        ordered34) where
  block0 := data.block0
  block1 := data.block1
  block2 := data.block2
  block3 := data.block3
  block4 := data.block4
  length0 := data.length0
  length1 := data.length1
  length2 := data.length2
  length3 := data.length3
  length4 := data.length4
  labelsPerm := by
    simpa [alphaProfileSpider, FiveArmSpider.edgeCount,
      FiveArmSpider.armLengths, rawFiveEdgeCount] using data.labelsPerm
  headsPerm := by
    simpa [alphaProfileSpider, FiveArmSpider.edgeCount,
      FiveArmSpider.armLengths, rawFiveEdgeCount] using data.headsPerm
  internalDifferencesPerm := by
    simpa [alphaProfileSpider, FiveArmSpider.edgeCount,
      FiveArmSpider.armLengths, rawFiveEdgeCount] using
        data.internalDifferencesPerm

/-- Sorted profile `(2,4,6,8,11+22t)`. -/
def alphaTopFiveRay4Spider (steps : Nat) : FiveArmSpider :=
  alphaProfileSpider 2 4 6 8 (11 + 22 * steps)
    (by omega) (by omega) (by omega) (by omega) (by omega)
    (by omega) (by omega) (by omega) (by omega)

/-- Concrete top-five cover on the fifth infinite ray. -/
def alphaTopFiveRay4Cover (steps : Nat) :
    TopFivePathCoverData (alphaTopFiveRay4Spider steps) :=
  (alphaTopFiveRay4Data steps).toTopFivePathCoverData
    (by omega) (by omega) (by omega) (by omega) (by omega)
    (by omega) (by omega) (by omega) (by omega)

/-- The strongest currently promoted ray schema: every fifth-ray profile has
an exact top-five path cover. -/
theorem topFivePathCover_alphaRay4 (steps : Nat) :
    TopFivePathCover (alphaTopFiveRay4Spider steps) :=
  ⟨alphaTopFiveRay4Cover steps⟩

/-- Consequently every fifth-ray profile has a hub-zero graceful labeling. -/
theorem alphaRay4_hubZeroGraceful (steps : Nat) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (alphaTopFiveRay4Spider steps) certificate :=
  topFivePathCover_implies_hubZeroGraceful (topFivePathCover_alphaRay4 steps)

end ProofGraphSpiderUniversal
