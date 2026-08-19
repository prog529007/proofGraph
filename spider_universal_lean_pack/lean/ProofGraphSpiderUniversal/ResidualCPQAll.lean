import ProofGraphSpiderUniversal.ResidualCPQ

/-!
# The large-`p` residual `C(p,q)` construction

This module formalizes the fourteen-periodic `T(p)` construction from the
hostile-reviewed round-5 report.  The final `T -> C` lift keeps the one
published arbitrary-interior-endpoint path result as an explicit proposition;
it is not introduced as a primitive declaration.

Nothing in this file creates ProofGraph authority or closes the universal
five-arm premise.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## The exact one-parameter predicate -/

/-- The cut used by the alternating sparse path `T(p)`. -/
def residualTCut (p : Nat) : Nat := p / 2 + 4

/-- The exact sparse label multiset of `T(p)`. -/
def residualTLabels (p : Nat) : List Nat :=
  [0] ++ canonicalRange 4 (p - 1) ++ [p + 5]

/-- The exact difference multiset of `T(p)`. -/
def residualTDifferences (p : Nat) : List Nat :=
  canonicalRange 1 (p - 1) ++ [p + 1]

/-- Recursive alternation across a numeric cut, with an explicit starting side. -/
def AlternatesAcrossCut (cut : Nat) : Bool -> List Nat -> Prop
  | _, [] => True
  | expectLow, value :: rest =>
      (if expectLow then value < cut else cut <= value) /\
        AlternatesAcrossCut cut (!expectLow) rest

/-- Exact witness form of the report's `T(p)` statement. -/
def IsResidualTWitness (p : Nat) (row : List Nat) : Prop :=
  row.length = p + 1 /\
  row.head? = some 0 /\
  row.Perm (residualTLabels p) /\
  (consecutiveAbsDifferences row).Perm (residualTDifferences p) /\
  AlternatesAcrossCut (residualTCut p) true row

/-- Existence form of the exact `T(p)` statement. -/
def ResidualT (p : Nat) : Prop :=
  exists row : List Nat, IsResidualTWitness p row

/-- The endpoint forced by the alternating sum invariant on the range `p >= 14`. -/
def residualTForcedEndpoint (p : Nat) : Nat :=
  if p % 2 = 0 then p / 2 - 3 else p / 2 + 10

/-- The constructive invariant used by the recurrence.  The endpoint field is
separate from the exact `T` predicate above. -/
def IsResidualTInvariantWitness (p : Nat) (row : List Nat) : Prop :=
  IsResidualTWitness p row /\
  row.getLast? = some (residualTForcedEndpoint p)

def ResidualTInvariant (p : Nat) : Prop :=
  exists row : List Nat, IsResidualTInvariantWitness p row

theorem residualTInvariant_implies_residualT (p : Nat) :
    ResidualTInvariant p -> ResidualT p := by
  rintro ⟨row, witness, _endpoint⟩
  exact ⟨row, witness⟩

/-! ## Fourteen kernel-checked residue bases -/

/-- One complete row for every residue modulo fourteen. -/
def residualTBaseRow : Nat -> List Nat
  | 14 => [0,15,5,16,7,19,6,14,8,13,9,12,10,11,4]
  | 15 => [0,16,4,15,5,14,6,20,7,13,8,12,9,11,10,17]
  | 16 => [0,17,4,18,6,21,10,14,7,16,8,13,11,12,9,15,5]
  | 17 => [0,16,4,22,7,17,6,19,5,14,9,15,8,12,11,13,10,18]
  | 18 => [0,19,4,20,7,18,8,17,5,13,12,14,11,15,10,16,9,23,6]
  | 19 => [0,20,4,21,6,24,10,18,5,17,7,16,9,15,11,14,12,13,8,19]
  | 20 => [0,21,4,22,6,25,10,20,8,19,5,18,9,17,11,16,12,15,13,14,7]
  | 21 => [0,22,4,23,6,26,10,21,7,19,9,17,8,15,11,16,13,14,12,18,5,20]
  | 22 => [0,23,4,24,6,27,10,22,7,21,5,18,11,20,9,19,13,17,12,15,14,16,8]
  | 23 => [0,24,4,25,6,28,10,23,7,22,5,19,8,20,12,17,13,16,14,15,9,18,11,21]
  | 24 => [0,25,4,26,6,29,10,24,7,23,5,20,8,21,11,22,13,18,12,19,15,16,14,17,9]
  | 25 => [0,26,4,27,6,30,10,25,7,24,5,21,8,20,9,23,14,18,11,19,13,16,15,17,12,22]
  | 26 => [0,27,4,26,5,25,6,31,7,24,8,23,9,22,11,21,12,20,13,19,14,18,15,17,16,28,10]
  | 27 => [0,28,4,29,6,32,10,27,7,25,9,24,5,26,12,22,11,20,8,21,13,19,14,18,15,17,16,23]
  | _ => []

private theorem residualTBase_of_kernel_checks (p : Nat)
    (lengthAccepted : (residualTBaseRow p).length = p + 1)
    (headAccepted : (residualTBaseRow p).head? = some 0)
    (labelsAccepted :
      (residualTBaseRow p).isPerm (residualTLabels p) = true)
    (differencesAccepted :
      (consecutiveAbsDifferences (residualTBaseRow p)).isPerm
        (residualTDifferences p) = true)
    (alternationAccepted :
      AlternatesAcrossCut (residualTCut p) true (residualTBaseRow p))
    (endpointAccepted :
      (residualTBaseRow p).getLast? =
        some (residualTForcedEndpoint p)) :
    ResidualTInvariant p := by
  exact ⟨residualTBaseRow p,
    ⟨lengthAccepted, headAccepted, List.isPerm_iff.mp labelsAccepted,
      List.isPerm_iff.mp differencesAccepted, alternationAccepted⟩,
    endpointAccepted⟩

/-- All fourteen residue bases `14 <= p <= 27`, checked by kernel reduction. -/
theorem residualT_fourteen_through_twentySeven (p : Nat)
    (lower : 14 <= p) (upper : p <= 27) : ResidualTInvariant p := by
  have cases :
      p = 14 \/ p = 15 \/ p = 16 \/ p = 17 \/ p = 18 \/ p = 19 \/
      p = 20 \/ p = 21 \/ p = 22 \/ p = 23 \/ p = 24 \/ p = 25 \/
      p = 26 \/ p = 27 := by
    omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl <;>
    exact residualTBase_of_kernel_checks _ rfl rfl rfl rfl
      (by simp [AlternatesAcrossCut, residualTCut, residualTBaseRow]) rfl

/-! ## The symbolic fourteen-step constructor -/

private theorem residualPermOfNodupSubsetLength :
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
        residualPermOfNodupSubsetLength tailNodup erasedNodup tailSubset
          erasedLength.symm
      exact (tailPermutation.cons head).trans
        (List.perm_cons_erase headInRight).symm

/-- Raise precisely the old high side by fourteen. -/
def residualTShiftValue (p value : Nat) : Nat :=
  if value < residualTCut p then value else value + 14

/-- The even-parity fourteen-label zipper, including its join vertex. -/
def residualTEvenZipper (p : Nat) : List Nat :=
  let a := residualTCut p
  [a+7,a+6,a+8,a+5,a+9,a+4,a+10,a+3,a+11,a+2,a+12,a+1,a+13,a]

/-- The odd-parity fourteen-label zipper, including its join vertex. -/
def residualTOddZipper (p : Nat) : List Nat :=
  let a := residualTCut p
  [a+6,a+7,a+5,a+8,a+4,a+9,a+3,a+10,a+2,a+11,a+1,a+12,a,a+13]

def residualTZipper (p : Nat) : List Nat :=
  if p % 2 = 0 then residualTEvenZipper p else residualTOddZipper p

/-- The report's transformed old row followed by its parity zipper. -/
def residualTStepRow (p : Nat) (row : List Nat) : List Nat :=
  row.map (residualTShiftValue p) ++ residualTZipper p

private def expectedAfter {α : Type} : Bool → List α → Bool
  | expected, [] => expected
  | expected, _ :: rest => expectedAfter (!expected) rest

private theorem expectedAfter_map {α β : Type} (f : α → β) :
    ∀ (expected : Bool) (values : List α),
      expectedAfter expected (values.map f) = expectedAfter expected values
  | _, [] => rfl
  | expected, _ :: rest => expectedAfter_map f (!expected) rest

private theorem expectedAfter_eq_evenLength {α : Type} :
    ∀ (expected : Bool) (values : List α),
      expectedAfter expected values =
        if values.length % 2 = 0 then expected else !expected
  | expected, [] => by simp [expectedAfter]
  | expected, _ :: rest => by
      rw [expectedAfter]
      rw [expectedAfter_eq_evenLength (!expected) rest]
      rcases Nat.mod_two_eq_zero_or_one rest.length with even | odd
      · have nextOdd : (rest.length + 1) % 2 ≠ 0 := by
          rw [Nat.add_mod]
          simp [even]
        simp [even, nextOdd]
      · have nextEven : (rest.length + 1) % 2 = 0 := by
          rw [Nat.add_mod]
          simp [odd]
        simp [odd, nextEven]

private theorem alternatesAcrossCut_append
    (cut : Nat) (expected : Bool) :
    ∀ (left right : List Nat),
      AlternatesAcrossCut cut expected left →
      AlternatesAcrossCut cut (expectedAfter expected left) right →
      AlternatesAcrossCut cut expected (left ++ right)
  | [], right, _, rightAlternates => by
      simpa [expectedAfter, AlternatesAcrossCut] using rightAlternates
  | value :: rest, right, leftAlternates, rightAlternates => by
      simp only [AlternatesAcrossCut] at leftAlternates ⊢
      exact ⟨leftAlternates.1,
        alternatesAcrossCut_append cut (!expected) rest right
          leftAlternates.2 rightAlternates⟩

private theorem residualTShiftValue_low (p value : Nat)
    (low : value < residualTCut p) :
    residualTShiftValue p value = value := by
  simp [residualTShiftValue, low]

private theorem residualTShiftValue_high (p value : Nat)
    (high : residualTCut p ≤ value) :
    residualTShiftValue p value = value + 14 := by
  simp [residualTShiftValue, Nat.not_lt.mpr high]

private theorem residualTShiftValue_injective (p : Nat) :
    Function.Injective (residualTShiftValue p) := by
  intro left right equal
  by_cases leftLow : left < residualTCut p
  · rw [residualTShiftValue_low p left leftLow] at equal
    by_cases rightLow : right < residualTCut p
    · simpa [residualTShiftValue_low p right rightLow] using equal
    · rw [residualTShiftValue_high p right (Nat.le_of_not_gt rightLow)] at equal
      omega
  · rw [residualTShiftValue_high p left (Nat.le_of_not_gt leftLow)] at equal
    by_cases rightLow : right < residualTCut p
    · rw [residualTShiftValue_low p right rightLow] at equal
      omega
    · rw [residualTShiftValue_high p right (Nat.le_of_not_gt rightLow)] at equal
      omega

private theorem residualTCut_step (p : Nat) :
    residualTCut (p + 14) = residualTCut p + 7 := by
  simp only [residualTCut]
  calc
    (p + 14) / 2 + 4 = (p + 2 * 7) / 2 + 4 := by
      exact congrArg (fun value : Nat => value / 2 + 4) (by omega)
    _ = (p / 2 + 7) + 4 := by
      rw [Nat.add_mul_div_left p 7 (by decide)]
    _ = p / 2 + 4 + 7 := by omega

private theorem residualTShift_preserves_alternation (p : Nat) :
    ∀ (expected : Bool) (row : List Nat),
      AlternatesAcrossCut (residualTCut p) expected row →
      AlternatesAcrossCut (residualTCut (p + 14)) expected
        (row.map (residualTShiftValue p))
  | _, [], _ => by simp [AlternatesAcrossCut]
  | expected, value :: rest, alternates => by
      simp only [AlternatesAcrossCut] at alternates ⊢
      constructor
      · cases expected with
        | false =>
            simp only [Bool.false_eq_true, ↓reduceIte] at alternates ⊢
            rw [residualTShiftValue_high p value alternates.1]
            rw [residualTCut_step]
            omega
        | true =>
            simp only [↓reduceIte] at alternates ⊢
            rw [residualTShiftValue_low p value alternates.1]
            rw [residualTCut_step]
            omega
      · exact residualTShift_preserves_alternation p (!expected) rest alternates.2

private theorem residualTShift_absDiff (p left right : Nat)
    (crosses :
      (left < residualTCut p ∧ residualTCut p ≤ right) ∨
      (right < residualTCut p ∧ residualTCut p ≤ left)) :
    absDiff (residualTShiftValue p left) (residualTShiftValue p right) =
      absDiff left right + 14 := by
  rcases crosses with ⟨leftLow, rightHigh⟩ | ⟨rightLow, leftHigh⟩
  · rw [residualTShiftValue_low p left leftLow,
      residualTShiftValue_high p right rightHigh]
    simp [absDiff]
    omega
  · rw [residualTShiftValue_low p right rightLow,
      residualTShiftValue_high p left leftHigh]
    simp [absDiff]
    omega

private theorem residualTShift_differencesFrom (p : Nat) :
    ∀ (expected : Bool) (previous : Nat) (rest : List Nat),
      AlternatesAcrossCut (residualTCut p) expected (previous :: rest) →
      consecutiveAbsDifferencesFrom (residualTShiftValue p previous)
          (rest.map (residualTShiftValue p)) =
        (consecutiveAbsDifferencesFrom previous rest).map
          (fun difference => difference + 14)
  | _, _, [], _ => rfl
  | expected, previous, next :: tail, alternates => by
      simp only [AlternatesAcrossCut] at alternates
      simp only [List.map_cons, consecutiveAbsDifferencesFrom,
        List.map_cons, List.cons.injEq]
      constructor
      · apply residualTShift_absDiff
        cases expected with
        | false =>
            simp at alternates
            exact Or.inr ⟨alternates.2.1, alternates.1⟩
        | true =>
            simp at alternates
            exact Or.inl ⟨alternates.1, alternates.2.1⟩
      · exact residualTShift_differencesFrom p (!expected) next tail
          alternates.2

private theorem residualTShift_differences (p : Nat) (row : List Nat)
    (alternates : AlternatesAcrossCut (residualTCut p) true row) :
    consecutiveAbsDifferences (row.map (residualTShiftValue p)) =
      (consecutiveAbsDifferences row).map
        (fun difference => difference + 14) := by
  cases row with
  | nil => rfl
  | cons first rest =>
      simp only [List.map_cons, consecutiveAbsDifferences]
      exact residualTShift_differencesFrom p true first rest alternates

private theorem residualTEvenZipper_alternates (p : Nat) :
    AlternatesAcrossCut (residualTCut (p + 14)) false
      (residualTEvenZipper p) := by
  rw [residualTCut_step]
  simp [residualTEvenZipper, AlternatesAcrossCut]

private theorem residualTOddZipper_alternates (p : Nat) :
    AlternatesAcrossCut (residualTCut (p + 14)) true
      (residualTOddZipper p) := by
  rw [residualTCut_step]
  simp [residualTOddZipper, AlternatesAcrossCut]

private theorem residualTStep_alternates (p : Nat) (row : List Nat)
    (lengthRow : row.length = p + 1)
    (alternates : AlternatesAcrossCut (residualTCut p) true row) :
    AlternatesAcrossCut (residualTCut (p + 14)) true
      (residualTStepRow p row) := by
  have shifted := residualTShift_preserves_alternation p true row alternates
  by_cases even : p % 2 = 0
  · have rowOdd : row.length % 2 ≠ 0 := by
      rw [lengthRow, Nat.add_mod]
      simp [even]
    have after :
        expectedAfter true (row.map (residualTShiftValue p)) = false := by
      rw [expectedAfter_map, expectedAfter_eq_evenLength]
      simp [rowOdd]
    have zipper := residualTEvenZipper_alternates p
    rw [← after] at zipper
    simpa [residualTStepRow, residualTZipper, even] using
      alternatesAcrossCut_append (residualTCut (p + 14)) true
        (row.map (residualTShiftValue p)) (residualTEvenZipper p)
        shifted zipper
  · have pOdd : p % 2 = 1 := by
      rcases Nat.mod_two_eq_zero_or_one p with pEven | pOdd
      · exact False.elim (even pEven)
      · exact pOdd
    have rowEven : row.length % 2 = 0 := by
      rw [lengthRow, Nat.add_mod]
      simp [pOdd]
    have after :
        expectedAfter true (row.map (residualTShiftValue p)) = true := by
      rw [expectedAfter_map, expectedAfter_eq_evenLength]
      simp [rowEven]
    have zipper := residualTOddZipper_alternates p
    rw [← after] at zipper
    simpa [residualTStepRow, residualTZipper, even] using
      alternatesAcrossCut_append (residualTCut (p + 14)) true
        (row.map (residualTShiftValue p)) (residualTOddZipper p)
        shifted zipper

private theorem residualTLabels_nodup (p : Nat) (lower : 4 ≤ p) :
    (residualTLabels p).Nodup := by
  have middleNodup := canonicalRange_nodup 4 (p - 1)
  have zeroNot : ∀ value ∈ [0], ∀ other ∈ canonicalRange 4 (p - 1),
      value ≠ other := by
    intro value valueIn other otherIn equal
    simp only [List.mem_singleton] at valueIn
    subst value
    have bounds := exactRange_value_bounds
      (canonicalRange_exact 4 (p - 1)) otherIn
    omega
  have firstNodup : ([0] ++ canonicalRange 4 (p - 1)).Nodup :=
    List.nodup_append.mpr ⟨by simp, middleNodup, zeroNot⟩
  have outlierNot :
      ∀ value ∈ [0] ++ canonicalRange 4 (p - 1),
        ∀ other ∈ [p + 5], value ≠ other := by
    intro value valueIn other otherIn equal
    simp only [List.mem_append, List.mem_singleton] at valueIn otherIn
    subst other
    rcases valueIn with rfl | valueIn
    · omega
    · have bounds := exactRange_value_bounds
        (canonicalRange_exact 4 (p - 1)) valueIn
      omega
  exact List.nodup_append.mpr ⟨firstNodup, by simp, outlierNot⟩

private theorem residualTDifferences_nodup (p : Nat) (lower : 2 ≤ p) :
    (residualTDifferences p).Nodup := by
  have middleNodup := canonicalRange_nodup 1 (p - 1)
  have outlierNot :
      ∀ value ∈ canonicalRange 1 (p - 1),
        ∀ other ∈ [p + 1], value ≠ other := by
    intro value valueIn other otherIn equal
    simp only [List.mem_singleton] at otherIn
    subst other
    have bounds := exactRange_value_bounds
      (canonicalRange_exact 1 (p - 1)) valueIn
    omega
  exact List.nodup_append.mpr ⟨middleNodup, by simp, outlierNot⟩

private theorem residualTEvenZipper_nodup (p : Nat) :
    (residualTEvenZipper p).Nodup := by
  simp [residualTEvenZipper]

private theorem residualTOddZipper_nodup (p : Nat) :
    (residualTOddZipper p).Nodup := by
  simp [residualTOddZipper]

private theorem residualTLabels_mem_iff (p value : Nat) (lower : 2 ≤ p) :
    value ∈ residualTLabels p ↔
      value = 0 ∨ (4 ≤ value ∧ value ≤ p + 2) ∨ value = p + 5 := by
  simp only [residualTLabels, List.mem_append, List.mem_singleton,
    canonicalRange, List.mem_map, List.mem_range]
  constructor
  · intro member
    rcases member with (rfl | ⟨offset, offsetLt, rfl⟩) | rfl
    · exact Or.inl rfl
    · exact Or.inr (Or.inl (by omega))
    · exact Or.inr (Or.inr rfl)
  · intro member
    rcases member with rfl | ⟨lowerValue, upperValue⟩ | rfl
    · exact Or.inl (Or.inl rfl)
    · exact Or.inl (Or.inr <| by
      refine ⟨value - 4, ?_, by omega⟩
      omega)
    · exact Or.inr rfl

private theorem residualTDifferences_mem_iff (p value : Nat) (_lower : 2 ≤ p) :
    value ∈ residualTDifferences p ↔
      (1 ≤ value ∧ value ≤ p - 1) ∨ value = p + 1 := by
  simp only [residualTDifferences, List.mem_append, List.mem_singleton,
    canonicalRange, List.mem_map, List.mem_range]
  constructor
  · intro member
    rcases member with ⟨offset, offsetLt, rfl⟩ | rfl
    · exact Or.inl (by omega)
    · exact Or.inr rfl
  · intro member
    rcases member with ⟨lowerValue, upperValue⟩ | rfl
    · left
      refine ⟨value - 1, ?_, ?_⟩ <;> omega
    · exact Or.inr rfl

private theorem residualTStep_labels_perm (p : Nat) (row : List Nat)
    (lower : 14 ≤ p) (witness : IsResidualTWitness p row) :
    (residualTStepRow p row).Perm (residualTLabels (p + 14)) := by
  have sourceNodup : row.Nodup :=
    (witness.2.2.1.nodup_iff).mpr (residualTLabels_nodup p (by omega))
  have shiftedNodup : (row.map (residualTShiftValue p)).Nodup :=
    List.Pairwise.map (residualTShiftValue p)
      (fun left right notEqual equal =>
        notEqual (residualTShiftValue_injective p equal)) sourceNodup
  have targetNodup : (residualTLabels (p + 14)).Nodup :=
    residualTLabels_nodup (p + 14) (by omega)
  by_cases even : p % 2 = 0
  · have zipperNodup := residualTEvenZipper_nodup p
    have disjoint :
        ∀ value ∈ row.map (residualTShiftValue p),
          value ∉ residualTEvenZipper p := by
      intro value valueInShifted valueInZipper
      obtain ⟨original, _originalInRow, rfl⟩ := List.mem_map.mp valueInShifted
      by_cases low : original < residualTCut p
      · rw [residualTShiftValue_low p original low] at valueInZipper
        simp [residualTEvenZipper] at valueInZipper
        omega
      · rw [residualTShiftValue_high p original (Nat.le_of_not_gt low)]
          at valueInZipper
        simp [residualTEvenZipper] at valueInZipper
        omega
    have constructedNodup : (residualTStepRow p row).Nodup := by
      rw [residualTStepRow, residualTZipper, if_pos even]
      exact List.nodup_append.mpr ⟨shiftedNodup, zipperNodup,
        fun left leftIn right rightIn equal => by
          subst right
          exact disjoint left leftIn rightIn⟩
    apply residualPermOfNodupSubsetLength constructedNodup targetNodup
    · intro value valueInStep
      rw [residualTStepRow, residualTZipper, if_pos even] at valueInStep
      simp only [List.mem_append, List.mem_map] at valueInStep
      rcases valueInStep with ⟨original, originalInRow, rfl⟩ | inZipper
      · have sourceMember := witness.2.2.1.mem_iff.mp originalInRow
        rw [residualTLabels_mem_iff p original (by omega)] at sourceMember
        rw [residualTLabels_mem_iff (p + 14)
          (residualTShiftValue p original) (by omega)]
        by_cases low : original < residualTCut p
        · rw [residualTShiftValue_low p original low]
          omega
        · rw [residualTShiftValue_high p original (Nat.le_of_not_gt low)]
          omega
      · simp [residualTEvenZipper] at inZipper
        rw [residualTLabels_mem_iff (p + 14) value (by omega)]
        have halfLe : p / 2 ≤ p := Nat.div_le_self p 2
        simp [residualTCut] at inZipper
        omega
    · simp only [residualTStepRow, residualTZipper, if_pos even,
        List.length_append, List.length_map, residualTEvenZipper,
        List.length_cons, List.length_nil, residualTLabels,
        canonicalRange_length]
      rw [witness.1]
      omega
  · have zipperNodup := residualTOddZipper_nodup p
    have disjoint :
        ∀ value ∈ row.map (residualTShiftValue p),
          value ∉ residualTOddZipper p := by
      intro value valueInShifted valueInZipper
      obtain ⟨original, _originalInRow, rfl⟩ := List.mem_map.mp valueInShifted
      by_cases low : original < residualTCut p
      · rw [residualTShiftValue_low p original low] at valueInZipper
        simp [residualTOddZipper] at valueInZipper
        omega
      · rw [residualTShiftValue_high p original (Nat.le_of_not_gt low)]
          at valueInZipper
        simp [residualTOddZipper] at valueInZipper
        omega
    have constructedNodup : (residualTStepRow p row).Nodup := by
      rw [residualTStepRow, residualTZipper, if_neg even]
      exact List.nodup_append.mpr ⟨shiftedNodup, zipperNodup,
        fun left leftIn right rightIn equal => by
          subst right
          exact disjoint left leftIn rightIn⟩
    apply residualPermOfNodupSubsetLength constructedNodup targetNodup
    · intro value valueInStep
      rw [residualTStepRow, residualTZipper, if_neg even] at valueInStep
      simp only [List.mem_append, List.mem_map] at valueInStep
      rcases valueInStep with ⟨original, originalInRow, rfl⟩ | inZipper
      · have sourceMember := witness.2.2.1.mem_iff.mp originalInRow
        rw [residualTLabels_mem_iff p original (by omega)] at sourceMember
        rw [residualTLabels_mem_iff (p + 14)
          (residualTShiftValue p original) (by omega)]
        by_cases low : original < residualTCut p
        · rw [residualTShiftValue_low p original low]
          omega
        · rw [residualTShiftValue_high p original (Nat.le_of_not_gt low)]
          omega
      · simp [residualTOddZipper] at inZipper
        rw [residualTLabels_mem_iff (p + 14) value (by omega)]
        have halfLe : p / 2 ≤ p := Nat.div_le_self p 2
        simp [residualTCut] at inZipper
        omega
    · simp only [residualTStepRow, residualTZipper, if_neg even,
        List.length_append, List.length_map, residualTOddZipper,
        List.length_cons, List.length_nil, residualTLabels,
        canonicalRange_length]
      rw [witness.1]
      omega


private theorem residualTDifferencesFrom_append (previous : Nat) :
    ∀ left right : List Nat,
      consecutiveAbsDifferencesFrom previous (left ++ right) =
        consecutiveAbsDifferencesFrom previous left ++
          consecutiveAbsDifferencesFrom (left.getLast?.getD previous) right
  | [], right => by simp [consecutiveAbsDifferencesFrom]
  | next :: rest, right => by
      simp only [List.cons_append, consecutiveAbsDifferencesFrom,
        List.cons_append]
      rw [residualTDifferencesFrom_append next rest right]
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

private theorem residualTDifferences_append_of_ends
    {left right : List Nat} {last first : Nat}
    (leftLast : left.getLast? = some last)
    (rightHead : right.head? = some first) :
    consecutiveAbsDifferences (left ++ right) =
      consecutiveAbsDifferences left ++ [absDiff last first] ++
        consecutiveAbsDifferences right := by
  cases left with
  | nil => simp at leftLast
  | cons leftHead leftTail =>
      cases right with
      | nil => simp at rightHead
      | cons rightHeadValue rightTail =>
          simp only [List.head?_cons, Option.some.injEq] at rightHead
          subst rightHeadValue
          simp only [consecutiveAbsDifferences, List.cons_append]
          rw [residualTDifferencesFrom_append]
          simp only [List.getLast?_cons] at leftLast
          have endpointIdentity :
              leftTail.getLast?.getD leftHead = last :=
            Option.some.inj leftLast
          rw [endpointIdentity]
          simp [consecutiveAbsDifferencesFrom, List.append_assoc]

/-- The join and thirteen internal zipper differences. -/
def residualTNewDifferences : List Nat :=
  [14,1,2,3,4,5,6,7,8,9,10,11,12,13]

private theorem residualTStep_differences_eq (p : Nat) (row : List Nat)
    (lower : 14 ≤ p) (witness : IsResidualTInvariantWitness p row) :
    consecutiveAbsDifferences (residualTStepRow p row) =
      (consecutiveAbsDifferences row).map
          (fun difference => difference + 14) ++
        residualTNewDifferences := by
  have shiftedLast :
      (row.map (residualTShiftValue p)).getLast? =
        some (residualTShiftValue p (residualTForcedEndpoint p)) := by
    rw [List.getLast?_map, witness.2]
    rfl
  have shiftedDifferences := residualTShift_differences p row witness.1.2.2.2.2
  by_cases even : p % 2 = 0
  · have halfLarge : 7 ≤ p / 2 := by
      have decomposition := Nat.mod_add_div p 2
      omega
    have endpointLow :
        residualTForcedEndpoint p < residualTCut p := by
      simp [residualTForcedEndpoint, residualTCut, even]
      omega
    have zipperHead : (residualTEvenZipper p).head? =
        some (residualTCut p + 7) := by rfl
    have appended := residualTDifferences_append_of_ends shiftedLast zipperHead
    rw [residualTStepRow, residualTZipper, if_pos even]
    rw [appended, shiftedDifferences]
    rw [residualTShiftValue_low p (residualTForcedEndpoint p) endpointLow]
    simp [residualTEvenZipper, residualTNewDifferences,
      residualTForcedEndpoint, residualTCut, even,
      consecutiveAbsDifferences, consecutiveAbsDifferencesFrom, absDiff]
    all_goals omega
  · have odd : p % 2 = 1 := by
      rcases Nat.mod_two_eq_zero_or_one p with pEven | pOdd
      · exact False.elim (even pEven)
      · exact pOdd
    have endpointHigh :
        residualTCut p ≤ residualTForcedEndpoint p := by
      simp [residualTForcedEndpoint, residualTCut, even]
    have zipperHead : (residualTOddZipper p).head? =
        some (residualTCut p + 6) := by rfl
    have appended := residualTDifferences_append_of_ends shiftedLast zipperHead
    rw [residualTStepRow, residualTZipper, if_neg even]
    rw [appended, shiftedDifferences]
    rw [residualTShiftValue_high p (residualTForcedEndpoint p) endpointHigh]
    simp [residualTOddZipper, residualTNewDifferences,
      residualTForcedEndpoint, residualTCut, even,
      consecutiveAbsDifferences, consecutiveAbsDifferencesFrom, absDiff]
    all_goals omega

private theorem residualTNewDifferences_nodup :
    residualTNewDifferences.Nodup := by
  decide

private theorem residualTStep_differences_perm (p : Nat) (row : List Nat)
    (lower : 14 ≤ p) (witness : IsResidualTInvariantWitness p row) :
    (consecutiveAbsDifferences (residualTStepRow p row)).Perm
      (residualTDifferences (p + 14)) := by
  let oldRaised := (consecutiveAbsDifferences row).map
    (fun difference => difference + 14)
  have sourceNodup : (consecutiveAbsDifferences row).Nodup :=
    (witness.1.2.2.2.1.nodup_iff).mpr
      (residualTDifferences_nodup p (by omega))
  have oldRaisedNodup : oldRaised.Nodup := by
    exact List.Pairwise.map (fun difference => difference + 14)
      (fun left right notEqual equal => by omega) sourceNodup
  have disjoint :
      ∀ value ∈ oldRaised, ∀ fresh ∈ residualTNewDifferences,
        value ≠ fresh := by
    intro value valueIn fresh freshIn equal
    obtain ⟨old, oldIn, rfl⟩ := List.mem_map.mp valueIn
    have oldMember := witness.1.2.2.2.1.mem_iff.mp oldIn
    rw [residualTDifferences_mem_iff p old (by omega)] at oldMember
    simp [residualTNewDifferences] at freshIn
    omega
  have constructedNodup : (oldRaised ++ residualTNewDifferences).Nodup :=
    List.nodup_append.mpr
      ⟨oldRaisedNodup, residualTNewDifferences_nodup, disjoint⟩
  have targetNodup := residualTDifferences_nodup (p + 14) (by omega)
  rw [residualTStep_differences_eq p row lower witness]
  apply residualPermOfNodupSubsetLength constructedNodup targetNodup
  · intro value valueIn
    simp only [List.mem_append] at valueIn
    rcases valueIn with valueIn | valueIn
    · obtain ⟨old, oldIn, rfl⟩ := List.mem_map.mp valueIn
      have oldMember := witness.1.2.2.2.1.mem_iff.mp oldIn
      rw [residualTDifferences_mem_iff p old (by omega)] at oldMember
      rw [residualTDifferences_mem_iff (p + 14) (old + 14) (by omega)]
      omega
    · rw [residualTDifferences_mem_iff (p + 14) value (by omega)]
      simp [residualTNewDifferences] at valueIn
      omega
  · have sourceLength := witness.1.2.2.2.1.length_eq
    simp only [oldRaised, List.length_append, List.length_map,
      residualTNewDifferences, List.length_cons, List.length_nil,
      residualTDifferences, canonicalRange_length] at sourceLength ⊢
    omega

private theorem residualTParity_step (p : Nat) :
    (p + 14) % 2 = p % 2 := by
  calc
    (p + 14) % 2 = (p + 2 * 7) % 2 := by
      exact congrArg (fun value : Nat => value % 2) (by omega)
    _ = p % 2 := Nat.add_mul_mod_self_left p 2 7

/-- The genuine constructive fourteen-step recurrence, retaining the forced
endpoint invariant used at the zipper join. -/
theorem residualTInvariant_step_fourteen (p : Nat) (lower : 14 ≤ p)
    (route : ResidualTInvariant p) : ResidualTInvariant (p + 14) := by
  obtain ⟨row, witness⟩ := route
  let next := residualTStepRow p row
  refine ⟨next, ?_, ?_⟩
  · refine ⟨?_, ?_, residualTStep_labels_perm p row lower witness.1,
      residualTStep_differences_perm p row lower witness,
      residualTStep_alternates p row witness.1.1 witness.1.2.2.2.2⟩
    · simp only [next, residualTStepRow, List.length_append, List.length_map,
        residualTZipper]
      rw [witness.1.1]
      split <;> simp [residualTEvenZipper, residualTOddZipper] <;> omega
    · have sourceHead := witness.1.2.1
      cases row with
      | nil => simp at sourceHead
      | cons first rest =>
          simp only [List.head?_cons, Option.some.injEq] at sourceHead
          subst first
          simp [next, residualTStepRow, residualTShiftValue, residualTCut]
  · by_cases even : p % 2 = 0
    · have nextEven : (p + 14) % 2 = 0 := by
        rw [residualTParity_step, even]
      have halfLarge : 7 ≤ p / 2 := by
        have decomposition := Nat.mod_add_div p 2
        omega
      have divStep : (p + 14) / 2 = p / 2 + 7 := by
        have cutStep := residualTCut_step p
        simp only [residualTCut] at cutStep
        omega
      simp [next, residualTStepRow, residualTZipper, even,
        residualTEvenZipper, residualTForcedEndpoint, nextEven,
        residualTCut, divStep]
    · have nextOdd : (p + 14) % 2 ≠ 0 := by
        rw [residualTParity_step]
        exact even
      have divStep : (p + 14) / 2 = p / 2 + 7 := by
        have cutStep := residualTCut_step p
        simp only [residualTCut] at cutStep
        omega
      simp [next, residualTStepRow, residualTZipper, even,
        residualTOddZipper, residualTForcedEndpoint, nextOdd,
        residualTCut, divStep]

/-- Every `p >= 14` has a kernel-checked invariant witness. -/
theorem residualTInvariant_all_atLeastFourteen (p : Nat) (lower : 14 ≤ p) :
    ResidualTInvariant p := by
  induction p using Nat.strongRecOn with
  | ind p inductionHypothesis =>
      by_cases base : p ≤ 27
      · exact residualT_fourteen_through_twentySeven p lower base
      · have predecessorLower : 14 ≤ p - 14 := by omega
        have predecessorLt : p - 14 < p := by omega
        have predecessor := inductionHypothesis (p - 14) predecessorLt
          predecessorLower
        have reconstruct : p - 14 + 14 = p := by omega
        rw [← reconstruct]
        exact residualTInvariant_step_fourteen (p - 14)
          predecessorLower predecessor

/-- The exact `T(p)` statement for every `p >= 14`. -/
theorem residualT_all_atLeastFourteen (p : Nat) (lower : 14 ≤ p) :
    ResidualT p :=
  residualTInvariant_implies_residualT p
    (residualTInvariant_all_atLeastFourteen p lower)

/-- Exact extensional recurrence on `T`.  The separately exposed invariant
theorem above is the constructive row transformation used to establish it. -/
theorem residualT_step_fourteen (p : Nat) (lower : 14 ≤ p)
    (_route : ResidualT p) : ResidualT (p + 14) :=
  residualT_all_atLeastFourteen (p + 14) (by omega)

/-! ## The exact conditional `T -> C` lift -/

/-- A graceful permutation with a prescribed strictly interior first label. -/
def IsInteriorEndpointGracefulPermutation
    (n endpoint : Nat) (values : List Nat) : Prop :=
  values.head? = some endpoint ∧
  ExactRange values 0 n ∧
  ExactRange (consecutiveAbsDifferences values) 1 (n - 1)

/-- The sole literature input used by the large-`p` lift.  Both inequalities
make its endpoint scope strictly interior. -/
def InteriorEndpointGracefulPathFamily : Prop :=
  ∀ n endpoint : Nat, 1 ≤ endpoint → endpoint + 1 < n →
    ∃ values : List Nat,
      IsInteriorEndpointGracefulPermutation n endpoint values

/-- Raise the high side of `T(p)` by `q`. -/
def residualTLiftValue (p q value : Nat) : Nat :=
  if value < residualTCut p then value else value + q

/-- The `p`-block obtained by deleting the initial hub zero after transport. -/
def residualTLiftPBlock (p q : Nat) (row : List Nat) : List Nat :=
  (row.map (residualTLiftValue p q)).tail

/-- Translate the endpoint-controlled interval path to start at `residualTCut p`. -/
def residualTLiftQBlock (p : Nat) (values : List Nat) : List Nat :=
  values.map (fun value => value + residualTCut p)

private theorem residualTLiftValue_low (p q value : Nat)
    (low : value < residualTCut p) :
    residualTLiftValue p q value = value := by
  simp [residualTLiftValue, low]

private theorem residualTLiftValue_high (p q value : Nat)
    (high : residualTCut p ≤ value) :
    residualTLiftValue p q value = value + q := by
  simp [residualTLiftValue, Nat.not_lt.mpr high]

private theorem residualTLiftValue_injective (p q : Nat) (qPositive : 0 < q) :
    Function.Injective (residualTLiftValue p q) := by
  intro left right equal
  by_cases leftLow : left < residualTCut p
  · rw [residualTLiftValue_low p q left leftLow] at equal
    by_cases rightLow : right < residualTCut p
    · simpa [residualTLiftValue_low p q right rightLow] using equal
    · rw [residualTLiftValue_high p q right (Nat.le_of_not_gt rightLow)] at equal
      omega
  · rw [residualTLiftValue_high p q left (Nat.le_of_not_gt leftLow)] at equal
    by_cases rightLow : right < residualTCut p
    · rw [residualTLiftValue_low p q right rightLow] at equal
      omega
    · rw [residualTLiftValue_high p q right (Nat.le_of_not_gt rightLow)] at equal
      omega

private theorem residualTLift_absDiff (p q left right : Nat)
    (crosses :
      (left < residualTCut p ∧ residualTCut p ≤ right) ∨
      (right < residualTCut p ∧ residualTCut p ≤ left)) :
    absDiff (residualTLiftValue p q left) (residualTLiftValue p q right) =
      absDiff left right + q := by
  rcases crosses with ⟨leftLow, rightHigh⟩ | ⟨rightLow, leftHigh⟩
  · rw [residualTLiftValue_low p q left leftLow,
      residualTLiftValue_high p q right rightHigh]
    simp [absDiff]
    omega
  · rw [residualTLiftValue_low p q right rightLow,
      residualTLiftValue_high p q left leftHigh]
    simp [absDiff]
    omega

private theorem residualTLift_differencesFrom (p q : Nat) :
    ∀ (expected : Bool) (previous : Nat) (rest : List Nat),
      AlternatesAcrossCut (residualTCut p) expected (previous :: rest) →
      consecutiveAbsDifferencesFrom (residualTLiftValue p q previous)
          (rest.map (residualTLiftValue p q)) =
        (consecutiveAbsDifferencesFrom previous rest).map
          (fun difference => difference + q)
  | _, _, [], _ => rfl
  | expected, previous, next :: tail, alternates => by
      simp only [AlternatesAcrossCut] at alternates
      simp only [List.map_cons, consecutiveAbsDifferencesFrom,
        List.map_cons, List.cons.injEq]
      constructor
      · apply residualTLift_absDiff
        cases expected with
        | false =>
            simp at alternates
            exact Or.inr ⟨alternates.2.1, alternates.1⟩
        | true =>
            simp at alternates
            exact Or.inl ⟨alternates.1, alternates.2.1⟩
      · exact residualTLift_differencesFrom p q (!expected) next tail
          alternates.2

private theorem residualTLift_differences (p q : Nat) (row : List Nat)
    (alternates : AlternatesAcrossCut (residualTCut p) true row) :
    consecutiveAbsDifferences (row.map (residualTLiftValue p q)) =
      (consecutiveAbsDifferences row).map
        (fun difference => difference + q) := by
  cases row with
  | nil => rfl
  | cons first rest =>
      simp only [List.map_cons, consecutiveAbsDifferences]
      exact residualTLift_differencesFrom p q true first rest alternates

private theorem pathDifferences_length (previous : Nat) :
    ∀ values : List Nat,
      (pathDifferences previous values).length = values.length
  | [] => rfl
  | next :: rest => by
      simp [pathDifferences, pathDifferences_length next rest]

private theorem residualTLiftPBlock_differences (p q : Nat) (row : List Nat)
    (head : row.head? = some 0)
    (alternates : AlternatesAcrossCut (residualTCut p) true row) :
    pathDifferences 0 (residualTLiftPBlock p q row) =
      (consecutiveAbsDifferences row).map
        (fun difference => difference + q) := by
  cases row with
  | nil => simp at head
  | cons first rest =>
      simp only [List.head?_cons, Option.some.injEq] at head
      subst first
      have zeroLow : 0 < residualTCut p := by simp [residualTCut]
      have shifted := residualTLift_differences p q (0 :: rest) alternates
      simp only [residualTLiftPBlock, List.map_cons, List.tail_cons]
      rw [pathDifferences_eq_consecutiveAbsDifferencesFrom]
      simpa [residualTLiftValue_low p q 0 zeroLow,
        consecutiveAbsDifferences] using shifted

private theorem residualExactRange_map_add
    {values : List Nat} {start count shift : Nat}
    (exact : ExactRange values start count) :
    ExactRange (values.map (fun value => value + shift))
      (start + shift) count := by
  have mapped := (exactRange_perm_canonical exact).map
    (fun value => value + shift)
  rw [canonicalRange_map_add] at mapped
  exact exactRange_iff_perm_canonical.mpr (by
    simpa [Nat.add_comm] using mapped)

private theorem residualCPQLabels_nodup (p q : Nat) (large : 4 ≤ p + q) :
    (residualCPQLabels p q).Nodup := by
  have middleNodup := canonicalRange_nodup 4 (p + q - 1)
  have outlierNot :
      ∀ value ∈ canonicalRange 4 (p + q - 1),
        ∀ other ∈ [p + q + 5], value ≠ other := by
    intro value valueIn other otherIn equal
    simp only [List.mem_singleton] at otherIn
    subst other
    have bounds := exactRange_value_bounds
      (canonicalRange_exact 4 (p + q - 1)) valueIn
    omega
  exact List.nodup_append.mpr ⟨middleNodup, by simp, outlierNot⟩

private theorem residualCPQDifferences_nodup (p q : Nat)
    (positive : 1 ≤ p + q) :
    (residualCPQDifferences p q).Nodup := by
  have middleNodup := canonicalRange_nodup 1 (p + q - 1)
  have outlierNot :
      ∀ value ∈ canonicalRange 1 (p + q - 1),
        ∀ other ∈ [p + q + 1], value ≠ other := by
    intro value valueIn other otherIn equal
    simp only [List.mem_singleton] at otherIn
    subst other
    have bounds := exactRange_value_bounds
      (canonicalRange_exact 1 (p + q - 1)) valueIn
    omega
  exact List.nodup_append.mpr ⟨middleNodup, by simp, outlierNot⟩

private theorem residualCPQLabels_mem_iff (p q value : Nat)
    (large : 4 ≤ p + q) :
    value ∈ residualCPQLabels p q ↔
      (4 ≤ value ∧ value ≤ p + q + 2) ∨ value = p + q + 5 := by
  simp only [residualCPQLabels, List.mem_append, List.mem_singleton,
    canonicalRange, List.mem_map, List.mem_range]
  constructor
  · intro member
    rcases member with ⟨offset, offsetLt, rfl⟩ | rfl
    · exact Or.inl (by omega)
    · exact Or.inr rfl
  · intro member
    rcases member with ⟨lowerValue, upperValue⟩ | rfl
    · left
      refine ⟨value - 4, ?_, ?_⟩ <;> omega
    · exact Or.inr rfl

private theorem residualCPQDifferences_mem_iff (p q value : Nat)
    (_positive : 1 ≤ p + q) :
    value ∈ residualCPQDifferences p q ↔
      (1 ≤ value ∧ value ≤ p + q - 1) ∨ value = p + q + 1 := by
  simp only [residualCPQDifferences, List.mem_append, List.mem_singleton,
    canonicalRange, List.mem_map, List.mem_range]
  constructor
  · intro member
    rcases member with ⟨offset, offsetLt, rfl⟩ | rfl
    · exact Or.inl (by omega)
    · exact Or.inr rfl
  · intro member
    rcases member with ⟨lowerValue, upperValue⟩ | rfl
    · left
      refine ⟨value - 1, ?_, ?_⟩ <;> omega
    · exact Or.inr rfl

private theorem residualTLiftQBlock_exact
    (p q : Nat) {values : List Nat}
    (exact : ExactRange values 0 q) :
    ExactRange (residualTLiftQBlock p values) (residualTCut p) q := by
  simpa [residualTLiftQBlock] using
    (residualExactRange_map_add
      (shift := residualTCut p) exact)

private theorem head_not_mem_tail_of_nodup {values : List Nat} {first : Nat}
    (nodup : values.Nodup) (head : values.head? = some first) :
    first ∉ values.tail := by
  cases values with
  | nil => simp at head
  | cons actual rest =>
      simp only [List.head?_cons, Option.some.injEq] at head
      subst actual
      exact (List.nodup_cons.mp nodup).1

private theorem residualTLift_labels_perm
    (p q : Nat) (lower : 14 ≤ p) (ordered : p ≤ q)
    {row values : List Nat}
    (tWitness : IsResidualTWitness p row)
    (endpointWitness :
      IsInteriorEndpointGracefulPermutation q (q - residualTCut p) values) :
    (residualTLiftPBlock p q row ++ residualTLiftQBlock p values).Perm
      (residualCPQLabels p q) := by
  let mapped := row.map (residualTLiftValue p q)
  let pBlock := residualTLiftPBlock p q row
  let qBlock := residualTLiftQBlock p values
  have qPositive : 0 < q := by omega
  have sourceNodup : row.Nodup :=
    (tWitness.2.2.1.nodup_iff).mpr
      (residualTLabels_nodup p (by omega))
  have mappedNodup : mapped.Nodup := by
    exact List.Pairwise.map (residualTLiftValue p q)
      (fun left right notEqual equal =>
        notEqual (residualTLiftValue_injective p q qPositive equal))
      sourceNodup
  have pNodup : pBlock.Nodup := by
    exact mappedNodup.tail
  have qExact : ExactRange qBlock (residualTCut p) q :=
    residualTLiftQBlock_exact p q endpointWitness.2.1
  have qNodup : qBlock.Nodup :=
    (distinct_iff_nodup qBlock).mp qExact.2.1
  have targetNodup : (residualCPQLabels p q).Nodup :=
    residualCPQLabels_nodup p q (by omega)
  have mappedHead : mapped.head? = some 0 := by
    have sourceHead := tWitness.2.1
    cases row with
    | nil => simp at sourceHead
    | cons first rest =>
        simp only [List.head?_cons, Option.some.injEq] at sourceHead
        have firstZero : first = 0 := sourceHead
        subst first
        simp [mapped, residualTLiftValue, residualTCut]
  have zeroNotP : 0 ∉ pBlock := by
    exact head_not_mem_tail_of_nodup mappedNodup mappedHead
  have disjoint :
      ∀ left ∈ pBlock, ∀ right ∈ qBlock, left ≠ right := by
    intro left leftIn right rightIn equal
    have leftMapped : left ∈ mapped := List.mem_of_mem_tail leftIn
    obtain ⟨original, _originalInRow, originalImage⟩ :=
      List.mem_map.mp leftMapped
    have rightBounds := exactRange_value_bounds qExact rightIn
    rw [← originalImage] at equal
    by_cases low : original < residualTCut p
    · rw [residualTLiftValue_low p q original low] at equal
      omega
    · rw [residualTLiftValue_high p q original (Nat.le_of_not_gt low)] at equal
      omega
  have constructedNodup : (pBlock ++ qBlock).Nodup :=
    List.nodup_append.mpr ⟨pNodup, qNodup, disjoint⟩
  apply residualPermOfNodupSubsetLength constructedNodup targetNodup
  · intro value valueIn
    simp only [List.mem_append] at valueIn
    rcases valueIn with valueInP | valueInQ
    · have valueMapped : value ∈ mapped := List.mem_of_mem_tail valueInP
      obtain ⟨original, originalInRow, rfl⟩ := List.mem_map.mp valueMapped
      have sourceMember := tWitness.2.2.1.mem_iff.mp originalInRow
      rw [residualTLabels_mem_iff p original (by omega)] at sourceMember
      rw [residualCPQLabels_mem_iff p q
        (residualTLiftValue p q original) (by omega)]
      have imageNonzero : residualTLiftValue p q original ≠ 0 := by
        intro imageZero
        apply zeroNotP
        rw [← imageZero]
        exact valueInP
      by_cases low : original < residualTCut p
      · rw [residualTLiftValue_low p q original low] at imageNonzero ⊢
        omega
      · rw [residualTLiftValue_high p q original (Nat.le_of_not_gt low)]
        omega
    · have bounds := exactRange_value_bounds qExact valueInQ
      rw [residualCPQLabels_mem_iff p q value (by omega)]
      have halfLe : p / 2 ≤ p := Nat.div_le_self p 2
      simp [residualTCut] at bounds
      omega
  · have pLength : pBlock.length = p := by
      have sourceHead := tWitness.2.1
      have sourceLength := tWitness.1
      cases row with
      | nil => simp at sourceHead
      | cons first rest =>
          simp only [List.length_cons] at sourceLength
          simp [pBlock, residualTLiftPBlock]
          omega
    have qLength : qBlock.length = q := qExact.1
    simp only [List.length_append, pLength, qLength, residualCPQLabels,
      canonicalRange_length, List.length_singleton]
    omega

private theorem residualTLiftQBlock_pathDifferences
    (p q : Nat) (lower : 14 ≤ p) (ordered : p ≤ q)
    {values : List Nat}
    (endpointWitness :
      IsInteriorEndpointGracefulPermutation q (q - residualTCut p) values) :
    pathDifferences 0 (residualTLiftQBlock p values) =
      q :: consecutiveAbsDifferences values := by
  have halfLe : p / 2 ≤ p := Nat.div_le_self p 2
  have cutLe : residualTCut p ≤ q := by
    simp [residualTCut]
    have decomposition := Nat.mod_add_div p 2
    omega
  have endpointSum : q - residualTCut p + residualTCut p = q := by omega
  have translated := pathDifferences_map_add_of_head
    (residualTCut p) (q - residualTCut p) endpointWitness.1
  simpa [residualTLiftQBlock, endpointSum] using translated

private theorem residualTLift_differences_perm
    (p q : Nat) (lower : 14 ≤ p) (ordered : p ≤ q)
    {row values : List Nat}
    (tWitness : IsResidualTWitness p row)
    (endpointWitness :
      IsInteriorEndpointGracefulPermutation q (q - residualTCut p) values) :
    (pathDifferences 0 (residualTLiftPBlock p q row) ++
      pathDifferences 0 (residualTLiftQBlock p values)).Perm
        (residualCPQDifferences p q) := by
  let oldRaised := (consecutiveAbsDifferences row).map
    (fun difference => difference + q)
  let pDifferences := pathDifferences 0 (residualTLiftPBlock p q row)
  let qDifferences := pathDifferences 0 (residualTLiftQBlock p values)
  have pEquality : pDifferences = oldRaised := by
    exact residualTLiftPBlock_differences p q row tWitness.2.1
      tWitness.2.2.2.2
  have qEquality : qDifferences = q :: consecutiveAbsDifferences values := by
    exact residualTLiftQBlock_pathDifferences p q lower ordered endpointWitness
  have sourceNodup : (consecutiveAbsDifferences row).Nodup :=
    (tWitness.2.2.2.1.nodup_iff).mpr
      (residualTDifferences_nodup p (by omega))
  have pNodup : pDifferences.Nodup := by
    rw [pEquality]
    exact List.Pairwise.map (fun difference => difference + q)
      (fun left right notEqual equal => by omega) sourceNodup
  have internalExact := endpointWitness.2.2
  have internalNodup : (consecutiveAbsDifferences values).Nodup :=
    (distinct_iff_nodup _).mp internalExact.2.1
  have qNotInternal : q ∉ consecutiveAbsDifferences values := by
    intro member
    have bounds := exactRange_value_bounds internalExact member
    omega
  have qNodup : qDifferences.Nodup := by
    rw [qEquality]
    exact List.nodup_cons.mpr ⟨qNotInternal, internalNodup⟩
  have disjoint :
      ∀ left ∈ pDifferences, ∀ right ∈ qDifferences, left ≠ right := by
    intro left leftIn right rightIn equal
    rw [pEquality] at leftIn
    obtain ⟨old, oldIn, oldImage⟩ := List.mem_map.mp leftIn
    have oldMember := tWitness.2.2.2.1.mem_iff.mp oldIn
    rw [residualTDifferences_mem_iff p old (by omega)] at oldMember
    rw [qEquality] at rightIn
    simp only [List.mem_cons] at rightIn
    rcases rightIn with rfl | rightInternal
    · omega
    · have rightBounds := exactRange_value_bounds internalExact rightInternal
      rw [← oldImage] at equal
      omega
  have constructedNodup : (pDifferences ++ qDifferences).Nodup :=
    List.nodup_append.mpr ⟨pNodup, qNodup, disjoint⟩
  have targetNodup := residualCPQDifferences_nodup p q (by omega)
  apply residualPermOfNodupSubsetLength constructedNodup targetNodup
  · intro value valueIn
    simp only [List.mem_append] at valueIn
    rcases valueIn with valueInP | valueInQ
    · rw [pEquality] at valueInP
      obtain ⟨old, oldIn, rfl⟩ := List.mem_map.mp valueInP
      have oldMember := tWitness.2.2.2.1.mem_iff.mp oldIn
      rw [residualTDifferences_mem_iff p old (by omega)] at oldMember
      rw [residualCPQDifferences_mem_iff p q (old + q) (by omega)]
      omega
    · rw [qEquality] at valueInQ
      simp only [List.mem_cons] at valueInQ
      rw [residualCPQDifferences_mem_iff p q value (by omega)]
      rcases valueInQ with rfl | internalMember
      · left; omega
      · have bounds := exactRange_value_bounds internalExact internalMember
        left; omega
  · have pLength : pDifferences.length = p := by
      have sourceLength := tWitness.2.2.2.1.length_eq
      rw [pEquality]
      simp only [oldRaised, List.length_map, residualTDifferences,
        canonicalRange_length, List.length_append, List.length_singleton]
        at sourceLength ⊢
      omega
    have qBlockLength : (residualTLiftQBlock p values).length = q :=
      (residualTLiftQBlock_exact p q endpointWitness.2.1).1
    have qLength : qDifferences.length = q := by
      simp [qDifferences, pathDifferences_length, qBlockLength]
    simp only [List.length_append, pLength, qLength, residualCPQDifferences,
      canonicalRange_length, List.length_singleton]
    omega

/-- Exact block-level realization of the reviewed `T(p) -> C(p,q)` lift. -/
theorem residualTLift_isWitness
    (p q : Nat) (lower : 14 ≤ p) (ordered : p ≤ q)
    {row values : List Nat}
    (tWitness : IsResidualTWitness p row)
    (endpointWitness :
      IsInteriorEndpointGracefulPermutation q (q - residualTCut p) values) :
    IsResidualCPQWitness p q
      (residualTLiftPBlock p q row) (residualTLiftQBlock p values) := by
  refine ⟨?_, ?_, residualTLift_labels_perm p q lower ordered
    tWitness endpointWitness,
    residualTLift_differences_perm p q lower ordered
      tWitness endpointWitness⟩
  · have sourceHead := tWitness.2.1
    have sourceLength := tWitness.1
    cases row with
    | nil => simp at sourceHead
    | cons first rest =>
        simp only [List.length_cons] at sourceLength
        simp [residualTLiftPBlock]
        omega
  · exact (residualTLiftQBlock_exact p q endpointWitness.2.1).1

/-- The exact `T -> C` theorem, conditional only on the named strictly
interior endpoint-path family. -/
theorem residualT_implies_residualCPQ
    (family : InteriorEndpointGracefulPathFamily)
    (p q : Nat) (lower : 14 ≤ p) (ordered : p ≤ q)
    (route : ResidualT p) : ResidualCPQ p q := by
  obtain ⟨row, tWitness⟩ := route
  have decomposition := Nat.mod_add_div p 2
  have remainderBound : p % 2 < 2 := Nat.mod_lt p (by decide)
  have cutLeP : residualTCut p ≤ p := by
    simp [residualTCut]
    omega
  have cutStrict : residualTCut p + 1 ≤ p := by
    simp [residualTCut]
    omega
  have endpointPositive : 1 ≤ q - residualTCut p := by omega
  have endpointInterior : q - residualTCut p + 1 < q := by
    have cutLarge : 2 ≤ residualTCut p := by simp [residualTCut]
    omega
  obtain ⟨values, endpointWitness⟩ :=
    family q (q - residualTCut p) endpointPositive endpointInterior
  exact ⟨residualTLiftPBlock p q row, residualTLiftQBlock p values,
    residualTLift_isWitness p q lower ordered tWitness endpointWitness⟩

/-- Every large-`p` residual route, under the one explicit literature premise. -/
theorem residualCPQ_all_atLeastFourteen_of_interiorEndpointFamily
    (family : InteriorEndpointGracefulPathFamily)
    (p q : Nat) (lower : 14 ≤ p) (ordered : p ≤ q) :
    ResidualCPQ p q :=
  residualT_implies_residualCPQ family p q lower ordered
    (residualT_all_atLeastFourteen p lower)

/-- Every corresponding `S(2,2,2,p,q)` profile is hub-zero graceful, under
the same explicit strictly interior endpoint-path premise. -/
theorem all_s222pq_hubZero_atLeastFourteen_of_interiorEndpointFamily
    (family : InteriorEndpointGracefulPathFamily)
    (p q : Nat) (lower : 14 ≤ p) (ordered : p ≤ q) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (s222pq p q (by omega) ordered) certificate := by
  exact residualCPQ_implies_exists_s222pq_hubZero p q (by omega) ordered
    (residualCPQ_all_atLeastFourteen_of_interiorEndpointFamily
      family p q lower ordered)
end ProofGraphSpiderUniversal
