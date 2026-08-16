import ProofGraphSpiderSAT.Semantics

namespace ProofGraphSpiderSAT

open ProofGraphSpiders

theorem member_iff_occurs (value : Nat) : ∀ (values : List Nat),
    Member value values ↔ Occurs value values
  | [] => Iff.intro (fun impossible => impossible) (fun impossible => impossible)
  | _ :: tail => by
      change (value = _ ∨ Member value tail) ↔ (value = _ ∨ Occurs value tail)
      exact or_congr Iff.rfl (member_iff_occurs value tail)

theorem noDuplicates_iff_distinct : ∀ (values : List Nat),
    NoDuplicates values ↔ Distinct values
  | [] => Iff.intro (fun _ => True.intro) (fun _ => True.intro)
  | head :: tail => by
      change ((¬ Member head tail) ∧ NoDuplicates tail) ↔
        ((¬ Occurs head tail) ∧ Distinct tail)
      exact and_congr (not_congr (member_iff_occurs head tail))
        (noDuplicates_iff_distinct tail)

theorem natAt_occurs {values : List Nat} {index : Nat}
    (bounded : index < values.length) : Occurs (natAt values index) values := by
  induction values generalizing index with
  | nil => exact False.elim (Nat.not_lt_zero index bounded)
  | cons head tail inductionHypothesis =>
      cases index with
      | zero => exact Or.inl rfl
      | succ index =>
          exact Or.inr (inductionHypothesis (Nat.lt_of_succ_lt_succ bounded))

theorem natAt_injective_of_distinct : ∀ {values : List Nat},
    Distinct values → ∀ {left right : Nat},
      left < values.length → right < values.length →
      natAt values left = natAt values right → left = right
  | [], _, _, _, impossible, _, _ => False.elim (Nat.not_lt_zero _ impossible)
  | head :: tail, distinct, left, right, leftBound, rightBound, equal => by
      rcases distinct with ⟨headFresh, tailDistinct⟩
      cases left with
      | zero =>
          cases right with
          | zero => rfl
          | succ right =>
              change head = natAt tail right at equal
              have inTail := natAt_occurs
                (values := tail) (index := right)
                (Nat.lt_of_succ_lt_succ rightBound)
              exact False.elim (headFresh (equal ▸ inTail))
      | succ left =>
          cases right with
          | zero =>
              change natAt tail left = head at equal
              have inTail := natAt_occurs
                (values := tail) (index := left)
                (Nat.lt_of_succ_lt_succ leftBound)
              exact False.elim (headFresh (equal.symm ▸ inTail))
          | succ right =>
              exact congrArg Nat.succ (natAt_injective_of_distinct tailDistinct
                (Nat.lt_of_succ_lt_succ leftBound)
                (Nat.lt_of_succ_lt_succ rightBound) equal)

theorem exists_natAt_eq_of_occurs {values : List Nat} {value : Nat}
    (occurrence : Occurs value values) :
    ∃ index, index < values.length ∧ natAt values index = value := by
  induction values with
  | nil => exact False.elim occurrence
  | cons head tail inductionHypothesis =>
      rcases occurrence with equal | inTail
      · exact ⟨0, Nat.zero_lt_succ _, equal.symm⟩
      · rcases inductionHypothesis inTail with ⟨index, bounded, equal⟩
        exact ⟨index + 1, Nat.succ_lt_succ bounded, equal⟩

/-- Ascending naturals `start, ..., start + count - 1`, in Python `range` order. -/
def ascending : Nat → Nat → List Nat
  | _, 0 => []
  | start, Nat.succ count => start :: ascending (start + 1) count

theorem ascending_length (start count : Nat) :
    (ascending start count).length = count := by
  induction count generalizing start with
  | zero => rfl
  | succ count inductionHypothesis =>
      exact congrArg Nat.succ (inductionHypothesis (start + 1))

theorem ascending_member_bounds {start count value : Nat}
    (membership : Member value (ascending start count)) :
    start ≤ value ∧ value < start + count := by
  induction count generalizing start with
  | zero => exact False.elim membership
  | succ count inductionHypothesis =>
      rcases membership with equal | inTail
      · subst value
        exact ⟨Nat.le_refl start,
          Nat.lt_add_of_pos_right (Nat.zero_lt_succ count)⟩
      · have tailBounds := inductionHypothesis inTail
        exact ⟨Nat.le_trans (Nat.le_succ start) tailBounds.1, by
          simpa [Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using tailBounds.2⟩

theorem ascending_contains {start count offset : Nat}
    (bounded : offset < count) :
    Member (start + offset) (ascending start count) := by
  induction count generalizing start offset with
  | zero => exact False.elim (Nat.not_lt_zero offset bounded)
  | succ count inductionHypothesis =>
      cases offset with
      | zero => exact Or.inl rfl
      | succ offset =>
          apply Or.inr
          have inTail := inductionHypothesis (start := start + 1)
            (offset := offset) (Nat.lt_of_succ_lt_succ bounded)
          have equal : start + (offset + 1) = start + 1 + offset := by
            simp [Nat.add_comm, Nat.add_left_comm]
          exact equal ▸ inTail

theorem ascending_noDuplicates (start count : Nat) :
    NoDuplicates (ascending start count) := by
  induction count generalizing start with
  | zero => exact True.intro
  | succ count inductionHypothesis =>
      exact ⟨by
        intro membership
        exact Nat.not_succ_le_self start (ascending_member_bounds membership).1,
        inductionHypothesis (start + 1)⟩

private theorem move_member_front {value : Nat} : ∀ (values : List Nat),
    Member value values → ∃ rest, Reorder values (value :: rest)
  | [], impossible => False.elim impossible
  | head :: tail, membership => by
      rcases membership with equal | inTail
      · subst value
        exact ⟨tail, Reorder.refl (head :: tail)⟩
      · rcases move_member_front tail inTail with ⟨rest, reordered⟩
        exact ⟨head :: rest,
          Reorder.trans (Reorder.cons head reordered)
            (Reorder.swap value head rest)⟩

theorem exactRange_reorder_ascending : ∀ {count : Nat} {values : List Nat}
    {start : Nat}, ExactRange values start count →
      Reorder values (ascending start count)
  | 0, values, _, exact => by
      cases values with
      | nil => exact Reorder.nil
      | cons head tail =>
          exact False.elim (Nat.noConfusion exact.1)
  | Nat.succ count, values, start, exact => by
      have startMember : Member start values :=
        (member_iff_occurs start values).mpr
          (by simpa using exact.2.2 ⟨0, Nat.zero_lt_succ count⟩)
      rcases move_member_front values startMember with ⟨rest, moved⟩
      have restLength : rest.length = count := by
        have lengths := moved.length_eq
        change values.length = rest.length + 1 at lengths
        have equal : count + 1 = rest.length + 1 := exact.1.symm.trans lengths
        exact Nat.add_right_cancel equal.symm
      have restDistinct : Distinct rest := by
        have valuesNoDuplicates : NoDuplicates values :=
          (noDuplicates_iff_distinct values).mpr exact.2.1
        have frontNoDuplicates := moved.noDuplicates_iff.mp valuesNoDuplicates
        exact (noDuplicates_iff_distinct rest).mp frontNoDuplicates.2
      have restCoverage : ∀ offset : Fin count,
          Occurs (start + 1 + offset.val) rest := by
        intro offset
        have covered : Occurs (start + (offset.val + 1)) values :=
          exact.2.2 offset.succ
        have memberValues := (member_iff_occurs _ _).mpr covered
        have memberFront := (moved.member_iff _).mp memberValues
        rcases memberFront with equalStart | memberRest
        · have greater : start < start + (offset.val + 1) :=
            Nat.lt_add_of_pos_right (Nat.zero_lt_succ offset.val)
          exact False.elim (Nat.ne_of_gt greater equalStart)
        · have equal : start + (offset.val + 1) = start + 1 + offset.val := by
            simp [Nat.add_comm, Nat.add_left_comm]
          exact (member_iff_occurs _ _).mp (equal ▸ memberRest)
      have restExact : ExactRange rest (start + 1) count :=
        ⟨restLength, restDistinct, restCoverage⟩
      have tailReorder := exactRange_reorder_ascending restExact
      exact Reorder.trans moved (Reorder.cons start tailReorder)

theorem exactRange_value_bounds {values : List Nat} {start count value : Nat}
    (exact : ExactRange values start count) (membership : Member value values) :
    start ≤ value ∧ value < start + count := by
  have reordered := exactRange_reorder_ascending exact
  exact ascending_member_bounds ((reordered.member_iff value).mp membership)

end ProofGraphSpiderSAT
