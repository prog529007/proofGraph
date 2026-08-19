import ProofGraphSpiderUniversal.HubZeroReduction

/-!
# Reusable arithmetic and exact-range lemmas for Safe-Zone assembly

This module proves representation lemmas needed by the Safe Zone construction.
It deliberately does not assert `SafeZoneAssemblyObligation`: the parity
constructor and the final graph-index assembly remain separate proof layers.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Bridge the campaign's constructive list predicates to `List.Perm` -/

theorem occurs_iff_mem (value : Nat) (values : List Nat) :
    Occurs value values ↔ value ∈ values := by
  induction values with
  | nil => simp [Occurs]
  | cons head tail inductionHypothesis =>
      simp only [Occurs, List.mem_cons, inductionHypothesis]

theorem distinct_iff_nodup (values : List Nat) :
    Distinct values ↔ values.Nodup := by
  induction values with
  | nil => simp [Distinct]
  | cons head tail inductionHypothesis =>
      simp only [Distinct, List.nodup_cons, occurs_iff_mem, inductionHypothesis]

private theorem perm_of_nodup_subset_length :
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
        perm_of_nodup_subset_length tailNodup erasedNodup tailSubset
          erasedLength.symm
      exact (tailPermutation.cons head).trans
        (List.perm_cons_erase headInRight).symm

def canonicalRange (start count : Nat) : List Nat :=
  (List.range count).map fun offset => start + offset

theorem canonicalRange_length (start count : Nat) :
    (canonicalRange start count).length = count := by
  simp [canonicalRange]

theorem canonicalRange_nodup (start count : Nat) :
    (canonicalRange start count).Nodup := by
  unfold canonicalRange
  exact List.Pairwise.map (fun offset => start + offset)
    (fun _ _ notEqual equal => notEqual (Nat.add_left_cancel equal))
    List.nodup_range

theorem canonicalRange_exact (start count : Nat) :
    ExactRange (canonicalRange start count) start count := by
  refine ⟨canonicalRange_length start count,
    (distinct_iff_nodup _).2 (canonicalRange_nodup start count), ?_⟩
  intro offset
  apply (occurs_iff_mem _ _).2
  simp [canonicalRange, offset.isLt]

theorem exactRange_perm_canonical {values : List Nat} {start count : Nat}
    (exact : ExactRange values start count) :
    values.Perm (canonicalRange start count) := by
  have canonicalSubset : canonicalRange start count ⊆ values := by
    intro value valueInCanonical
    simp only [canonicalRange, List.mem_map, List.mem_range] at valueInCanonical
    obtain ⟨offset, offsetLt, rfl⟩ := valueInCanonical
    exact (occurs_iff_mem _ _).1 (exact.2.2 ⟨offset, offsetLt⟩)
  exact (perm_of_nodup_subset_length
      (canonicalRange_nodup start count)
      ((distinct_iff_nodup _).1 exact.2.1)
      canonicalSubset
      ((canonicalRange_length start count).trans exact.1.symm)).symm

theorem exactRange_of_perm {left right : List Nat} {start count : Nat}
    (permutation : left.Perm right) (exact : ExactRange left start count) :
    ExactRange right start count := by
  refine ⟨permutation.length_eq.symm.trans exact.1,
    (distinct_iff_nodup _).2
      ((permutation.nodup_iff).mp ((distinct_iff_nodup _).1 exact.2.1)), ?_⟩
  intro offset
  apply (occurs_iff_mem _ _).2
  exact permutation.mem_iff.mp ((occurs_iff_mem _ _).1 (exact.2.2 offset))

theorem exactRange_iff_perm_canonical {values : List Nat} {start count : Nat} :
    ExactRange values start count ↔
      values.Perm (canonicalRange start count) := by
  constructor
  · exact exactRange_perm_canonical
  · intro permutation
    exact exactRange_of_perm permutation.symm (canonicalRange_exact start count)

theorem exactRange_value_bounds {values : List Nat} {start count value : Nat}
    (exact : ExactRange values start count) (member : value ∈ values) :
    start ≤ value ∧ value < start + count := by
  have canonicalMember : value ∈ canonicalRange start count :=
    (exactRange_perm_canonical exact).mem_iff.mp member
  simp only [canonicalRange, List.mem_map, List.mem_range] at canonicalMember
  obtain ⟨offset, offsetLt, rfl⟩ := canonicalMember
  omega

theorem exactRange_zero_value_le {values : List Nat} {count value : Nat}
    (exact : ExactRange values 0 count) (member : value ∈ values) :
    value < count := by
  simpa using (exactRange_value_bounds exact member).2

/-! ## Absolute-difference and affine transport facts -/

theorem absDiff_add_left (hub left right : Nat) :
    absDiff (hub + left) (hub + right) = absDiff left right := by
  unfold absDiff
  omega

theorem absDiff_sub_left_of_le {hub left right : Nat}
    (leftLe : left ≤ hub) (rightLe : right ≤ hub) :
    absDiff (hub - left) (hub - right) = absDiff left right := by
  unfold absDiff
  omega

theorem transport_hubBelow_preserves_absDiff (hub left right : Nat) :
    absDiff
        (transportResidualLabel .hubBelow hub left)
        (transportResidualLabel .hubBelow hub right) =
      absDiff left right := by
  exact absDiff_add_left hub left right

theorem transport_hubAbove_preserves_absDiff {hub left right : Nat}
    (leftLe : left ≤ hub) (rightLe : right ≤ hub) :
    absDiff
        (transportResidualLabel .hubAbove hub left)
        (transportResidualLabel .hubAbove hub right) =
      absDiff left right := by
  exact absDiff_sub_left_of_le leftLe rightLe

theorem transport_zero (side : SafeZoneSide) (hub : Nat) :
    transportResidualLabel side hub 0 = hub := by
  cases side <;> simp [transportResidualLabel]

/-! ## Frozen graph-layout fact -/

theorem sixEdges_eq_residualEdges_append_primary (spider : SixArmSpider) :
    spider.edges =
      (residualFive spider).edges ++
        armEdges (residualFive spider).vertexCount spider.l5 := by
  have primaryStart :
      1 + spider.l0 + spider.l1 + spider.l2 + spider.l3 + spider.l4 =
        (residualFive spider).vertexCount := by
    simp [residualFive, FiveArmSpider.vertexCount,
      FiveArmSpider.edgeCount, FiveArmSpider.armLengths]
    omega
  rw [← primaryStart]
  simp [SixArmSpider.edges, FiveArmSpider.edges, residualFive,
    List.append_assoc]

end ProofGraphSpiderUniversal
