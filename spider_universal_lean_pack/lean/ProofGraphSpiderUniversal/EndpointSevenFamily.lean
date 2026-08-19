import ProofGraphSpiderUniversal.EndpointTenFamily

/-!
# A constructive endpoint-seven graceful-permutation family

This module supplies the fixed endpoint used by the odd exceptional
`C(p,q)` constructor.  Its unbounded step is a fifteen-label Walecki block;
the only finite data are the fifteen base permutations of lengths `8..22`.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-- A graceful permutation of `0,...,n-1` whose first entry is exactly `7`. -/
def IsEndpointSevenGracefulPermutation (n : Nat) (values : List Nat) : Prop :=
  values.head? = some 7 ∧
  ExactRange values 0 n ∧
  ExactRange (consecutiveAbsDifferences values) 1 (n - 1)

/-- The exact endpoint-seven scope consumed by the odd `C(p,q)` tails. -/
def EndpointSevenGracefulFamily : Prop :=
  ∀ n : Nat, 8 ≤ n →
    ∃ values : List Nat, IsEndpointSevenGracefulPermutation n values

/-! ## One fixed-width Walecki block -/

/-- The fifteen-label endpoint-seven Walecki prefix. -/
def endpointSevenPrefix (n : Nat) : List Nat :=
  pairSequence
      (fun offset => 7 - offset)
      (fun offset => n - 7 + offset)
      0 7 ++
    [0]

theorem endpointSevenPrefix_length (n : Nat) :
    (endpointSevenPrefix n).length = 15 := by
  simp [endpointSevenPrefix, pairSequence_length]

theorem endpointSevenPrefix_head (n : Nat) :
    (endpointSevenPrefix n).head? = some 7 := by
  simp [endpointSevenPrefix, pairSequence]

theorem endpointSevenPrefix_last (n : Nat) :
    (endpointSevenPrefix n).getLast? = some 0 := by
  simp [endpointSevenPrefix]

theorem endpointSevenPrefix_differences (n : Nat) (room : 14 ≤ n) :
    consecutiveAbsDifferences (endpointSevenPrefix n) =
      canonicalRange (n - 14) 14 := by
  have enumeration := endpointTenPairSequence_consecutive (n - 14) 0 7
  have expected :
      pairSequence
          (fun index => n - 14 + 2 * index)
          (fun index => n - 14 + 2 * index + 1)
          0 7 =
        canonicalRange (n - 14) 14 := by
    simpa using enumeration
  rw [← expected]
  simp [endpointSevenPrefix, pairSequence, consecutiveAbsDifferences,
    consecutiveAbsDifferencesFrom, absDiff]
  all_goals omega

theorem endpointSevenPrefix_labels (n : Nat) (_room : 14 ≤ n) :
    (endpointSevenPrefix n).Perm
      (canonicalRange 0 8 ++ canonicalRange (n - 7) 7) := by
  let lowDescending := (canonicalRange 1 7).reverse
  let high := canonicalRange (n - 7) 7
  have separated := pairSequence_perm_sampled
    (fun offset => 7 - offset)
    (fun offset => n - 7 + offset) 0 7
  have lowIdentity :
      sampledSequence (fun offset => 7 - offset) 0 7 =
        lowDescending := by
    simpa [lowDescending] using endpointTenSampledDescending 0 7
  have highIdentity :
      sampledSequence (fun offset => n - 7 + offset) 0 7 = high := by
    simpa [high] using sampledSequence_add (n - 7) 0 7
  rw [lowIdentity, highIdentity] at separated
  have withTail := separated.append_right [0]
  have reordered :
      (lowDescending ++ high ++ [0]).Perm
        ((lowDescending ++ [0]) ++ high) := by
    simpa [List.append_assoc] using
      endpointTenPerm_swap_suffix lowDescending high [0]
  have lowPermutation :
      (lowDescending ++ [0]).Perm (canonicalRange 0 8) := by
    have reverseMove :
        (lowDescending ++ [0]).Perm (canonicalRange 1 7 ++ [0]) :=
      (List.reverse_perm _).append_right _
    have rotateMove :
        (canonicalRange 1 7 ++ [0]).Perm
          ([0] ++ canonicalRange 1 7) := List.perm_append_comm
    have rangeIdentity :
        [0] ++ canonicalRange 1 7 = canonicalRange 0 8 := by
      change canonicalRange 0 1 ++ canonicalRange 1 7 = _
      exact canonicalRange_append 0 1 7
    rw [← rangeIdentity]
    exact reverseMove.trans rotateMove
  have completed := (withTail.trans reordered).trans
    (lowPermutation.append_right high)
  change
    (pairSequence
        (fun offset => 7 - offset)
        (fun offset => n - 7 + offset)
        0 7 ++ [0]).Perm
      (canonicalRange 0 8 ++ canonicalRange (n - 7) 7)
  simpa [high] using completed

/-! ## Kernel-checked base interval -/

/-- Direct fixed-head-seven witnesses for every length `8..22`. -/
def endpointSevenBaseCertificate : Nat → List Nat
  | 8 => [7, 0, 6, 1, 5, 2, 4, 3]
  | 9 => [7, 0, 8, 2, 4, 5, 1, 6, 3]
  | 10 => [7, 4, 5, 3, 9, 0, 8, 1, 6, 2]
  | 11 => [7, 4, 6, 5, 1, 10, 0, 8, 3, 9, 2]
  | 12 => [7, 4, 6, 5, 9, 2, 8, 3, 11, 0, 10, 1]
  | 13 => [7, 4, 8, 6, 5, 10, 2, 9, 3, 12, 0, 11, 1]
  | 14 => [7, 4, 8, 9, 2, 10, 0, 13, 1, 12, 3, 5, 11, 6]
  | 15 => [7, 4, 9, 5, 6, 8, 14, 0, 13, 1, 12, 2, 11, 3, 10]
  | 16 => [7, 11, 6, 8, 5, 12, 4, 10, 9, 0, 15, 1, 14, 2, 13, 3]
  | 17 => [7, 11, 6, 9, 8, 10, 4, 14, 2, 13, 5, 12, 3, 16, 0, 15, 1]
  | 18 => [7, 12, 6, 10, 9, 11, 8, 1, 17, 0, 15, 3, 16, 2, 13, 5, 14, 4]
  | 19 => [7, 12, 6, 10, 9, 11, 14, 3, 15, 5, 13, 4, 17, 0, 18, 2, 16, 1, 8]
  | 20 => [7, 13, 8, 11, 9, 10, 6, 16, 2, 15, 3, 14, 5, 12, 4, 19, 0, 18, 1, 17]
  | 21 => [7, 13, 8, 11, 15, 6, 14, 12, 5, 16, 4, 17, 3, 18, 2, 19, 1, 20, 0, 10, 9]
  | 22 => [7, 14, 8, 12, 9, 10, 15, 6, 17, 5, 13, 11, 1, 21, 0, 19, 4, 18, 2, 20, 3, 16]
  | _ => []

theorem endpointSevenBaseCertificate_isGraceful (n : Nat)
    (lower : 8 ≤ n) (upper : n ≤ 22) :
    IsEndpointSevenGracefulPermutation n
      (endpointSevenBaseCertificate n) := by
  have cases :
      n = 8 ∨ n = 9 ∨ n = 10 ∨ n = 11 ∨ n = 12 ∨
      n = 13 ∨ n = 14 ∨ n = 15 ∨ n = 16 ∨ n = 17 ∨
      n = 18 ∨ n = 19 ∨ n = 20 ∨ n = 21 ∨ n = 22 := by
    omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
      checkExactRange_sound _ _ _ rfl⟩

/-! ## Reflection and the unbounded extension -/

/-- Reflect a permutation of `0,...,n-1` in the midpoint of its label range. -/
def endpointSevenReflect (n : Nat) (values : List Nat) : List Nat :=
  values.map (fun value => n - 1 - value)

theorem endpointSevenReflect_canonical (n : Nat) :
    (canonicalRange 0 n).map (fun value => n - 1 - value) =
      (canonicalRange 0 n).reverse := by
  have reversed := @List.reverse_range' (s := 0) (n := n)
  rw [← List.range_eq_range'] at reversed
  simpa [canonicalRange] using reversed.symm

theorem endpointSevenReflect_labels_exact
    {n : Nat} {values : List Nat}
    (labelsExact : ExactRange values 0 n) :
    ExactRange (endpointSevenReflect n values) 0 n := by
  have mapped := (exactRange_perm_canonical labelsExact).map
    (fun value => n - 1 - value)
  rw [endpointSevenReflect_canonical] at mapped
  have permutation :
      (endpointSevenReflect n values).Perm (canonicalRange 0 n) := by
    exact mapped.trans (List.reverse_perm _)
  exact exactRange_iff_perm_canonical.mpr permutation

theorem endpointSevenDifferencesFrom_reflect
    (hub previous : Nat) (previousLe : previous ≤ hub) :
    ∀ values : List Nat,
      (∀ value ∈ values, value ≤ hub) →
      consecutiveAbsDifferencesFrom (hub - previous)
          (values.map (fun value => hub - value)) =
        consecutiveAbsDifferencesFrom previous values
  | [], _ => rfl
  | next :: rest, bounded => by
      have nextLe : next ≤ hub := bounded next (by simp)
      have restBounded : ∀ value ∈ rest, value ≤ hub := by
        intro value member
        exact bounded value (by simp [member])
      simp only [List.map_cons, consecutiveAbsDifferencesFrom,
        List.cons.injEq]
      constructor
      · exact absDiff_sub_left_of_le previousLe nextLe
      · exact endpointSevenDifferencesFrom_reflect hub next nextLe rest
          restBounded

theorem endpointSevenReflect_differences
    {n : Nat} {values : List Nat}
    (labelsExact : ExactRange values 0 n) :
    consecutiveAbsDifferences (endpointSevenReflect n values) =
      consecutiveAbsDifferences values := by
  cases values with
  | nil => rfl
  | cons first rest =>
      have firstLt : first < n :=
        exactRange_zero_value_le labelsExact (by simp)
      have bounded : ∀ value ∈ rest, value ≤ n - 1 := by
        intro value member
        have valueLt : value < n :=
          exactRange_zero_value_le labelsExact (by simp [member])
        omega
      simp only [endpointSevenReflect, List.map_cons,
        consecutiveAbsDifferences]
      exact endpointSevenDifferencesFrom_reflect (n - 1) first
        (by omega) rest bounded

/-- The reflected suffix property required after a fifteen-label prefix. -/
def IsEndpointSevenResidualPermutation (length : Nat)
    (values : List Nat) : Prop :=
  values.head? = some (length - 8) ∧
  ExactRange values 0 length ∧
  ExactRange (consecutiveAbsDifferences values) 1 (length - 1)

theorem endpointSevenReflect_isResidual
    (n : Nat) (lower : 8 ≤ n) {values : List Nat}
    (graceful : IsEndpointSevenGracefulPermutation n values) :
    IsEndpointSevenResidualPermutation n
      (endpointSevenReflect n values) := by
  refine ⟨?_, endpointSevenReflect_labels_exact graceful.2.1, ?_⟩
  have head := graceful.1
  · cases values with
    | nil => simp at head
    | cons first rest =>
        simp only [List.head?_cons, Option.some.injEq] at head
        subst first
        simp [endpointSevenReflect]
        omega
  · rw [endpointSevenReflect_differences graceful.2.1]
    exact graceful.2.2

/-- Translate a reflected residual into the middle label interval. -/
def endpointSevenTranslate (values : List Nat) : List Nat :=
  values.map (fun value => value + 8)

/-- Attach one fifteen-label Walecki prefix to a translated residual. -/
def endpointSevenAssemble (n : Nat) (residual : List Nat) : List Nat :=
  endpointSevenPrefix n ++ endpointSevenTranslate residual

theorem endpointSevenTranslate_labels_exact
    {length : Nat} {values : List Nat}
    (labelsExact : ExactRange values 0 length) :
    ExactRange (endpointSevenTranslate values) 8 length := by
  have mapped := (exactRange_perm_canonical labelsExact).map
    (fun value => value + 8)
  rw [canonicalRange_map_add] at mapped
  have permutation :
      (endpointSevenTranslate values).Perm (canonicalRange 8 length) := by
    simpa [endpointSevenTranslate, Nat.add_comm] using mapped
  exact exactRange_iff_perm_canonical.mpr permutation

theorem endpointSevenTranslate_differences (values : List Nat) :
    consecutiveAbsDifferences (endpointSevenTranslate values) =
      consecutiveAbsDifferences values := by
  exact consecutiveAbsDifferences_map_add 8 values

theorem endpointSevenTranslate_head
    {length : Nat} {values : List Nat}
    (lower : 8 ≤ length)
    (head : values.head? = some (length - 8)) :
    (endpointSevenTranslate values).head? = some length := by
  cases values with
  | nil => simp at head
  | cons first rest =>
      simp only [List.head?_cons, Option.some.injEq] at head
      subst first
      simp [endpointSevenTranslate]
      omega

theorem endpointSevenAssemble_isGraceful
    (n residualLength : Nat)
    (decomposition : n = 15 + residualLength)
    (residualLower : 8 ≤ residualLength)
    {residual : List Nat}
    (residualGraceful :
      IsEndpointSevenResidualPermutation residualLength residual) :
    IsEndpointSevenGracefulPermutation n
      (endpointSevenAssemble n residual) := by
  have prefixRoom : 14 ≤ n := by omega
  have prefixLabels := endpointSevenPrefix_labels n prefixRoom
  have prefixDifferences := endpointSevenPrefix_differences n prefixRoom
  have suffixLabels := endpointSevenTranslate_labels_exact
    residualGraceful.2.1
  have suffixDifferences :
      ExactRange
        (consecutiveAbsDifferences (endpointSevenTranslate residual))
        1 (residualLength - 1) := by
    rw [endpointSevenTranslate_differences]
    exact residualGraceful.2.2
  have suffixHead := endpointSevenTranslate_head residualLower
    residualGraceful.1
  refine ⟨?_, ?_, ?_⟩
  · simp [endpointSevenAssemble, endpointSevenPrefix_head]
  · let low := canonicalRange 0 8
    let middle := canonicalRange 8 residualLength
    let high := canonicalRange (n - 7) 7
    have prefixPermutation :
        (endpointSevenPrefix n).Perm (low ++ high) := by
      simpa [low, high] using prefixLabels
    have suffixPermutation :
        (endpointSevenTranslate residual).Perm middle := by
      exact exactRange_perm_canonical suffixLabels
    have separated := prefixPermutation.append suffixPermutation
    have reordered :
        (low ++ high ++ middle).Perm (low ++ middle ++ high) :=
      endpointTenPerm_swap_suffix low high middle
    have lowMiddle :
        low ++ middle = canonicalRange 0 (8 + residualLength) := by
      simpa [low, middle] using canonicalRange_append 0 8 residualLength
    have highStart : 8 + residualLength = n - 7 := by omega
    have allLabels :
        low ++ middle ++ high = canonicalRange 0 n := by
      rw [lowMiddle]
      have appended := canonicalRange_append 0 (8 + residualLength) 7
      have total : 8 + residualLength + 7 = n := by omega
      rw [total] at appended
      simpa [high, highStart] using appended
    have permutation := separated.trans reordered
    rw [allLabels] at permutation
    exact exactRange_iff_perm_canonical.mpr permutation
  · have joined := endpointTenDifferences_append_of_ends
      (endpointSevenPrefix_last n) suffixHead
    have joinIdentity : absDiff 0 residualLength = residualLength := by
      simp [absDiff]
    rw [joinIdentity] at joined
    rw [endpointSevenAssemble, joined]
    let low := consecutiveAbsDifferences (endpointSevenTranslate residual)
    let join := [residualLength]
    let high := consecutiveAbsDifferences (endpointSevenPrefix n)
    have lowExact : ExactRange low 1 (residualLength - 1) :=
      suffixDifferences
    have joinStart : 1 + (residualLength - 1) = residualLength := by
      omega
    have joinExact : ExactRange join (1 + (residualLength - 1)) 1 := by
      rw [joinStart]
      simpa [join, canonicalRange] using canonicalRange_exact residualLength 1
    have highStart :
        1 + (residualLength - 1) + 1 = n - 14 := by omega
    have highExact :
        ExactRange high (1 + (residualLength - 1) + 1) 14 := by
      rw [highStart]
      dsimp [high]
      rw [prefixDifferences]
      exact canonicalRange_exact (n - 14) 14
    have orderedLow := exactRange_append_consecutive lowExact joinExact
    have ordered := exactRange_append_consecutive orderedLow highExact
    have reordered := endpointTenPerm_reverse_three high join low
    have total : residualLength - 1 + 1 + 14 = n - 1 := by omega
    rw [total] at ordered
    exact exactRange_of_perm reordered.symm (by
      simpa [low, join, high, List.append_assoc] using ordered)

/-! ## Closed endpoint-seven family -/

/-- Constructive closure for every admissible endpoint-seven length. -/
theorem endpointSevenGracefulFamily_closed : EndpointSevenGracefulFamily := by
  intro n
  induction n using Nat.strongRecOn with
  | ind n inductionHypothesis =>
      intro lower
      by_cases base : n ≤ 22
      · exact ⟨endpointSevenBaseCertificate n,
          endpointSevenBaseCertificate_isGraceful n lower base⟩
      have large : 23 ≤ n := by omega
      let residualLength := n - 15
      have residualLower : 8 ≤ residualLength := by
        simp [residualLength]
        omega
      have residualLt : residualLength < n := by
        simp [residualLength]
        omega
      obtain ⟨values, graceful⟩ :=
        inductionHypothesis residualLength residualLt residualLower
      let residual := endpointSevenReflect residualLength values
      have residualGraceful :
          IsEndpointSevenResidualPermutation residualLength residual := by
        exact endpointSevenReflect_isResidual residualLength residualLower
          graceful
      refine ⟨endpointSevenAssemble n residual, ?_⟩
      exact endpointSevenAssemble_isGraceful n residualLength
        (by simp [residualLength]; omega) residualLower residualGraceful

end ProofGraphSpiderUniversal
