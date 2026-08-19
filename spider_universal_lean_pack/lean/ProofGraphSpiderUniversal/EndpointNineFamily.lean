import ProofGraphSpiderUniversal.EndpointSevenFamily
import ProofGraphSpiderUniversal.ShiftedTwoTwoCompletion

/-!
# A constructive endpoint-nine graceful-permutation family

This module closes the exact endpoint-nine premise used by the shifted
`S(2,2,e)` start-three construction.  Its unbounded step is a nineteen-label
Walecki block; the only finite data are the nineteen base permutations of
lengths `10..28`.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## One fixed-width Walecki block -/

/-- The nineteen-label endpoint-nine Walecki prefix. -/
def endpointNinePrefix (n : Nat) : List Nat :=
  pairSequence
      (fun offset => 9 - offset)
      (fun offset => n - 9 + offset)
      0 9 ++
    [0]

theorem endpointNinePrefix_length (n : Nat) :
    (endpointNinePrefix n).length = 19 := by
  simp [endpointNinePrefix, pairSequence_length]

theorem endpointNinePrefix_head (n : Nat) :
    (endpointNinePrefix n).head? = some 9 := by
  simp [endpointNinePrefix, pairSequence]

theorem endpointNinePrefix_last (n : Nat) :
    (endpointNinePrefix n).getLast? = some 0 := by
  simp [endpointNinePrefix]

theorem endpointNinePrefix_differences (n : Nat) (room : 18 ≤ n) :
    consecutiveAbsDifferences (endpointNinePrefix n) =
      canonicalRange (n - 18) 18 := by
  have enumeration := endpointTenPairSequence_consecutive (n - 18) 0 9
  have expected :
      pairSequence
          (fun index => n - 18 + 2 * index)
          (fun index => n - 18 + 2 * index + 1)
          0 9 =
        canonicalRange (n - 18) 18 := by
    simpa using enumeration
  rw [← expected]
  simp [endpointNinePrefix, pairSequence, consecutiveAbsDifferences,
    consecutiveAbsDifferencesFrom, absDiff]
  all_goals omega

theorem endpointNinePrefix_labels (n : Nat) (_room : 18 ≤ n) :
    (endpointNinePrefix n).Perm
      (canonicalRange 0 10 ++ canonicalRange (n - 9) 9) := by
  let lowDescending := (canonicalRange 1 9).reverse
  let high := canonicalRange (n - 9) 9
  have separated := pairSequence_perm_sampled
    (fun offset => 9 - offset)
    (fun offset => n - 9 + offset) 0 9
  have lowIdentity :
      sampledSequence (fun offset => 9 - offset) 0 9 =
        lowDescending := by
    simpa [lowDescending] using endpointTenSampledDescending 0 9
  have highIdentity :
      sampledSequence (fun offset => n - 9 + offset) 0 9 = high := by
    simpa [high] using sampledSequence_add (n - 9) 0 9
  rw [lowIdentity, highIdentity] at separated
  have withTail := separated.append_right [0]
  have reordered :
      (lowDescending ++ high ++ [0]).Perm
        ((lowDescending ++ [0]) ++ high) := by
    simpa [List.append_assoc] using
      endpointTenPerm_swap_suffix lowDescending high [0]
  have lowPermutation :
      (lowDescending ++ [0]).Perm (canonicalRange 0 10) := by
    have reverseMove :
        (lowDescending ++ [0]).Perm (canonicalRange 1 9 ++ [0]) :=
      (List.reverse_perm _).append_right _
    have rotateMove :
        (canonicalRange 1 9 ++ [0]).Perm
          ([0] ++ canonicalRange 1 9) := List.perm_append_comm
    have rangeIdentity :
        [0] ++ canonicalRange 1 9 = canonicalRange 0 10 := by
      change canonicalRange 0 1 ++ canonicalRange 1 9 = _
      exact canonicalRange_append 0 1 9
    rw [← rangeIdentity]
    exact reverseMove.trans rotateMove
  have completed := (withTail.trans reordered).trans
    (lowPermutation.append_right high)
  change
    (pairSequence
        (fun offset => 9 - offset)
        (fun offset => n - 9 + offset)
        0 9 ++ [0]).Perm
      (canonicalRange 0 10 ++ canonicalRange (n - 9) 9)
  simpa [high] using completed

/-! ## Kernel-checked base interval -/

/-- Direct fixed-head-nine witnesses for every length `10..28`. -/
def endpointNineBaseCertificate : Nat → List Nat
  | 10 => [9, 0, 8, 1, 7, 2, 6, 3, 5, 4]
  | 11 => [9, 0, 10, 2, 8, 1, 6, 3, 7, 5, 4]
  | 12 => [9, 0, 11, 1, 8, 2, 10, 5, 6, 4, 7, 3]
  | 13 => [9, 0, 12, 1, 11, 3, 10, 4, 8, 6, 7, 2, 5]
  | 14 => [9, 0, 13, 1, 12, 2, 10, 3, 8, 5, 11, 7, 6, 4]
  | 15 => [9, 0, 14, 1, 13, 2, 12, 4, 11, 5, 10, 8, 7, 3, 6]
  | 16 => [9, 0, 15, 1, 14, 2, 13, 3, 11, 4, 10, 7, 12, 8, 6, 5]
  | 17 => [9, 0, 16, 1, 15, 2, 14, 3, 13, 5, 12, 6, 11, 10, 8, 4, 7]
  | 18 => [9, 0, 17, 1, 16, 2, 15, 3, 14, 4, 12, 5, 11, 7, 6, 8, 13, 10]
  | 19 => [9, 18, 0, 17, 1, 16, 2, 15, 3, 14, 4, 12, 5, 11, 7, 6, 8, 13, 10]
  | 20 => [9, 19, 0, 18, 1, 17, 2, 16, 3, 15, 4, 13, 5, 12, 6, 11, 14, 10, 8, 7]
  | 21 => [9, 20, 0, 19, 1, 18, 2, 17, 3, 16, 4, 14, 5, 13, 6, 12, 15, 10, 8, 7, 11]
  | 22 => [9, 21, 0, 20, 1, 19, 2, 18, 3, 17, 4, 15, 5, 14, 6, 13, 7, 10, 8, 12, 11, 16]
  | 23 => [9, 22, 0, 21, 1, 20, 2, 19, 3, 18, 4, 16, 5, 15, 6, 14, 7, 13, 17, 12, 10, 11, 8]
  | 24 => [9, 23, 0, 22, 1, 21, 2, 20, 3, 19, 4, 17, 5, 16, 6, 15, 7, 14, 18, 12, 10, 11, 8, 13]
  | 25 => [9, 24, 0, 23, 1, 22, 2, 21, 3, 20, 4, 18, 5, 17, 6, 16, 7, 15, 8, 12, 14, 19, 13, 10, 11]
  | 26 => [9, 25, 0, 24, 1, 23, 2, 22, 3, 21, 4, 19, 5, 18, 6, 17, 7, 16, 8, 15, 20, 14, 10, 13, 11, 12]
  | 27 => [9, 26, 0, 25, 1, 24, 2, 23, 3, 22, 4, 20, 5, 19, 6, 18, 7, 17, 8, 16, 11, 15, 21, 14, 12, 13, 10]
  | 28 => [9, 27, 0, 26, 1, 25, 2, 24, 3, 23, 4, 21, 5, 20, 6, 19, 7, 18, 8, 17, 10, 15, 11, 12, 14, 22, 16, 13]
  | _ => []

theorem endpointNineBaseCertificate_isGraceful (n : Nat)
    (lower : 10 ≤ n) (upper : n ≤ 28) :
    IsInteriorEndpointGracefulPermutation n 9
      (endpointNineBaseCertificate n) := by
  have cases :
      n = 10 ∨ n = 11 ∨ n = 12 ∨ n = 13 ∨ n = 14 ∨
      n = 15 ∨ n = 16 ∨ n = 17 ∨ n = 18 ∨ n = 19 ∨
      n = 20 ∨ n = 21 ∨ n = 22 ∨ n = 23 ∨ n = 24 ∨
      n = 25 ∨ n = 26 ∨ n = 27 ∨ n = 28 := by
    omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl <;>
    exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
      checkExactRange_sound _ _ _ rfl⟩

/-! ## Reflection and the unbounded extension -/

/-- Reflect a permutation of `0,...,n-1` in the midpoint of its label range. -/
def endpointNineReflect (n : Nat) (values : List Nat) : List Nat :=
  values.map (fun value => n - 1 - value)

theorem endpointNineReflect_labels_exact
    {n : Nat} {values : List Nat}
    (labelsExact : ExactRange values 0 n) :
    ExactRange (endpointNineReflect n values) 0 n := by
  simpa [endpointNineReflect, endpointSevenReflect] using
    endpointSevenReflect_labels_exact labelsExact

theorem endpointNineReflect_differences
    {n : Nat} {values : List Nat}
    (labelsExact : ExactRange values 0 n) :
    consecutiveAbsDifferences (endpointNineReflect n values) =
      consecutiveAbsDifferences values := by
  simpa [endpointNineReflect, endpointSevenReflect] using
    endpointSevenReflect_differences labelsExact

/-- The reflected suffix property required after a nineteen-label prefix. -/
def IsEndpointNineResidualPermutation (length : Nat)
    (values : List Nat) : Prop :=
  values.head? = some (length - 10) ∧
  ExactRange values 0 length ∧
  ExactRange (consecutiveAbsDifferences values) 1 (length - 1)

theorem endpointNineReflect_isResidual
    (n : Nat) (lower : 10 ≤ n) {values : List Nat}
    (graceful : IsInteriorEndpointGracefulPermutation n 9 values) :
    IsEndpointNineResidualPermutation n
      (endpointNineReflect n values) := by
  refine ⟨?_, endpointNineReflect_labels_exact graceful.2.1, ?_⟩
  have head := graceful.1
  · cases values with
    | nil => simp at head
    | cons first rest =>
        simp only [List.head?_cons, Option.some.injEq] at head
        subst first
        simp [endpointNineReflect]
        omega
  · rw [endpointNineReflect_differences graceful.2.1]
    exact graceful.2.2

/-- Translate a reflected residual into the middle label interval. -/
def endpointNineTranslate (values : List Nat) : List Nat :=
  values.map (fun value => value + 10)

/-- Attach one nineteen-label Walecki prefix to a translated residual. -/
def endpointNineAssemble (n : Nat) (residual : List Nat) : List Nat :=
  endpointNinePrefix n ++ endpointNineTranslate residual

theorem endpointNineTranslate_labels_exact
    {length : Nat} {values : List Nat}
    (labelsExact : ExactRange values 0 length) :
    ExactRange (endpointNineTranslate values) 10 length := by
  have mapped := (exactRange_perm_canonical labelsExact).map
    (fun value => value + 10)
  rw [canonicalRange_map_add] at mapped
  have permutation :
      (endpointNineTranslate values).Perm (canonicalRange 10 length) := by
    simpa [endpointNineTranslate, Nat.add_comm] using mapped
  exact exactRange_iff_perm_canonical.mpr permutation

theorem endpointNineTranslate_differences (values : List Nat) :
    consecutiveAbsDifferences (endpointNineTranslate values) =
      consecutiveAbsDifferences values := by
  exact consecutiveAbsDifferences_map_add 10 values

theorem endpointNineTranslate_head
    {length : Nat} {values : List Nat}
    (lower : 10 ≤ length)
    (head : values.head? = some (length - 10)) :
    (endpointNineTranslate values).head? = some length := by
  cases values with
  | nil => simp at head
  | cons first rest =>
      simp only [List.head?_cons, Option.some.injEq] at head
      subst first
      simp [endpointNineTranslate]
      omega

theorem endpointNineAssemble_isGraceful
    (n residualLength : Nat)
    (decomposition : n = 19 + residualLength)
    (residualLower : 10 ≤ residualLength)
    {residual : List Nat}
    (residualGraceful :
      IsEndpointNineResidualPermutation residualLength residual) :
    IsInteriorEndpointGracefulPermutation n 9
      (endpointNineAssemble n residual) := by
  have prefixRoom : 18 ≤ n := by omega
  have prefixLabels := endpointNinePrefix_labels n prefixRoom
  have prefixDifferences := endpointNinePrefix_differences n prefixRoom
  have suffixLabels := endpointNineTranslate_labels_exact
    residualGraceful.2.1
  have suffixDifferences :
      ExactRange
        (consecutiveAbsDifferences (endpointNineTranslate residual))
        1 (residualLength - 1) := by
    rw [endpointNineTranslate_differences]
    exact residualGraceful.2.2
  have suffixHead := endpointNineTranslate_head residualLower
    residualGraceful.1
  refine ⟨?_, ?_, ?_⟩
  · simp [endpointNineAssemble, endpointNinePrefix_head]
  · let low := canonicalRange 0 10
    let middle := canonicalRange 10 residualLength
    let high := canonicalRange (n - 9) 9
    have prefixPermutation :
        (endpointNinePrefix n).Perm (low ++ high) := by
      simpa [low, high] using prefixLabels
    have suffixPermutation :
        (endpointNineTranslate residual).Perm middle := by
      exact exactRange_perm_canonical suffixLabels
    have separated := prefixPermutation.append suffixPermutation
    have reordered :
        (low ++ high ++ middle).Perm (low ++ middle ++ high) :=
      endpointTenPerm_swap_suffix low high middle
    have lowMiddle :
        low ++ middle = canonicalRange 0 (10 + residualLength) := by
      simpa [low, middle] using canonicalRange_append 0 10 residualLength
    have highStart : 10 + residualLength = n - 9 := by omega
    have allLabels :
        low ++ middle ++ high = canonicalRange 0 n := by
      rw [lowMiddle]
      have appended := canonicalRange_append 0 (10 + residualLength) 9
      have total : 10 + residualLength + 9 = n := by omega
      rw [total] at appended
      simpa [high, highStart] using appended
    have permutation := separated.trans reordered
    rw [allLabels] at permutation
    exact exactRange_iff_perm_canonical.mpr permutation
  · have joined := endpointTenDifferences_append_of_ends
      (endpointNinePrefix_last n) suffixHead
    have joinIdentity : absDiff 0 residualLength = residualLength := by
      simp [absDiff]
    rw [joinIdentity] at joined
    rw [endpointNineAssemble, joined]
    let low := consecutiveAbsDifferences (endpointNineTranslate residual)
    let join := [residualLength]
    let high := consecutiveAbsDifferences (endpointNinePrefix n)
    have lowExact : ExactRange low 1 (residualLength - 1) :=
      suffixDifferences
    have joinStart : 1 + (residualLength - 1) = residualLength := by
      omega
    have joinExact : ExactRange join (1 + (residualLength - 1)) 1 := by
      rw [joinStart]
      simpa [join, canonicalRange] using
        canonicalRange_exact residualLength 1
    have highStart :
        1 + (residualLength - 1) + 1 = n - 18 := by omega
    have highExact :
        ExactRange high (1 + (residualLength - 1) + 1) 18 := by
      rw [highStart]
      dsimp [high]
      rw [prefixDifferences]
      exact canonicalRange_exact (n - 18) 18
    have orderedLow := exactRange_append_consecutive lowExact joinExact
    have ordered := exactRange_append_consecutive orderedLow highExact
    have reordered := endpointTenPerm_reverse_three high join low
    have total : residualLength - 1 + 1 + 18 = n - 1 := by omega
    rw [total] at ordered
    exact exactRange_of_perm reordered.symm (by
      simpa [low, join, high, List.append_assoc] using ordered)

/-! ## Closed endpoint-nine family and its shifted-block corollary -/

/-- Constructive closure for every admissible endpoint-nine length. -/
theorem endpointNineGracefulPathFamily_closed :
    EndpointNineGracefulPathFamily := by
  intro n
  induction n using Nat.strongRecOn with
  | ind n inductionHypothesis =>
      intro lower
      by_cases base : n ≤ 28
      · exact ⟨endpointNineBaseCertificate n,
          endpointNineBaseCertificate_isGraceful n lower base⟩
      have large : 29 ≤ n := by omega
      let residualLength := n - 19
      have residualLower : 10 ≤ residualLength := by
        simp [residualLength]
        omega
      have residualLt : residualLength < n := by
        simp [residualLength]
        omega
      obtain ⟨values, graceful⟩ :=
        inductionHypothesis residualLength residualLt residualLower
      let residual := endpointNineReflect residualLength values
      have residualGraceful :
          IsEndpointNineResidualPermutation residualLength residual := by
        exact endpointNineReflect_isResidual residualLength residualLower
          graceful
      refine ⟨endpointNineAssemble n residual, ?_⟩
      exact endpointNineAssemble_isGraceful n residualLength
        (by simp [residualLength]; omega) residualLower residualGraceful

/-- Unconditional closure of the round-27 start-three shifted family. -/
theorem endpointNine_shiftedTwoTwo_startThree_all
    (e : Nat) (lower : 2 ≤ e) :
    Nonempty (ShiftedThreeArmBlock 2 2 e 2) :=
  shiftedTwoTwo_startThree_all_of_endpointNineFamily
    endpointNineGracefulPathFamily_closed e lower

end ProofGraphSpiderUniversal
