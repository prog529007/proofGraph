import ProofGraphSpiderUniversal.InteriorEndpointFamily

/-!
# A constructive endpoint-sixteen graceful-permutation family

This module proves the fixed-head-sixteen graceful-path family needed by the
start-five shifted `S(2,2,e)` construction.  The recurrence adds one
thirty-three-label Walecki block.  Its finite kernel consists exactly of the
thirty-three lengths `17..49`, including the boundary residual length `17`.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-- A graceful permutation of `0,...,n-1` whose first label is sixteen. -/
def IsEndpointSixteenGracefulPermutation
    (n : Nat) (values : List Nat) : Prop :=
  values.head? = some 16 ∧
  ExactRange values 0 n ∧
  ExactRange (consecutiveAbsDifferences values) 1 (n - 1)

/-- The exact fixed-head-sixteen family, including its boundary length. -/
def EndpointSixteenGracefulFamily : Prop :=
  ∀ n : Nat, 17 ≤ n →
    ∃ values : List Nat,
      IsEndpointSixteenGracefulPermutation n values

/-! ## One fixed-width Walecki block -/

/-- The thirty-three-label endpoint-sixteen Walecki prefix. -/
def endpointSixteenPrefix (n : Nat) : List Nat :=
  pairSequence
      (fun offset => 16 - offset)
      (fun offset => n - 16 + offset)
      0 16 ++
    [0]

theorem endpointSixteenPrefix_length (n : Nat) :
    (endpointSixteenPrefix n).length = 33 := by
  simp [endpointSixteenPrefix, pairSequence_length]

theorem endpointSixteenPrefix_head (n : Nat) :
    (endpointSixteenPrefix n).head? = some 16 := by
  simp [endpointSixteenPrefix, pairSequence]

theorem endpointSixteenPrefix_last (n : Nat) :
    (endpointSixteenPrefix n).getLast? = some 0 := by
  simp [endpointSixteenPrefix]

theorem endpointSixteenPrefix_differences (n : Nat) (room : 32 ≤ n) :
    consecutiveAbsDifferences (endpointSixteenPrefix n) =
      canonicalRange (n - 32) 32 := by
  have enumeration := endpointTenPairSequence_consecutive (n - 32) 0 16
  have expected :
      pairSequence
          (fun index => n - 32 + 2 * index)
          (fun index => n - 32 + 2 * index + 1)
          0 16 =
        canonicalRange (n - 32) 32 := by
    simpa using enumeration
  rw [← expected]
  simp [endpointSixteenPrefix, pairSequence, consecutiveAbsDifferences,
    consecutiveAbsDifferencesFrom, absDiff]
  all_goals omega

theorem endpointSixteenPrefix_labels (n : Nat) (_room : 32 ≤ n) :
    (endpointSixteenPrefix n).Perm
      (canonicalRange 0 17 ++ canonicalRange (n - 16) 16) := by
  let lowDescending := (canonicalRange 1 16).reverse
  let high := canonicalRange (n - 16) 16
  have separated := pairSequence_perm_sampled
    (fun offset => 16 - offset)
    (fun offset => n - 16 + offset) 0 16
  have lowIdentity :
      sampledSequence (fun offset => 16 - offset) 0 16 =
        lowDescending := by
    simpa [lowDescending] using endpointTenSampledDescending 0 16
  have highIdentity :
      sampledSequence (fun offset => n - 16 + offset) 0 16 = high := by
    simpa [high] using sampledSequence_add (n - 16) 0 16
  rw [lowIdentity, highIdentity] at separated
  have withTail := separated.append_right [0]
  have reordered :
      (lowDescending ++ high ++ [0]).Perm
        ((lowDescending ++ [0]) ++ high) := by
    simpa [List.append_assoc] using
      endpointTenPerm_swap_suffix lowDescending high [0]
  have lowPermutation :
      (lowDescending ++ [0]).Perm (canonicalRange 0 17) := by
    have reverseMove :
        (lowDescending ++ [0]).Perm (canonicalRange 1 16 ++ [0]) :=
      (List.reverse_perm _).append_right _
    have rotateMove :
        (canonicalRange 1 16 ++ [0]).Perm
          ([0] ++ canonicalRange 1 16) := List.perm_append_comm
    have rangeIdentity :
        [0] ++ canonicalRange 1 16 = canonicalRange 0 17 := by
      change canonicalRange 0 1 ++ canonicalRange 1 16 = _
      exact canonicalRange_append 0 1 16
    rw [← rangeIdentity]
    exact reverseMove.trans rotateMove
  have completed := (withTail.trans reordered).trans
    (lowPermutation.append_right high)
  change
    (pairSequence
        (fun offset => 16 - offset)
        (fun offset => n - 16 + offset)
        0 16 ++ [0]).Perm
      (canonicalRange 0 17 ++ canonicalRange (n - 16) 16)
  simpa [high] using completed

/-! ## Kernel-checked base interval -/

/-- Direct fixed-head-sixteen witnesses for every length `17..49`. -/
def endpointSixteenBaseCertificate : Nat → List Nat
  | 17 => [16,0,15,1,14,2,13,3,12,4,11,5,10,6,9,7,8]
  | 18 => [16,0,17,2,15,1,13,3,14,5,12,4,10,6,11,8,9,7]
  | 19 => [16,0,18,1,15,2,17,5,14,3,13,6,12,4,9,10,8,11,7]
  | 20 => [16,0,19,1,18,3,17,4,15,5,14,2,10,13,6,12,7,11,9,8]
  | 21 => [16,0,20,1,19,2,17,3,15,4,14,5,18,10,13,6,12,7,11,9,8]
  | 22 => [16,0,21,1,20,2,19,4,18,5,17,6,15,7,14,8,3,13,9,12,10,11]
  | 23 => [16,0,22,1,21,2,20,3,18,4,17,5,15,6,14,7,12,8,19,13,10,11,9]
  | 24 => [16,0,23,1,22,2,21,3,20,5,19,6,18,7,17,8,15,9,14,10,13,11,12,4]
  | 25 => [16,0,24,1,23,2,22,3,21,4,19,5,18,6,17,7,15,8,14,9,13,10,12,11,20]
  | 26 => [16,0,25,1,24,2,23,3,22,4,21,6,20,7,19,8,18,9,17,10,5,11,15,12,14,13]
  | 27 => [16,0,26,1,25,2,24,3,23,4,22,5,20,6,19,7,18,8,17,9,14,21,15,11,12,10,13]
  | 28 => [16,0,27,1,26,2,25,3,24,4,23,5,22,7,21,8,20,9,19,10,18,11,6,12,15,17,13,14]
  | 29 => [16,0,28,1,27,2,26,3,25,4,24,5,23,6,21,7,20,8,19,9,18,10,14,11,17,22,15,13,12]
  | 30 => [16,0,29,1,28,2,27,3,26,4,25,5,24,6,23,8,22,9,21,10,20,11,19,12,17,15,18,14,13,7]
  | 31 => [16,0,30,1,29,2,28,3,27,4,26,5,25,6,24,7,22,8,21,9,20,10,19,11,18,23,17,13,14,12,15]
  | 32 => [16,0,31,1,30,2,29,3,28,4,27,5,26,6,25,7,24,9,23,10,22,11,21,12,20,13,18,19,15,17,14,8]
  | 33 => [16,32,0,31,1,30,2,29,3,28,4,27,5,26,6,25,7,24,9,23,10,22,11,21,12,20,13,18,19,15,17,14,8]
  | 34 => [16,33,0,32,1,31,2,30,3,29,4,28,5,27,6,26,7,25,9,24,10,23,11,22,12,21,13,18,14,8,15,17,20,19]
  | 35 => [16,34,0,33,1,32,2,31,3,30,4,29,5,28,6,27,7,26,9,25,10,24,11,23,12,22,13,21,17,20,18,19,14,8,15]
  | 36 => [16,35,0,34,1,33,2,32,3,31,4,30,5,29,6,28,7,27,9,26,10,25,11,24,12,23,13,22,14,8,15,20,17,21,19,18]
  | 37 => [16,36,0,35,1,34,2,33,3,32,4,31,5,30,6,29,7,28,9,27,10,26,11,25,12,24,13,23,15,22,17,8,14,18,21,19,20]
  | 38 => [16,37,0,36,1,35,2,34,3,33,4,32,5,31,6,30,7,29,9,28,10,27,11,26,12,25,13,24,14,22,17,8,15,21,18,20,19,23]
  | 39 => [16,38,0,37,1,36,2,35,3,34,4,33,5,32,6,31,7,30,9,29,10,28,11,27,12,26,13,25,14,24,18,23,15,8,17,21,20,22,19]
  | 40 => [16,39,0,38,1,37,2,36,3,35,4,34,5,33,6,32,7,31,9,30,10,29,11,28,12,27,13,26,14,25,17,8,18,24,19,15,22,21,23,20]
  | 41 => [16,40,0,39,1,38,2,37,3,36,4,35,5,34,6,33,7,32,9,31,10,30,11,29,12,28,13,27,14,26,15,23,17,8,18,25,21,24,19,20,22]
  | 42 => [16,41,0,40,1,39,2,38,3,37,4,36,5,35,6,34,7,33,9,32,10,31,11,30,12,29,13,28,14,27,15,26,18,8,17,24,19,25,21,22,20,23]
  | 43 => [16,42,0,41,1,40,2,39,3,38,4,37,5,36,6,35,7,34,9,33,10,32,11,31,12,30,13,29,14,28,15,27,17,8,19,26,18,24,20,25,22,23,21]
  | 44 => [16,43,0,42,1,41,2,40,3,39,4,38,5,37,6,36,7,35,9,34,10,33,11,32,12,31,13,30,14,29,15,28,17,26,18,8,20,27,21,25,23,24,19,22]
  | 45 => [16,44,0,43,1,42,2,41,3,40,4,39,5,38,6,37,7,36,9,35,10,34,11,33,12,32,13,31,14,30,15,29,17,28,19,27,20,26,21,8,18,22,25,23,24]
  | 46 => [16,45,0,44,1,43,2,42,3,41,4,40,5,39,6,38,7,37,9,36,10,35,11,34,12,33,13,32,14,31,15,30,17,29,18,8,22,28,19,27,20,24,21,26,25,23]
  | 47 => [16,46,0,45,1,44,2,43,3,42,4,41,5,40,6,39,7,38,9,37,10,36,11,35,12,34,13,33,14,32,15,31,17,30,18,28,19,8,23,29,21,26,22,20,27,24,25]
  | 48 => [16,47,0,46,1,45,2,44,3,43,4,42,5,41,6,40,7,39,9,38,10,37,11,36,12,35,13,34,14,33,15,32,17,31,18,30,19,29,20,28,21,27,22,26,23,25,24,8]
  | 49 => [16,48,0,47,1,46,2,45,3,44,4,43,5,42,6,41,7,40,9,39,10,38,11,37,12,36,13,35,14,34,15,33,17,32,18,31,19,30,20,29,21,28,22,27,23,26,24,25,8]
  | _ => []

theorem endpointSixteenBaseCertificate_isGraceful (n : Nat)
    (lower : 17 ≤ n) (upper : n ≤ 49) :
    IsEndpointSixteenGracefulPermutation n
      (endpointSixteenBaseCertificate n) := by
  have cases :
      n = 17 ∨ n = 18 ∨ n = 19 ∨ n = 20 ∨ n = 21 ∨
      n = 22 ∨ n = 23 ∨ n = 24 ∨ n = 25 ∨ n = 26 ∨
      n = 27 ∨ n = 28 ∨ n = 29 ∨ n = 30 ∨ n = 31 ∨
      n = 32 ∨ n = 33 ∨ n = 34 ∨ n = 35 ∨ n = 36 ∨
      n = 37 ∨ n = 38 ∨ n = 39 ∨ n = 40 ∨ n = 41 ∨
      n = 42 ∨ n = 43 ∨ n = 44 ∨ n = 45 ∨ n = 46 ∨
      n = 47 ∨ n = 48 ∨ n = 49 := by
    omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
      checkExactRange_sound _ _ _ rfl⟩

/-! ## Reflection, translation, and the boundary-safe recurrence -/

/-- Reflect a permutation of `0,...,n-1` in the midpoint of its label range. -/
def endpointSixteenReflect (n : Nat) (values : List Nat) : List Nat :=
  values.map (fun value => n - 1 - value)

theorem endpointSixteenReflect_labels_exact
    {n : Nat} {values : List Nat}
    (labelsExact : ExactRange values 0 n) :
    ExactRange (endpointSixteenReflect n values) 0 n := by
  simpa [endpointSixteenReflect, interiorEndpointReflect] using
    interiorEndpointReflect_labels_exact labelsExact

theorem endpointSixteenReflect_differences
    {n : Nat} {values : List Nat}
    (labelsExact : ExactRange values 0 n) :
    consecutiveAbsDifferences (endpointSixteenReflect n values) =
      consecutiveAbsDifferences values := by
  simpa [endpointSixteenReflect, interiorEndpointReflect] using
    interiorEndpointReflect_differences labelsExact

/-- The reflected suffix property required after a thirty-three-label prefix. -/
def IsEndpointSixteenResidualPermutation (length : Nat)
    (values : List Nat) : Prop :=
  values.head? = some (length - 17) ∧
  ExactRange values 0 length ∧
  ExactRange (consecutiveAbsDifferences values) 1 (length - 1)

theorem endpointSixteenReflect_isResidual
    (n : Nat) (lower : 17 ≤ n) {values : List Nat}
    (graceful : IsEndpointSixteenGracefulPermutation n values) :
    IsEndpointSixteenResidualPermutation n
      (endpointSixteenReflect n values) := by
  refine ⟨?_, endpointSixteenReflect_labels_exact graceful.2.1, ?_⟩
  have head := graceful.1
  · cases values with
    | nil => simp at head
    | cons first rest =>
        simp only [List.head?_cons, Option.some.injEq] at head
        subst first
        simp [endpointSixteenReflect]
        omega
  · rw [endpointSixteenReflect_differences graceful.2.1]
    exact graceful.2.2

/-- Translate a reflected residual into the middle label interval. -/
def endpointSixteenTranslate (values : List Nat) : List Nat :=
  values.map (fun value => value + 17)

/-- Attach one thirty-three-label Walecki prefix to a translated residual. -/
def endpointSixteenAssemble (n : Nat) (residual : List Nat) : List Nat :=
  endpointSixteenPrefix n ++ endpointSixteenTranslate residual

theorem endpointSixteenTranslate_labels_exact
    {length : Nat} {values : List Nat}
    (labelsExact : ExactRange values 0 length) :
    ExactRange (endpointSixteenTranslate values) 17 length := by
  have mapped := (exactRange_perm_canonical labelsExact).map
    (fun value => value + 17)
  rw [canonicalRange_map_add] at mapped
  have permutation :
      (endpointSixteenTranslate values).Perm
        (canonicalRange 17 length) := by
    simpa [endpointSixteenTranslate, Nat.add_comm] using mapped
  exact exactRange_iff_perm_canonical.mpr permutation

theorem endpointSixteenTranslate_differences (values : List Nat) :
    consecutiveAbsDifferences (endpointSixteenTranslate values) =
      consecutiveAbsDifferences values := by
  exact consecutiveAbsDifferences_map_add 17 values

theorem endpointSixteenTranslate_head
    {length : Nat} {values : List Nat}
    (lower : 17 ≤ length)
    (head : values.head? = some (length - 17)) :
    (endpointSixteenTranslate values).head? = some length := by
  cases values with
  | nil => simp at head
  | cons first rest =>
      simp only [List.head?_cons, Option.some.injEq] at head
      subst first
      simp [endpointSixteenTranslate]
      omega

theorem endpointSixteenAssemble_isGraceful
    (n residualLength : Nat)
    (decomposition : n = 33 + residualLength)
    (residualLower : 17 ≤ residualLength)
    {residual : List Nat}
    (residualGraceful :
      IsEndpointSixteenResidualPermutation residualLength residual) :
    IsEndpointSixteenGracefulPermutation n
      (endpointSixteenAssemble n residual) := by
  have prefixRoom : 32 ≤ n := by omega
  have prefixLabels := endpointSixteenPrefix_labels n prefixRoom
  have prefixDifferences := endpointSixteenPrefix_differences n prefixRoom
  have suffixLabels := endpointSixteenTranslate_labels_exact
    residualGraceful.2.1
  have suffixDifferences :
      ExactRange
        (consecutiveAbsDifferences (endpointSixteenTranslate residual))
        1 (residualLength - 1) := by
    rw [endpointSixteenTranslate_differences]
    exact residualGraceful.2.2
  have suffixHead := endpointSixteenTranslate_head residualLower
    residualGraceful.1
  refine ⟨?_, ?_, ?_⟩
  · simp [endpointSixteenAssemble, endpointSixteenPrefix_head]
  · let low := canonicalRange 0 17
    let middle := canonicalRange 17 residualLength
    let high := canonicalRange (n - 16) 16
    have prefixPermutation :
        (endpointSixteenPrefix n).Perm (low ++ high) := by
      simpa [low, high] using prefixLabels
    have suffixPermutation :
        (endpointSixteenTranslate residual).Perm middle := by
      exact exactRange_perm_canonical suffixLabels
    have separated := prefixPermutation.append suffixPermutation
    have reordered :
        (low ++ high ++ middle).Perm (low ++ middle ++ high) :=
      endpointTenPerm_swap_suffix low high middle
    have lowMiddle :
        low ++ middle = canonicalRange 0 (17 + residualLength) := by
      simpa [low, middle] using canonicalRange_append 0 17 residualLength
    have highStart : 17 + residualLength = n - 16 := by omega
    have allLabels : low ++ middle ++ high = canonicalRange 0 n := by
      rw [lowMiddle]
      have appended := canonicalRange_append 0
        (17 + residualLength) 16
      have total : 17 + residualLength + 16 = n := by omega
      rw [total] at appended
      simpa [high, highStart] using appended
    have permutation := separated.trans reordered
    rw [allLabels] at permutation
    exact exactRange_iff_perm_canonical.mpr permutation
  · have joined := endpointTenDifferences_append_of_ends
      (endpointSixteenPrefix_last n) suffixHead
    have joinIdentity : absDiff 0 residualLength = residualLength := by
      simp [absDiff]
    rw [joinIdentity] at joined
    rw [endpointSixteenAssemble, joined]
    let low := consecutiveAbsDifferences (endpointSixteenTranslate residual)
    let join := [residualLength]
    let high := consecutiveAbsDifferences (endpointSixteenPrefix n)
    have lowExact : ExactRange low 1 (residualLength - 1) :=
      suffixDifferences
    have joinStart : 1 + (residualLength - 1) = residualLength := by
      omega
    have joinExact : ExactRange join (1 + (residualLength - 1)) 1 := by
      rw [joinStart]
      simpa [join, canonicalRange] using
        canonicalRange_exact residualLength 1
    have highStart :
        1 + (residualLength - 1) + 1 = n - 32 := by omega
    have highExact :
        ExactRange high (1 + (residualLength - 1) + 1) 32 := by
      rw [highStart]
      dsimp [high]
      rw [prefixDifferences]
      exact canonicalRange_exact (n - 32) 32
    have orderedLow := exactRange_append_consecutive lowExact joinExact
    have ordered := exactRange_append_consecutive orderedLow highExact
    have reordered := endpointTenPerm_reverse_three high join low
    have total : residualLength - 1 + 1 + 32 = n - 1 := by omega
    rw [total] at ordered
    exact exactRange_of_perm reordered.symm (by
      simpa [low, join, high, List.append_assoc] using ordered)

/-! ## Closed endpoint-sixteen family -/

/-- Constructive closure for every admissible fixed-head-sixteen length. -/
theorem endpointSixteenGracefulFamily_closed :
    EndpointSixteenGracefulFamily := by
  intro n
  induction n using Nat.strongRecOn with
  | ind n inductionHypothesis =>
      intro lower
      by_cases base : n ≤ 49
      · exact ⟨endpointSixteenBaseCertificate n,
          endpointSixteenBaseCertificate_isGraceful n lower base⟩
      have large : 50 ≤ n := by omega
      let residualLength := n - 33
      have residualLower : 17 ≤ residualLength := by
        simp [residualLength]
        omega
      have residualLt : residualLength < n := by
        simp [residualLength]
        omega
      obtain ⟨values, graceful⟩ :=
        inductionHypothesis residualLength residualLt residualLower
      let residual := endpointSixteenReflect residualLength values
      have residualGraceful :
          IsEndpointSixteenResidualPermutation residualLength residual := by
        exact endpointSixteenReflect_isResidual residualLength residualLower
          graceful
      refine ⟨endpointSixteenAssemble n residual, ?_⟩
      exact endpointSixteenAssemble_isGraceful n residualLength
        (by simp [residualLength]; omega) residualLower residualGraceful

/-- The reflected form used by the low-leaf start-five alpha tail. -/
theorem endpointSixteenReflectedGracefulFamily_closed
    (n : Nat) (lower : 17 ≤ n) :
    ∃ values : List Nat,
      IsInteriorEndpointGracefulPermutation n (n - 17) values := by
  obtain ⟨values, graceful⟩ :=
    endpointSixteenGracefulFamily_closed n lower
  let reflected := endpointSixteenReflect n values
  refine ⟨reflected, ?_⟩
  have interior :
      IsInteriorEndpointGracefulPermutation n 16 values := by
    simpa [IsEndpointSixteenGracefulPermutation,
      IsInteriorEndpointGracefulPermutation] using graceful
  have reflectedGraceful := interiorEndpointReflect_isGraceful interior
  have endpointIdentity : n - 1 - 16 = n - 17 := by omega
  rw [endpointIdentity] at reflectedGraceful
  simpa [reflected, endpointSixteenReflect, interiorEndpointReflect] using
    reflectedGraceful

end ProofGraphSpiderUniversal
