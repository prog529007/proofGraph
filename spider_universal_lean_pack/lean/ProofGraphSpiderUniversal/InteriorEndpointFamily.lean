import ProofGraphSpiderUniversal.ResidualCPQAll
import ProofGraphSpiderUniversal.EndpointSevenFamily
import ProofGraphSpiderUniversal.EndpointTwelveFamily

/-!
# A constructive reduction for prescribed interior endpoints

This module isolates the uniform part of the prescribed-endpoint graceful-path
theorem used by `ResidualCPQAll`.  It proves a variable-width Walecki extension
and reduces the full theorem to its normalized central band.  It does not assert
that the central band exists.

The already-closed endpoint-ten and endpoint-twelve families are also used to
remove the literature premise from four concrete large-`p` residual rays.
Nothing here creates ProofGraph authority or closes the five-arm premise.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Reflection -/

/-- Reflect labels in `0,...,n-1`. -/
def interiorEndpointReflect (n : Nat) (values : List Nat) : List Nat :=
  values.map (fun value => n - 1 - value)

theorem interiorEndpointReflect_labels_exact
    {n : Nat} {values : List Nat}
    (labelsExact : ExactRange values 0 n) :
    ExactRange (interiorEndpointReflect n values) 0 n := by
  simpa [interiorEndpointReflect, endpointSevenReflect] using
    endpointSevenReflect_labels_exact labelsExact

theorem interiorEndpointReflect_differences
    {n : Nat} {values : List Nat}
    (labelsExact : ExactRange values 0 n) :
    consecutiveAbsDifferences (interiorEndpointReflect n values) =
      consecutiveAbsDifferences values := by
  simpa [interiorEndpointReflect, endpointSevenReflect] using
    endpointSevenReflect_differences labelsExact

theorem interiorEndpointReflect_isGraceful
    {n endpoint : Nat} {values : List Nat}
    (graceful : IsInteriorEndpointGracefulPermutation n endpoint values) :
    IsInteriorEndpointGracefulPermutation n (n - 1 - endpoint)
      (interiorEndpointReflect n values) := by
  refine ⟨?_, interiorEndpointReflect_labels_exact graceful.2.1, ?_⟩
  · have sourceHead := graceful.1
    cases values with
    | nil => simp at sourceHead
    | cons first rest =>
        simp only [List.head?_cons, Option.some.injEq] at sourceHead
        subst first
        simp [interiorEndpointReflect]
  · rw [interiorEndpointReflect_differences graceful.2.1]
    exact graceful.2.2

/-! ## One variable-width reversed Walecki block -/

/-- The `2*endpoint+1`-label Walecki prefix beginning at `endpoint`. -/
def interiorEndpointPrefix (n endpoint : Nat) : List Nat :=
  pairSequence
      (fun offset => endpoint - offset)
      (fun offset => n - endpoint + offset)
      0 endpoint ++
    [0]

theorem interiorEndpointPrefix_length (n endpoint : Nat) :
    (interiorEndpointPrefix n endpoint).length = 2 * endpoint + 1 := by
  simp [interiorEndpointPrefix, pairSequence_length]

theorem interiorEndpointPrefix_head (n endpoint : Nat) :
    (interiorEndpointPrefix n endpoint).head? = some endpoint := by
  cases endpoint with
  | zero => simp [interiorEndpointPrefix, pairSequence]
  | succ endpoint => simp [interiorEndpointPrefix, pairSequence]

theorem interiorEndpointPrefix_last (n endpoint : Nat) :
    (interiorEndpointPrefix n endpoint).getLast? = some 0 := by
  simp [interiorEndpointPrefix]

theorem pathDifferences_eq_cons_consecutive
    (previous head : Nat) {values : List Nat}
    (headIdentity : values.head? = some head) :
    pathDifferences previous values =
      absDiff previous head :: consecutiveAbsDifferences values := by
  cases values with
  | nil => simp at headIdentity
  | cons first rest =>
      simp only [List.head?_cons, Option.some.injEq] at headIdentity
      subst first
      simp only [pathDifferences, consecutiveAbsDifferences]
      rw [pathDifferences_eq_consecutiveAbsDifferencesFrom]

theorem interiorEndpointPrefix_differences (n endpoint : Nat)
    (room : 2 * endpoint + 2 ≤ n) :
    consecutiveAbsDifferences (interiorEndpointPrefix n endpoint) =
      canonicalRange (n - 2 * endpoint) (2 * endpoint) := by
  let residualEdges := n - 2 * endpoint - 2
  have prefixIdentity :
      oddPrimaryLabels residualEdges endpoint =
        interiorEndpointPrefix n endpoint := by
    unfold oddPrimaryLabels interiorEndpointPrefix
    have highIdentity :
        (fun offset => residualEdges + endpoint + 2 + offset) =
          (fun offset => n - endpoint + offset) := by
      funext offset
      simp [residualEdges]
      omega
    rw [highIdentity]
  have closed := oddPrimaryPathDifferences_eq residualEdges endpoint
  rw [prefixIdentity] at closed
  have decomposed := pathDifferences_eq_cons_consecutive
    (residualEdges + endpoint + 1) endpoint
    (interiorEndpointPrefix_head n endpoint)
  rw [decomposed] at closed
  have firstIdentity :
      absDiff (residualEdges + endpoint + 1) endpoint =
        residualEdges + 1 := by
    simp [absDiff]
    omega
  rw [firstIdentity, canonicalRange_succ] at closed
  have tail := List.cons.inj closed |>.2
  have startIdentity : residualEdges + 1 + 1 = n - 2 * endpoint := by
    simp [residualEdges]
    omega
  rw [startIdentity] at tail
  exact tail

theorem interiorEndpointPrefix_labels (n endpoint : Nat)
    (_room : 2 * endpoint ≤ n) :
    (interiorEndpointPrefix n endpoint).Perm
      (canonicalRange 0 (endpoint + 1) ++
        canonicalRange (n - endpoint) endpoint) := by
  let lowDescending := (canonicalRange 1 endpoint).reverse
  let high := canonicalRange (n - endpoint) endpoint
  have separated := pairSequence_perm_sampled
    (fun offset => endpoint - offset)
    (fun offset => n - endpoint + offset) 0 endpoint
  have lowIdentity :
      sampledSequence (fun offset => endpoint - offset) 0 endpoint =
        lowDescending := by
    simpa [lowDescending] using
      endpointTenSampledDescending 0 endpoint
  have highIdentity :
      sampledSequence (fun offset => n - endpoint + offset) 0 endpoint =
        high := by
    simpa [high] using sampledSequence_add (n - endpoint) 0 endpoint
  rw [lowIdentity, highIdentity] at separated
  have withTail := separated.append_right [0]
  have reordered :
      (lowDescending ++ high ++ [0]).Perm
        ((lowDescending ++ [0]) ++ high) := by
    simpa [List.append_assoc] using
      endpointTenPerm_swap_suffix lowDescending high [0]
  have lowPermutation :
      (lowDescending ++ [0]).Perm (canonicalRange 0 (endpoint + 1)) := by
    have reverseMove :
        (lowDescending ++ [0]).Perm
          (canonicalRange 1 endpoint ++ [0]) :=
      (List.reverse_perm _).append_right _
    have rotateMove :
        (canonicalRange 1 endpoint ++ [0]).Perm
          ([0] ++ canonicalRange 1 endpoint) := List.perm_append_comm
    have rangeIdentity :
        [0] ++ canonicalRange 1 endpoint =
          canonicalRange 0 (endpoint + 1) := by
      change canonicalRange 0 1 ++ canonicalRange 1 endpoint = _
      rw [show endpoint + 1 = 1 + endpoint by omega]
      exact canonicalRange_append 0 1 endpoint
    rw [rangeIdentity] at rotateMove
    exact reverseMove.trans rotateMove
  have completed := (withTail.trans reordered).trans
    (lowPermutation.append_right high)
  simpa [interiorEndpointPrefix, high] using completed

/-! ## Reflection, translation, and one-block assembly -/

/-- Translate a reflected residual into the middle interval. -/
def interiorEndpointTranslate (endpoint : Nat) (values : List Nat) : List Nat :=
  values.map (fun value => value + endpoint + 1)

/-- Attach the variable-width prefix to a translated reflected residual. -/
def interiorEndpointAssemble
    (n endpoint : Nat) (residual : List Nat) : List Nat :=
  interiorEndpointPrefix n endpoint ++
    interiorEndpointTranslate endpoint residual

theorem interiorEndpointTranslate_labels_exact
    {length endpoint : Nat} {values : List Nat}
    (labelsExact : ExactRange values 0 length) :
    ExactRange (interiorEndpointTranslate endpoint values)
      (endpoint + 1) length := by
  have translated := endpointTenTranslate_labels_exact labelsExact
    (endpoint + 1)
  simpa [interiorEndpointTranslate, endpointTenTranslate,
    Nat.add_assoc] using translated

theorem interiorEndpointTranslate_differences
    (endpoint : Nat) (values : List Nat) :
    consecutiveAbsDifferences (interiorEndpointTranslate endpoint values) =
      consecutiveAbsDifferences values := by
  simpa [interiorEndpointTranslate, endpointTenTranslate,
    Nat.add_assoc] using
    endpointTenTranslate_differences (endpoint + 1) values

theorem interiorEndpointTranslate_head
    {length endpoint : Nat} {values : List Nat}
    (endpointLt : endpoint < length)
    (head : values.head? = some (length - 1 - endpoint)) :
    (interiorEndpointTranslate endpoint values).head? = some length := by
  cases values with
  | nil => simp at head
  | cons first rest =>
      simp only [List.head?_cons, Option.some.injEq] at head
      subst first
      simp [interiorEndpointTranslate]
      omega

theorem interiorEndpointAssemble_isGraceful
    (n endpoint residualLength : Nat)
    (positive : 1 ≤ endpoint)
    (decomposition : n = 2 * endpoint + 1 + residualLength)
    (endpointInterior : endpoint + 1 < residualLength)
    {residual : List Nat}
    (residualGraceful :
      IsInteriorEndpointGracefulPermutation residualLength endpoint residual) :
    IsInteriorEndpointGracefulPermutation n endpoint
      (interiorEndpointAssemble n endpoint
        (interiorEndpointReflect residualLength residual)) := by
  let reflected := interiorEndpointReflect residualLength residual
  have reflectedGraceful :
      IsInteriorEndpointGracefulPermutation residualLength
        (residualLength - 1 - endpoint) reflected := by
    exact interiorEndpointReflect_isGraceful residualGraceful
  have prefixRoom : 2 * endpoint + 2 ≤ n := by omega
  have prefixLabels := interiorEndpointPrefix_labels n endpoint (by omega)
  have prefixDifferences :=
    interiorEndpointPrefix_differences n endpoint prefixRoom
  have suffixLabels := interiorEndpointTranslate_labels_exact
    (endpoint := endpoint) reflectedGraceful.2.1
  have suffixDifferences :
      ExactRange
        (consecutiveAbsDifferences
          (interiorEndpointTranslate endpoint reflected))
        1 (residualLength - 1) := by
    rw [interiorEndpointTranslate_differences]
    exact reflectedGraceful.2.2
  have suffixHead := interiorEndpointTranslate_head
    (by omega : endpoint < residualLength) reflectedGraceful.1
  refine ⟨?_, ?_, ?_⟩
  · simp [interiorEndpointAssemble,
      interiorEndpointPrefix_head n endpoint]
  · let low := canonicalRange 0 (endpoint + 1)
    let middle := canonicalRange (endpoint + 1) residualLength
    let high := canonicalRange (n - endpoint) endpoint
    have prefixPermutation :
        (interiorEndpointPrefix n endpoint).Perm (low ++ high) := by
      simpa [low, high] using prefixLabels
    have suffixPermutation :
        (interiorEndpointTranslate endpoint reflected).Perm middle := by
      exact exactRange_perm_canonical suffixLabels
    have separated := prefixPermutation.append suffixPermutation
    have reordered :
        (low ++ high ++ middle).Perm (low ++ middle ++ high) :=
      endpointTenPerm_swap_suffix low high middle
    have lowMiddle :
        low ++ middle =
          canonicalRange 0 (endpoint + 1 + residualLength) := by
      simpa [low, middle] using
        canonicalRange_append 0 (endpoint + 1) residualLength
    have highStart : endpoint + 1 + residualLength = n - endpoint := by
      omega
    have allLabels : low ++ middle ++ high = canonicalRange 0 n := by
      rw [lowMiddle]
      have appended := canonicalRange_append 0
        (endpoint + 1 + residualLength) endpoint
      have total : endpoint + 1 + residualLength + endpoint = n := by
        omega
      rw [total] at appended
      simpa [high, highStart] using appended
    have permutation := separated.trans reordered
    rw [allLabels] at permutation
    exact exactRange_iff_perm_canonical.mpr permutation
  · have joined := endpointTenDifferences_append_of_ends
      (interiorEndpointPrefix_last n endpoint) suffixHead
    have joinIdentity : absDiff 0 residualLength = residualLength := by
      simp [absDiff]
    rw [joinIdentity] at joined
    rw [interiorEndpointAssemble, joined]
    let low := consecutiveAbsDifferences
      (interiorEndpointTranslate endpoint reflected)
    let join := [residualLength]
    let high := consecutiveAbsDifferences
      (interiorEndpointPrefix n endpoint)
    have lowExact : ExactRange low 1 (residualLength - 1) :=
      suffixDifferences
    have joinStart : 1 + (residualLength - 1) = residualLength := by
      omega
    have joinExact : ExactRange join
        (1 + (residualLength - 1)) 1 := by
      rw [joinStart]
      simpa [join, canonicalRange] using
        canonicalRange_exact residualLength 1
    have highStart :
        1 + (residualLength - 1) + 1 = n - 2 * endpoint := by
      omega
    have highExact : ExactRange high
        (1 + (residualLength - 1) + 1) (2 * endpoint) := by
      rw [highStart]
      dsimp [high]
      rw [prefixDifferences]
      exact canonicalRange_exact (n - 2 * endpoint) (2 * endpoint)
    have orderedLow := exactRange_append_consecutive lowExact joinExact
    have ordered := exactRange_append_consecutive orderedLow highExact
    have reordered := endpointTenPerm_reverse_three high join low
    have total :
        residualLength - 1 + 1 + 2 * endpoint = n - 1 := by
      omega
    rw [total] at ordered
    exact exactRange_of_perm reordered.symm (by
      simpa [low, join, high, List.append_assoc] using ordered)

/-- The reusable variable-width recurrence. -/
theorem interiorEndpointGraceful_step
    (residualLength endpoint : Nat)
    (positive : 1 ≤ endpoint)
    (interior : endpoint + 1 < residualLength)
    (route : ∃ values : List Nat,
      IsInteriorEndpointGracefulPermutation residualLength endpoint values) :
    ∃ values : List Nat,
      IsInteriorEndpointGracefulPermutation
        (residualLength + 2 * endpoint + 1) endpoint values := by
  obtain ⟨values, graceful⟩ := route
  let n := residualLength + 2 * endpoint + 1
  refine ⟨interiorEndpointAssemble n endpoint
    (interiorEndpointReflect residualLength values), ?_⟩
  exact interiorEndpointAssemble_isGraceful n endpoint residualLength
    positive (by simp [n]; omega) interior graceful

/-! ## Exact reduction to the normalized central band -/

/-- The only cases not reduced by reflection and the variable-width step:
the chosen endpoint is in the lower half and the length is at most
`3*endpoint+2`. -/
def NormalizedCentralEndpointGracefulPathFamily : Prop :=
  ∀ n endpoint : Nat,
    1 ≤ endpoint → 2 * endpoint < n → n ≤ 3 * endpoint + 2 →
      ∃ values : List Nat,
        IsInteriorEndpointGracefulPermutation n endpoint values

theorem interiorEndpointFamily_implies_normalizedCentralEndpointFamily
    (family : InteriorEndpointGracefulPathFamily) :
    NormalizedCentralEndpointGracefulPathFamily := by
  intro n endpoint positive lowerHalf _upper
  exact family n endpoint positive (by omega)

/-- Reflection plus the odd-block recurrence reduce the full published family
exactly to the normalized central band. -/
theorem normalizedCentralEndpointFamily_implies_interiorEndpointFamily
    (central : NormalizedCentralEndpointGracefulPathFamily) :
    InteriorEndpointGracefulPathFamily := by
  intro n
  induction n using Nat.strongRecOn with
  | ind n inductionHypothesis =>
      intro endpoint positive interior
      have buildLower :
          ∀ lowerEndpoint : Nat,
            1 ≤ lowerEndpoint → 2 * lowerEndpoint < n →
              ∃ values : List Nat,
                IsInteriorEndpointGracefulPermutation
                  n lowerEndpoint values := by
        intro lowerEndpoint lowerPositive lowerHalf
        by_cases inBand : n ≤ 3 * lowerEndpoint + 2
        · exact central n lowerEndpoint lowerPositive lowerHalf inBand
        · let residualLength := n - (2 * lowerEndpoint + 1)
          have residualLt : residualLength < n := by
            simp [residualLength]
            omega
          have residualInterior :
              lowerEndpoint + 1 < residualLength := by
            simp [residualLength]
            omega
          obtain ⟨values, graceful⟩ :=
            inductionHypothesis residualLength residualLt lowerEndpoint
              lowerPositive residualInterior
          have stepped := interiorEndpointGraceful_step residualLength
            lowerEndpoint lowerPositive residualInterior ⟨values, graceful⟩
          have reconstruct :
              residualLength + 2 * lowerEndpoint + 1 = n := by
            simp [residualLength]
            omega
          rw [reconstruct] at stepped
          exact stepped
      by_cases lowerHalf : 2 * endpoint < n
      · exact buildLower endpoint positive lowerHalf
      · let reflectedEndpoint := n - 1 - endpoint
        have reflectedPositive : 1 ≤ reflectedEndpoint := by
          simp [reflectedEndpoint]
          omega
        have reflectedLowerHalf : 2 * reflectedEndpoint < n := by
          simp [reflectedEndpoint]
          omega
        obtain ⟨values, graceful⟩ := buildLower reflectedEndpoint
          reflectedPositive reflectedLowerHalf
        refine ⟨interiorEndpointReflect n values, ?_⟩
        have reflectedGraceful :=
          interiorEndpointReflect_isGraceful graceful
        have endpointIdentity : n - 1 - reflectedEndpoint = endpoint := by
          simp [reflectedEndpoint]
          omega
        rw [endpointIdentity] at reflectedGraceful
        exact reflectedGraceful

theorem interiorEndpointFamily_iff_normalizedCentralEndpointFamily :
    InteriorEndpointGracefulPathFamily ↔
      NormalizedCentralEndpointGracefulPathFamily := by
  exact ⟨interiorEndpointFamily_implies_normalizedCentralEndpointFamily,
    normalizedCentralEndpointFamily_implies_interiorEndpointFamily⟩

/-! ## A small unconditional uniform subfamily -/

/-- Three seeds for the endpoint-one recurrence. -/
def endpointOneBaseCertificate : Nat → List Nat
  | 3 => [1,0,2]
  | 4 => [1,2,0,3]
  | 5 => [1,4,0,2,3]
  | _ => []

theorem endpointOneBaseCertificate_isGraceful (n : Nat)
    (lower : 3 ≤ n) (upper : n ≤ 5) :
    IsInteriorEndpointGracefulPermutation n 1
      (endpointOneBaseCertificate n) := by
  have cases : n = 3 ∨ n = 4 ∨ n = 5 := by omega
  rcases cases with rfl | rfl | rfl <;>
    exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
      checkExactRange_sound _ _ _ rfl⟩

/-- Every admissible length has a graceful permutation beginning at one. -/
theorem endpointOneGraceful_all (n : Nat) (lower : 3 ≤ n) :
    ∃ values : List Nat,
      IsInteriorEndpointGracefulPermutation n 1 values := by
  induction n using Nat.strongRecOn with
  | ind n inductionHypothesis =>
      by_cases base : n ≤ 5
      · exact ⟨endpointOneBaseCertificate n,
          endpointOneBaseCertificate_isGraceful n lower base⟩
      · let residualLength := n - 3
        have residualLower : 3 ≤ residualLength := by
          simp [residualLength]
          omega
        have residualLt : residualLength < n := by
          simp [residualLength]
          omega
        obtain ⟨values, graceful⟩ :=
          inductionHypothesis residualLength residualLt residualLower
        have stepped := interiorEndpointGraceful_step residualLength 1
          (by omega) (by omega) ⟨values, graceful⟩
        have reconstruct : residualLength + 2 * 1 + 1 = n := by
          simp [residualLength]
          omega
        rw [reconstruct] at stepped
        exact stepped

/-! ## Unconditional large-`p` rays from already closed fixed endpoints -/

/-- A fixed endpoint equal to `residualTCut p - 1`, reflected in the label
interval, is exactly the endpoint needed by the `T(p) -> C(p,q)` lift. -/
theorem residualCPQ_of_reflected_cutEndpoint
    (p q endpoint : Nat)
    (lower : 14 ≤ p) (ordered : p ≤ q)
    (cutIdentity : residualTCut p = endpoint + 1)
    (endpointRoute : ∃ values : List Nat,
      IsInteriorEndpointGracefulPermutation q endpoint values) :
    ResidualCPQ p q := by
  obtain ⟨row, tWitness⟩ := residualT_all_atLeastFourteen p lower
  obtain ⟨values, endpointWitness⟩ := endpointRoute
  let reflected := interiorEndpointReflect q values
  have reflectedWitness :
      IsInteriorEndpointGracefulPermutation q (q - 1 - endpoint)
        reflected := by
    exact interiorEndpointReflect_isGraceful endpointWitness
  have endpointIdentity :
      q - 1 - endpoint = q - residualTCut p := by
    rw [cutIdentity]
    omega
  rw [endpointIdentity] at reflectedWitness
  exact ⟨residualTLiftPBlock p q row,
    residualTLiftQBlock p reflected,
    residualTLift_isWitness p q lower ordered tWitness reflectedWitness⟩

theorem endpointTen_as_interior (n : Nat) (lower : 12 ≤ n) :
    ∃ values : List Nat,
      IsInteriorEndpointGracefulPermutation n 10 values := by
  obtain ⟨values, graceful⟩ := endpointTenGracefulFamily_closed n lower
  exact ⟨values, graceful⟩

theorem endpointTwelve_as_interior (n : Nat) (lower : 13 ≤ n) :
    ∃ values : List Nat,
      IsInteriorEndpointGracefulPermutation n 12 values := by
  obtain ⟨values, graceful⟩ :=
    endpointTwelveGracefulFamily_closed n lower
  exact ⟨values, graceful⟩

/-- The fixed endpoint-ten construction closes `C(14,q)` and `C(15,q)`. -/
theorem residualCPQ_fourteen_or_fifteen
    (p q : Nat) (pCases : p = 14 ∨ p = 15) (ordered : p ≤ q) :
    ResidualCPQ p q := by
  have lower : 14 ≤ p := by rcases pCases with rfl | rfl <;> omega
  have qLower : 12 ≤ q := by omega
  apply residualCPQ_of_reflected_cutEndpoint p q 10 lower ordered
  · rcases pCases with rfl | rfl <;> decide
  · exact endpointTen_as_interior q qLower

/-- The fixed endpoint-twelve construction closes `C(18,q)` and `C(19,q)`. -/
theorem residualCPQ_eighteen_or_nineteen
    (p q : Nat) (pCases : p = 18 ∨ p = 19) (ordered : p ≤ q) :
    ResidualCPQ p q := by
  have lower : 14 ≤ p := by rcases pCases with rfl | rfl <;> omega
  have qLower : 13 ≤ q := by omega
  apply residualCPQ_of_reflected_cutEndpoint p q 12 lower ordered
  · rcases pCases with rfl | rfl <;> decide
  · exact endpointTwelve_as_interior q qLower

/-- Aggregate unconditional `C(p,q)` surface contributed by this module. -/
theorem residualCPQ_fixedEndpoint_largeRays
    (p q : Nat)
    (pCases : p = 14 ∨ p = 15 ∨ p = 18 ∨ p = 19)
    (ordered : p ≤ q) : ResidualCPQ p q := by
  rcases pCases with p14 | p15 | p18 | p19
  · exact residualCPQ_fourteen_or_fifteen p q (Or.inl p14) ordered
  · exact residualCPQ_fourteen_or_fifteen p q (Or.inr p15) ordered
  · exact residualCPQ_eighteen_or_nineteen p q (Or.inl p18) ordered
  · exact residualCPQ_eighteen_or_nineteen p q (Or.inr p19) ordered

/-- Corresponding unconditional hub-zero spider certificates. -/
theorem fixedEndpoint_largeRays_s222pq_hubZero
    (p q : Nat)
    (pCases : p = 14 ∨ p = 15 ∨ p = 18 ∨ p = 19)
    (ordered : p ≤ q) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (s222pq p q (by omega) ordered) certificate := by
  exact residualCPQ_implies_exists_s222pq_hubZero p q (by omega) ordered
    (residualCPQ_fixedEndpoint_largeRays p q pCases ordered)

end ProofGraphSpiderUniversal
