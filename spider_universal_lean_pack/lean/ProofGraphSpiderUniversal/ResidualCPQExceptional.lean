import ProofGraphSpiderUniversal.EndpointSevenFamily
import ProofGraphSpiderUniversal.EndpointTenFamily
import ProofGraphSpiderUniversal.ResidualCPQ

/-!
# The eight exceptional small `C(p,q)` rays

This module formalizes the two fixed-crack constructors and the exact finite
base complement from the hostile-reviewed round-5 discovery report.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

private theorem exceptionalPermOfNodupSubsetLength :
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
        exceptionalPermOfNodupSubsetLength tailNodup erasedNodup tailSubset
          erasedLength.symm
      exact (tailPermutation.cons head).trans
        (List.perm_cons_erase headInRight).symm

/-! ## Generic tail transport -/

def residualCPQExceptionalTranslate (shift : Nat) (values : List Nat) :
    List Nat :=
  values.map (fun value => value + shift)

def residualCPQExceptionalQBlock (head : List Nat) (shift : Nat)
    (suffix : List Nat) : List Nat :=
  head ++ residualCPQExceptionalTranslate shift suffix

theorem residualCPQExceptionalTranslate_labels
    {length : Nat} {values : List Nat}
    (labelsExact : ExactRange values 0 length) (shift : Nat) :
    ExactRange (residualCPQExceptionalTranslate shift values)
      shift length := by
  have mapped := (exactRange_perm_canonical labelsExact).map
    (fun value => value + shift)
  rw [canonicalRange_map_add] at mapped
  have permutation :
      (residualCPQExceptionalTranslate shift values).Perm
        (canonicalRange shift length) := by
    simpa [residualCPQExceptionalTranslate, Nat.add_comm] using mapped
  exact exactRange_iff_perm_canonical.mpr permutation

theorem residualCPQExceptionalTranslate_differences
    (shift : Nat) (values : List Nat) :
    consecutiveAbsDifferences
        (residualCPQExceptionalTranslate shift values) =
      consecutiveAbsDifferences values := by
  exact consecutiveAbsDifferences_map_add shift values

theorem residualCPQExceptionalTranslate_head
    {first shift : Nat} {values : List Nat}
    (head : values.head? = some first) :
    (residualCPQExceptionalTranslate shift values).head? =
      some (first + shift) := by
  cases values with
  | nil => simp at head
  | cons value rest =>
      simp only [List.head?_cons, Option.some.injEq] at head
      subst value
      simp [residualCPQExceptionalTranslate]

theorem residualCPQExceptional_path_append
    {previous : Nat} {left right : List Nat} {last first : Nat}
    (leftLast : left.getLast? = some last)
    (rightHead : right.head? = some first) :
    pathDifferences previous (left ++ right) =
      pathDifferences previous left ++ [absDiff last first] ++
        consecutiveAbsDifferences right := by
  rw [pathDifferences_eq_consecutiveAbsDifferencesFrom]
  rw [endpointTenDifferencesFrom_append]
  rw [← pathDifferences_eq_consecutiveAbsDifferencesFrom]
  cases left with
  | nil => simp at leftLast
  | cons leftHead leftTail =>
      cases right with
      | nil => simp at rightHead
      | cons rightHeadValue rightTail =>
          simp only [List.head?_cons, Option.some.injEq] at rightHead
          subst rightHeadValue
          simp only [List.getLast?_cons] at leftLast
          have endpointIdentity :
              leftTail.getLast?.getD leftHead = last :=
            Option.some.inj leftLast
          rw [List.getLast?_cons]
          rw [endpointIdentity]
          simp [consecutiveAbsDifferencesFrom,
            consecutiveAbsDifferences, List.append_assoc]

/-! ## Generic odd fixed-crack assembly -/

theorem residualCPQExceptional_odd_of_prefix
    (p q : Nat) (pUpper : p ≤ 16) (large : 24 ≤ p + q)
    (pBlock head : List Nat)
    (pLength : pBlock.length = p)
    (headLength : head.length = 16 - p)
    (prefixLabels :
      (pBlock ++ head).Perm
        (canonicalRange 4 7 ++ canonicalRange (p + q - 5) 8 ++
          [p + q + 5]))
    (prefixDifferences :
      (pathDifferences 0 pBlock ++ pathDifferences 0 head).Perm
        (canonicalRange (p + q - 15) 15 ++ [p + q + 1]))
    (headLast : head.getLast? = some (p + q + 2))
    {suffix : List Nat}
    (suffixGraceful :
      IsEndpointSevenGracefulPermutation (p + q - 16) suffix) :
    ResidualCPQ p q := by
  let n := p + q
  let residualLength := n - 16
  let translated := residualCPQExceptionalTranslate 11 suffix
  let qBlock := residualCPQExceptionalQBlock head 11 suffix
  have residualLower : 8 ≤ residualLength := by
    simp [residualLength, n]
    omega
  have suffixLength : suffix.length = residualLength := by
    simpa [residualLength, n] using suffixGraceful.2.1.1
  have translatedLength : translated.length = residualLength := by
    simp [translated, residualCPQExceptionalTranslate, suffixLength]
  have qLength : qBlock.length = q := by
    simp [qBlock, residualCPQExceptionalQBlock, translated,
      headLength, translatedLength, residualLength, n]
    omega
  have translatedLabels : ExactRange translated 11 residualLength := by
    simpa [translated, residualLength, n] using
      residualCPQExceptionalTranslate_labels suffixGraceful.2.1 11
  have translatedDifferences :
      ExactRange (consecutiveAbsDifferences translated)
        1 (residualLength - 1) := by
    rw [show consecutiveAbsDifferences translated =
        consecutiveAbsDifferences suffix by
      exact residualCPQExceptionalTranslate_differences 11 suffix]
    simpa [residualLength, n] using suffixGraceful.2.2
  have translatedHead : translated.head? = some 18 := by
    have shifted := residualCPQExceptionalTranslate_head
      (shift := 11) suffixGraceful.1
    simpa [translated] using shifted
  have qPath :
      pathDifferences 0 qBlock =
        pathDifferences 0 head ++ [residualLength] ++
          consecutiveAbsDifferences translated := by
    have appended := residualCPQExceptional_path_append
      (previous := 0) headLast translatedHead
    have joinIdentity :
        absDiff (p + q + 2) 18 = residualLength := by
      simp [absDiff, residualLength, n]
      omega
    rw [joinIdentity] at appended
    simpa [qBlock, residualCPQExceptionalQBlock, translated] using appended
  refine ⟨pBlock, qBlock, pLength, qLength, ?_, ?_⟩
  · let low := canonicalRange 4 7
    let middle := translated
    let high := canonicalRange (n - 5) 8
    let outlier := [n + 5]
    have prefixPermutation :
        (pBlock ++ head).Perm (low ++ high ++ outlier) := by
      simpa [low, high, outlier, n, List.append_assoc] using prefixLabels
    have separated := prefixPermutation.append
      (List.Perm.refl middle)
    have reordered :
        (low ++ high ++ outlier ++ middle).Perm
          (low ++ middle ++ high ++ outlier) := by
      have moved : (high ++ outlier ++ middle).Perm
          (middle ++ high ++ outlier) := by
        simpa [List.append_assoc] using
          (List.perm_append_comm (l₁ := high ++ outlier) (l₂ := middle))
      simpa [List.append_assoc] using moved.append_left low
    have lowExact := canonicalRange_exact 4 7
    have throughMiddle : ExactRange (low ++ middle) 4
        (7 + residualLength) := by
      exact exactRange_append_consecutive lowExact translatedLabels
    have highStart : 4 + (7 + residualLength) = n - 5 := by omega
    have highExact : ExactRange high (4 + (7 + residualLength)) 8 := by
      simpa [high, highStart] using canonicalRange_exact (n - 5) 8
    have ordinaryExact :
        ExactRange (low ++ middle ++ high) 4
          (7 + residualLength + 8) :=
      exactRange_append_consecutive throughMiddle highExact
    have ordinaryCount : 7 + residualLength + 8 = n - 1 := by omega
    rw [ordinaryCount] at ordinaryExact
    have ordinaryPermutation := exactRange_perm_canonical ordinaryExact
    have finalPermutation :
        (low ++ middle ++ high ++ outlier).Perm
          (canonicalRange 4 (n - 1) ++ outlier) :=
      ordinaryPermutation.append_right outlier
    have constructed := separated.trans <| reordered.trans finalPermutation
    simpa [qBlock, residualCPQExceptionalQBlock, translated, middle,
      residualCPQLabels, n, outlier, List.append_assoc] using constructed
  · rw [qPath]
    let low := consecutiveAbsDifferences translated
    let join := [residualLength]
    let high := canonicalRange (n - 15) 15
    let outlier := [n + 1]
    have prefixPermutation :
        (pathDifferences 0 pBlock ++ pathDifferences 0 head).Perm
          (high ++ outlier) := by
      simpa [high, outlier, n] using prefixDifferences
    have separated := prefixPermutation.append
      ((List.Perm.refl join).append (List.Perm.refl low))
    have reordered :
        ((high ++ outlier) ++ join ++ low).Perm
          (low ++ join ++ high ++ outlier) := by
      simpa [List.append_assoc] using
        endpointTenPerm_reverse_three (high ++ outlier) join low
    have lowExact : ExactRange low 1 (residualLength - 1) := by
      exact translatedDifferences
    have joinStart : 1 + (residualLength - 1) = residualLength := by omega
    have joinExact : ExactRange join (1 + (residualLength - 1)) 1 := by
      rw [joinStart]
      simpa [join, canonicalRange] using canonicalRange_exact residualLength 1
    have throughJoin := exactRange_append_consecutive lowExact joinExact
    have highStart :
        1 + (residualLength - 1) + 1 = n - 15 := by omega
    have highExact :
        ExactRange high (1 + (residualLength - 1) + 1) 15 := by
      simpa [high, highStart] using canonicalRange_exact (n - 15) 15
    have ordinaryExact := exactRange_append_consecutive throughJoin highExact
    have ordinaryCount : residualLength - 1 + 1 + 15 = n - 1 := by
      omega
    rw [ordinaryCount] at ordinaryExact
    have ordinaryPermutation := exactRange_perm_canonical ordinaryExact
    have finalPermutation :
        (low ++ join ++ high ++ outlier).Perm
          (canonicalRange 1 (n - 1) ++ outlier) :=
      ordinaryPermutation.append_right outlier
    have constructed := separated.trans <| reordered.trans finalPermutation
    simpa [low, join, high, outlier, residualCPQDifferences, n,
      List.append_assoc] using constructed

/-! ## Endpoint-ten seam and generic even fixed-crack assembly -/

/--
Endpoint ten at every length needed by the even constructor.  The lower seam
`n=11` is the explicit finite Walecki row; all `n≥12` use the already closed
constructive family.
-/
theorem endpointTenGraceful_atLeastEleven (n : Nat) (lower : 11 ≤ n) :
    ∃ values : List Nat, IsEndpointTenGracefulPermutation n values := by
  by_cases seam : n = 11
  · subst n
    exact ⟨endpointTenElevenCertificate,
      endpointTenElevenCertificate_isGraceful⟩
  have familyLower : 12 ≤ n := by omega
  exact endpointTenGracefulFamily_closed n familyLower

theorem residualCPQExceptional_even_of_prefix
    (p q : Nat) (pUpper : p ≤ 17) (large : 28 ≤ p + q)
    (pBlock head : List Nat)
    (pLength : pBlock.length = p)
    (headLength : head.length = 17 - p)
    (prefixLabels :
      (pBlock ++ head).Perm
        (canonicalRange 4 8 ++ canonicalRange (p + q - 5) 8 ++
          [p + q + 5]))
    (prefixDifferences :
      (pathDifferences 0 pBlock ++ pathDifferences 0 head).Perm
        (canonicalRange (p + q - 16) 16 ++ [p + q + 1]))
    (headLast : head.getLast? = some (p + q + 5))
    {suffix : List Nat}
    (suffixGraceful :
      IsEndpointTenGracefulPermutation (p + q - 17) suffix) :
    ResidualCPQ p q := by
  let n := p + q
  let residualLength := n - 17
  let translated := residualCPQExceptionalTranslate 12 suffix
  let qBlock := residualCPQExceptionalQBlock head 12 suffix
  have residualLower : 11 ≤ residualLength := by
    simp [residualLength, n]
    omega
  have suffixLength : suffix.length = residualLength := by
    simpa [residualLength, n] using suffixGraceful.2.1.1
  have translatedLength : translated.length = residualLength := by
    simp [translated, residualCPQExceptionalTranslate, suffixLength]
  have qLength : qBlock.length = q := by
    simp [qBlock, residualCPQExceptionalQBlock, translated,
      headLength, translatedLength, residualLength, n]
    omega
  have translatedLabels : ExactRange translated 12 residualLength := by
    simpa [translated, residualLength, n] using
      residualCPQExceptionalTranslate_labels suffixGraceful.2.1 12
  have translatedDifferences :
      ExactRange (consecutiveAbsDifferences translated)
        1 (residualLength - 1) := by
    rw [show consecutiveAbsDifferences translated =
        consecutiveAbsDifferences suffix by
      exact residualCPQExceptionalTranslate_differences 12 suffix]
    simpa [residualLength, n] using suffixGraceful.2.2
  have translatedHead : translated.head? = some 22 := by
    have shifted := residualCPQExceptionalTranslate_head
      (shift := 12) suffixGraceful.1
    simpa [translated] using shifted
  have qPath :
      pathDifferences 0 qBlock =
        pathDifferences 0 head ++ [residualLength] ++
          consecutiveAbsDifferences translated := by
    have appended := residualCPQExceptional_path_append
      (previous := 0) headLast translatedHead
    have joinIdentity :
        absDiff (p + q + 5) 22 = residualLength := by
      simp [absDiff, residualLength, n]
      omega
    rw [joinIdentity] at appended
    simpa [qBlock, residualCPQExceptionalQBlock, translated] using appended
  refine ⟨pBlock, qBlock, pLength, qLength, ?_, ?_⟩
  · let low := canonicalRange 4 8
    let middle := translated
    let high := canonicalRange (n - 5) 8
    let outlier := [n + 5]
    have prefixPermutation :
        (pBlock ++ head).Perm (low ++ high ++ outlier) := by
      simpa [low, high, outlier, n, List.append_assoc] using prefixLabels
    have separated := prefixPermutation.append
      (List.Perm.refl middle)
    have reordered :
        (low ++ high ++ outlier ++ middle).Perm
          (low ++ middle ++ high ++ outlier) := by
      have moved : (high ++ outlier ++ middle).Perm
          (middle ++ high ++ outlier) := by
        simpa [List.append_assoc] using
          (List.perm_append_comm (l₁ := high ++ outlier) (l₂ := middle))
      simpa [List.append_assoc] using moved.append_left low
    have lowExact := canonicalRange_exact 4 8
    have throughMiddle : ExactRange (low ++ middle) 4
        (8 + residualLength) := by
      exact exactRange_append_consecutive lowExact translatedLabels
    have highStart : 4 + (8 + residualLength) = n - 5 := by omega
    have highExact : ExactRange high (4 + (8 + residualLength)) 8 := by
      simpa [high, highStart] using canonicalRange_exact (n - 5) 8
    have ordinaryExact :
        ExactRange (low ++ middle ++ high) 4
          (8 + residualLength + 8) :=
      exactRange_append_consecutive throughMiddle highExact
    have ordinaryCount : 8 + residualLength + 8 = n - 1 := by omega
    rw [ordinaryCount] at ordinaryExact
    have ordinaryPermutation := exactRange_perm_canonical ordinaryExact
    have finalPermutation :
        (low ++ middle ++ high ++ outlier).Perm
          (canonicalRange 4 (n - 1) ++ outlier) :=
      ordinaryPermutation.append_right outlier
    have constructed := separated.trans <| reordered.trans finalPermutation
    simpa [qBlock, residualCPQExceptionalQBlock, translated, middle,
      residualCPQLabels, n, outlier, List.append_assoc] using constructed
  · rw [qPath]
    let low := consecutiveAbsDifferences translated
    let join := [residualLength]
    let high := canonicalRange (n - 16) 16
    let outlier := [n + 1]
    have prefixPermutation :
        (pathDifferences 0 pBlock ++ pathDifferences 0 head).Perm
          (high ++ outlier) := by
      simpa [high, outlier, n] using prefixDifferences
    have separated := prefixPermutation.append
      ((List.Perm.refl join).append (List.Perm.refl low))
    have reordered :
        ((high ++ outlier) ++ join ++ low).Perm
          (low ++ join ++ high ++ outlier) := by
      simpa [List.append_assoc] using
        endpointTenPerm_reverse_three (high ++ outlier) join low
    have lowExact : ExactRange low 1 (residualLength - 1) := by
      exact translatedDifferences
    have joinStart : 1 + (residualLength - 1) = residualLength := by omega
    have joinExact : ExactRange join (1 + (residualLength - 1)) 1 := by
      rw [joinStart]
      simpa [join, canonicalRange] using canonicalRange_exact residualLength 1
    have throughJoin := exactRange_append_consecutive lowExact joinExact
    have highStart :
        1 + (residualLength - 1) + 1 = n - 16 := by omega
    have highExact :
        ExactRange high (1 + (residualLength - 1) + 1) 16 := by
      simpa [high, highStart] using canonicalRange_exact (n - 16) 16
    have ordinaryExact := exactRange_append_consecutive throughJoin highExact
    have ordinaryCount : residualLength - 1 + 1 + 16 = n - 1 := by
      omega
    rw [ordinaryCount] at ordinaryExact
    have ordinaryPermutation := exactRange_perm_canonical ordinaryExact
    have finalPermutation :
        (low ++ join ++ high ++ outlier).Perm
          (canonicalRange 1 (n - 1) ++ outlier) :=
      ordinaryPermutation.append_right outlier
    have constructed := separated.trans <| reordered.trans finalPermutation
    simpa [low, join, high, outlier, residualCPQDifferences, n,
      List.append_assoc] using constructed

/-! ## The eight affine fixed-crack rows -/

def residualCPQExceptionalPBlock (p q : Nat) : List Nat :=
  match p with
  | 5 => [q + 6, 9, q + 2, 6, q + 10]
  | 6 => [q + 7, 5, q + 8, 7, q + 3, 4]
  | 7 => [q + 8, 4, q + 7, 5, q + 6, 6, q + 12]
  | 8 => [q + 9, 5, q + 10, 7, q + 7, 10, q + 5, 4]
  | 10 => [q + 11, 5, q + 12, 7, q + 9, 10, q + 5, 11,
      q + 7, 4]
  | 11 => [q + 12, 4, q + 11, 5, q + 8, 10, q + 6, 9,
      q + 10, 6, q + 16]
  | 12 => [q + 13, 5, q + 14, 8, q + 12, 7, q + 8, 11,
      q + 7, 9, q + 11, 4]
  | 13 => [q + 14, 4, q + 13, 5, q + 11, 6, q + 8, 10,
      q + 9, 9, q + 10, 7, q + 18]
  | _ => []

def residualCPQExceptionalHead (p q : Nat) : List Nat :=
  match p with
  | 5 => [q + 3, 8, q, 10, q + 1, 7, q + 5, 4, q + 4, 5,
      q + 7]
  | 6 => [q + 4, 9, q + 2, 10, q + 1, 11, q + 5, 8, q + 6,
      6, q + 11]
  | 7 => [q + 5, 7, q + 4, 8, q + 3, 9, q + 2, 10, q + 9]
  | 8 => [q + 6, 8, q + 4, 11, q + 3, 9, q + 8, 6, q + 13]
  | 10 => [q + 8, 8, q + 6, 9, q + 10, 6, q + 15]
  | 11 => [q + 9, 7, q + 7, 8, q + 13]
  | 12 => [q + 10, 10, q + 9, 6, q + 17]
  | 13 => [q + 12, 8, q + 15]
  | _ => []

def IsResidualCPQExceptionalOddPrefix
    (p q : Nat) (pBlock head : List Nat) : Prop :=
  pBlock.length = p ∧
  head.length = 16 - p ∧
  (pBlock ++ head).Perm
    (canonicalRange 4 7 ++ canonicalRange (p + q - 5) 8 ++
      [p + q + 5]) ∧
  (pathDifferences 0 pBlock ++ pathDifferences 0 head).Perm
    (canonicalRange (p + q - 15) 15 ++ [p + q + 1]) ∧
  head.getLast? = some (p + q + 2)

def IsResidualCPQExceptionalEvenPrefix
    (p q : Nat) (pBlock head : List Nat) : Prop :=
  pBlock.length = p ∧
  head.length = 17 - p ∧
  (pBlock ++ head).Perm
    (canonicalRange 4 8 ++ canonicalRange (p + q - 5) 8 ++
      [p + q + 5]) ∧
  (pathDifferences 0 pBlock ++ pathDifferences 0 head).Perm
    (canonicalRange (p + q - 16) 16 ++ [p + q + 1]) ∧
  head.getLast? = some (p + q + 5)

set_option maxHeartbeats 800000 in
theorem residualCPQExceptional_five_prefix
    (q : Nat) (large : 24 ≤ 5 + q) :
    IsResidualCPQExceptionalOddPrefix 5 q
      (residualCPQExceptionalPBlock 5 q)
      (residualCPQExceptionalHead 5 q) := by
  refine ⟨rfl, rfl, ?_, ?_, by
    simp [residualCPQExceptionalHead]
    omega⟩
  · change
      (residualCPQExceptionalPBlock 5 q ++
        residualCPQExceptionalHead 5 q).Perm
      (canonicalRange 4 7 ++ canonicalRange (5 + q - 5) 8 ++
        [5 + q + 5])
    rw [show 5 + q - 5 = q by omega,
      show 5 + q + 5 = q + 10 by omega]
    simp only [residualCPQExceptionalPBlock,
      residualCPQExceptionalHead]
    change
      [q + 6, 9, q + 2, 6, q + 10,
        q + 3, 8, q, 10, q + 1, 7, q + 5, 4, q + 4, 5, q + 7].Perm
      [4, 5, 6, 7, 8, 9, 10,
        q, q + 1, q + 2, q + 3, q + 4, q + 5, q + 6, q + 7,
        q + 10]
    apply exceptionalPermOfNodupSubsetLength
    all_goals simp
    all_goals omega
  · change
      (pathDifferences 0 (residualCPQExceptionalPBlock 5 q) ++
        pathDifferences 0 (residualCPQExceptionalHead 5 q)).Perm
      (canonicalRange (5 + q - 15) 15 ++ [5 + q + 1])
    rw [show 5 + q - 15 = q - 10 by omega,
      show 5 + q + 1 = q + 6 by omega]
    simp only [residualCPQExceptionalPBlock,
      residualCPQExceptionalHead]
    have pDifferences :
        pathDifferences 0 [q + 6, 9, q + 2, 6, q + 10] =
          [q + 6, q - 3, q - 7, q - 4, q + 4] := by
      simp [pathDifferences, absDiff]
      all_goals omega
    have headDifferences :
        pathDifferences 0
            [q + 3, 8, q, 10, q + 1, 7, q + 5, 4, q + 4, 5,
              q + 7] =
          [q + 3, q - 5, q - 8, q - 10, q - 9, q - 6, q - 2,
            q + 1, q, q - 1, q + 2] := by
      simp [pathDifferences, absDiff]
      all_goals omega
    rw [pDifferences, headDifferences]
    change
      [q + 6, q - 3, q - 7, q - 4, q + 4,
        q + 3, q - 5, q - 8, q - 10, q - 9, q - 6, q - 2,
        q + 1, q, q - 1, q + 2].Perm
      [q - 10, q - 10 + 1, q - 10 + 2, q - 10 + 3,
        q - 10 + 4, q - 10 + 5, q - 10 + 6, q - 10 + 7,
        q - 10 + 8, q - 10 + 9, q - 10 + 10, q - 10 + 11,
        q - 10 + 12, q - 10 + 13, q - 10 + 14, q + 6]
    apply exceptionalPermOfNodupSubsetLength
    all_goals simp
    all_goals omega

set_option maxHeartbeats 800000 in
theorem residualCPQExceptional_seven_prefix
    (q : Nat) (large : 24 ≤ 7 + q) :
    IsResidualCPQExceptionalOddPrefix 7 q
      (residualCPQExceptionalPBlock 7 q)
      (residualCPQExceptionalHead 7 q) := by
  refine ⟨rfl, rfl, ?_, ?_, by
    simp [residualCPQExceptionalHead]
    omega⟩
  · change
      (residualCPQExceptionalPBlock 7 q ++
        residualCPQExceptionalHead 7 q).Perm
      (canonicalRange 4 7 ++ canonicalRange (7 + q - 5) 8 ++
        [7 + q + 5])
    rw [show 7 + q - 5 = q + 2 by omega,
      show 7 + q + 5 = q + 12 by omega]
    simp only [residualCPQExceptionalPBlock,
      residualCPQExceptionalHead]
    change
      [q + 8, 4, q + 7, 5, q + 6, 6, q + 12,
        q + 5, 7, q + 4, 8, q + 3, 9, q + 2, 10, q + 9].Perm
      [4, 5, 6, 7, 8, 9, 10,
        q + 2, q + 2 + 1, q + 2 + 2, q + 2 + 3,
        q + 2 + 4, q + 2 + 5, q + 2 + 6, q + 2 + 7,
        q + 12]
    apply exceptionalPermOfNodupSubsetLength
    all_goals simp
    all_goals omega

  · change
      (pathDifferences 0 (residualCPQExceptionalPBlock 7 q) ++
        pathDifferences 0 (residualCPQExceptionalHead 7 q)).Perm
      (canonicalRange (7 + q - 15) 15 ++ [7 + q + 1])
    rw [show 7 + q - 15 = q - 8 by omega,
      show 7 + q + 1 = q + 8 by omega]
    simp only [residualCPQExceptionalPBlock,
      residualCPQExceptionalHead]
    have pDifferences :
        pathDifferences 0
            [q + 8, 4, q + 7, 5, q + 6, 6, q + 12] =
          [q + 8, q + 4, q + 3, q + 2, q + 1, q, q + 6] := by
      simp [pathDifferences, absDiff]
      all_goals omega
    have headDifferences :
        pathDifferences 0
            [q + 5, 7, q + 4, 8, q + 3, 9, q + 2, 10,
              q + 9] =
          [q + 5, q - 2, q - 3, q - 4, q - 5, q - 6, q - 7,
            q - 8, q - 1] := by
      simp [pathDifferences, absDiff]
      all_goals omega
    rw [pDifferences, headDifferences]
    change
      [q + 8, q + 4, q + 3, q + 2, q + 1, q, q + 6,
        q + 5, q - 2, q - 3, q - 4, q - 5, q - 6, q - 7,
        q - 8, q - 1].Perm
      [q - 8, q - 8 + 1, q - 8 + 2, q - 8 + 3,
        q - 8 + 4, q - 8 + 5, q - 8 + 6, q - 8 + 7,
        q - 8 + 8, q - 8 + 9, q - 8 + 10, q - 8 + 11,
        q - 8 + 12, q - 8 + 13, q - 8 + 14, q + 8]
    apply exceptionalPermOfNodupSubsetLength
    all_goals simp
    all_goals omega

set_option maxHeartbeats 800000 in
theorem residualCPQExceptional_eleven_prefix
    (q : Nat) (large : 24 ≤ 11 + q) :
    IsResidualCPQExceptionalOddPrefix 11 q
      (residualCPQExceptionalPBlock 11 q)
      (residualCPQExceptionalHead 11 q) := by
  refine ⟨rfl, rfl, ?_, ?_, by
    simp [residualCPQExceptionalHead]
    omega⟩
  · change
      (residualCPQExceptionalPBlock 11 q ++
        residualCPQExceptionalHead 11 q).Perm
      (canonicalRange 4 7 ++ canonicalRange (11 + q - 5) 8 ++
        [11 + q + 5])
    rw [show 11 + q - 5 = q + 6 by omega,
      show 11 + q + 5 = q + 16 by omega]
    simp only [residualCPQExceptionalPBlock,
      residualCPQExceptionalHead]
    change
      [q + 12, 4, q + 11, 5, q + 8, 10, q + 6, 9,
        q + 10, 6, q + 16,
        q + 9, 7, q + 7, 8, q + 13].Perm
      [4, 5, 6, 7, 8, 9, 10,
        q + 6, q + 6 + 1, q + 6 + 2, q + 6 + 3,
        q + 6 + 4, q + 6 + 5, q + 6 + 6, q + 6 + 7,
        q + 16]
    apply exceptionalPermOfNodupSubsetLength
    all_goals simp
    all_goals omega
  · change
      (pathDifferences 0 (residualCPQExceptionalPBlock 11 q) ++
        pathDifferences 0 (residualCPQExceptionalHead 11 q)).Perm
      (canonicalRange (11 + q - 15) 15 ++ [11 + q + 1])
    rw [show 11 + q - 15 = q - 4 by omega,
      show 11 + q + 1 = q + 12 by omega]
    simp only [residualCPQExceptionalPBlock,
      residualCPQExceptionalHead]
    have pDifferences :
        pathDifferences 0
            [q + 12, 4, q + 11, 5, q + 8, 10, q + 6, 9,
              q + 10, 6, q + 16] =
          [q + 12, q + 8, q + 7, q + 6, q + 3, q - 2, q - 4,
            q - 3, q + 1, q + 4, q + 10] := by
      simp [pathDifferences, absDiff]
      all_goals omega
    have headDifferences :
        pathDifferences 0 [q + 9, 7, q + 7, 8, q + 13] =
          [q + 9, q + 2, q, q - 1, q + 5] := by
      simp [pathDifferences, absDiff]
      all_goals omega
    rw [pDifferences, headDifferences]
    change
      [q + 12, q + 8, q + 7, q + 6, q + 3, q - 2, q - 4,
        q - 3, q + 1, q + 4, q + 10,
        q + 9, q + 2, q, q - 1, q + 5].Perm
      [q - 4, q - 4 + 1, q - 4 + 2, q - 4 + 3,
        q - 4 + 4, q - 4 + 5, q - 4 + 6, q - 4 + 7,
        q - 4 + 8, q - 4 + 9, q - 4 + 10, q - 4 + 11,
        q - 4 + 12, q - 4 + 13, q - 4 + 14, q + 12]
    apply exceptionalPermOfNodupSubsetLength
    all_goals simp
    all_goals omega

set_option maxHeartbeats 800000 in
theorem residualCPQExceptional_thirteen_prefix
    (q : Nat) (large : 24 ≤ 13 + q) :
    IsResidualCPQExceptionalOddPrefix 13 q
      (residualCPQExceptionalPBlock 13 q)
      (residualCPQExceptionalHead 13 q) := by
  refine ⟨rfl, rfl, ?_, ?_, by
    simp [residualCPQExceptionalHead]
    omega⟩
  · change
      (residualCPQExceptionalPBlock 13 q ++
        residualCPQExceptionalHead 13 q).Perm
      (canonicalRange 4 7 ++ canonicalRange (13 + q - 5) 8 ++
        [13 + q + 5])
    rw [show 13 + q - 5 = q + 8 by omega,
      show 13 + q + 5 = q + 18 by omega]
    simp only [residualCPQExceptionalPBlock,
      residualCPQExceptionalHead]
    change
      [q + 14, 4, q + 13, 5, q + 11, 6, q + 8, 10,
        q + 9, 9, q + 10, 7, q + 18,
        q + 12, 8, q + 15].Perm
      [4, 5, 6, 7, 8, 9, 10,
        q + 8, q + 8 + 1, q + 8 + 2, q + 8 + 3,
        q + 8 + 4, q + 8 + 5, q + 8 + 6, q + 8 + 7,
        q + 18]
    apply exceptionalPermOfNodupSubsetLength
    all_goals simp
    all_goals omega
  · change
      (pathDifferences 0 (residualCPQExceptionalPBlock 13 q) ++
        pathDifferences 0 (residualCPQExceptionalHead 13 q)).Perm
      (canonicalRange (13 + q - 15) 15 ++ [13 + q + 1])
    rw [show 13 + q - 15 = q - 2 by omega,
      show 13 + q + 1 = q + 14 by omega]
    simp only [residualCPQExceptionalPBlock,
      residualCPQExceptionalHead]
    have pDifferences :
        pathDifferences 0
            [q + 14, 4, q + 13, 5, q + 11, 6, q + 8, 10,
              q + 9, 9, q + 10, 7, q + 18] =
          [q + 14, q + 10, q + 9, q + 8, q + 6, q + 5,
            q + 2, q - 2, q - 1, q, q + 1, q + 3, q + 11] := by
      simp [pathDifferences, absDiff]
      all_goals omega
    have headDifferences :
        pathDifferences 0 [q + 12, 8, q + 15] =
          [q + 12, q + 4, q + 7] := by
      simp [pathDifferences, absDiff]
      all_goals omega
    rw [pDifferences, headDifferences]
    change
      [q + 14, q + 10, q + 9, q + 8, q + 6, q + 5,
        q + 2, q - 2, q - 1, q, q + 1, q + 3, q + 11,
        q + 12, q + 4, q + 7].Perm
      [q - 2, q - 2 + 1, q - 2 + 2, q - 2 + 3,
        q - 2 + 4, q - 2 + 5, q - 2 + 6, q - 2 + 7,
        q - 2 + 8, q - 2 + 9, q - 2 + 10, q - 2 + 11,
        q - 2 + 12, q - 2 + 13, q - 2 + 14, q + 14]
    apply exceptionalPermOfNodupSubsetLength
    all_goals simp
    all_goals omega
set_option maxHeartbeats 900000 in
theorem residualCPQExceptional_six_prefix
    (q : Nat) (large : 28 ≤ 6 + q) :
    IsResidualCPQExceptionalEvenPrefix 6 q
      (residualCPQExceptionalPBlock 6 q)
      (residualCPQExceptionalHead 6 q) := by
  refine ⟨rfl, rfl, ?_, ?_, by
    simp [residualCPQExceptionalHead]
    omega⟩
  · change
      (residualCPQExceptionalPBlock 6 q ++
        residualCPQExceptionalHead 6 q).Perm
      (canonicalRange 4 8 ++ canonicalRange (6 + q - 5) 8 ++
        [6 + q + 5])
    rw [show 6 + q - 5 = q + 1 by omega,
      show 6 + q + 5 = q + 11 by omega]
    simp only [residualCPQExceptionalPBlock,
      residualCPQExceptionalHead]
    change
      [q + 7, 5, q + 8, 7, q + 3, 4,
        q + 4, 9, q + 2, 10, q + 1, 11, q + 5, 8, q + 6,
        6, q + 11].Perm
      [4, 5, 6, 7, 8, 9, 10, 11,
        q + 1, q + 1 + 1, q + 1 + 2, q + 1 + 3,
        q + 1 + 4, q + 1 + 5, q + 1 + 6, q + 1 + 7,
        q + 11]
    apply exceptionalPermOfNodupSubsetLength
    all_goals simp
    all_goals omega
  · change
      (pathDifferences 0 (residualCPQExceptionalPBlock 6 q) ++
        pathDifferences 0 (residualCPQExceptionalHead 6 q)).Perm
      (canonicalRange (6 + q - 16) 16 ++ [6 + q + 1])
    rw [show 6 + q - 16 = q - 10 by omega,
      show 6 + q + 1 = q + 7 by omega]
    simp only [residualCPQExceptionalPBlock,
      residualCPQExceptionalHead]
    have pDifferences :
        pathDifferences 0 [q + 7, 5, q + 8, 7, q + 3, 4] =
          [q + 7, q + 2, q + 3, q + 1, q - 4, q - 1] := by
      simp [pathDifferences, absDiff]
      all_goals omega
    have headDifferences :
        pathDifferences 0
            [q + 4, 9, q + 2, 10, q + 1, 11, q + 5, 8, q + 6,
              6, q + 11] =
          [q + 4, q - 5, q - 7, q - 8, q - 9, q - 10, q - 6,
            q - 3, q - 2, q, q + 5] := by
      simp [pathDifferences, absDiff]
      all_goals omega
    rw [pDifferences, headDifferences]
    change
      [q + 7, q + 2, q + 3, q + 1, q - 4, q - 1,
        q + 4, q - 5, q - 7, q - 8, q - 9, q - 10, q - 6,
        q - 3, q - 2, q, q + 5].Perm
      [q - 10, q - 10 + 1, q - 10 + 2, q - 10 + 3,
        q - 10 + 4, q - 10 + 5, q - 10 + 6, q - 10 + 7,
        q - 10 + 8, q - 10 + 9, q - 10 + 10, q - 10 + 11,
        q - 10 + 12, q - 10 + 13, q - 10 + 14, q - 10 + 15,
        q + 7]
    apply exceptionalPermOfNodupSubsetLength
    all_goals simp
    all_goals omega

set_option maxHeartbeats 900000 in
theorem residualCPQExceptional_eight_prefix
    (q : Nat) (large : 28 ≤ 8 + q) :
    IsResidualCPQExceptionalEvenPrefix 8 q
      (residualCPQExceptionalPBlock 8 q)
      (residualCPQExceptionalHead 8 q) := by
  refine ⟨rfl, rfl, ?_, ?_, by
    simp [residualCPQExceptionalHead]
    omega⟩
  · change
      (residualCPQExceptionalPBlock 8 q ++
        residualCPQExceptionalHead 8 q).Perm
      (canonicalRange 4 8 ++ canonicalRange (8 + q - 5) 8 ++
        [8 + q + 5])
    rw [show 8 + q - 5 = q + 3 by omega,
      show 8 + q + 5 = q + 13 by omega]
    simp only [residualCPQExceptionalPBlock,
      residualCPQExceptionalHead]
    change
      [q + 9, 5, q + 10, 7, q + 7, 10, q + 5, 4,
        q + 6, 8, q + 4, 11, q + 3, 9, q + 8, 6, q + 13].Perm
      [4, 5, 6, 7, 8, 9, 10, 11,
        q + 3, q + 3 + 1, q + 3 + 2, q + 3 + 3,
        q + 3 + 4, q + 3 + 5, q + 3 + 6, q + 3 + 7,
        q + 13]
    apply exceptionalPermOfNodupSubsetLength
    all_goals simp
    all_goals omega
  · change
      (pathDifferences 0 (residualCPQExceptionalPBlock 8 q) ++
        pathDifferences 0 (residualCPQExceptionalHead 8 q)).Perm
      (canonicalRange (8 + q - 16) 16 ++ [8 + q + 1])
    rw [show 8 + q - 16 = q - 8 by omega,
      show 8 + q + 1 = q + 9 by omega]
    simp only [residualCPQExceptionalPBlock,
      residualCPQExceptionalHead]
    have pDifferences :
        pathDifferences 0
            [q + 9, 5, q + 10, 7, q + 7, 10, q + 5, 4] =
          [q + 9, q + 4, q + 5, q + 3, q, q - 3, q - 5,
            q + 1] := by
      simp [pathDifferences, absDiff]
      all_goals omega
    have headDifferences :
        pathDifferences 0
            [q + 6, 8, q + 4, 11, q + 3, 9, q + 8, 6, q + 13] =
          [q + 6, q - 2, q - 4, q - 7, q - 8, q - 6, q - 1,
            q + 2, q + 7] := by
      simp [pathDifferences, absDiff]
      all_goals omega
    rw [pDifferences, headDifferences]
    change
      [q + 9, q + 4, q + 5, q + 3, q, q - 3, q - 5, q + 1,
        q + 6, q - 2, q - 4, q - 7, q - 8, q - 6, q - 1,
        q + 2, q + 7].Perm
      [q - 8, q - 8 + 1, q - 8 + 2, q - 8 + 3,
        q - 8 + 4, q - 8 + 5, q - 8 + 6, q - 8 + 7,
        q - 8 + 8, q - 8 + 9, q - 8 + 10, q - 8 + 11,
        q - 8 + 12, q - 8 + 13, q - 8 + 14, q - 8 + 15,
        q + 9]
    apply exceptionalPermOfNodupSubsetLength
    all_goals simp
    all_goals omega

set_option maxHeartbeats 900000 in
theorem residualCPQExceptional_ten_prefix
    (q : Nat) (large : 28 ≤ 10 + q) :
    IsResidualCPQExceptionalEvenPrefix 10 q
      (residualCPQExceptionalPBlock 10 q)
      (residualCPQExceptionalHead 10 q) := by
  refine ⟨rfl, rfl, ?_, ?_, by
    simp [residualCPQExceptionalHead]
    omega⟩
  · change
      (residualCPQExceptionalPBlock 10 q ++
        residualCPQExceptionalHead 10 q).Perm
      (canonicalRange 4 8 ++ canonicalRange (10 + q - 5) 8 ++
        [10 + q + 5])
    rw [show 10 + q - 5 = q + 5 by omega,
      show 10 + q + 5 = q + 15 by omega]
    simp only [residualCPQExceptionalPBlock,
      residualCPQExceptionalHead]
    change
      [q + 11, 5, q + 12, 7, q + 9, 10, q + 5, 11,
        q + 7, 4,
        q + 8, 8, q + 6, 9, q + 10, 6, q + 15].Perm
      [4, 5, 6, 7, 8, 9, 10, 11,
        q + 5, q + 5 + 1, q + 5 + 2, q + 5 + 3,
        q + 5 + 4, q + 5 + 5, q + 5 + 6, q + 5 + 7,
        q + 15]
    apply exceptionalPermOfNodupSubsetLength
    all_goals simp
    all_goals omega
  · change
      (pathDifferences 0 (residualCPQExceptionalPBlock 10 q) ++
        pathDifferences 0 (residualCPQExceptionalHead 10 q)).Perm
      (canonicalRange (10 + q - 16) 16 ++ [10 + q + 1])
    rw [show 10 + q - 16 = q - 6 by omega,
      show 10 + q + 1 = q + 11 by omega]
    simp only [residualCPQExceptionalPBlock,
      residualCPQExceptionalHead]
    have pDifferences :
        pathDifferences 0
            [q + 11, 5, q + 12, 7, q + 9, 10, q + 5, 11,
              q + 7, 4] =
          [q + 11, q + 6, q + 7, q + 5, q + 2, q - 1, q - 5,
            q - 6, q - 4, q + 3] := by
      simp [pathDifferences, absDiff]
      all_goals omega
    have headDifferences :
        pathDifferences 0 [q + 8, 8, q + 6, 9, q + 10, 6, q + 15] =
          [q + 8, q, q - 2, q - 3, q + 1, q + 4, q + 9] := by
      simp [pathDifferences, absDiff]
      all_goals omega
    rw [pDifferences, headDifferences]
    change
      [q + 11, q + 6, q + 7, q + 5, q + 2, q - 1, q - 5,
        q - 6, q - 4, q + 3,
        q + 8, q, q - 2, q - 3, q + 1, q + 4, q + 9].Perm
      [q - 6, q - 6 + 1, q - 6 + 2, q - 6 + 3,
        q - 6 + 4, q - 6 + 5, q - 6 + 6, q - 6 + 7,
        q - 6 + 8, q - 6 + 9, q - 6 + 10, q - 6 + 11,
        q - 6 + 12, q - 6 + 13, q - 6 + 14, q - 6 + 15,
        q + 11]
    apply exceptionalPermOfNodupSubsetLength
    all_goals simp
    all_goals omega

set_option maxHeartbeats 900000 in
theorem residualCPQExceptional_twelve_prefix
    (q : Nat) (large : 28 ≤ 12 + q) :
    IsResidualCPQExceptionalEvenPrefix 12 q
      (residualCPQExceptionalPBlock 12 q)
      (residualCPQExceptionalHead 12 q) := by
  refine ⟨rfl, rfl, ?_, ?_, by
    simp [residualCPQExceptionalHead]
    omega⟩
  · change
      (residualCPQExceptionalPBlock 12 q ++
        residualCPQExceptionalHead 12 q).Perm
      (canonicalRange 4 8 ++ canonicalRange (12 + q - 5) 8 ++
        [12 + q + 5])
    rw [show 12 + q - 5 = q + 7 by omega,
      show 12 + q + 5 = q + 17 by omega]
    simp only [residualCPQExceptionalPBlock,
      residualCPQExceptionalHead]
    change
      [q + 13, 5, q + 14, 8, q + 12, 7, q + 8, 11,
        q + 7, 9, q + 11, 4,
        q + 10, 10, q + 9, 6, q + 17].Perm
      [4, 5, 6, 7, 8, 9, 10, 11,
        q + 7, q + 7 + 1, q + 7 + 2, q + 7 + 3,
        q + 7 + 4, q + 7 + 5, q + 7 + 6, q + 7 + 7,
        q + 17]
    apply exceptionalPermOfNodupSubsetLength
    all_goals simp
    all_goals omega
  · change
      (pathDifferences 0 (residualCPQExceptionalPBlock 12 q) ++
        pathDifferences 0 (residualCPQExceptionalHead 12 q)).Perm
      (canonicalRange (12 + q - 16) 16 ++ [12 + q + 1])
    rw [show 12 + q - 16 = q - 4 by omega,
      show 12 + q + 1 = q + 13 by omega]
    simp only [residualCPQExceptionalPBlock,
      residualCPQExceptionalHead]
    have pDifferences :
        pathDifferences 0
            [q + 13, 5, q + 14, 8, q + 12, 7, q + 8, 11,
              q + 7, 9, q + 11, 4] =
          [q + 13, q + 8, q + 9, q + 6, q + 4, q + 5, q + 1,
            q - 3, q - 4, q - 2, q + 2, q + 7] := by
      simp [pathDifferences, absDiff]
      all_goals omega
    have headDifferences :
        pathDifferences 0 [q + 10, 10, q + 9, 6, q + 17] =
          [q + 10, q, q - 1, q + 3, q + 11] := by
      simp [pathDifferences, absDiff]
      all_goals omega
    rw [pDifferences, headDifferences]
    change
      [q + 13, q + 8, q + 9, q + 6, q + 4, q + 5, q + 1,
        q - 3, q - 4, q - 2, q + 2, q + 7,
        q + 10, q, q - 1, q + 3, q + 11].Perm
      [q - 4, q - 4 + 1, q - 4 + 2, q - 4 + 3,
        q - 4 + 4, q - 4 + 5, q - 4 + 6, q - 4 + 7,
        q - 4 + 8, q - 4 + 9, q - 4 + 10, q - 4 + 11,
        q - 4 + 12, q - 4 + 13, q - 4 + 14, q - 4 + 15,
        q + 13]
    apply exceptionalPermOfNodupSubsetLength
    all_goals simp
    all_goals omega

/-! ## Symbolic tails on the exact eight seams -/

theorem residualCPQ_five_tail (q : Nat) (seam : 19 ≤ q) :
    ResidualCPQ 5 q := by
  have large : 24 ≤ 5 + q := by omega
  have suffixLower : 8 ≤ 5 + q - 16 := by omega
  obtain ⟨suffix, suffixGraceful⟩ :=
    endpointSevenGracefulFamily_closed (5 + q - 16) suffixLower
  have prefixFacts := residualCPQExceptional_five_prefix q large
  exact residualCPQExceptional_odd_of_prefix 5 q (by omega) large
    (residualCPQExceptionalPBlock 5 q)
    (residualCPQExceptionalHead 5 q)
    prefixFacts.1 prefixFacts.2.1 prefixFacts.2.2.1
    prefixFacts.2.2.2.1 prefixFacts.2.2.2.2
    suffixGraceful

theorem residualCPQ_seven_tail (q : Nat) (seam : 17 ≤ q) :
    ResidualCPQ 7 q := by
  have large : 24 ≤ 7 + q := by omega
  have suffixLower : 8 ≤ 7 + q - 16 := by omega
  obtain ⟨suffix, suffixGraceful⟩ :=
    endpointSevenGracefulFamily_closed (7 + q - 16) suffixLower
  have prefixFacts := residualCPQExceptional_seven_prefix q large
  exact residualCPQExceptional_odd_of_prefix 7 q (by omega) large
    (residualCPQExceptionalPBlock 7 q)
    (residualCPQExceptionalHead 7 q)
    prefixFacts.1 prefixFacts.2.1 prefixFacts.2.2.1
    prefixFacts.2.2.2.1 prefixFacts.2.2.2.2
    suffixGraceful

theorem residualCPQ_eleven_tail (q : Nat) (seam : 13 ≤ q) :
    ResidualCPQ 11 q := by
  have large : 24 ≤ 11 + q := by omega
  have suffixLower : 8 ≤ 11 + q - 16 := by omega
  obtain ⟨suffix, suffixGraceful⟩ :=
    endpointSevenGracefulFamily_closed (11 + q - 16) suffixLower
  have prefixFacts := residualCPQExceptional_eleven_prefix q large
  exact residualCPQExceptional_odd_of_prefix 11 q (by omega) large
    (residualCPQExceptionalPBlock 11 q)
    (residualCPQExceptionalHead 11 q)
    prefixFacts.1 prefixFacts.2.1 prefixFacts.2.2.1
    prefixFacts.2.2.2.1 prefixFacts.2.2.2.2
    suffixGraceful

theorem residualCPQ_thirteen_tail (q : Nat) (seam : 13 ≤ q) :
    ResidualCPQ 13 q := by
  have large : 24 ≤ 13 + q := by omega
  have suffixLower : 8 ≤ 13 + q - 16 := by omega
  obtain ⟨suffix, suffixGraceful⟩ :=
    endpointSevenGracefulFamily_closed (13 + q - 16) suffixLower
  have prefixFacts := residualCPQExceptional_thirteen_prefix q large
  exact residualCPQExceptional_odd_of_prefix 13 q (by omega) large
    (residualCPQExceptionalPBlock 13 q)
    (residualCPQExceptionalHead 13 q)
    prefixFacts.1 prefixFacts.2.1 prefixFacts.2.2.1
    prefixFacts.2.2.2.1 prefixFacts.2.2.2.2
    suffixGraceful

theorem residualCPQ_six_tail (q : Nat) (seam : 22 ≤ q) :
    ResidualCPQ 6 q := by
  have large : 28 ≤ 6 + q := by omega
  have suffixLower : 11 ≤ 6 + q - 17 := by omega
  obtain ⟨suffix, suffixGraceful⟩ :=
    endpointTenGraceful_atLeastEleven (6 + q - 17) suffixLower
  have prefixFacts := residualCPQExceptional_six_prefix q large
  exact residualCPQExceptional_even_of_prefix 6 q (by omega) large
    (residualCPQExceptionalPBlock 6 q)
    (residualCPQExceptionalHead 6 q)
    prefixFacts.1 prefixFacts.2.1 prefixFacts.2.2.1
    prefixFacts.2.2.2.1 prefixFacts.2.2.2.2
    suffixGraceful

theorem residualCPQ_eight_tail (q : Nat) (seam : 20 ≤ q) :
    ResidualCPQ 8 q := by
  have large : 28 ≤ 8 + q := by omega
  have suffixLower : 11 ≤ 8 + q - 17 := by omega
  obtain ⟨suffix, suffixGraceful⟩ :=
    endpointTenGraceful_atLeastEleven (8 + q - 17) suffixLower
  have prefixFacts := residualCPQExceptional_eight_prefix q large
  exact residualCPQExceptional_even_of_prefix 8 q (by omega) large
    (residualCPQExceptionalPBlock 8 q)
    (residualCPQExceptionalHead 8 q)
    prefixFacts.1 prefixFacts.2.1 prefixFacts.2.2.1
    prefixFacts.2.2.2.1 prefixFacts.2.2.2.2
    suffixGraceful

theorem residualCPQ_ten_tail (q : Nat) (seam : 18 ≤ q) :
    ResidualCPQ 10 q := by
  have large : 28 ≤ 10 + q := by omega
  have suffixLower : 11 ≤ 10 + q - 17 := by omega
  obtain ⟨suffix, suffixGraceful⟩ :=
    endpointTenGraceful_atLeastEleven (10 + q - 17) suffixLower
  have prefixFacts := residualCPQExceptional_ten_prefix q large
  exact residualCPQExceptional_even_of_prefix 10 q (by omega) large
    (residualCPQExceptionalPBlock 10 q)
    (residualCPQExceptionalHead 10 q)
    prefixFacts.1 prefixFacts.2.1 prefixFacts.2.2.1
    prefixFacts.2.2.2.1 prefixFacts.2.2.2.2
    suffixGraceful

theorem residualCPQ_twelve_tail (q : Nat) (seam : 16 ≤ q) :
    ResidualCPQ 12 q := by
  have large : 28 ≤ 12 + q := by omega
  have suffixLower : 11 ≤ 12 + q - 17 := by omega
  obtain ⟨suffix, suffixGraceful⟩ :=
    endpointTenGraceful_atLeastEleven (12 + q - 17) suffixLower
  have prefixFacts := residualCPQExceptional_twelve_prefix q large
  exact residualCPQExceptional_even_of_prefix 12 q (by omega) large
    (residualCPQExceptionalPBlock 12 q)
    (residualCPQExceptionalHead 12 q)
    prefixFacts.1 prefixFacts.2.1 prefixFacts.2.2.1
    prefixFacts.2.2.2.1 prefixFacts.2.2.2.2
    suffixGraceful

/-! ## The exact sixty-six finite bases -/

/-- Every finite certificate below one of the seven nonempty seams. -/
def residualCPQExceptionalBaseBlocks : Nat → Nat → List Nat × List Nat
  | 5, 5 => ([11, 4, 12, 6, 15], [5, 9, 8, 10, 7])
  | 5, 6 => ([12, 4, 13, 6, 16], [5, 11, 7, 10, 8, 9])
  | 5, 7 => ([13, 4, 14, 6, 17], [7, 12, 8, 5, 11, 9, 10])
  | 5, 8 => ([14, 4, 15, 6, 18], [8, 13, 7, 10, 11, 9, 5, 12])
  | 5, 9 => ([15, 4, 16, 6, 19], [9, 14, 7, 13, 5, 8, 12, 10, 11])
  | 5, 10 => ([16, 4, 17, 6, 20], [10, 15, 7, 13, 11, 14, 5, 12, 8, 9])
  | 5, 11 => ([17, 4, 18, 6, 21], [11, 5, 15, 7, 16, 9, 14, 13, 10, 12, 8])
  | 5, 12 => ([18, 4, 19, 6, 22], [12, 5, 16, 7, 17, 9, 15, 10, 14, 13, 11, 8])
  | 5, 13 => ([19, 4, 20, 6, 23], [13, 5, 17, 7, 18, 9, 16, 10, 15, 14, 12, 8, 11])
  | 5, 14 => ([20, 4, 21, 6, 24], [14, 5, 18, 7, 19, 9, 17, 10, 16, 11, 8, 12, 13, 15])
  | 5, 15 => ([21, 4, 22, 6, 25], [15, 5, 19, 7, 20, 9, 18, 10, 17, 11, 16, 13, 14, 12, 8])
  | 5, 16 => ([22, 4, 23, 6, 26], [16, 5, 20, 7, 21, 9, 19, 10, 18, 11, 17, 14, 15, 13, 8, 12])
  | 5, 17 => ([23, 4, 24, 6, 27], [17, 5, 21, 7, 22, 9, 20, 10, 19, 11, 18, 12, 8, 13, 16, 14, 15])
  | 5, 18 => ([24, 4, 25, 6, 28], [18, 5, 22, 7, 23, 9, 21, 10, 20, 11, 19, 12, 16, 13, 8, 14, 15, 17])
  | 6, 6 => ([13, 4, 14, 6, 17, 10], [5, 11, 9, 12, 8, 7])
  | 6, 7 => ([14, 4, 15, 6, 18, 10], [7, 13, 8, 5, 9, 11, 12])
  | 6, 8 => ([15, 4, 16, 6, 19, 10], [8, 13, 7, 9, 5, 12, 11, 14])
  | 6, 9 => ([16, 4, 17, 6, 20, 10], [9, 15, 7, 11, 8, 13, 14, 12, 5])
  | 6, 10 => ([17, 4, 18, 6, 21, 10], [9, 16, 8, 14, 11, 15, 5, 7, 12, 13])
  | 6, 11 => ([18, 4, 19, 6, 22, 10], [11, 17, 7, 16, 9, 14, 15, 13, 5, 8, 12])
  | 6, 12 => ([19, 4, 20, 6, 23, 10], [12, 5, 16, 7, 17, 9, 15, 14, 18, 13, 11, 8])
  | 6, 13 => ([20, 4, 21, 6, 24, 10], [13, 5, 17, 7, 18, 9, 15, 8, 11, 12, 16, 14, 19])
  | 6, 14 => ([21, 4, 22, 6, 25, 10], [14, 5, 18, 7, 19, 9, 16, 8, 12, 13, 15, 20, 17, 11])
  | 6, 15 => ([22, 4, 23, 6, 26, 10], [15, 5, 19, 7, 20, 9, 18, 11, 17, 14, 16, 21, 13, 12, 8])
  | 6, 16 => ([23, 4, 24, 6, 27, 10], [16, 5, 20, 7, 21, 9, 19, 11, 18, 22, 17, 8, 14, 13, 15, 12])
  | 6, 17 => ([24, 4, 25, 6, 28, 10], [17, 5, 21, 7, 22, 9, 20, 11, 19, 12, 16, 13, 15, 14, 8, 18, 23])
  | 6, 18 => ([25, 4, 26, 6, 29, 10], [18, 5, 22, 7, 23, 9, 21, 11, 20, 12, 16, 19, 24, 13, 14, 8, 15, 17])
  | 6, 19 => ([26, 4, 27, 6, 30, 10], [19, 5, 23, 7, 24, 9, 22, 11, 21, 12, 20, 25, 13, 17, 14, 8, 15, 16, 18])
  | 6, 20 => ([27, 4, 28, 6, 31, 10], [20, 5, 24, 7, 25, 9, 23, 11, 22, 12, 21, 8, 16, 15, 17, 14, 18, 13, 19, 26])
  | 6, 21 => ([28, 4, 29, 6, 32, 10], [21, 5, 25, 7, 26, 9, 24, 11, 23, 12, 22, 8, 17, 13, 18, 15, 16, 14, 20, 27, 19])
  | 7, 7 => ([15, 4, 16, 6, 19, 10, 5], [8, 14, 7, 11, 13, 12, 9])
  | 7, 8 => ([16, 4, 17, 6, 20, 10, 15], [9, 13, 5, 11, 8, 7, 14, 12])
  | 7, 9 => ([17, 4, 18, 6, 21, 10, 16], [9, 14, 7, 15, 5, 8, 12, 13, 11])
  | 7, 10 => ([18, 4, 19, 6, 22, 10, 17], [11, 5, 15, 7, 16, 14, 13, 8, 12, 9])
  | 7, 11 => ([19, 4, 20, 6, 23, 10, 18], [12, 5, 16, 7, 17, 13, 8, 11, 9, 15, 14])
  | 7, 12 => ([20, 4, 21, 6, 24, 10, 19], [13, 5, 17, 7, 18, 11, 16, 14, 15, 9, 12, 8])
  | 7, 13 => ([21, 4, 22, 6, 25, 10, 20], [14, 5, 18, 7, 19, 11, 17, 12, 16, 13, 15, 8, 9])
  | 7, 14 => ([22, 4, 23, 6, 26, 10, 21], [15, 5, 19, 7, 20, 11, 18, 12, 17, 14, 16, 8, 9, 13])
  | 7, 15 => ([23, 4, 24, 6, 27, 10, 22], [16, 5, 20, 7, 21, 11, 19, 12, 18, 15, 13, 17, 8, 9, 14])
  | 7, 16 => ([24, 4, 25, 6, 28, 10, 23], [17, 5, 21, 7, 22, 11, 20, 12, 19, 9, 15, 14, 18, 16, 13, 8])
  | 8, 8 => ([17, 4, 18, 6, 21, 10, 16, 7], [8, 15, 5, 9, 14, 11, 13, 12])
  | 8, 9 => ([18, 4, 19, 6, 22, 10, 17, 7], [11, 5, 14, 9, 12, 8, 16, 15, 13])
  | 8, 10 => ([19, 4, 20, 6, 23, 10, 18, 7], [12, 5, 15, 9, 13, 8, 17, 16, 14, 11])
  | 8, 11 => ([20, 4, 21, 6, 24, 10, 19, 7], [13, 5, 16, 9, 15, 11, 14, 12, 17, 18, 8])
  | 8, 12 => ([21, 4, 22, 6, 25, 10, 20, 7], [14, 5, 17, 9, 16, 11, 8, 19, 15, 13, 12, 18])
  | 8, 13 => ([22, 4, 23, 6, 26, 10, 21, 7], [15, 5, 18, 9, 17, 11, 14, 16, 20, 8, 13, 12, 19])
  | 8, 14 => ([23, 4, 24, 6, 27, 10, 22, 7], [16, 5, 19, 9, 18, 11, 17, 20, 15, 14, 12, 8, 21, 13])
  | 8, 15 => ([24, 4, 25, 6, 28, 10, 23, 7], [17, 5, 20, 9, 19, 11, 18, 13, 16, 14, 15, 21, 12, 8, 22])
  | 8, 16 => ([25, 4, 26, 6, 29, 10, 24, 7], [18, 5, 21, 9, 20, 11, 19, 12, 16, 22, 17, 14, 15, 13, 23, 8])
  | 8, 17 => ([26, 4, 27, 6, 30, 10, 25, 7], [19, 5, 22, 9, 21, 11, 20, 12, 23, 16, 13, 8, 24, 18, 14, 15, 17])
  | 8, 18 => ([27, 4, 28, 6, 31, 10, 26, 7], [20, 5, 23, 9, 22, 11, 21, 12, 24, 16, 19, 13, 8, 25, 18, 14, 15, 17])
  | 8, 19 => ([28, 4, 29, 6, 32, 10, 27, 7], [21, 5, 24, 9, 23, 11, 22, 12, 25, 16, 8, 26, 19, 13, 18, 14, 15, 17, 20])
  | 10, 10 => ([21, 4, 22, 6, 25, 10, 20, 7, 19, 5], [11, 18, 9, 17, 12, 16, 13, 15, 14, 8])
  | 10, 11 => ([22, 4, 23, 6, 26, 10, 21, 7, 20, 5], [12, 19, 9, 18, 13, 17, 11, 8, 16, 14, 15])
  | 10, 12 => ([23, 4, 24, 6, 27, 10, 22, 7, 21, 5], [13, 20, 9, 19, 11, 16, 12, 14, 8, 17, 18, 15])
  | 10, 13 => ([24, 4, 25, 6, 28, 10, 23, 7, 22, 5], [14, 21, 9, 20, 11, 19, 13, 18, 8, 12, 15, 17, 16])
  | 10, 14 => ([25, 4, 26, 6, 29, 10, 24, 7, 23, 5], [15, 22, 9, 21, 11, 20, 12, 18, 19, 8, 13, 17, 14, 16])
  | 10, 15 => ([26, 4, 27, 6, 30, 10, 25, 7, 24, 5], [16, 8, 22, 9, 21, 11, 20, 13, 19, 14, 18, 17, 15, 12, 23])
  | 10, 16 => ([27, 4, 28, 6, 31, 10, 26, 7, 25, 5], [17, 8, 23, 9, 22, 11, 21, 13, 20, 14, 18, 16, 15, 12, 24, 19])
  | 10, 17 => ([28, 4, 29, 6, 32, 10, 27, 7, 26, 5], [18, 8, 24, 9, 23, 11, 22, 13, 21, 14, 20, 25, 12, 15, 19, 17, 16])
  | 11, 11 => ([23, 4, 24, 6, 27, 10, 22, 7, 21, 5, 18], [11, 20, 12, 19, 9, 15, 16, 14, 17, 13, 8])
  | 11, 12 => ([24, 4, 25, 6, 28, 10, 23, 7, 22, 5, 19], [12, 21, 11, 18, 13, 17, 20, 9, 15, 14, 16, 8])
  | 12, 12 => ([25, 4, 26, 6, 29, 10, 24, 7, 23, 5, 20, 8], [13, 22, 11, 21, 14, 19, 15, 12, 18, 16, 17, 9])
  | 12, 13 => ([26, 4, 27, 6, 30, 10, 25, 7, 24, 5, 21, 8], [14, 23, 11, 22, 12, 20, 15, 9, 16, 13, 17, 19, 18])
  | 12, 14 => ([27, 4, 28, 6, 31, 10, 26, 7, 25, 5, 22, 8], [15, 24, 11, 23, 12, 20, 13, 19, 9, 14, 16, 17, 21, 18])
  | 12, 15 => ([28, 4, 29, 6, 32, 10, 27, 7, 26, 5, 23, 8], [16, 25, 11, 24, 12, 22, 14, 21, 15, 18, 13, 17, 19, 20, 9])
  | _, _ => ([], [])

private theorem residualCPQExceptionalBase_of_kernel_checks (p q : Nat)
    (pLength : (residualCPQExceptionalBaseBlocks p q).1.length = p)
    (qLength : (residualCPQExceptionalBaseBlocks p q).2.length = q)
    (labelsAccepted :
      ((residualCPQExceptionalBaseBlocks p q).1 ++
        (residualCPQExceptionalBaseBlocks p q).2).isPerm
          (residualCPQLabels p q) = true)
    (differencesAccepted :
      (pathDifferences 0 (residualCPQExceptionalBaseBlocks p q).1 ++
        pathDifferences 0 (residualCPQExceptionalBaseBlocks p q).2).isPerm
          (residualCPQDifferences p q) = true) :
    ResidualCPQ p q :=
  residualCPQ_of_kernel_checks p q
    (residualCPQExceptionalBaseBlocks p q).1
    (residualCPQExceptionalBaseBlocks p q).2
    pLength qLength labelsAccepted differencesAccepted

/-- The 14 direct bases for the p=5 ray. -/
theorem residualCPQ_five_bases (q : Nat)
    (lower : 5 ≤ q) (upper : q ≤ 18) : ResidualCPQ 5 q := by
  have cases : q = 5 ∨ q = 6 ∨ q = 7 ∨ q = 8 ∨ q = 9 ∨ q = 10 ∨ q = 11 ∨ q = 12 ∨ q = 13 ∨ q = 14 ∨ q = 15 ∨ q = 16 ∨ q = 17 ∨ q = 18 := by
    omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    exact residualCPQExceptionalBase_of_kernel_checks 5 _ rfl rfl rfl rfl

/-- The 16 direct bases for the p=6 ray. -/
theorem residualCPQ_six_bases (q : Nat)
    (lower : 6 ≤ q) (upper : q ≤ 21) : ResidualCPQ 6 q := by
  have cases : q = 6 ∨ q = 7 ∨ q = 8 ∨ q = 9 ∨ q = 10 ∨ q = 11 ∨ q = 12 ∨ q = 13 ∨ q = 14 ∨ q = 15 ∨ q = 16 ∨ q = 17 ∨ q = 18 ∨ q = 19 ∨ q = 20 ∨ q = 21 := by
    omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    exact residualCPQExceptionalBase_of_kernel_checks 6 _ rfl rfl rfl rfl

/-- The 10 direct bases for the p=7 ray. -/
theorem residualCPQ_seven_bases (q : Nat)
    (lower : 7 ≤ q) (upper : q ≤ 16) : ResidualCPQ 7 q := by
  have cases : q = 7 ∨ q = 8 ∨ q = 9 ∨ q = 10 ∨ q = 11 ∨ q = 12 ∨ q = 13 ∨ q = 14 ∨ q = 15 ∨ q = 16 := by
    omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    exact residualCPQExceptionalBase_of_kernel_checks 7 _ rfl rfl rfl rfl

/-- The 12 direct bases for the p=8 ray. -/
theorem residualCPQ_eight_bases (q : Nat)
    (lower : 8 ≤ q) (upper : q ≤ 19) : ResidualCPQ 8 q := by
  have cases : q = 8 ∨ q = 9 ∨ q = 10 ∨ q = 11 ∨ q = 12 ∨ q = 13 ∨ q = 14 ∨ q = 15 ∨ q = 16 ∨ q = 17 ∨ q = 18 ∨ q = 19 := by
    omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    exact residualCPQExceptionalBase_of_kernel_checks 8 _ rfl rfl rfl rfl

/-- The 8 direct bases for the p=10 ray. -/
theorem residualCPQ_ten_bases (q : Nat)
    (lower : 10 ≤ q) (upper : q ≤ 17) : ResidualCPQ 10 q := by
  have cases : q = 10 ∨ q = 11 ∨ q = 12 ∨ q = 13 ∨ q = 14 ∨ q = 15 ∨ q = 16 ∨ q = 17 := by
    omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    exact residualCPQExceptionalBase_of_kernel_checks 10 _ rfl rfl rfl rfl

/-- The 2 direct bases for the p=11 ray. -/
theorem residualCPQ_eleven_bases (q : Nat)
    (lower : 11 ≤ q) (upper : q ≤ 12) : ResidualCPQ 11 q := by
  have cases : q = 11 ∨ q = 12 := by
    omega
  rcases cases with rfl | rfl <;>
    exact residualCPQExceptionalBase_of_kernel_checks 11 _ rfl rfl rfl rfl

/-- The 4 direct bases for the p=12 ray. -/
theorem residualCPQ_twelve_bases (q : Nat)
    (lower : 12 ≤ q) (upper : q ≤ 15) : ResidualCPQ 12 q := by
  have cases : q = 12 ∨ q = 13 ∨ q = 14 ∨ q = 15 := by
    omega
  rcases cases with rfl | rfl | rfl | rfl <;>
    exact residualCPQExceptionalBase_of_kernel_checks 12 _ rfl rfl rfl rfl

/-! ## Unconditional eight-ray closure -/

theorem residualCPQ_five_all (q : Nat) (ordered : 5 ≤ q) :
    ResidualCPQ 5 q := by
  by_cases base : q ≤ 18
  · exact residualCPQ_five_bases q ordered base
  exact residualCPQ_five_tail q (by omega)

theorem residualCPQ_six_all (q : Nat) (ordered : 6 ≤ q) :
    ResidualCPQ 6 q := by
  by_cases base : q ≤ 21
  · exact residualCPQ_six_bases q ordered base
  exact residualCPQ_six_tail q (by omega)

theorem residualCPQ_seven_all (q : Nat) (ordered : 7 ≤ q) :
    ResidualCPQ 7 q := by
  by_cases base : q ≤ 16
  · exact residualCPQ_seven_bases q ordered base
  exact residualCPQ_seven_tail q (by omega)

theorem residualCPQ_eight_all (q : Nat) (ordered : 8 ≤ q) :
    ResidualCPQ 8 q := by
  by_cases base : q ≤ 19
  · exact residualCPQ_eight_bases q ordered base
  exact residualCPQ_eight_tail q (by omega)

theorem residualCPQ_ten_all (q : Nat) (ordered : 10 ≤ q) :
    ResidualCPQ 10 q := by
  by_cases base : q ≤ 17
  · exact residualCPQ_ten_bases q ordered base
  exact residualCPQ_ten_tail q (by omega)

theorem residualCPQ_eleven_all (q : Nat) (ordered : 11 ≤ q) :
    ResidualCPQ 11 q := by
  by_cases base : q ≤ 12
  · exact residualCPQ_eleven_bases q ordered base
  exact residualCPQ_eleven_tail q (by omega)

theorem residualCPQ_twelve_all (q : Nat) (ordered : 12 ≤ q) :
    ResidualCPQ 12 q := by
  by_cases base : q ≤ 15
  · exact residualCPQ_twelve_bases q ordered base
  exact residualCPQ_twelve_tail q (by omega)

/-- The p=13 row begins at its symbolic seam and has no finite base cases. -/
theorem residualCPQ_thirteen_all (q : Nat) (ordered : 13 ≤ q) :
    ResidualCPQ 13 q :=
  residualCPQ_thirteen_tail q ordered

/--
Aggregate closure with an exact eight-element hypothesis.  Supplying any
other value of `p` is impossible: there is deliberately no default branch.
-/
theorem residualCPQ_exceptional_all (p q : Nat)
    (member :
      p = 5 ∨ p = 6 ∨ p = 7 ∨ p = 8 ∨
      p = 10 ∨ p = 11 ∨ p = 12 ∨ p = 13)
    (ordered : p ≤ q) : ResidualCPQ p q := by
  rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · exact residualCPQ_five_all q ordered
  · exact residualCPQ_six_all q ordered
  · exact residualCPQ_seven_all q ordered
  · exact residualCPQ_eight_all q ordered
  · exact residualCPQ_ten_all q ordered
  · exact residualCPQ_eleven_all q ordered
  · exact residualCPQ_twelve_all q ordered
  · exact residualCPQ_thirteen_all q ordered

/-! ## Exact hub-zero spider corollaries -/

theorem residualCPQ_five_all_s2225q_hubZero
    (q : Nat) (ordered : 5 ≤ q) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (s222pq 5 q (by decide) ordered) certificate :=
  residualCPQ_implies_exists_s222pq_hubZero
    5 q (by decide) ordered (residualCPQ_five_all q ordered)

theorem residualCPQ_six_all_s2226q_hubZero
    (q : Nat) (ordered : 6 ≤ q) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (s222pq 6 q (by decide) ordered) certificate :=
  residualCPQ_implies_exists_s222pq_hubZero
    6 q (by decide) ordered (residualCPQ_six_all q ordered)

theorem residualCPQ_seven_all_s2227q_hubZero
    (q : Nat) (ordered : 7 ≤ q) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (s222pq 7 q (by decide) ordered) certificate :=
  residualCPQ_implies_exists_s222pq_hubZero
    7 q (by decide) ordered (residualCPQ_seven_all q ordered)

theorem residualCPQ_eight_all_s2228q_hubZero
    (q : Nat) (ordered : 8 ≤ q) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (s222pq 8 q (by decide) ordered) certificate :=
  residualCPQ_implies_exists_s222pq_hubZero
    8 q (by decide) ordered (residualCPQ_eight_all q ordered)

theorem residualCPQ_ten_all_s22210q_hubZero
    (q : Nat) (ordered : 10 ≤ q) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (s222pq 10 q (by decide) ordered) certificate :=
  residualCPQ_implies_exists_s222pq_hubZero
    10 q (by decide) ordered (residualCPQ_ten_all q ordered)

theorem residualCPQ_eleven_all_s22211q_hubZero
    (q : Nat) (ordered : 11 ≤ q) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (s222pq 11 q (by decide) ordered) certificate :=
  residualCPQ_implies_exists_s222pq_hubZero
    11 q (by decide) ordered (residualCPQ_eleven_all q ordered)

theorem residualCPQ_twelve_all_s22212q_hubZero
    (q : Nat) (ordered : 12 ≤ q) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (s222pq 12 q (by decide) ordered) certificate :=
  residualCPQ_implies_exists_s222pq_hubZero
    12 q (by decide) ordered (residualCPQ_twelve_all q ordered)

theorem residualCPQ_thirteen_all_s22213q_hubZero
    (q : Nat) (ordered : 13 ≤ q) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (s222pq 13 q (by decide) ordered) certificate :=
  residualCPQ_implies_exists_s222pq_hubZero
    13 q (by decide) ordered (residualCPQ_thirteen_all q ordered)

theorem residualCPQ_exceptional_all_s222pq_hubZero
    (p q : Nat)
    (member :
      p = 5 ∨ p = 6 ∨ p = 7 ∨ p = 8 ∨
      p = 10 ∨ p = 11 ∨ p = 12 ∨ p = 13)
    (ordered : p ≤ q) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (s222pq p q (by omega) ordered) certificate :=
  residualCPQ_implies_exists_s222pq_hubZero
    p q (by omega) ordered
      (residualCPQ_exceptional_all p q member ordered)


end ProofGraphSpiderUniversal
