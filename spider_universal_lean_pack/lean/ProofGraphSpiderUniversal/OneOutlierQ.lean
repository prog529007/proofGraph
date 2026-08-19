import ProofGraphSpiderUniversal.SafeZoneParityCompletion

/-!
# The one-outlier path route

This module formalizes the exact routed predicate `Q(q)` from the spider
campaign.  Its universal construction is deliberately conditional on the
endpoint-10 graceful-permutation input used by the research proof.  That input
remains an explicit theorem parameter.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders
open scoped List

/-! ## Exact path and route predicates -/

/-- Absolute differences from `previous` through the supplied path suffix. -/
def consecutiveAbsDifferencesFrom : Nat → List Nat → List Nat
  | _, [] => []
  | previous, next :: rest =>
      absDiff previous next :: consecutiveAbsDifferencesFrom next rest

/-- Consecutive absolute differences of a list, in traversal order. -/
def consecutiveAbsDifferences : List Nat → List Nat
  | [] => []
  | first :: rest => consecutiveAbsDifferencesFrom first rest

/--
The exact finite witness predicate routed as `Q(q)`: the first entry is
`q - 3`, the labels permute `0,...,q-2` together with the single outlier
`q+3`, and the consecutive differences are exactly `1,...,q-1`.
-/
def IsOneOutlierQWitness (q : Nat) (values : List Nat) : Prop :=
  values.head? = some (q - 3) ∧
  values.Perm (canonicalRange 0 (q - 1) ++ [q + 3]) ∧
  ExactRange (consecutiveAbsDifferences values) 1 (q - 1)

/-- Existence form of the routed statement `Q(q)`. -/
def OneOutlierQ (q : Nat) : Prop :=
  ∃ values : List Nat, IsOneOutlierQWitness q values

/-- A graceful permutation of `0,...,n-1` whose first entry is exactly `10`. -/
def IsEndpointTenGracefulPermutation (n : Nat) (values : List Nat) : Prop :=
  values.head? = some 10 ∧
  ExactRange values 0 n ∧
  ExactRange (consecutiveAbsDifferences values) 1 (n - 1)

/--
The sole external mathematical input left by this module.  The round-3 proof
uses only lengths at least twelve, so the premise states exactly that scope.
-/
def EndpointTenGracefulFamily : Prop :=
  ∀ n : Nat, 12 ≤ n →
    ∃ values : List Nat, IsEndpointTenGracefulPermutation n values

/-! ## Symbolic constructor -/

/-- The fixed thirteen-label prefix in the round-3 construction. -/
def oneOutlierPrefix (q : Nat) : List Nat :=
  [q - 3, 0, q - 2, 2, q - 4, 1, q - 6,
    3, q - 5, 5, q - 7, 4, q + 3]

/-- Attach the endpoint-10 graceful suffix after translating it by six. -/
def assembleOneOutlierQ (q : Nat) (suffix : List Nat) : List Nat :=
  oneOutlierPrefix q ++ suffix.map (fun value => value + 6)

theorem consecutiveAbsDifferencesFrom_map_add (shift previous : Nat) :
    ∀ values : List Nat,
      consecutiveAbsDifferencesFrom (previous + shift)
          (values.map (fun value => value + shift)) =
        consecutiveAbsDifferencesFrom previous values
  | [] => by simp [consecutiveAbsDifferencesFrom]
  | next :: rest => by
      simp only [List.map_cons, consecutiveAbsDifferencesFrom,
        List.cons.injEq]
      constructor
      · simpa [Nat.add_comm] using absDiff_add_left shift previous next
      · exact consecutiveAbsDifferencesFrom_map_add shift next rest

theorem consecutiveAbsDifferences_map_add (shift : Nat) :
    ∀ values : List Nat,
      consecutiveAbsDifferences (values.map (fun value => value + shift)) =
        consecutiveAbsDifferences values
  | [] => rfl
  | first :: rest => by
      simp [consecutiveAbsDifferences,
        consecutiveAbsDifferencesFrom_map_add]

theorem canonicalRange_map_add (shift start count : Nat) :
    (canonicalRange start count).map (fun value => value + shift) =
      canonicalRange (start + shift) count := by
  simp [canonicalRange, List.map_map, Function.comp_def,
    Nat.add_comm, Nat.add_left_comm]

theorem canonicalRange_append (start first second : Nat) :
    canonicalRange start first ++ canonicalRange (start + first) second =
      canonicalRange start (first + second) := by
  simpa [canonicalRange, List.range'_eq_map_range] using
    (List.range'_append_1 (s := start) (m := first) (n := second))

private theorem prefixPattern_perm
    (l0 l1 l2 l3 l4 l5 h0 h1 h2 h3 h4 h5 outlier : Nat) :
    [h4, l0, h5, l2, h3, l1, h1, l3, h2, l5, h0, l4, outlier].Perm
      [l0, l1, l2, l3, l4, l5, h0, h1, h2, h3, h4, h5, outlier] := by
  calc
    [h4, l0, h5, l2, h3, l1, h1, l3, h2, l5, h0, l4, outlier] ~
        l0 :: [h4, h5, l2, h3, l1, h1, l3, h2, l5, h0, l4, outlier] := by
      simpa using (List.perm_middle
        (l₁ := [h4])
        (l₂ := [h5, l2, h3, l1, h1, l3, h2, l5, h0, l4, outlier])
        (a := l0))
    _ ~ l0 :: l1 :: [h4, h5, l2, h3, h1, l3, h2, l5, h0, l4, outlier] := by
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [h4, h5, l2, h3])
        (l₂ := [h1, l3, h2, l5, h0, l4, outlier])
        (a := l1))
    _ ~ l0 :: l1 :: l2 :: [h4, h5, h3, h1, l3, h2, l5, h0, l4, outlier] := by
      apply List.Perm.cons
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [h4, h5])
        (l₂ := [h3, h1, l3, h2, l5, h0, l4, outlier])
        (a := l2))
    _ ~ l0 :: l1 :: l2 :: l3 :: [h4, h5, h3, h1, h2, l5, h0, l4, outlier] := by
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [h4, h5, h3, h1])
        (l₂ := [h2, l5, h0, l4, outlier])
        (a := l3))
    _ ~ l0 :: l1 :: l2 :: l3 :: l4 :: [h4, h5, h3, h1, h2, l5, h0, outlier] := by
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [h4, h5, h3, h1, h2, l5, h0])
        (l₂ := [outlier])
        (a := l4))
    _ ~ l0 :: l1 :: l2 :: l3 :: l4 :: l5 :: [h4, h5, h3, h1, h2, h0, outlier] := by
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [h4, h5, h3, h1, h2])
        (l₂ := [h0, outlier])
        (a := l5))
    _ ~ l0 :: l1 :: l2 :: l3 :: l4 :: l5 :: h0 :: [h4, h5, h3, h1, h2, outlier] := by
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [h4, h5, h3, h1, h2])
        (l₂ := [outlier])
        (a := h0))
    _ ~ l0 :: l1 :: l2 :: l3 :: l4 :: l5 :: h0 :: h1 :: [h4, h5, h3, h2, outlier] := by
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [h4, h5, h3])
        (l₂ := [h2, outlier])
        (a := h1))
    _ ~ l0 :: l1 :: l2 :: l3 :: l4 :: l5 :: h0 :: h1 :: h2 :: [h4, h5, h3, outlier] := by
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [h4, h5, h3])
        (l₂ := [outlier])
        (a := h2))
    _ ~ l0 :: l1 :: l2 :: l3 :: l4 :: l5 :: h0 :: h1 :: h2 :: h3 :: [h4, h5, outlier] := by
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [h4, h5])
        (l₂ := [outlier])
        (a := h3))
    _ ~ _ := List.Perm.refl _

theorem oneOutlierPrefix_perm_blocks (q : Nat) (large : 24 ≤ q) :
    (oneOutlierPrefix q).Perm
      (canonicalRange 0 6 ++ canonicalRange (q - 7) 6 ++ [q + 3]) := by
  change
    [q - 3, 0, q - 2, 2, q - 4, 1, q - 6,
      3, q - 5, 5, q - 7, 4, q + 3].Perm
    ([0, 1, 2, 3, 4, 5] ++
      [q - 7, q - 7 + 1, q - 7 + 2, q - 7 + 3,
        q - 7 + 4, q - 7 + 5] ++ [q + 3])
  have h1 : q - 6 = q - 7 + 1 := by omega
  have h2 : q - 5 = q - 7 + 2 := by omega
  have h3 : q - 4 = q - 7 + 3 := by omega
  have h4 : q - 3 = q - 7 + 4 := by omega
  have h5 : q - 2 = q - 7 + 5 := by omega
  rw [h1, h2, h3, h4, h5]
  simpa using prefixPattern_perm 0 1 2 3 4 5
      (q - 7) (q - 7 + 1) (q - 7 + 2) (q - 7 + 3)
      (q - 7 + 4) (q - 7 + 5) (q + 3)

theorem exactRange_append_consecutive {left right : List Nat}
    {start leftCount rightCount : Nat}
    (leftExact : ExactRange left start leftCount)
    (rightExact : ExactRange right (start + leftCount) rightCount) :
    ExactRange (left ++ right) start (leftCount + rightCount) := by
  have permutation :=
    (exactRange_perm_canonical leftExact).append
      (exactRange_perm_canonical rightExact)
  rw [canonicalRange_append] at permutation
  exact exactRange_of_perm permutation.symm
    (canonicalRange_exact start (leftCount + rightCount))

theorem translatedEndpointLabels_perm {n : Nat} {suffix : List Nat}
    (suffixExact : ExactRange suffix 0 n) :
    (suffix.map (fun value => value + 6)).Perm (canonicalRange 6 n) := by
  have permutation :=
    (exactRange_perm_canonical suffixExact).map (fun value => value + 6)
  rw [canonicalRange_map_add] at permutation
  simpa using permutation

theorem assembleOneOutlierQ_labels_perm (q : Nat) (large : 24 ≤ q)
    {suffix : List Nat}
    (suffixExact : ExactRange suffix 0 (q - 13)) :
    (assembleOneOutlierQ q suffix).Perm
      (canonicalRange 0 (q - 1) ++ [q + 3]) := by
  let low := canonicalRange 0 6
  let middle := canonicalRange 6 (q - 13)
  let high := canonicalRange (q - 7) 6
  let outlier := [q + 3]
  have prefixPermutation :
      (oneOutlierPrefix q).Perm (low ++ high ++ outlier) := by
    exact oneOutlierPrefix_perm_blocks q large
  have suffixPermutation :
      (suffix.map (fun value => value + 6)).Perm middle := by
    exact translatedEndpointLabels_perm suffixExact
  have separated :
      (assembleOneOutlierQ q suffix).Perm
        ((low ++ high ++ outlier) ++ middle) := by
    exact prefixPermutation.append suffixPermutation
  have rotated :
      ((low ++ high ++ outlier) ++ middle).Perm
        ((low ++ middle ++ high) ++ outlier) := by
    have moveMiddle :
        (high ++ outlier ++ middle).Perm (middle ++ high ++ outlier) := by
      simpa [List.append_assoc] using
        (List.perm_append_comm (l₁ := high ++ outlier) (l₂ := middle))
    simpa [List.append_assoc] using moveMiddle.append_left low
  have lowMiddle : low ++ middle = canonicalRange 0 (q - 7) := by
    have count : 6 + (q - 13) = q - 7 := by omega
    simpa [low, middle, count] using canonicalRange_append 0 6 (q - 13)
  have allOrdinary : low ++ middle ++ high = canonicalRange 0 (q - 1) := by
    rw [lowMiddle]
    have start : 0 + (q - 7) = q - 7 := by omega
    have count : q - 7 + 6 = q - 1 := by omega
    simpa [high, start, count] using canonicalRange_append 0 (q - 7) 6
  exact separated.trans <| rotated.trans <| by
    simp [outlier, allOrdinary]

/-- The twelve prefix differences followed by the suffix-join difference. -/
def oneOutlierTopDifferences (q : Nat) : List Nat :=
  [q - 3, q - 2, q - 4, q - 6, q - 5, q - 7,
    q - 9, q - 8, q - 10, q - 12, q - 11, q - 1, q - 13]

theorem oneOutlierTopDifferences_exact (q : Nat) (large : 24 ≤ q) :
    ExactRange (oneOutlierTopDifferences q) (q - 13) 13 := by
  refine ⟨rfl, ?_, ?_⟩
  · simp [oneOutlierTopDifferences, Distinct, Occurs]
    omega
  · intro offset
    have bounded : offset.val < 13 := offset.isLt
    simp [oneOutlierTopDifferences, Occurs]
    omega

theorem assembleOneOutlierQ_differences (q : Nat) (large : 24 ≤ q)
    {suffix : List Nat} (startsAtTen : suffix.head? = some 10) :
    consecutiveAbsDifferences (assembleOneOutlierQ q suffix) =
      oneOutlierTopDifferences q ++ consecutiveAbsDifferences suffix := by
  cases suffix with
  | nil => simp at startsAtTen
  | cons first rest =>
      simp only [List.head?_cons, Option.some.injEq] at startsAtTen
      subst first
      simp only [assembleOneOutlierQ, oneOutlierPrefix, List.map_cons,
        List.cons_append, List.nil_append, consecutiveAbsDifferences,
        consecutiveAbsDifferencesFrom]
      rw [consecutiveAbsDifferencesFrom_map_add]
      simp only [oneOutlierTopDifferences, List.cons_append, List.nil_append]
      simp only [absDiff]
      congr 1 <;> try omega
      congr 1 <;> try omega
      congr 1 <;> try omega
      congr 1 <;> try omega
      congr 1 <;> try omega
      congr 1 <;> try omega
      congr 1 <;> try omega
      congr 1 <;> try omega
      congr 1 <;> try omega
      congr 1 <;> try omega
      congr 1 <;> try omega
      congr 1 <;> try omega
      congr 1 <;> try omega

theorem assembleOneOutlierQ_differences_exact (q : Nat) (large : 24 ≤ q)
    {suffix : List Nat}
    (suffixGraceful : IsEndpointTenGracefulPermutation (q - 13) suffix) :
    ExactRange
      (consecutiveAbsDifferences (assembleOneOutlierQ q suffix))
      1 (q - 1) := by
  have suffixExact :
      ExactRange (consecutiveAbsDifferences suffix) 1 (q - 14) := by
    have count : (q - 13) - 1 = q - 14 := by omega
    simpa [count] using suffixGraceful.2.2
  have topExact := oneOutlierTopDifferences_exact q large
  have topStart : 1 + (q - 14) = q - 13 := by omega
  rw [← topStart] at topExact
  have ascending : ExactRange
      (consecutiveAbsDifferences suffix ++ oneOutlierTopDifferences q)
      1 ((q - 14) + 13) :=
    exactRange_append_consecutive suffixExact topExact
  have reordered : ExactRange
      (oneOutlierTopDifferences q ++ consecutiveAbsDifferences suffix)
      1 ((q - 14) + 13) :=
    exactRange_of_perm
      (List.perm_append_comm
        (l₁ := consecutiveAbsDifferences suffix)
        (l₂ := oneOutlierTopDifferences q))
      ascending
  have total : (q - 14) + 13 = q - 1 := by omega
  rw [assembleOneOutlierQ_differences q large suffixGraceful.1]
  simpa [total] using reordered

/--
The symbolic `q ≥ 24` construction, conditional only on the exact
endpoint-10 graceful suffix that it consumes.
-/
theorem assembleOneOutlierQ_isWitness (q : Nat) (large : 24 ≤ q)
    {suffix : List Nat}
    (suffixGraceful : IsEndpointTenGracefulPermutation (q - 13) suffix) :
    IsOneOutlierQWitness q (assembleOneOutlierQ q suffix) := by
  refine ⟨?_, ?_, ?_⟩
  · simp [assembleOneOutlierQ, oneOutlierPrefix]
  · exact assembleOneOutlierQ_labels_perm q large suffixGraceful.2.1
  · exact assembleOneOutlierQ_differences_exact q large suffixGraceful

theorem oneOutlierQ_of_endpointTen (q : Nat) (large : 24 ≤ q)
    {suffix : List Nat}
    (suffixGraceful : IsEndpointTenGracefulPermutation (q - 13) suffix) :
    OneOutlierQ q :=
  ⟨assembleOneOutlierQ q suffix,
    assembleOneOutlierQ_isWitness q large suffixGraceful⟩

/-! ## Kernel-checked finite certificates -/

/-- The seventeen complete certificates displayed by the round-3 result. -/
def oneOutlierQBaseCertificate : Nat → List Nat
  | 7 => [4, 10, 5, 1, 2, 0, 3]
  | 8 => [5, 11, 4, 0, 2, 3, 6, 1]
  | 9 => [6, 12, 4, 7, 0, 5, 1, 3, 2]
  | 10 => [7, 0, 6, 1, 3, 2, 5, 13, 4, 8]
  | 11 => [8, 0, 9, 3, 7, 14, 4, 6, 1, 2, 5]
  | 12 => [9, 0, 10, 2, 8, 15, 4, 7, 3, 5, 6, 1]
  | 13 => [10, 0, 11, 2, 9, 1, 7, 3, 8, 5, 6, 4, 16]
  | 14 => [11, 0, 12, 2, 10, 3, 9, 5, 7, 8, 17, 4, 1, 6]
  | 15 => [12, 0, 13, 2, 11, 1, 8, 3, 9, 5, 6, 4, 18, 10, 7]
  | 16 => [13, 0, 14, 2, 12, 1, 10, 3, 9, 4, 19, 11, 7, 6, 8, 5]
  | 17 => [14, 0, 15, 2, 13, 1, 11, 20, 4, 12, 5, 10, 6, 3, 9, 7, 8]
  | 18 => [15, 0, 16, 2, 14, 1, 12, 21, 4, 11, 3, 13, 7, 10, 5, 9, 8, 6]
  | 19 => [16, 0, 17, 2, 15, 1, 13, 3, 12, 4, 22, 11, 5, 10, 14, 7, 8, 6, 9]
  | 20 => [17, 0, 18, 2, 16, 1, 14, 3, 15, 6, 13, 23, 4, 12, 7, 11, 5, 8, 10, 9]
  | 21 => [18, 0, 19, 2, 17, 1, 15, 3, 16, 5, 14, 24, 4, 12, 6, 13, 8, 11, 7, 9, 10]
  | 22 => [19, 0, 20, 2, 18, 1, 16, 3, 17, 5, 15, 6, 14, 25, 4, 11, 7, 13, 8, 10, 9, 12]
  | 23 => [20, 0, 21, 2, 19, 1, 17, 3, 18, 5, 16, 6, 15, 7, 14, 26, 4, 10, 13, 8, 12, 11, 9]
  | _ => []

theorem oneOutlierQ_of_kernel_checks (q : Nat) (values : List Nat)
    (startsCorrectly : values.head? = some (q - 3))
    (labelsAccepted :
      values.isPerm (canonicalRange 0 (q - 1) ++ [q + 3]) = true)
    (differencesAccepted :
      checkExactRange (consecutiveAbsDifferences values) 1 (q - 1) = true) :
    OneOutlierQ q := by
  refine ⟨values, startsCorrectly, ?_, ?_⟩
  · exact List.isPerm_iff.mp labelsAccepted
  · exact checkExactRange_sound _ _ _ differencesAccepted

private theorem oneOutlierQBaseCertificate_of_kernel_checks (q : Nat)
    (startsCorrectly :
      (oneOutlierQBaseCertificate q).head? = some (q - 3))
    (labelsAccepted :
      (oneOutlierQBaseCertificate q).isPerm
        (canonicalRange 0 (q - 1) ++ [q + 3]) = true)
    (differencesAccepted :
      checkExactRange
        (consecutiveAbsDifferences (oneOutlierQBaseCertificate q))
        1 (q - 1) = true) :
    OneOutlierQ q :=
  oneOutlierQ_of_kernel_checks q (oneOutlierQBaseCertificate q)
    startsCorrectly labelsAccepted differencesAccepted

/-- All seventeen finite cases, checked by ordinary kernel reduction. -/
theorem oneOutlierQ_seven_through_twentyThree (q : Nat)
    (lower : 7 ≤ q) (upper : q ≤ 23) :
    OneOutlierQ q := by
  have cases :
      q = 7 ∨ q = 8 ∨ q = 9 ∨ q = 10 ∨ q = 11 ∨ q = 12 ∨
      q = 13 ∨ q = 14 ∨ q = 15 ∨ q = 16 ∨ q = 17 ∨
      q = 18 ∨ q = 19 ∨ q = 20 ∨ q = 21 ∨ q = 22 ∨ q = 23 := by
    omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    exact oneOutlierQBaseCertificate_of_kernel_checks _ rfl rfl rfl

/-! ## Exact universal dependency surface -/

/-- The explicit complemented Walecki suffix used only at `q=24`. -/
def endpointTenElevenCertificate : List Nat :=
  [10, 0, 9, 1, 8, 2, 7, 3, 6, 4, 5]

theorem endpointTenElevenCertificate_isGraceful :
    IsEndpointTenGracefulPermutation 11 endpointTenElevenCertificate := by
  refine ⟨rfl, ?_, ?_⟩
  · exact checkExactRange_sound _ _ _ rfl
  · exact checkExactRange_sound _ _ _ rfl

theorem oneOutlierQ_twentyFour : OneOutlierQ 24 := by
  exact oneOutlierQ_of_endpointTen 24 (by omega)
    endpointTenElevenCertificate_isGraceful

/--
Every routed case follows from the sole unformalized endpoint-family premise.
The premise is consumed only for `q ≥ 25`; `7 ≤ q ≤ 24` is closed by
explicit kernel-checked certificates.
-/
theorem oneOutlierQ_all_of_endpointTenFamily
    (family : EndpointTenGracefulFamily) (q : Nat) (lower : 7 ≤ q) :
    OneOutlierQ q := by
  by_cases small : q ≤ 23
  · exact oneOutlierQ_seven_through_twentyThree q lower small
  have large : 24 ≤ q := by omega
  by_cases base : q = 24
  · subst q
    exact oneOutlierQ_twentyFour
  have veryLarge : 25 ≤ q := by omega
  have suffixLong : 12 ≤ q - 13 := by omega
  obtain ⟨suffix, suffixGraceful⟩ := family (q - 13) suffixLong
  exact oneOutlierQ_of_endpointTen q large suffixGraceful

/-! ## Exact bridge to the hub-zero five-arm spider -/

/-- The sorted five-arm spider `S(2,2,2,3,q)`. -/
def s2223q (q : Nat) (nontrivial : 3 ≤ q) : FiveArmSpider where
  l0 := 2
  l1 := 2
  l2 := 2
  l3 := 3
  l4 := q
  l0_nontrivial := Nat.le_refl 2
  l1_nontrivial := Nat.le_refl 2
  l2_nontrivial := Nat.le_refl 2
  l3_nontrivial := by decide
  l4_nontrivial := Nat.le_trans (by decide) nontrivial
  ordered01 := Nat.le_refl 2
  ordered12 := Nat.le_refl 2
  ordered23 := by decide
  ordered34 := nontrivial

/-- Hub and the first four arm blocks of the source construction. -/
def s2223qFixedLabels (q : Nat) : List Nat :=
  [0, q + 9, 1, q + 7, 2, q + 6, 3, q + 4, 4, q + 5]

/-- The source-prescribed hub-zero labeling constructed from a `Q(q)` witness. -/
def s2223qCertificate (q : Nat) (values : List Nat) : GracefulCertificate where
  labels := s2223qFixedLabels q ++ values.map (fun value => value + 5)

private theorem fixedLabelPattern_perm
    (l0 l1 l2 l3 l4 h0 h1 h2 h3 h5 : Nat) :
    [l0, h5, l1, h3, l2, h2, l3, h0, l4, h1].Perm
      [l0, l1, l2, l3, l4, h0, h1, h2, h3, h5] := by
  apply List.Perm.cons
  calc
    [h5, l1, h3, l2, h2, l3, h0, l4, h1] ~
        l1 :: [h5, h3, l2, h2, l3, h0, l4, h1] := by
      simpa using (List.perm_middle
        (l₁ := [h5]) (l₂ := [h3, l2, h2, l3, h0, l4, h1])
        (a := l1))
    _ ~ l1 :: l2 :: [h5, h3, h2, l3, h0, l4, h1] := by
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [h5, h3]) (l₂ := [h2, l3, h0, l4, h1])
        (a := l2))
    _ ~ l1 :: l2 :: l3 :: [h5, h3, h2, h0, l4, h1] := by
      apply List.Perm.cons
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [h5, h3, h2]) (l₂ := [h0, l4, h1])
        (a := l3))
    _ ~ l1 :: l2 :: l3 :: l4 :: [h5, h3, h2, h0, h1] := by
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [h5, h3, h2, h0]) (l₂ := [h1])
        (a := l4))
    _ ~ l1 :: l2 :: l3 :: l4 :: h0 :: [h5, h3, h2, h1] := by
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [h5, h3, h2]) (l₂ := [h1]) (a := h0))
    _ ~ l1 :: l2 :: l3 :: l4 :: h0 :: h1 :: [h5, h3, h2] := by
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [h5, h3, h2]) (l₂ := []) (a := h1))
    _ ~ l1 :: l2 :: l3 :: l4 :: h0 :: h1 :: h2 :: [h5, h3] := by
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [h5, h3]) (l₂ := []) (a := h2))
    _ ~ l1 :: l2 :: l3 :: l4 :: h0 :: h1 :: h2 :: h3 :: [h5] := by
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [h5]) (l₂ := []) (a := h3))
    _ ~ _ := List.Perm.refl _

theorem s2223qFixedLabels_perm_blocks (q : Nat) :
    (s2223qFixedLabels q).Perm
      (canonicalRange 0 5 ++ canonicalRange (q + 4) 4 ++ [q + 9]) := by
  change
    [0, q + 9, 1, q + 7, 2, q + 6, 3, q + 4, 4, q + 5].Perm
      ([0, 1, 2, 3, 4] ++
        [q + 4, q + 4 + 1, q + 4 + 2, q + 4 + 3] ++ [q + 9])
  simpa [Nat.add_assoc] using
    fixedLabelPattern_perm 0 1 2 3 4
      (q + 4) (q + 5) (q + 6) (q + 7) (q + 9)

theorem s2223qCertificate_labels_perm (q : Nat) (atLeastSeven : 7 ≤ q)
    {values : List Nat} (witness : IsOneOutlierQWitness q values) :
    (s2223qCertificate q values).labels.Perm (canonicalRange 0 (q + 10)) := by
  let low := canonicalRange 0 5
  let middle := canonicalRange 5 (q - 1)
  let upper := canonicalRange (q + 4) 4
  let penultimate := [q + 8]
  let last := [q + 9]
  have fixedPermutation :
      (s2223qFixedLabels q).Perm (low ++ upper ++ last) :=
    s2223qFixedLabels_perm_blocks q
  have translatedPermutation :
      (values.map (fun value => value + 5)).Perm (middle ++ penultimate) := by
    have mapped := witness.2.1.map (fun value => value + 5)
    simp only [List.map_append] at mapped
    rw [canonicalRange_map_add] at mapped
    simpa [middle, penultimate] using mapped
  have separated :
      (s2223qCertificate q values).labels.Perm
        ((low ++ upper ++ last) ++ (middle ++ penultimate)) :=
    fixedPermutation.append translatedPermutation
  have reordered :
      ((low ++ upper ++ last) ++ (middle ++ penultimate)).Perm
        (low ++ middle ++ upper ++ penultimate ++ last) := by
    have moveMiddle :
        (upper ++ last ++ middle).Perm (middle ++ upper ++ last) := by
      simpa [List.append_assoc] using
        (List.perm_append_comm (l₁ := upper ++ last) (l₂ := middle))
    have firstMove := (moveMiddle.append_right penultimate).append_left low
    have swapLast :
        (last ++ penultimate).Perm (penultimate ++ last) :=
      List.perm_append_comm
    have secondMove := swapLast.append_left (low ++ middle ++ upper)
    exact firstMove.trans <| by
      simpa [List.append_assoc] using secondMove
  have lowMiddle : low ++ middle = canonicalRange 0 (q + 4) := by
    have count : 5 + (q - 1) = q + 4 := by omega
    simpa [low, middle, count] using canonicalRange_append 0 5 (q - 1)
  have throughUpper : low ++ middle ++ upper = canonicalRange 0 (q + 8) := by
    rw [lowMiddle]
    have start : 0 + (q + 4) = q + 4 := by omega
    simpa [upper, start] using canonicalRange_append 0 (q + 4) 4
  have throughPenultimate :
      low ++ middle ++ upper ++ penultimate = canonicalRange 0 (q + 9) := by
    rw [throughUpper]
    change canonicalRange 0 (q + 8) ++ canonicalRange (q + 8) 1 = _
    simpa using canonicalRange_append 0 (q + 8) 1
  have allLabels :
      low ++ middle ++ upper ++ penultimate ++ last =
        canonicalRange 0 (q + 10) := by
    rw [throughPenultimate]
    change canonicalRange 0 (q + 9) ++ canonicalRange (q + 9) 1 = _
    simpa using canonicalRange_append 0 (q + 9) 1
  exact separated.trans <| reordered.trans <| List.Perm.of_eq allLabels

theorem pathDifferences_eq_consecutiveAbsDifferencesFrom (previous : Nat) :
    ∀ values : List Nat,
      pathDifferences previous values =
        consecutiveAbsDifferencesFrom previous values
  | [] => rfl
  | next :: rest => by
      simp [pathDifferences, consecutiveAbsDifferencesFrom,
        pathDifferences_eq_consecutiveAbsDifferencesFrom next rest]

theorem translatedOneOutlierPathDifferences (q : Nat) (atLeastSeven : 7 ≤ q)
    {values : List Nat} (startsCorrectly : values.head? = some (q - 3)) :
    pathDifferences 0 (values.map (fun value => value + 5)) =
      (q + 2) :: consecutiveAbsDifferences values := by
  cases values with
  | nil => simp at startsCorrectly
  | cons first rest =>
      simp only [List.head?_cons, Option.some.injEq] at startsCorrectly
      subst first
      simp only [List.map_cons, pathDifferences, consecutiveAbsDifferences]
      rw [pathDifferences_eq_consecutiveAbsDifferencesFrom]
      rw [consecutiveAbsDifferencesFrom_map_add]
      congr 1
      unfold absDiff
      omega

/-- Fixed-arm differences followed by the translated `q`-arm hub edge. -/
def s2223qTopDifferences (q : Nat) : List Nat :=
  [q + 9, q + 8, q + 7, q + 5, q + 6,
    q + 3, q + 4, q, q + 1, q + 2]

theorem s2223qTopDifferences_exact (q : Nat) :
    ExactRange (s2223qTopDifferences q) q 10 := by
  refine ⟨rfl, ?_, ?_⟩
  · simp [s2223qTopDifferences, Distinct, Occurs]
  · intro offset
    have bounded : offset.val < 10 := offset.isLt
    simp [s2223qTopDifferences, Occurs]
    omega

theorem s2223qCertificate_edgeDifferences (q : Nat)
    (atLeastSeven : 7 ≤ q) {values : List Nat}
    (witness : IsOneOutlierQWitness q values) :
    (s2223q q (by omega)).edgeDifferences (s2223qCertificate q values) =
      s2223qTopDifferences q ++ consecutiveAbsDifferences values := by
  have valuesLength : values.length = q := by
    have lengthEquation := witness.2.1.length_eq
    simp only [List.length_append, List.length_singleton,
      canonicalRange_length] at lengthEquation
    omega
  have qArm := armDifferences_append_eq_pathDifferences
    (initial := s2223qFixedLabels q)
    (suffix := values.map (fun value => value + 5))
    (start := 10) (length := q)
    (by omega) (by rfl) (by simp [valuesLength])
  have qArmResult :
      (armEdges 10 q).map
          (edgeDifference
            (s2223qFixedLabels q ++ values.map (fun value => value + 5))) =
        (q + 2) :: consecutiveAbsDifferences values := by
    calc
      _ = pathDifferences (natAt (s2223qFixedLabels q) 0)
          (values.map (fun value => value + 5)) := qArm
      _ = _ := by
        simpa [s2223qFixedLabels, natAt] using
          translatedOneOutlierPathDifferences q atLeastSeven witness.1
  change
    ((armEdges 1 2 ++ armEdges 3 2 ++ armEdges 5 2 ++
        armEdges 7 3 ++ armEdges 10 q).map
      (edgeDifference
        (s2223qFixedLabels q ++ values.map (fun value => value + 5)))) = _
  simp only [List.map_append, List.append_assoc]
  rw [qArmResult]
  simp only [armEdges, List.range_succ, List.range_zero,
    List.map_nil, List.map_cons, List.nil_append, List.cons_append,
    edgeDifference, s2223qTopDifferences,
    s2223qFixedLabels, natAt, absDiff]
  congr 1 <;> try omega
  congr 1 <;> try omega
  congr 1 <;> try omega
  congr 1 <;> try omega
  congr 1 <;> try omega
  congr 1 <;> try omega
  congr 1 <;> try omega
  congr 1 <;> try omega
  congr 1 <;> try omega

theorem s2223qCertificate_edgeDifferences_exact (q : Nat)
    (atLeastSeven : 7 ≤ q) {values : List Nat}
    (witness : IsOneOutlierQWitness q values) :
    ExactRange
      ((s2223q q (by omega)).edgeDifferences (s2223qCertificate q values))
      1 (q + 9) := by
  have lowExact := witness.2.2
  have topExact := s2223qTopDifferences_exact q
  have topStart : 1 + (q - 1) = q := by omega
  have topExact' :
      ExactRange (s2223qTopDifferences q) (1 + (q - 1)) 10 := by
    simpa only [topStart] using topExact
  have ascending : ExactRange
      (consecutiveAbsDifferences values ++ s2223qTopDifferences q)
      1 ((q - 1) + 10) :=
    exactRange_append_consecutive lowExact topExact'
  have reordered : ExactRange
      (s2223qTopDifferences q ++ consecutiveAbsDifferences values)
      1 ((q - 1) + 10) :=
    exactRange_of_perm
      (List.perm_append_comm
        (l₁ := consecutiveAbsDifferences values)
        (l₂ := s2223qTopDifferences q))
      ascending
  rw [s2223qCertificate_edgeDifferences q atLeastSeven witness]
  have count : (q - 1) + 10 = q + 9 := by omega
  simpa [count] using reordered

/-- Exact formal bridge advertised by the residual round-2 node. -/
theorem oneOutlierQ_implies_s2223q_hubZero (q : Nat)
    (atLeastSeven : 7 ≤ q) {values : List Nat}
    (witness : IsOneOutlierQWitness q values) :
    IsHubZeroGraceful (s2223q q (by omega)) (s2223qCertificate q values) := by
  refine ⟨?_, ?_, ?_⟩
  · simp [s2223qCertificate, s2223qFixedLabels]
  · have labelsPermutation :=
      s2223qCertificate_labels_perm q atLeastSeven witness
    have labelsExact := exactRange_of_perm labelsPermutation.symm
      (canonicalRange_exact 0 (q + 10))
    have vertexCount : (s2223q q (by omega)).vertexCount = q + 10 := by
      simp [s2223q, FiveArmSpider.vertexCount, FiveArmSpider.edgeCount,
        FiveArmSpider.armLengths]
      omega
    simpa [vertexCount] using labelsExact
  · have differencesExact :=
      s2223qCertificate_edgeDifferences_exact q atLeastSeven witness
    have edgeCount : (s2223q q (by omega)).edgeCount = q + 9 := by
      simp [s2223q, FiveArmSpider.edgeCount, FiveArmSpider.armLengths]
      omega
    simpa [edgeCount] using differencesExact

theorem oneOutlierQ_implies_exists_s2223q_hubZero (q : Nat)
    (atLeastSeven : 7 ≤ q) (route : OneOutlierQ q) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (s2223q q (by omega)) certificate := by
  obtain ⟨values, witness⟩ := route
  exact ⟨s2223qCertificate q values,
    oneOutlierQ_implies_s2223q_hubZero q atLeastSeven witness⟩

/-- The routed five-arm slice, still conditional on the named endpoint family. -/
theorem endpointTenFamily_implies_s2223q_hubZero
    (family : EndpointTenGracefulFamily) (q : Nat) (atLeastSeven : 7 ≤ q) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (s2223q q (by omega)) certificate :=
  oneOutlierQ_implies_exists_s2223q_hubZero q atLeastSeven
    (oneOutlierQ_all_of_endpointTenFamily family q atLeastSeven)

/-! ## The four alternate small-spider certificates -/

/--
The residual report's alternate hub-zero certificates for `q=3,4,5,6`.
These do not satisfy `Q(q)` and therefore remain separate from the outlier
normal form.
-/
def s2223qSmallCertificate : Nat → GracefulCertificate
  | 3 => ⟨[0, 12, 1, 10, 2, 9, 3, 7, 11, 8, 5, 6, 4]⟩
  | 4 => ⟨[0, 13, 1, 11, 2, 10, 3, 8, 12, 6, 5, 4, 7, 9]⟩
  | 5 => ⟨[0, 14, 1, 12, 2, 11, 3, 9, 4, 5, 7, 13, 10, 6, 8]⟩
  | 6 => ⟨[0, 15, 1, 13, 2, 12, 3, 10, 4, 5, 8, 6, 9, 14, 7, 11]⟩
  | _ => ⟨[]⟩

theorem s22233_smallCertificate_hubZero :
    IsHubZeroGraceful (s2223q 3 (by decide)) (s2223qSmallCertificate 3) := by
  refine ⟨rfl, ?_, ?_⟩
  · exact checkExactRange_sound _ _ _ rfl
  · exact checkExactRange_sound _ _ _ rfl

theorem s22234_smallCertificate_hubZero :
    IsHubZeroGraceful (s2223q 4 (by decide)) (s2223qSmallCertificate 4) := by
  refine ⟨rfl, ?_, ?_⟩
  · exact checkExactRange_sound _ _ _ rfl
  · exact checkExactRange_sound _ _ _ rfl

theorem s22235_smallCertificate_hubZero :
    IsHubZeroGraceful (s2223q 5 (by decide)) (s2223qSmallCertificate 5) := by
  refine ⟨rfl, ?_, ?_⟩
  · exact checkExactRange_sound _ _ _ rfl
  · exact checkExactRange_sound _ _ _ rfl

theorem s22236_smallCertificate_hubZero :
    IsHubZeroGraceful (s2223q 6 (by decide)) (s2223qSmallCertificate 6) := by
  refine ⟨rfl, ?_, ?_⟩
  · exact checkExactRange_sound _ _ _ rfl
  · exact checkExactRange_sound _ _ _ rfl

theorem s2223q_three_through_six_hubZero (q : Nat)
    (lower : 3 ≤ q) (upper : q ≤ 6) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (s2223q q lower) certificate := by
  have cases : q = 3 ∨ q = 4 ∨ q = 5 ∨ q = 6 := by omega
  rcases cases with rfl | rfl | rfl | rfl
  · exact ⟨s2223qSmallCertificate 3, s22233_smallCertificate_hubZero⟩
  · exact ⟨s2223qSmallCertificate 4, s22234_smallCertificate_hubZero⟩
  · exact ⟨s2223qSmallCertificate 5, s22235_smallCertificate_hubZero⟩
  · exact ⟨s2223qSmallCertificate 6, s22236_smallCertificate_hubZero⟩

/--
The complete `S(2,2,2,3,q)` hub-zero subfamily for every `q ≥ 3`,
conditional only on the explicitly named endpoint-10 graceful family.
-/
theorem endpointTenFamily_implies_all_s2223q_hubZero
    (family : EndpointTenGracefulFamily) (q : Nat) (atLeastThree : 3 ≤ q) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (s2223q q atLeastThree) certificate := by
  by_cases small : q ≤ 6
  · exact s2223q_three_through_six_hubZero q atLeastThree small
  have atLeastSeven : 7 ≤ q := by omega
  exact endpointTenFamily_implies_s2223q_hubZero family q atLeastSeven

end ProofGraphSpiderUniversal
