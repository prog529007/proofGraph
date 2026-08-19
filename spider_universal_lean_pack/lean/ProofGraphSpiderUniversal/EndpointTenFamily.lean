import ProofGraphSpiderUniversal.OneOutlierQ

/-!
# A constructive endpoint-ten graceful-permutation family

This module closes `EndpointTenGracefulFamily` by a fixed-width twizzler
construction.  It uses no imported existence theorem: the unbounded part is
proved symbolically, while only bounded residual permutations are checked by
ordinary kernel reduction.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## The fixed twenty-one-term Walecki blocks -/

/-- The even-indexed reversed Walecki block, ending in its low label. -/
def endpointTenEvenBlock (n block : Nat) : List Nat :=
  pairSequence
      (fun offset => 21 * block + 10 - offset)
      (fun offset => n - 21 * block - 10 + offset)
      0 10 ++
    [21 * block]

/-- The following odd-indexed reversed Walecki block, ending in its high label. -/
def endpointTenOddBlock (n block : Nat) : List Nat :=
  pairSequence
      (fun offset => n - 21 * block - 21 + offset)
      (fun offset => 21 * block + 20 - offset)
      0 10 ++
    [n - 21 * block - 11]

/-- One even/odd pair of reversed twenty-one-term blocks. -/
def endpointTenPairBlock (n block : Nat) : List Nat :=
  endpointTenEvenBlock n block ++ endpointTenOddBlock n block

/-- The first `pairs` even/odd block pairs. -/
def endpointTenPairPrefix (n : Nat) : Nat → List Nat
  | 0 => []
  | pairs + 1 =>
      endpointTenPairPrefix n pairs ++ endpointTenPairBlock n pairs

/-- An odd number `2*pairs+1` of reversed twenty-one-term blocks. -/
def endpointTenPrefix (n pairs : Nat) : List Nat :=
  endpointTenPairPrefix n pairs ++ endpointTenEvenBlock n pairs

theorem endpointTenEvenBlock_length (n block : Nat) :
    (endpointTenEvenBlock n block).length = 21 := by
  simp [endpointTenEvenBlock, pairSequence_length]

theorem endpointTenOddBlock_length (n block : Nat) :
    (endpointTenOddBlock n block).length = 21 := by
  simp [endpointTenOddBlock, pairSequence_length]

theorem endpointTenPairBlock_length (n block : Nat) :
    (endpointTenPairBlock n block).length = 42 := by
  simp [endpointTenPairBlock, endpointTenEvenBlock_length,
    endpointTenOddBlock_length]

theorem endpointTenPairPrefix_length (n pairs : Nat) :
    (endpointTenPairPrefix n pairs).length = 42 * pairs := by
  induction pairs with
  | zero => rfl
  | succ pairs inductionHypothesis =>
      simp [endpointTenPairPrefix, inductionHypothesis,
        endpointTenPairBlock_length]
      omega

theorem endpointTenPrefix_length (n pairs : Nat) :
    (endpointTenPrefix n pairs).length = 42 * pairs + 21 := by
  simp [endpointTenPrefix, endpointTenPairPrefix_length,
    endpointTenEvenBlock_length]

theorem endpointTenEvenBlock_head (n block : Nat) :
    (endpointTenEvenBlock n block).head? = some (21 * block + 10) := by
  simp [endpointTenEvenBlock, pairSequence]

theorem endpointTenEvenBlock_last (n block : Nat) :
    (endpointTenEvenBlock n block).getLast? = some (21 * block) := by
  simp [endpointTenEvenBlock]

theorem endpointTenOddBlock_head (n block : Nat) :
    (endpointTenOddBlock n block).head? =
      some (n - 21 * block - 21) := by
  simp [endpointTenOddBlock, pairSequence]

theorem endpointTenOddBlock_last (n block : Nat) :
    (endpointTenOddBlock n block).getLast? =
      some (n - 21 * block - 11) := by
  simp [endpointTenOddBlock]

theorem endpointTenPairPrefix_head (n pairs : Nat) :
    (endpointTenPairPrefix n (pairs + 1)).head? = some 10 := by
  induction pairs with
  | zero =>
      simp [endpointTenPairPrefix, endpointTenPairBlock,
        endpointTenEvenBlock, pairSequence]
  | succ pairs inductionHypothesis =>
      change
        (endpointTenPairPrefix n (pairs + 1) ++
          endpointTenPairBlock n (pairs + 1)).head? = some 10
      rw [List.head?_append, inductionHypothesis]
      rfl

theorem endpointTenPrefix_head (n pairs : Nat) :
    (endpointTenPrefix n pairs).head? = some 10 := by
  cases pairs with
  | zero => simp [endpointTenPrefix, endpointTenPairPrefix,
      endpointTenEvenBlock, pairSequence]
  | succ pairs =>
      simp [endpointTenPrefix, endpointTenPairPrefix_head]

theorem endpointTenPrefix_last (n pairs : Nat) :
    (endpointTenPrefix n pairs).getLast? = some (21 * pairs) := by
  simp [endpointTenPrefix, endpointTenEvenBlock]

/-! ## Exact internal difference blocks -/

theorem endpointTenPairSequence_consecutive (start offset count : Nat) :
    pairSequence
        (fun index => start + 2 * index)
        (fun index => start + 2 * index + 1)
        offset count =
      canonicalRange (start + 2 * offset) (2 * count) := by
  induction count generalizing offset with
  | zero => simp [pairSequence, canonicalRange]
  | succ count inductionHypothesis =>
      rw [pairSequence]
      rw [show 2 * (count + 1) = 2 + 2 * count by omega]
      rw [← canonicalRange_append
        (start + 2 * offset) 2 (2 * count)]
      rw [show canonicalRange (start + 2 * offset) 2 =
        [start + 2 * offset, start + 2 * offset + 1] by rfl]
      simp only [List.cons_append, List.nil_append, List.cons.injEq,
        true_and]
      have tail := inductionHypothesis (offset := offset + 1)
      simpa only [show start + 2 * (offset + 1) =
          start + 2 * offset + 2 by omega] using tail

theorem endpointTenEvenBlock_differences (n block : Nat)
    (room : 42 * block + 20 ≤ n) :
    consecutiveAbsDifferences (endpointTenEvenBlock n block) =
      canonicalRange (n - 42 * block - 20) 20 := by
  have enumeration := endpointTenPairSequence_consecutive
    (n - 42 * block - 20) 0 10
  have expected :
      pairSequence
          (fun index => n - 42 * block - 20 + 2 * index)
          (fun index => n - 42 * block - 20 + 2 * index + 1)
          0 10 =
        canonicalRange (n - 42 * block - 20) 20 := by
    simpa using enumeration
  rw [← expected]
  simp [endpointTenEvenBlock, pairSequence, consecutiveAbsDifferences,
    consecutiveAbsDifferencesFrom, absDiff]
  all_goals omega

theorem endpointTenOddBlock_differences (n block : Nat)
    (room : 42 * block + 41 ≤ n) :
    consecutiveAbsDifferences (endpointTenOddBlock n block) =
      canonicalRange (n - 42 * block - 41) 20 := by
  have enumeration := endpointTenPairSequence_consecutive
    (n - 42 * block - 41) 0 10
  have expected :
      pairSequence
          (fun index => n - 42 * block - 41 + 2 * index)
          (fun index => n - 42 * block - 41 + 2 * index + 1)
          0 10 =
        canonicalRange (n - 42 * block - 41) 20 := by
    simpa using enumeration
  rw [← expected]
  simp [endpointTenOddBlock, pairSequence, consecutiveAbsDifferences,
    consecutiveAbsDifferencesFrom, absDiff]
  all_goals omega

/-! ## Exact label blocks -/

theorem endpointTenSampledDescending (base count : Nat) :
    sampledSequence (fun offset => base + count - offset) 0 count =
      (canonicalRange (base + 1) count).reverse := by
  rw [show canonicalRange (base + 1) count =
      List.range' (base + 1) count by
    simp [canonicalRange, List.range'_eq_map_range]]
  rw [List.reverse_range']
  simp [sampledSequence, List.range'_eq_map_range]

theorem endpointTenPerm_swap_suffix (first second third : List Nat) :
    (first ++ second ++ third).Perm (first ++ third ++ second) := by
  simpa [List.append_assoc] using
    (List.Perm.refl first).append (List.perm_append_comm.trans
      (List.Perm.refl (third ++ second)))

theorem endpointTenEvenBlock_labels (n block : Nat) :
    (endpointTenEvenBlock n block).Perm
      (canonicalRange (21 * block) 11 ++
        canonicalRange (n - 21 * block - 10) 10) := by
  let lowDescending := (canonicalRange (21 * block + 1) 10).reverse
  let high := canonicalRange (n - 21 * block - 10) 10
  have separated := pairSequence_perm_sampled
    (fun offset => 21 * block + 10 - offset)
    (fun offset => n - 21 * block - 10 + offset) 0 10
  have lowIdentity :
      sampledSequence (fun offset => 21 * block + 10 - offset) 0 10 =
        lowDescending := by
    simpa [lowDescending, Nat.add_assoc] using
      endpointTenSampledDescending (21 * block) 10
  have highIdentity :
      sampledSequence (fun offset => n - 21 * block - 10 + offset) 0 10 =
        high := by
    simpa [high] using sampledSequence_add (n - 21 * block - 10) 0 10
  rw [lowIdentity, highIdentity] at separated
  have withTail := separated.append_right [21 * block]
  have reordered :
      (lowDescending ++ high ++ [21 * block]).Perm
        ((lowDescending ++ [21 * block]) ++ high) := by
    simpa [List.append_assoc] using
      endpointTenPerm_swap_suffix lowDescending high [21 * block]
  have lowPermutation :
      (lowDescending ++ [21 * block]).Perm
        (canonicalRange (21 * block) 11) := by
    have reverseMove :
        (lowDescending ++ [21 * block]).Perm
          (canonicalRange (21 * block + 1) 10 ++ [21 * block]) :=
      (List.reverse_perm _).append_right _
    have rotateMove :
        (canonicalRange (21 * block + 1) 10 ++ [21 * block]).Perm
          ([21 * block] ++ canonicalRange (21 * block + 1) 10) :=
      List.perm_append_comm
    have rangeIdentity :
        [21 * block] ++ canonicalRange (21 * block + 1) 10 =
          canonicalRange (21 * block) 11 := by
      have appended := canonicalRange_append (21 * block) 1 10
      have singleton :
          canonicalRange (21 * block) 1 = [21 * block] := rfl
      rw [singleton] at appended
      exact appended
    rw [← rangeIdentity]
    exact reverseMove.trans rotateMove
  have completed := (withTail.trans reordered).trans
    (lowPermutation.append_right high)
  change
    (pairSequence
        (fun offset => 21 * block + 10 - offset)
        (fun offset => n - 21 * block - 10 + offset)
        0 10 ++ [21 * block]).Perm
      (canonicalRange (21 * block) 11 ++
        canonicalRange (n - 21 * block - 10) 10)
  simpa [high] using completed

theorem endpointTenOddBlock_labels (n block : Nat)
    (room : 42 * block + 41 ≤ n) :
    (endpointTenOddBlock n block).Perm
      (canonicalRange (21 * block + 11) 10 ++
        canonicalRange (n - 21 * block - 21) 11) := by
  let lowDescending := (canonicalRange (21 * block + 11) 10).reverse
  let high := canonicalRange (n - 21 * block - 21) 10
  let highLast := n - 21 * block - 11
  have separated := pairSequence_perm_sampled
    (fun offset => n - 21 * block - 21 + offset)
    (fun offset => 21 * block + 20 - offset) 0 10
  have highIdentity :
      sampledSequence (fun offset => n - 21 * block - 21 + offset) 0 10 =
        high := by
    simpa [high] using sampledSequence_add (n - 21 * block - 21) 0 10
  have lowIdentity :
      sampledSequence (fun offset => 21 * block + 20 - offset) 0 10 =
        lowDescending := by
    simpa [lowDescending, Nat.add_assoc] using
      endpointTenSampledDescending (21 * block + 10) 10
  rw [highIdentity, lowIdentity] at separated
  have withTail := separated.append_right [highLast]
  have reordered :
      (high ++ lowDescending ++ [highLast]).Perm
        (lowDescending ++ (high ++ [highLast])) := by
    have firstMove :
        (high ++ (lowDescending ++ [highLast])).Perm
          ((lowDescending ++ [highLast]) ++ high) :=
      List.perm_append_comm
    have secondMove :
        ((lowDescending ++ [highLast]) ++ high).Perm
          (lowDescending ++ (high ++ [highLast])) := by
      simpa [List.append_assoc] using
        (List.Perm.refl lowDescending).append
          (List.perm_append_comm :
            ([highLast] ++ high).Perm (high ++ [highLast]))
    simpa [List.append_assoc] using firstMove.trans secondMove
  have lowPermutation :
      lowDescending.Perm (canonicalRange (21 * block + 11) 10) :=
    List.reverse_perm _
  have highIdentity' :
      high ++ [highLast] =
        canonicalRange (n - 21 * block - 21) 11 := by
    let highStart := n - 21 * block - 21
    have lastIdentity :
        highStart + 10 = highLast := by
      simp [highStart, highLast]
      omega
    have appended := canonicalRange_append highStart 10 1
    have singleton : canonicalRange (highStart + 10) 1 = [highLast] := by
      rw [lastIdentity]
      rfl
    rw [singleton] at appended
    simpa [high, highStart] using appended
  rw [highIdentity'] at reordered
  have completed := (withTail.trans reordered).trans
    (lowPermutation.append_right
      (canonicalRange (n - 21 * block - 21) 11))
  change
    (pairSequence
        (fun offset => n - 21 * block - 21 + offset)
        (fun offset => 21 * block + 20 - offset)
        0 10 ++ [n - 21 * block - 11]).Perm
      (canonicalRange (21 * block + 11) 10 ++
        canonicalRange (n - 21 * block - 21) 11)
  simpa [highLast] using completed

/-! ## Paired-block and prefix assembly -/

theorem endpointTenDifferencesFrom_append (previous : Nat) :
    ∀ left right : List Nat,
      consecutiveAbsDifferencesFrom previous (left ++ right) =
        consecutiveAbsDifferencesFrom previous left ++
          consecutiveAbsDifferencesFrom (left.getLast?.getD previous) right
  | [], right => by simp [consecutiveAbsDifferencesFrom]
  | next :: rest, right => by
      simp only [List.cons_append, consecutiveAbsDifferencesFrom,
        List.cons_append]
      rw [endpointTenDifferencesFrom_append next rest right]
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
          rw [innerIdentity]
          rw [endpointIdentity]

theorem endpointTenDifferences_append_of_ends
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
          rw [endpointTenDifferencesFrom_append]
          simp only [List.getLast?_cons] at leftLast
          have endpointIdentity :
              leftTail.getLast?.getD leftHead = last :=
            Option.some.inj leftLast
          rw [endpointIdentity]
          simp [consecutiveAbsDifferencesFrom, List.append_assoc]

theorem endpointTenPairBlock_labels (n block : Nat)
    (room : 42 * block + 41 ≤ n) :
    (endpointTenPairBlock n block).Perm
      (canonicalRange (21 * block) 21 ++
        canonicalRange (n - 21 * block - 21) 21) := by
  let lowFirst := canonicalRange (21 * block) 11
  let lowSecond := canonicalRange (21 * block + 11) 10
  let highFirst := canonicalRange (n - 21 * block - 10) 10
  let highSecond := canonicalRange (n - 21 * block - 21) 11
  have evenLabels := endpointTenEvenBlock_labels n block
  have oddLabels := endpointTenOddBlock_labels n block room
  have separated := evenLabels.append oddLabels
  have reordered :
      (lowFirst ++ highFirst ++ (lowSecond ++ highSecond)).Perm
        ((lowFirst ++ lowSecond) ++ (highSecond ++ highFirst)) := by
    simpa [List.append_assoc] using
      endpointTenPerm_swap_suffix lowFirst highFirst
        (lowSecond ++ highSecond)
  have lowIdentity :
      lowFirst ++ lowSecond = canonicalRange (21 * block) 21 := by
    simpa [lowFirst, lowSecond] using
      canonicalRange_append (21 * block) 11 10
  have highStartIdentity :
      n - 21 * block - 21 + 11 = n - 21 * block - 10 := by omega
  have highIdentity :
      highSecond ++ highFirst =
        canonicalRange (n - 21 * block - 21) 21 := by
    simpa [highSecond, highFirst, highStartIdentity] using
      canonicalRange_append (n - 21 * block - 21) 11 10
  rw [lowIdentity, highIdentity] at reordered
  simpa [endpointTenPairBlock, lowFirst, lowSecond, highFirst,
    highSecond, List.append_assoc] using separated.trans reordered

theorem endpointTenPairBlock_differences (n block : Nat)
    (room : 42 * block + 41 ≤ n) :
    ExactRange (consecutiveAbsDifferences (endpointTenPairBlock n block))
      (n - 42 * block - 41) 41 := by
  have joined := endpointTenDifferences_append_of_ends
    (endpointTenEvenBlock_last n block)
    (endpointTenOddBlock_head n block)
  rw [endpointTenEvenBlock_differences n block (by omega),
    endpointTenOddBlock_differences n block room] at joined
  have joinIdentity :
      absDiff (21 * block) (n - 21 * block - 21) =
        n - 42 * block - 21 := by
    simp [absDiff]
    omega
  rw [joinIdentity] at joined
  rw [endpointTenPairBlock]
  rw [joined]
  have lowExact := canonicalRange_exact (n - 42 * block - 41) 20
  have joinExact :
      ExactRange [n - 42 * block - 21]
        (n - 42 * block - 21) 1 := by
    rw [← show canonicalRange (n - 42 * block - 21) 1 =
      [n - 42 * block - 21] by rfl]
    exact canonicalRange_exact (n - 42 * block - 21) 1
  have highExact := canonicalRange_exact (n - 42 * block - 20) 20
  have lowEndIdentity :
      n - 42 * block - 41 + 20 = n - 42 * block - 21 := by omega
  have joinExact' :
      ExactRange [n - 42 * block - 21]
        (n - 42 * block - 41 + 20) 1 := by
    simpa [lowEndIdentity] using joinExact
  have ordered := exactRange_append_consecutive lowExact joinExact'
  have highStartIdentity :
      n - 42 * block - 41 + 20 + 1 = n - 42 * block - 20 := by omega
  have highExact' :
      ExactRange (canonicalRange (n - 42 * block - 20) 20)
        (n - 42 * block - 41 + 20 + 1) 20 := by
    simpa [highStartIdentity] using highExact
  have ordered' := exactRange_append_consecutive ordered highExact'
  have reorder :
      (canonicalRange (n - 42 * block - 20) 20 ++
          [n - 42 * block - 21] ++
          canonicalRange (n - 42 * block - 41) 20).Perm
        (canonicalRange (n - 42 * block - 41) 20 ++
          [n - 42 * block - 21] ++
          canonicalRange (n - 42 * block - 20) 20) := by
    let high := canonicalRange (n - 42 * block - 20) 20
    let join := [n - 42 * block - 21]
    let low := canonicalRange (n - 42 * block - 41) 20
    have firstMove : (high ++ join ++ low).Perm (low ++ high ++ join) := by
      simpa [List.append_assoc] using
        (List.perm_append_comm : (high ++ join ++ low).Perm
          (low ++ (high ++ join)))
    have secondMove : (low ++ high ++ join).Perm (low ++ join ++ high) :=
      endpointTenPerm_swap_suffix low high join
    simpa [high, join, low, List.append_assoc] using
      firstMove.trans secondMove
  exact exactRange_of_perm reorder.symm (by
    simpa [List.append_assoc] using ordered')

theorem endpointTenPairPrefix_last (n pairs : Nat) :
    (endpointTenPairPrefix n (pairs + 1)).getLast? =
      some (n - 21 * pairs - 11) := by
  simp [endpointTenPairPrefix, endpointTenPairBlock,
    endpointTenOddBlock]

theorem endpointTenPairPrefix_labels (n pairs : Nat)
    (room : 42 * pairs ≤ n) :
    (endpointTenPairPrefix n pairs).Perm
      (canonicalRange 0 (21 * pairs) ++
        canonicalRange (n - 21 * pairs) (21 * pairs)) := by
  induction pairs with
  | zero => simp [endpointTenPairPrefix, canonicalRange]
  | succ pairs inductionHypothesis =>
      have oldLabels := inductionHypothesis (by omega)
      have newLabels := endpointTenPairBlock_labels n pairs (by omega)
      have separated := oldLabels.append newLabels
      let lowOld := canonicalRange 0 (21 * pairs)
      let highOld := canonicalRange (n - 21 * pairs) (21 * pairs)
      let lowNew := canonicalRange (21 * pairs) 21
      let highNew := canonicalRange (n - 21 * pairs - 21) 21
      have reordered :
          (lowOld ++ highOld ++ (lowNew ++ highNew)).Perm
            ((lowOld ++ lowNew) ++ (highNew ++ highOld)) := by
        simpa [List.append_assoc] using
          endpointTenPerm_swap_suffix lowOld highOld (lowNew ++ highNew)
      have lowIdentity :
          lowOld ++ lowNew = canonicalRange 0 (21 * (pairs + 1)) := by
        have appended := canonicalRange_append 0 (21 * pairs) 21
        have countIdentity : 21 * pairs + 21 = 21 * (pairs + 1) := by omega
        rw [countIdentity] at appended
        simpa [lowOld, lowNew] using appended
      have highStartIdentity :
          n - 21 * pairs - 21 + 21 = n - 21 * pairs := by omega
      have highIdentity :
          highNew ++ highOld =
            canonicalRange (n - 21 * (pairs + 1)) (21 * (pairs + 1)) := by
        have startIdentity :
            n - 21 * (pairs + 1) = n - 21 * pairs - 21 := by omega
        rw [startIdentity]
        have appended :=
          canonicalRange_append (n - 21 * pairs - 21) 21 (21 * pairs)
        have countIdentity : 21 + 21 * pairs = 21 * (pairs + 1) := by omega
        rw [countIdentity] at appended
        simpa [highNew, highOld, highStartIdentity] using appended
      rw [lowIdentity, highIdentity] at reordered
      simpa [endpointTenPairPrefix, lowOld, highOld, lowNew, highNew,
        List.append_assoc] using separated.trans reordered

theorem endpointTenPairBlock_head (n block : Nat) :
    (endpointTenPairBlock n block).head? = some (21 * block + 10) := by
  simp [endpointTenPairBlock, endpointTenEvenBlock_head]

theorem endpointTenPerm_reverse_three
    (first middle last : List Nat) :
    (first ++ middle ++ last).Perm (last ++ middle ++ first) := by
  have firstMove :
      (first ++ middle ++ last).Perm (last ++ first ++ middle) := by
    simpa [List.append_assoc] using
      (List.perm_append_comm :
        (first ++ middle ++ last).Perm (last ++ (first ++ middle)))
  have secondMove :
      (last ++ first ++ middle).Perm (last ++ middle ++ first) :=
    endpointTenPerm_swap_suffix last first middle
  exact firstMove.trans secondMove

theorem endpointTenPairPrefix_differences (n pairs : Nat)
    (room : 42 * (pairs + 1) ≤ n) :
    ExactRange
      (consecutiveAbsDifferences (endpointTenPairPrefix n (pairs + 1)))
      (n - 42 * pairs - 41) (42 * pairs + 41) := by
  induction pairs with
  | zero =>
      simpa [endpointTenPairPrefix] using
        endpointTenPairBlock_differences n 0 (by omega)
  | succ pairs inductionHypothesis =>
      have oldExact := inductionHypothesis (by omega)
      have newExact := endpointTenPairBlock_differences n (pairs + 1) (by omega)
      have joined := endpointTenDifferences_append_of_ends
        (endpointTenPairPrefix_last n pairs)
        (endpointTenPairBlock_head n (pairs + 1))
      have joinIdentity :
          absDiff (n - 21 * pairs - 11) (21 * (pairs + 1) + 10) =
            n - 42 * pairs - 42 := by
        simp [absDiff]
        omega
      rw [joinIdentity] at joined
      rw [endpointTenPairPrefix]
      rw [joined]
      let newStart := n - 42 * pairs - 83
      let joinValue := n - 42 * pairs - 42
      let oldStart := n - 42 * pairs - 41
      have newStartIdentity :
          n - 42 * (pairs + 1) - 41 = newStart := by
        simp [newStart]
        omega
      rw [newStartIdentity] at newExact
      have oldStartIdentity :
          n - 42 * pairs - 41 = oldStart := by rfl
      rw [oldStartIdentity] at oldExact
      have joinExact : ExactRange [joinValue] (newStart + 41) 1 := by
        have valueIdentity : newStart + 41 = joinValue := by
          simp [newStart, joinValue]
          omega
        rw [valueIdentity]
        rw [← show canonicalRange joinValue 1 = [joinValue] by rfl]
        exact canonicalRange_exact joinValue 1
      have oldExact' :
          ExactRange
            (consecutiveAbsDifferences (endpointTenPairPrefix n (pairs + 1)))
            (newStart + 41 + 1) (42 * pairs + 41) := by
        have startIdentity : newStart + 41 + 1 = oldStart := by
          simp [newStart, oldStart]
          omega
        simpa [startIdentity] using oldExact
      have orderedLow := exactRange_append_consecutive newExact joinExact
      have ordered := exactRange_append_consecutive orderedLow oldExact'
      have reordered := endpointTenPerm_reverse_three
        (consecutiveAbsDifferences (endpointTenPairPrefix n (pairs + 1)))
        [joinValue]
        (consecutiveAbsDifferences (endpointTenPairBlock n (pairs + 1)))
      have targetStartIdentity :
          n - 42 * (pairs + 1) - 41 = newStart := by
        exact newStartIdentity
      have targetCountIdentity :
          42 * (pairs + 1) + 41 = 41 + 1 + (42 * pairs + 41) := by omega
      rw [targetStartIdentity, targetCountIdentity]
      exact exactRange_of_perm reordered.symm (by
        simpa [List.append_assoc] using ordered)

theorem endpointTenPrefix_labels (n pairs : Nat)
    (room : 42 * pairs + 20 ≤ n) :
    (endpointTenPrefix n pairs).Perm
      (canonicalRange 0 (21 * pairs + 11) ++
        canonicalRange (n - 21 * pairs - 10) (21 * pairs + 10)) := by
  have oldLabels := endpointTenPairPrefix_labels n pairs (by omega)
  have newLabels := endpointTenEvenBlock_labels n pairs
  have separated := oldLabels.append newLabels
  let lowOld := canonicalRange 0 (21 * pairs)
  let highOld := canonicalRange (n - 21 * pairs) (21 * pairs)
  let lowNew := canonicalRange (21 * pairs) 11
  let highNew := canonicalRange (n - 21 * pairs - 10) 10
  have reordered :
      (lowOld ++ highOld ++ (lowNew ++ highNew)).Perm
        ((lowOld ++ lowNew) ++ (highNew ++ highOld)) := by
    simpa [List.append_assoc] using
      endpointTenPerm_swap_suffix lowOld highOld (lowNew ++ highNew)
  have lowIdentity :
      lowOld ++ lowNew = canonicalRange 0 (21 * pairs + 11) := by
    simpa [lowOld, lowNew] using
      canonicalRange_append 0 (21 * pairs) 11
  have highStartIdentity :
      n - 21 * pairs - 10 + 10 = n - 21 * pairs := by omega
  have highIdentity :
      highNew ++ highOld =
        canonicalRange (n - 21 * pairs - 10) (21 * pairs + 10) := by
    have appended := canonicalRange_append
      (n - 21 * pairs - 10) 10 (21 * pairs)
    have countIdentity : 10 + 21 * pairs = 21 * pairs + 10 := by omega
    rw [countIdentity] at appended
    simpa [highNew, highOld, highStartIdentity] using appended
  rw [lowIdentity, highIdentity] at reordered
  simpa [endpointTenPrefix, lowOld, highOld, lowNew, highNew,
    List.append_assoc] using separated.trans reordered

theorem endpointTenPrefix_differences (n pairs : Nat)
    (room : 42 * pairs + 20 ≤ n) :
    ExactRange (consecutiveAbsDifferences (endpointTenPrefix n pairs))
      (n - 42 * pairs - 20) (42 * pairs + 20) := by
  cases pairs with
  | zero =>
      rw [endpointTenPrefix]
      simp only [endpointTenPairPrefix, List.nil_append]
      rw [endpointTenEvenBlock_differences n 0 (by omega)]
      simpa using canonicalRange_exact (n - 20) 20
  | succ pairs =>
      have oldExact := endpointTenPairPrefix_differences n pairs (by omega)
      have newDifferenceIdentity :=
        endpointTenEvenBlock_differences n (pairs + 1) (by omega)
      have newExact :
          ExactRange
            (consecutiveAbsDifferences (endpointTenEvenBlock n (pairs + 1)))
            (n - 42 * (pairs + 1) - 20) 20 := by
        rw [newDifferenceIdentity]
        exact canonicalRange_exact (n - 42 * (pairs + 1) - 20) 20
      have joined := endpointTenDifferences_append_of_ends
        (endpointTenPairPrefix_last n pairs)
        (endpointTenEvenBlock_head n (pairs + 1))
      have joinIdentity :
          absDiff (n - 21 * pairs - 11) (21 * (pairs + 1) + 10) =
            n - 42 * pairs - 42 := by
        simp [absDiff]
        omega
      rw [joinIdentity] at joined
      rw [endpointTenPrefix]
      rw [joined]
      let newStart := n - 42 * pairs - 62
      let joinValue := n - 42 * pairs - 42
      let oldStart := n - 42 * pairs - 41
      have newStartIdentity :
          n - 42 * (pairs + 1) - 20 = newStart := by
        simp [newStart]
        omega
      rw [newStartIdentity] at newExact
      have joinExact : ExactRange [joinValue] (newStart + 20) 1 := by
        have valueIdentity : newStart + 20 = joinValue := by
          simp [newStart, joinValue]
          omega
        rw [valueIdentity]
        rw [← show canonicalRange joinValue 1 = [joinValue] by rfl]
        exact canonicalRange_exact joinValue 1
      have oldExact' :
          ExactRange
            (consecutiveAbsDifferences (endpointTenPairPrefix n (pairs + 1)))
            (newStart + 20 + 1) (42 * pairs + 41) := by
        have startIdentity : newStart + 20 + 1 = oldStart := by
          simp [newStart, oldStart]
          omega
        simpa [startIdentity] using oldExact
      have orderedLow := exactRange_append_consecutive newExact joinExact
      have ordered := exactRange_append_consecutive orderedLow oldExact'
      have reordered := endpointTenPerm_reverse_three
        (consecutiveAbsDifferences (endpointTenPairPrefix n (pairs + 1)))
        [joinValue]
        (consecutiveAbsDifferences (endpointTenEvenBlock n (pairs + 1)))
      have targetStartIdentity :
          n - 42 * (pairs + 1) - 20 = newStart := newStartIdentity
      have targetCountIdentity :
          42 * (pairs + 1) + 20 = 20 + 1 + (42 * pairs + 41) := by omega
      rw [targetStartIdentity, targetCountIdentity]
      exact exactRange_of_perm reordered.symm (by
        simpa [List.append_assoc] using ordered)

/-! ## Kernel-checked bounded certificates -/

/-- Direct endpoint-ten witnesses below the symbolic threshold. -/
def endpointTenBaseCertificate : Nat → List Nat
  | 12 => [10, 0, 11, 2, 9, 1, 7, 3, 8, 5, 6, 4]
  | 13 => [10, 0, 12, 1, 9, 2, 11, 5, 8, 3, 7, 6, 4]
  | 14 => [10, 0, 13, 1, 12, 3, 11, 4, 9, 5, 2, 8, 6, 7]
  | 15 => [10, 0, 14, 1, 13, 2, 11, 3, 9, 4, 7, 6, 8, 12, 5]
  | 16 => [10, 0, 15, 1, 14, 2, 13, 4, 12, 5, 11, 6, 3, 7, 9, 8]
  | 17 => [10, 0, 16, 1, 15, 2, 14, 3, 12, 4, 11, 5, 8, 13, 9, 7, 6]
  | 18 => [10, 0, 17, 1, 16, 2, 15, 3, 14, 5, 13, 6, 12, 7, 4, 8, 9, 11]
  | 19 => [10, 0, 18, 1, 17, 2, 16, 3, 15, 4, 13, 5, 12, 6, 8, 9, 14, 11, 7]
  | 20 => [10, 0, 19, 1, 18, 2, 17, 3, 16, 4, 15, 6, 14, 7, 13, 8, 5, 9, 11, 12]
  | 21 => [10, 20, 0, 19, 1, 18, 2, 17, 3, 16, 4, 15, 6, 14, 7, 13, 8, 5, 9, 11, 12]
  | 22 => [10, 21, 0, 20, 1, 19, 2, 18, 3, 17, 4, 16, 6, 15, 7, 14, 8, 13, 11, 12, 9, 5]
  | 23 => [10, 22, 0, 21, 1, 20, 2, 19, 3, 18, 4, 17, 6, 16, 7, 15, 8, 13, 14, 12, 9, 5, 11]
  | 24 => [10, 23, 0, 22, 1, 21, 2, 20, 3, 19, 4, 18, 6, 17, 7, 16, 8, 15, 12, 13, 11, 5, 9, 14]
  | 25 => [10, 24, 0, 23, 1, 22, 2, 21, 3, 20, 4, 19, 6, 18, 7, 17, 8, 16, 11, 5, 12, 9, 13, 15, 14]
  | 26 => [10, 25, 0, 24, 1, 23, 2, 22, 3, 21, 4, 20, 6, 19, 7, 18, 8, 17, 9, 15, 11, 16, 13, 14, 12, 5]
  | 27 => [10, 26, 0, 25, 1, 24, 2, 23, 3, 22, 4, 21, 6, 20, 7, 19, 8, 18, 9, 17, 12, 5, 11, 15, 14, 16, 13]
  | 28 => [10, 27, 0, 26, 1, 25, 2, 24, 3, 23, 4, 22, 6, 21, 7, 20, 8, 19, 9, 18, 11, 5, 13, 17, 12, 15, 16, 14]
  | 29 => [10, 28, 0, 27, 1, 26, 2, 25, 3, 24, 4, 23, 6, 22, 7, 21, 8, 20, 9, 19, 11, 17, 13, 18, 15, 16, 14, 5, 12]
  | 30 => [10, 29, 0, 28, 1, 27, 2, 26, 3, 25, 4, 24, 6, 23, 7, 22, 8, 21, 9, 20, 11, 19, 12, 18, 13, 17, 14, 16, 15, 5]
  | 31 => [10, 30, 0, 29, 1, 28, 2, 27, 3, 26, 4, 25, 6, 24, 7, 23, 8, 22, 9, 21, 11, 20, 12, 19, 13, 18, 14, 17, 15, 16, 5]
  | _ => []

theorem endpointTenBaseCertificate_isGraceful (n : Nat)
    (lower : 12 ≤ n) (upper : n ≤ 31) :
    IsEndpointTenGracefulPermutation n (endpointTenBaseCertificate n) := by
  have cases :
      n = 12 ∨ n = 13 ∨ n = 14 ∨ n = 15 ∨ n = 16 ∨
      n = 17 ∨ n = 18 ∨ n = 19 ∨ n = 20 ∨ n = 21 ∨
      n = 22 ∨ n = 23 ∨ n = 24 ∨ n = 25 ∨ n = 26 ∨
      n = 27 ∨ n = 28 ∨ n = 29 ∨ n = 30 ∨ n = 31 := by
    omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl <;>
    exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
      checkExactRange_sound _ _ _ rfl⟩

/-- The exact bounded suffix property consumed by the odd-block constructor. -/
def IsEndpointTenResidualPermutation (length : Nat) (values : List Nat) : Prop :=
  values.head? = some (length - 11) ∧
  ExactRange values 0 length ∧
  ExactRange (consecutiveAbsDifferences values) 1 (length - 1)

/-- Residual graceful permutations for the complete bounded interval `11..52`. -/
def endpointTenResidualCertificate : Nat → List Nat
  | 11 => [0, 10, 1, 9, 2, 8, 3, 7, 4, 6, 5]
  | 12 => [1, 11, 0, 9, 2, 10, 4, 8, 3, 6, 7, 5]
  | 13 => [2, 12, 0, 11, 3, 10, 1, 7, 4, 9, 5, 6, 8]
  | 14 => [3, 13, 0, 12, 1, 10, 2, 9, 4, 8, 11, 5, 7, 6]
  | 15 => [4, 14, 0, 13, 1, 12, 3, 11, 5, 10, 7, 8, 6, 2, 9]
  | 16 => [5, 15, 0, 14, 1, 13, 2, 11, 3, 10, 4, 9, 12, 8, 6, 7]
  | 17 => [6, 16, 0, 15, 1, 14, 2, 13, 4, 12, 5, 11, 8, 3, 7, 9, 10]
  | 18 => [7, 17, 0, 16, 1, 15, 2, 14, 3, 12, 4, 11, 5, 10, 13, 9, 8, 6]
  | 19 => [8, 18, 0, 17, 1, 16, 2, 15, 3, 14, 5, 13, 6, 12, 10, 11, 7, 4, 9]
  | 20 => [9, 19, 0, 18, 1, 17, 2, 16, 3, 15, 4, 13, 5, 12, 6, 11, 14, 10, 8, 7]
  | 21 => [10, 20, 0, 19, 1, 18, 2, 17, 3, 16, 4, 15, 6, 14, 7, 13, 8, 5, 9, 11, 12]
  | 22 => [11, 0, 21, 1, 20, 2, 19, 3, 18, 4, 17, 5, 15, 6, 14, 7, 13, 8, 10, 9, 12, 16]
  | 23 => [12, 0, 22, 1, 21, 2, 20, 3, 19, 4, 18, 5, 16, 6, 15, 7, 14, 9, 10, 8, 11, 17, 13]
  | 24 => [13, 0, 23, 1, 22, 2, 21, 3, 20, 4, 19, 5, 17, 6, 16, 7, 15, 8, 11, 10, 12, 18, 14, 9]
  | 25 => [14, 0, 24, 1, 23, 2, 22, 3, 21, 4, 20, 5, 18, 6, 17, 7, 16, 8, 13, 19, 12, 15, 11, 9, 10]
  | 26 => [15, 0, 25, 1, 24, 2, 23, 3, 22, 4, 21, 5, 19, 6, 18, 7, 17, 8, 16, 10, 14, 9, 12, 11, 13, 20]
  | 27 => [16, 0, 26, 1, 25, 2, 24, 3, 23, 4, 22, 5, 20, 6, 19, 7, 18, 8, 17, 9, 14, 21, 15, 11, 12, 10, 13]
  | 28 => [17, 0, 27, 1, 26, 2, 25, 3, 24, 4, 23, 5, 21, 6, 20, 7, 19, 8, 18, 9, 16, 22, 14, 10, 15, 12, 13, 11]
  | 29 => [18, 0, 28, 1, 27, 2, 26, 3, 25, 4, 24, 5, 22, 6, 21, 7, 20, 8, 19, 9, 17, 11, 15, 10, 13, 12, 14, 23, 16]
  | 30 => [19, 0, 29, 1, 28, 2, 27, 3, 26, 4, 25, 5, 23, 6, 22, 7, 21, 8, 20, 9, 18, 10, 17, 11, 16, 12, 15, 13, 14, 24]
  | 31 => [20, 0, 30, 1, 29, 2, 28, 3, 27, 4, 26, 5, 24, 6, 23, 7, 22, 8, 21, 9, 19, 10, 18, 25, 14, 17, 11, 16, 12, 13, 15]
  | 32 => [21, 0, 31, 1, 30, 2, 29, 3, 28, 4, 27, 5, 25, 6, 24, 7, 23, 8, 22, 9, 20, 10, 19, 12, 18, 26, 14, 17, 13, 15, 16, 11]
  | 33 => [22, 0, 32, 1, 31, 2, 30, 3, 29, 4, 28, 5, 26, 6, 25, 7, 24, 8, 23, 9, 21, 10, 20, 11, 18, 12, 17, 13, 15, 16, 19, 27, 14]
  | 34 => [23, 0, 33, 1, 32, 2, 31, 3, 30, 4, 29, 5, 27, 6, 26, 7, 25, 8, 24, 9, 22, 10, 21, 11, 20, 28, 14, 19, 12, 18, 15, 13, 17, 16]
  | 35 => [24, 0, 34, 1, 33, 2, 32, 3, 31, 4, 30, 5, 28, 6, 27, 7, 26, 8, 25, 9, 23, 10, 22, 11, 21, 13, 20, 29, 14, 19, 15, 12, 18, 16, 17]
  | 36 => [25, 0, 35, 1, 34, 2, 33, 3, 32, 4, 31, 5, 29, 6, 28, 7, 27, 8, 26, 9, 24, 10, 23, 11, 22, 12, 20, 13, 19, 14, 30, 21, 17, 16, 18, 15]
  | 37 => [26, 0, 36, 1, 35, 2, 34, 3, 33, 4, 32, 5, 30, 6, 29, 7, 28, 8, 27, 9, 25, 10, 24, 11, 23, 12, 22, 31, 14, 21, 13, 19, 15, 20, 17, 18, 16]
  | 38 => [27, 0, 37, 1, 36, 2, 35, 3, 34, 4, 33, 5, 31, 6, 30, 7, 29, 8, 28, 9, 26, 10, 25, 11, 24, 12, 23, 14, 32, 22, 15, 21, 13, 18, 19, 17, 20, 16]
  | 39 => [28, 0, 38, 1, 37, 2, 36, 3, 35, 4, 34, 5, 32, 6, 31, 7, 30, 8, 29, 9, 27, 10, 26, 11, 25, 12, 24, 13, 22, 14, 33, 23, 16, 21, 15, 19, 18, 20, 17]
  | 40 => [29, 0, 39, 1, 38, 2, 37, 3, 36, 4, 35, 5, 33, 6, 32, 7, 31, 8, 30, 9, 28, 10, 27, 11, 26, 12, 25, 13, 24, 34, 14, 23, 15, 22, 16, 21, 17, 20, 18, 19]
  | 41 => [30, 0, 40, 1, 39, 2, 38, 3, 37, 4, 36, 5, 34, 6, 33, 7, 32, 8, 31, 9, 29, 10, 28, 11, 27, 12, 26, 13, 25, 15, 24, 35, 14, 22, 16, 23, 18, 21, 17, 19, 20]
  | 42 => [31, 0, 41, 1, 40, 2, 39, 3, 38, 4, 37, 5, 35, 6, 34, 7, 33, 8, 32, 9, 30, 10, 29, 11, 28, 12, 27, 13, 26, 14, 36, 25, 15, 24, 16, 23, 17, 22, 18, 21, 19, 20]
  | 43 => [32, 0, 42, 1, 41, 2, 40, 3, 39, 4, 38, 5, 36, 6, 35, 7, 34, 8, 33, 9, 31, 10, 30, 11, 29, 12, 28, 13, 27, 14, 37, 25, 15, 26, 17, 24, 16, 22, 18, 23, 20, 21, 19]
  | 44 => [33, 0, 43, 1, 42, 2, 41, 3, 40, 4, 39, 5, 37, 6, 36, 7, 35, 8, 34, 9, 32, 10, 31, 11, 30, 12, 29, 13, 28, 14, 38, 25, 15, 27, 16, 24, 17, 26, 20, 23, 18, 22, 21, 19]
  | 45 => [34, 0, 44, 1, 43, 2, 42, 3, 41, 4, 40, 5, 38, 6, 37, 7, 36, 8, 35, 9, 33, 10, 32, 11, 31, 12, 30, 13, 29, 14, 39, 25, 15, 28, 16, 27, 18, 26, 19, 24, 20, 17, 23, 21, 22]
  | 46 => [35, 0, 45, 1, 44, 2, 43, 3, 42, 4, 41, 5, 39, 6, 38, 7, 37, 8, 36, 9, 34, 10, 33, 11, 32, 12, 31, 13, 30, 14, 40, 25, 15, 29, 16, 28, 17, 26, 18, 24, 19, 22, 21, 23, 27, 20]
  | 47 => [36, 0, 46, 1, 45, 2, 44, 3, 43, 4, 42, 5, 40, 6, 39, 7, 38, 8, 37, 9, 35, 10, 34, 11, 33, 12, 32, 13, 31, 14, 41, 25, 15, 30, 16, 29, 17, 28, 19, 27, 20, 26, 21, 18, 22, 24, 23]
  | 48 => [37, 0, 47, 1, 46, 2, 45, 3, 44, 4, 43, 5, 41, 6, 40, 7, 39, 8, 38, 9, 36, 10, 35, 11, 34, 12, 33, 13, 32, 14, 42, 25, 15, 31, 16, 30, 17, 29, 18, 27, 19, 26, 20, 23, 28, 24, 22, 21]
  | 49 => [38, 0, 48, 1, 47, 2, 46, 3, 45, 4, 44, 5, 42, 6, 41, 7, 40, 8, 39, 9, 37, 10, 36, 11, 35, 12, 34, 13, 33, 14, 43, 25, 15, 32, 16, 31, 17, 30, 18, 29, 20, 28, 21, 27, 22, 19, 23, 24, 26]
  | 50 => [39, 0, 49, 1, 48, 2, 47, 3, 46, 4, 45, 5, 43, 6, 42, 7, 41, 8, 40, 9, 38, 10, 37, 11, 36, 12, 35, 13, 34, 14, 44, 25, 15, 33, 16, 32, 17, 31, 18, 30, 19, 28, 20, 27, 21, 23, 24, 29, 26, 22]
  | 51 => [40, 0, 50, 1, 49, 2, 48, 3, 47, 4, 46, 5, 44, 6, 43, 7, 42, 8, 41, 9, 39, 10, 38, 11, 37, 12, 36, 13, 35, 14, 45, 25, 15, 34, 16, 33, 17, 32, 18, 31, 19, 30, 21, 29, 22, 28, 23, 20, 24, 26, 27]
  | 52 => [41, 0, 51, 1, 50, 2, 49, 3, 48, 4, 47, 5, 45, 6, 44, 7, 43, 8, 42, 9, 40, 10, 39, 11, 38, 12, 37, 13, 36, 14, 46, 25, 35, 15, 34, 16, 33, 17, 32, 18, 31, 19, 30, 21, 29, 22, 28, 23, 20, 24, 26, 27]
  | _ => []

theorem endpointTenResidualCertificate_isGraceful (length : Nat)
    (lower : 11 ≤ length) (upper : length ≤ 52) :
    IsEndpointTenResidualPermutation length
      (endpointTenResidualCertificate length) := by
  have cases :
      length = 11 ∨ length = 12 ∨ length = 13 ∨ length = 14 ∨
      length = 15 ∨ length = 16 ∨ length = 17 ∨ length = 18 ∨
      length = 19 ∨ length = 20 ∨ length = 21 ∨ length = 22 ∨
      length = 23 ∨ length = 24 ∨ length = 25 ∨ length = 26 ∨
      length = 27 ∨ length = 28 ∨ length = 29 ∨ length = 30 ∨
      length = 31 ∨ length = 32 ∨ length = 33 ∨ length = 34 ∨
      length = 35 ∨ length = 36 ∨ length = 37 ∨ length = 38 ∨
      length = 39 ∨ length = 40 ∨ length = 41 ∨ length = 42 ∨
      length = 43 ∨ length = 44 ∨ length = 45 ∨ length = 46 ∨
      length = 47 ∨ length = 48 ∨ length = 49 ∨ length = 50 ∨
      length = 51 ∨ length = 52 := by
    omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl <;>
    exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
      checkExactRange_sound _ _ _ rfl⟩

/-! ## Symbolic join to the bounded residual -/

/-- Translate a residual permutation into the middle label interval. -/
def endpointTenTranslate (shift : Nat) (values : List Nat) : List Nat :=
  values.map (fun value => value + shift)

/-- Join the odd-block prefix to its translated residual permutation. -/
def endpointTenAssemble (n pairs : Nat) (residual : List Nat) : List Nat :=
  endpointTenPrefix n pairs ++
    endpointTenTranslate (21 * pairs + 11) residual

theorem endpointTenTranslate_labels_exact
    {length : Nat} {values : List Nat}
    (labelsExact : ExactRange values 0 length) (shift : Nat) :
    ExactRange (endpointTenTranslate shift values) shift length := by
  have permutation :=
    (exactRange_perm_canonical labelsExact).map
      (fun value => value + shift)
  rw [canonicalRange_map_add] at permutation
  have shiftedPermutation :
      (endpointTenTranslate shift values).Perm
        (canonicalRange shift length) := by
    simpa [endpointTenTranslate] using permutation
  exact exactRange_of_perm shiftedPermutation.symm
    (canonicalRange_exact shift length)

theorem endpointTenTranslate_differences
    (shift : Nat) (values : List Nat) :
    consecutiveAbsDifferences (endpointTenTranslate shift values) =
      consecutiveAbsDifferences values := by
  exact consecutiveAbsDifferences_map_add shift values

theorem endpointTenTranslate_head
    {length : Nat} {values : List Nat}
    (head : values.head? = some (length - 11)) (shift : Nat) :
    (endpointTenTranslate shift values).head? =
      some (length - 11 + shift) := by
  cases values with
  | nil => simp at head
  | cons first rest =>
      simp only [List.head?_cons, Option.some.injEq] at head
      subst first
      simp [endpointTenTranslate]

theorem endpointTenAssemble_isGraceful
    (n pairs residualLength : Nat)
    (decomposition : n = 42 * pairs + 21 + residualLength)
    (residualLower : 11 ≤ residualLength)
    {residual : List Nat}
    (residualGraceful :
      IsEndpointTenResidualPermutation residualLength residual) :
    IsEndpointTenGracefulPermutation n
      (endpointTenAssemble n pairs residual) := by
  have prefixRoom : 42 * pairs + 20 ≤ n := by omega
  have prefixLabels := endpointTenPrefix_labels n pairs prefixRoom
  have prefixDifferences := endpointTenPrefix_differences n pairs prefixRoom
  let shift := 21 * pairs + 11
  have suffixLabels := endpointTenTranslate_labels_exact
    residualGraceful.2.1 shift
  have suffixDifferences :
      ExactRange
        (consecutiveAbsDifferences (endpointTenTranslate shift residual))
        1 (residualLength - 1) := by
    rw [endpointTenTranslate_differences]
    exact residualGraceful.2.2
  have suffixHead := endpointTenTranslate_head residualGraceful.1 shift
  refine ⟨?_, ?_, ?_⟩
  · simp [endpointTenAssemble, endpointTenPrefix_head]
  · let low := canonicalRange 0 shift
    let middle := canonicalRange shift residualLength
    let high := canonicalRange (n - 21 * pairs - 10) (21 * pairs + 10)
    have prefixPermutation :
        (endpointTenPrefix n pairs).Perm (low ++ high) := by
      simpa [low, high, shift] using prefixLabels
    have suffixPermutation :
        (endpointTenTranslate shift residual).Perm middle := by
      exact exactRange_perm_canonical suffixLabels
    have separated := prefixPermutation.append suffixPermutation
    have reordered :
        (low ++ high ++ middle).Perm (low ++ middle ++ high) :=
      endpointTenPerm_swap_suffix low high middle
    have middleEndIdentity :
        shift + residualLength = n - 21 * pairs - 10 := by
      simp [shift]
      omega
    have lowMiddleIdentity :
        low ++ middle = canonicalRange 0 (shift + residualLength) := by
      simpa [low, middle] using
        canonicalRange_append 0 shift residualLength
    have allIdentity :
        low ++ middle ++ high = canonicalRange 0 n := by
      rw [lowMiddleIdentity]
      have appended := canonicalRange_append 0
        (shift + residualLength) (21 * pairs + 10)
      have countIdentity :
          shift + residualLength + (21 * pairs + 10) = n := by
        simp [shift]
        omega
      rw [countIdentity] at appended
      simpa [high, middleEndIdentity] using appended
    rw [allIdentity] at reordered
    have assembledPermutation := separated.trans reordered
    exact exactRange_of_perm assembledPermutation.symm
      (canonicalRange_exact 0 n)
  · have joined := endpointTenDifferences_append_of_ends
      (endpointTenPrefix_last n pairs) suffixHead
    have joinIdentity :
        absDiff (21 * pairs) (residualLength - 11 + shift) =
          residualLength := by
      simp [shift, absDiff]
      omega
    rw [joinIdentity] at joined
    rw [endpointTenAssemble, joined]
    let low := consecutiveAbsDifferences (endpointTenTranslate shift residual)
    let join := [residualLength]
    let high := consecutiveAbsDifferences (endpointTenPrefix n pairs)
    have lowExact : ExactRange low 1 (residualLength - 1) := by
      exact suffixDifferences
    have joinStartIdentity : 1 + (residualLength - 1) = residualLength := by
      omega
    have joinExact :
        ExactRange join (1 + (residualLength - 1)) 1 := by
      rw [joinStartIdentity]
      rw [← show canonicalRange residualLength 1 = join by
        simp [join, canonicalRange]]
      exact canonicalRange_exact residualLength 1
    have highStartIdentity :
        1 + (residualLength - 1) + 1 = n - 42 * pairs - 20 := by
      omega
    have highExact :
        ExactRange high (1 + (residualLength - 1) + 1)
          (42 * pairs + 20) := by
      simpa [high, highStartIdentity] using prefixDifferences
    have orderedLow := exactRange_append_consecutive lowExact joinExact
    have ordered := exactRange_append_consecutive orderedLow highExact
    have reordered := endpointTenPerm_reverse_three high join low
    have targetCountIdentity :
        residualLength - 1 + 1 + (42 * pairs + 20) = n - 1 := by
      omega
    rw [targetCountIdentity] at ordered
    exact exactRange_of_perm reordered.symm (by
      simpa [low, join, high, List.append_assoc] using ordered)

/-! ## Closed family and unconditional downstream corollaries -/

/-- Number of complete even/odd block pairs used at length `n`. -/
def endpointTenPairCount (n : Nat) : Nat :=
  (n - 32) / 42

/-- The bounded residual length, always in `11..52` once `n >= 32`. -/
def endpointTenResidualLength (n : Nat) : Nat :=
  11 + (n - 32) % 42

theorem endpointTenLength_decomposition (n : Nat) (large : 32 ≤ n) :
    n = 42 * endpointTenPairCount n + 21 + endpointTenResidualLength n := by
  have division := Nat.mod_add_div (n - 32) 42
  have restored : n - 32 + 32 = n := Nat.sub_add_cancel large
  simp [endpointTenPairCount, endpointTenResidualLength]
  omega

theorem endpointTenResidualLength_bounds (n : Nat) :
    11 ≤ endpointTenResidualLength n ∧ endpointTenResidualLength n ≤ 52 := by
  have remainderBound := Nat.mod_lt (n - 32) (by omega : 0 < 42)
  simp [endpointTenResidualLength]
  omega

/-- The endpoint-ten family previously exposed as the sole premise in `OneOutlierQ`. -/
theorem endpointTenGracefulFamily_closed : EndpointTenGracefulFamily := by
  intro n lower
  by_cases small : n ≤ 31
  · exact ⟨endpointTenBaseCertificate n,
      endpointTenBaseCertificate_isGraceful n lower small⟩
  have large : 32 ≤ n := by omega
  let pairs := endpointTenPairCount n
  let residualLength := endpointTenResidualLength n
  let residual := endpointTenResidualCertificate residualLength
  have residualBounds := endpointTenResidualLength_bounds n
  have residualGraceful :
      IsEndpointTenResidualPermutation residualLength residual := by
    exact endpointTenResidualCertificate_isGraceful residualLength
      residualBounds.1 residualBounds.2
  refine ⟨endpointTenAssemble n pairs residual, ?_⟩
  exact endpointTenAssemble_isGraceful n pairs residualLength
    (by simpa [pairs, residualLength] using
      endpointTenLength_decomposition n large)
    residualBounds.1 residualGraceful

/-- Unconditional closure of the routed one-outlier statement. -/
theorem endpointTen_oneOutlierQ_all (q : Nat) (lower : 7 ≤ q) :
    OneOutlierQ q :=
  oneOutlierQ_all_of_endpointTenFamily endpointTenGracefulFamily_closed q lower

/-- Unconditional hub-zero closure of the full `S(2,2,2,3,q)` subfamily. -/
theorem endpointTen_all_s2223q_hubZero
    (q : Nat) (atLeastThree : 3 ≤ q) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (s2223q q atLeastThree) certificate :=
  endpointTenFamily_implies_all_s2223q_hubZero
    endpointTenGracefulFamily_closed q atLeastThree

end ProofGraphSpiderUniversal
