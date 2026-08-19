import ProofGraphSpiderUniversal.ResidualCPQ

/-!
# A constructive endpoint-twelve graceful-permutation family

This module closes `EndpointTwelveGracefulFamily` by a fixed-width twizzler
construction.  It uses no imported existence theorem: the unbounded part is
proved symbolically, while only bounded residual permutations are checked by
ordinary kernel reduction.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## The fixed twenty-five-term Walecki blocks -/

/-- The even-indexed reversed Walecki block, ending in its low label. -/
def endpointTwelveEvenBlock (n block : Nat) : List Nat :=
  pairSequence
      (fun offset => 25 * block + 12 - offset)
      (fun offset => n - 25 * block - 12 + offset)
      0 12 ++
    [25 * block]

/-- The following odd-indexed reversed Walecki block, ending in its high label. -/
def endpointTwelveOddBlock (n block : Nat) : List Nat :=
  pairSequence
      (fun offset => n - 25 * block - 25 + offset)
      (fun offset => 25 * block + 24 - offset)
      0 12 ++
    [n - 25 * block - 13]

/-- One even/odd pair of reversed twenty-five-term blocks. -/
def endpointTwelvePairBlock (n block : Nat) : List Nat :=
  endpointTwelveEvenBlock n block ++ endpointTwelveOddBlock n block

/-- The first `pairs` even/odd block pairs. -/
def endpointTwelvePairPrefix (n : Nat) : Nat → List Nat
  | 0 => []
  | pairs + 1 =>
      endpointTwelvePairPrefix n pairs ++ endpointTwelvePairBlock n pairs

/-- An odd number `2*pairs+1` of reversed twenty-five-term blocks. -/
def endpointTwelvePrefix (n pairs : Nat) : List Nat :=
  endpointTwelvePairPrefix n pairs ++ endpointTwelveEvenBlock n pairs

theorem endpointTwelveEvenBlock_length (n block : Nat) :
    (endpointTwelveEvenBlock n block).length = 25 := by
  simp [endpointTwelveEvenBlock, pairSequence_length]

theorem endpointTwelveOddBlock_length (n block : Nat) :
    (endpointTwelveOddBlock n block).length = 25 := by
  simp [endpointTwelveOddBlock, pairSequence_length]

theorem endpointTwelvePairBlock_length (n block : Nat) :
    (endpointTwelvePairBlock n block).length = 50 := by
  simp [endpointTwelvePairBlock, endpointTwelveEvenBlock_length,
    endpointTwelveOddBlock_length]

theorem endpointTwelvePairPrefix_length (n pairs : Nat) :
    (endpointTwelvePairPrefix n pairs).length = 50 * pairs := by
  induction pairs with
  | zero => rfl
  | succ pairs inductionHypothesis =>
      simp [endpointTwelvePairPrefix, inductionHypothesis,
        endpointTwelvePairBlock_length]
      omega

theorem endpointTwelvePrefix_length (n pairs : Nat) :
    (endpointTwelvePrefix n pairs).length = 50 * pairs + 25 := by
  simp [endpointTwelvePrefix, endpointTwelvePairPrefix_length,
    endpointTwelveEvenBlock_length]

theorem endpointTwelveEvenBlock_head (n block : Nat) :
    (endpointTwelveEvenBlock n block).head? = some (25 * block + 12) := by
  simp [endpointTwelveEvenBlock, pairSequence]

theorem endpointTwelveEvenBlock_last (n block : Nat) :
    (endpointTwelveEvenBlock n block).getLast? = some (25 * block) := by
  simp [endpointTwelveEvenBlock]

theorem endpointTwelveOddBlock_head (n block : Nat) :
    (endpointTwelveOddBlock n block).head? =
      some (n - 25 * block - 25) := by
  simp [endpointTwelveOddBlock, pairSequence]

theorem endpointTwelveOddBlock_last (n block : Nat) :
    (endpointTwelveOddBlock n block).getLast? =
      some (n - 25 * block - 13) := by
  simp [endpointTwelveOddBlock]

theorem endpointTwelvePairPrefix_head (n pairs : Nat) :
    (endpointTwelvePairPrefix n (pairs + 1)).head? = some 12 := by
  induction pairs with
  | zero =>
      simp [endpointTwelvePairPrefix, endpointTwelvePairBlock,
        endpointTwelveEvenBlock, pairSequence]
  | succ pairs inductionHypothesis =>
      change
        (endpointTwelvePairPrefix n (pairs + 1) ++
          endpointTwelvePairBlock n (pairs + 1)).head? = some 12
      rw [List.head?_append, inductionHypothesis]
      rfl

theorem endpointTwelvePrefix_head (n pairs : Nat) :
    (endpointTwelvePrefix n pairs).head? = some 12 := by
  cases pairs with
  | zero => simp [endpointTwelvePrefix, endpointTwelvePairPrefix,
      endpointTwelveEvenBlock, pairSequence]
  | succ pairs =>
      simp [endpointTwelvePrefix, endpointTwelvePairPrefix_head]

theorem endpointTwelvePrefix_last (n pairs : Nat) :
    (endpointTwelvePrefix n pairs).getLast? = some (25 * pairs) := by
  simp [endpointTwelvePrefix, endpointTwelveEvenBlock]

/-! ## Exact internal difference blocks -/

theorem endpointTwelvePairSequence_consecutive (start offset count : Nat) :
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

theorem endpointTwelveEvenBlock_differences (n block : Nat)
    (room : 50 * block + 24 ≤ n) :
    consecutiveAbsDifferences (endpointTwelveEvenBlock n block) =
      canonicalRange (n - 50 * block - 24) 24 := by
  have enumeration := endpointTwelvePairSequence_consecutive
    (n - 50 * block - 24) 0 12
  have expected :
      pairSequence
          (fun index => n - 50 * block - 24 + 2 * index)
          (fun index => n - 50 * block - 24 + 2 * index + 1)
          0 12 =
        canonicalRange (n - 50 * block - 24) 24 := by
    simpa using enumeration
  rw [← expected]
  simp [endpointTwelveEvenBlock, pairSequence, consecutiveAbsDifferences,
    consecutiveAbsDifferencesFrom, absDiff]
  all_goals omega

theorem endpointTwelveOddBlock_differences (n block : Nat)
    (room : 50 * block + 49 ≤ n) :
    consecutiveAbsDifferences (endpointTwelveOddBlock n block) =
      canonicalRange (n - 50 * block - 49) 24 := by
  have enumeration := endpointTwelvePairSequence_consecutive
    (n - 50 * block - 49) 0 12
  have expected :
      pairSequence
          (fun index => n - 50 * block - 49 + 2 * index)
          (fun index => n - 50 * block - 49 + 2 * index + 1)
          0 12 =
        canonicalRange (n - 50 * block - 49) 24 := by
    simpa using enumeration
  rw [← expected]
  simp [endpointTwelveOddBlock, pairSequence, consecutiveAbsDifferences,
    consecutiveAbsDifferencesFrom, absDiff]
  all_goals omega

/-! ## Exact label blocks -/

theorem endpointTwelveSampledDescending (base count : Nat) :
    sampledSequence (fun offset => base + count - offset) 0 count =
      (canonicalRange (base + 1) count).reverse := by
  rw [show canonicalRange (base + 1) count =
      List.range' (base + 1) count by
    simp [canonicalRange, List.range'_eq_map_range]]
  rw [List.reverse_range']
  simp [sampledSequence, List.range'_eq_map_range]

theorem endpointTwelvePerm_swap_suffix (first second third : List Nat) :
    (first ++ second ++ third).Perm (first ++ third ++ second) := by
  simpa [List.append_assoc] using
    (List.Perm.refl first).append (List.perm_append_comm.trans
      (List.Perm.refl (third ++ second)))

theorem endpointTwelveEvenBlock_labels (n block : Nat) :
    (endpointTwelveEvenBlock n block).Perm
      (canonicalRange (25 * block) 13 ++
        canonicalRange (n - 25 * block - 12) 12) := by
  let lowDescending := (canonicalRange (25 * block + 1) 12).reverse
  let high := canonicalRange (n - 25 * block - 12) 12
  have separated := pairSequence_perm_sampled
    (fun offset => 25 * block + 12 - offset)
    (fun offset => n - 25 * block - 12 + offset) 0 12
  have lowIdentity :
      sampledSequence (fun offset => 25 * block + 12 - offset) 0 12 =
        lowDescending := by
    simpa [lowDescending, Nat.add_assoc] using
      endpointTwelveSampledDescending (25 * block) 12
  have highIdentity :
      sampledSequence (fun offset => n - 25 * block - 12 + offset) 0 12 =
        high := by
    simpa [high] using sampledSequence_add (n - 25 * block - 12) 0 12
  rw [lowIdentity, highIdentity] at separated
  have withTail := separated.append_right [25 * block]
  have reordered :
      (lowDescending ++ high ++ [25 * block]).Perm
        ((lowDescending ++ [25 * block]) ++ high) := by
    simpa [List.append_assoc] using
      endpointTwelvePerm_swap_suffix lowDescending high [25 * block]
  have lowPermutation :
      (lowDescending ++ [25 * block]).Perm
        (canonicalRange (25 * block) 13) := by
    have reverseMove :
        (lowDescending ++ [25 * block]).Perm
          (canonicalRange (25 * block + 1) 12 ++ [25 * block]) :=
      (List.reverse_perm _).append_right _
    have rotateMove :
        (canonicalRange (25 * block + 1) 12 ++ [25 * block]).Perm
          ([25 * block] ++ canonicalRange (25 * block + 1) 12) :=
      List.perm_append_comm
    have rangeIdentity :
        [25 * block] ++ canonicalRange (25 * block + 1) 12 =
          canonicalRange (25 * block) 13 := by
      have appended := canonicalRange_append (25 * block) 1 12
      have singleton :
          canonicalRange (25 * block) 1 = [25 * block] := rfl
      rw [singleton] at appended
      exact appended
    rw [← rangeIdentity]
    exact reverseMove.trans rotateMove
  have completed := (withTail.trans reordered).trans
    (lowPermutation.append_right high)
  change
    (pairSequence
        (fun offset => 25 * block + 12 - offset)
        (fun offset => n - 25 * block - 12 + offset)
        0 12 ++ [25 * block]).Perm
      (canonicalRange (25 * block) 13 ++
        canonicalRange (n - 25 * block - 12) 12)
  simpa [high] using completed

theorem endpointTwelveOddBlock_labels (n block : Nat)
    (room : 50 * block + 49 ≤ n) :
    (endpointTwelveOddBlock n block).Perm
      (canonicalRange (25 * block + 13) 12 ++
        canonicalRange (n - 25 * block - 25) 13) := by
  let lowDescending := (canonicalRange (25 * block + 13) 12).reverse
  let high := canonicalRange (n - 25 * block - 25) 12
  let highLast := n - 25 * block - 13
  have separated := pairSequence_perm_sampled
    (fun offset => n - 25 * block - 25 + offset)
    (fun offset => 25 * block + 24 - offset) 0 12
  have highIdentity :
      sampledSequence (fun offset => n - 25 * block - 25 + offset) 0 12 =
        high := by
    simpa [high] using sampledSequence_add (n - 25 * block - 25) 0 12
  have lowIdentity :
      sampledSequence (fun offset => 25 * block + 24 - offset) 0 12 =
        lowDescending := by
    simpa [lowDescending, Nat.add_assoc] using
      endpointTwelveSampledDescending (25 * block + 12) 12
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
      lowDescending.Perm (canonicalRange (25 * block + 13) 12) :=
    List.reverse_perm _
  have highIdentity' :
      high ++ [highLast] =
        canonicalRange (n - 25 * block - 25) 13 := by
    let highStart := n - 25 * block - 25
    have lastIdentity :
        highStart + 12 = highLast := by
      simp [highStart, highLast]
      omega
    have appended := canonicalRange_append highStart 12 1
    have singleton : canonicalRange (highStart + 12) 1 = [highLast] := by
      rw [lastIdentity]
      rfl
    rw [singleton] at appended
    simpa [high, highStart] using appended
  rw [highIdentity'] at reordered
  have completed := (withTail.trans reordered).trans
    (lowPermutation.append_right
      (canonicalRange (n - 25 * block - 25) 13))
  change
    (pairSequence
        (fun offset => n - 25 * block - 25 + offset)
        (fun offset => 25 * block + 24 - offset)
        0 12 ++ [n - 25 * block - 13]).Perm
      (canonicalRange (25 * block + 13) 12 ++
        canonicalRange (n - 25 * block - 25) 13)
  simpa [highLast] using completed

/-! ## Paired-block and prefix assembly -/

theorem endpointTwelveDifferencesFrom_append (previous : Nat) :
    ∀ left right : List Nat,
      consecutiveAbsDifferencesFrom previous (left ++ right) =
        consecutiveAbsDifferencesFrom previous left ++
          consecutiveAbsDifferencesFrom (left.getLast?.getD previous) right
  | [], right => by simp [consecutiveAbsDifferencesFrom]
  | next :: rest, right => by
      simp only [List.cons_append, consecutiveAbsDifferencesFrom,
        List.cons_append]
      rw [endpointTwelveDifferencesFrom_append next rest right]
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

theorem endpointTwelveDifferences_append_of_ends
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
          rw [endpointTwelveDifferencesFrom_append]
          simp only [List.getLast?_cons] at leftLast
          have endpointIdentity :
              leftTail.getLast?.getD leftHead = last :=
            Option.some.inj leftLast
          rw [endpointIdentity]
          simp [consecutiveAbsDifferencesFrom, List.append_assoc]

theorem endpointTwelvePairBlock_labels (n block : Nat)
    (room : 50 * block + 49 ≤ n) :
    (endpointTwelvePairBlock n block).Perm
      (canonicalRange (25 * block) 25 ++
        canonicalRange (n - 25 * block - 25) 25) := by
  let lowFirst := canonicalRange (25 * block) 13
  let lowSecond := canonicalRange (25 * block + 13) 12
  let highFirst := canonicalRange (n - 25 * block - 12) 12
  let highSecond := canonicalRange (n - 25 * block - 25) 13
  have evenLabels := endpointTwelveEvenBlock_labels n block
  have oddLabels := endpointTwelveOddBlock_labels n block room
  have separated := evenLabels.append oddLabels
  have reordered :
      (lowFirst ++ highFirst ++ (lowSecond ++ highSecond)).Perm
        ((lowFirst ++ lowSecond) ++ (highSecond ++ highFirst)) := by
    simpa [List.append_assoc] using
      endpointTwelvePerm_swap_suffix lowFirst highFirst
        (lowSecond ++ highSecond)
  have lowIdentity :
      lowFirst ++ lowSecond = canonicalRange (25 * block) 25 := by
    simpa [lowFirst, lowSecond] using
      canonicalRange_append (25 * block) 13 12
  have highStartIdentity :
      n - 25 * block - 25 + 13 = n - 25 * block - 12 := by omega
  have highIdentity :
      highSecond ++ highFirst =
        canonicalRange (n - 25 * block - 25) 25 := by
    simpa [highSecond, highFirst, highStartIdentity] using
      canonicalRange_append (n - 25 * block - 25) 13 12
  rw [lowIdentity, highIdentity] at reordered
  simpa [endpointTwelvePairBlock, lowFirst, lowSecond, highFirst,
    highSecond, List.append_assoc] using separated.trans reordered

theorem endpointTwelvePairBlock_differences (n block : Nat)
    (room : 50 * block + 49 ≤ n) :
    ExactRange (consecutiveAbsDifferences (endpointTwelvePairBlock n block))
      (n - 50 * block - 49) 49 := by
  have joined := endpointTwelveDifferences_append_of_ends
    (endpointTwelveEvenBlock_last n block)
    (endpointTwelveOddBlock_head n block)
  rw [endpointTwelveEvenBlock_differences n block (by omega),
    endpointTwelveOddBlock_differences n block room] at joined
  have joinIdentity :
      absDiff (25 * block) (n - 25 * block - 25) =
        n - 50 * block - 25 := by
    simp [absDiff]
    omega
  rw [joinIdentity] at joined
  rw [endpointTwelvePairBlock]
  rw [joined]
  have lowExact := canonicalRange_exact (n - 50 * block - 49) 24
  have joinExact :
      ExactRange [n - 50 * block - 25]
        (n - 50 * block - 25) 1 := by
    rw [← show canonicalRange (n - 50 * block - 25) 1 =
      [n - 50 * block - 25] by rfl]
    exact canonicalRange_exact (n - 50 * block - 25) 1
  have highExact := canonicalRange_exact (n - 50 * block - 24) 24
  have lowEndIdentity :
      n - 50 * block - 49 + 24 = n - 50 * block - 25 := by omega
  have joinExact' :
      ExactRange [n - 50 * block - 25]
        (n - 50 * block - 49 + 24) 1 := by
    simpa [lowEndIdentity] using joinExact
  have ordered := exactRange_append_consecutive lowExact joinExact'
  have highStartIdentity :
      n - 50 * block - 49 + 24 + 1 = n - 50 * block - 24 := by omega
  have highExact' :
      ExactRange (canonicalRange (n - 50 * block - 24) 24)
        (n - 50 * block - 49 + 24 + 1) 24 := by
    simpa [highStartIdentity] using highExact
  have ordered' := exactRange_append_consecutive ordered highExact'
  have reorder :
      (canonicalRange (n - 50 * block - 24) 24 ++
          [n - 50 * block - 25] ++
          canonicalRange (n - 50 * block - 49) 24).Perm
        (canonicalRange (n - 50 * block - 49) 24 ++
          [n - 50 * block - 25] ++
          canonicalRange (n - 50 * block - 24) 24) := by
    let high := canonicalRange (n - 50 * block - 24) 24
    let join := [n - 50 * block - 25]
    let low := canonicalRange (n - 50 * block - 49) 24
    have firstMove : (high ++ join ++ low).Perm (low ++ high ++ join) := by
      simpa [List.append_assoc] using
        (List.perm_append_comm : (high ++ join ++ low).Perm
          (low ++ (high ++ join)))
    have secondMove : (low ++ high ++ join).Perm (low ++ join ++ high) :=
      endpointTwelvePerm_swap_suffix low high join
    simpa [high, join, low, List.append_assoc] using
      firstMove.trans secondMove
  exact exactRange_of_perm reorder.symm (by
    simpa [List.append_assoc] using ordered')

theorem endpointTwelvePairPrefix_last (n pairs : Nat) :
    (endpointTwelvePairPrefix n (pairs + 1)).getLast? =
      some (n - 25 * pairs - 13) := by
  simp [endpointTwelvePairPrefix, endpointTwelvePairBlock,
    endpointTwelveOddBlock]

theorem endpointTwelvePairPrefix_labels (n pairs : Nat)
    (room : 50 * pairs ≤ n) :
    (endpointTwelvePairPrefix n pairs).Perm
      (canonicalRange 0 (25 * pairs) ++
        canonicalRange (n - 25 * pairs) (25 * pairs)) := by
  induction pairs with
  | zero => simp [endpointTwelvePairPrefix, canonicalRange]
  | succ pairs inductionHypothesis =>
      have oldLabels := inductionHypothesis (by omega)
      have newLabels := endpointTwelvePairBlock_labels n pairs (by omega)
      have separated := oldLabels.append newLabels
      let lowOld := canonicalRange 0 (25 * pairs)
      let highOld := canonicalRange (n - 25 * pairs) (25 * pairs)
      let lowNew := canonicalRange (25 * pairs) 25
      let highNew := canonicalRange (n - 25 * pairs - 25) 25
      have reordered :
          (lowOld ++ highOld ++ (lowNew ++ highNew)).Perm
            ((lowOld ++ lowNew) ++ (highNew ++ highOld)) := by
        simpa [List.append_assoc] using
          endpointTwelvePerm_swap_suffix lowOld highOld (lowNew ++ highNew)
      have lowIdentity :
          lowOld ++ lowNew = canonicalRange 0 (25 * (pairs + 1)) := by
        have appended := canonicalRange_append 0 (25 * pairs) 25
        have countIdentity : 25 * pairs + 25 = 25 * (pairs + 1) := by omega
        rw [countIdentity] at appended
        simpa [lowOld, lowNew] using appended
      have highStartIdentity :
          n - 25 * pairs - 25 + 25 = n - 25 * pairs := by omega
      have highIdentity :
          highNew ++ highOld =
            canonicalRange (n - 25 * (pairs + 1)) (25 * (pairs + 1)) := by
        have startIdentity :
            n - 25 * (pairs + 1) = n - 25 * pairs - 25 := by omega
        rw [startIdentity]
        have appended :=
          canonicalRange_append (n - 25 * pairs - 25) 25 (25 * pairs)
        have countIdentity : 25 + 25 * pairs = 25 * (pairs + 1) := by omega
        rw [countIdentity] at appended
        simpa [highNew, highOld, highStartIdentity] using appended
      rw [lowIdentity, highIdentity] at reordered
      simpa [endpointTwelvePairPrefix, lowOld, highOld, lowNew, highNew,
        List.append_assoc] using separated.trans reordered

theorem endpointTwelvePairBlock_head (n block : Nat) :
    (endpointTwelvePairBlock n block).head? = some (25 * block + 12) := by
  simp [endpointTwelvePairBlock, endpointTwelveEvenBlock_head]

theorem endpointTwelvePerm_reverse_three
    (first middle last : List Nat) :
    (first ++ middle ++ last).Perm (last ++ middle ++ first) := by
  have firstMove :
      (first ++ middle ++ last).Perm (last ++ first ++ middle) := by
    simpa [List.append_assoc] using
      (List.perm_append_comm :
        (first ++ middle ++ last).Perm (last ++ (first ++ middle)))
  have secondMove :
      (last ++ first ++ middle).Perm (last ++ middle ++ first) :=
    endpointTwelvePerm_swap_suffix last first middle
  exact firstMove.trans secondMove

theorem endpointTwelvePairPrefix_differences (n pairs : Nat)
    (room : 50 * (pairs + 1) ≤ n) :
    ExactRange
      (consecutiveAbsDifferences (endpointTwelvePairPrefix n (pairs + 1)))
      (n - 50 * pairs - 49) (50 * pairs + 49) := by
  induction pairs with
  | zero =>
      simpa [endpointTwelvePairPrefix] using
        endpointTwelvePairBlock_differences n 0 (by omega)
  | succ pairs inductionHypothesis =>
      have oldExact := inductionHypothesis (by omega)
      have newExact := endpointTwelvePairBlock_differences n (pairs + 1) (by omega)
      have joined := endpointTwelveDifferences_append_of_ends
        (endpointTwelvePairPrefix_last n pairs)
        (endpointTwelvePairBlock_head n (pairs + 1))
      have joinIdentity :
          absDiff (n - 25 * pairs - 13) (25 * (pairs + 1) + 12) =
            n - 50 * pairs - 50 := by
        simp [absDiff]
        omega
      rw [joinIdentity] at joined
      rw [endpointTwelvePairPrefix]
      rw [joined]
      let newStart := n - 50 * pairs - 99
      let joinValue := n - 50 * pairs - 50
      let oldStart := n - 50 * pairs - 49
      have newStartIdentity :
          n - 50 * (pairs + 1) - 49 = newStart := by
        simp [newStart]
        omega
      rw [newStartIdentity] at newExact
      have oldStartIdentity :
          n - 50 * pairs - 49 = oldStart := by rfl
      rw [oldStartIdentity] at oldExact
      have joinExact : ExactRange [joinValue] (newStart + 49) 1 := by
        have valueIdentity : newStart + 49 = joinValue := by
          simp [newStart, joinValue]
          omega
        rw [valueIdentity]
        rw [← show canonicalRange joinValue 1 = [joinValue] by rfl]
        exact canonicalRange_exact joinValue 1
      have oldExact' :
          ExactRange
            (consecutiveAbsDifferences (endpointTwelvePairPrefix n (pairs + 1)))
            (newStart + 49 + 1) (50 * pairs + 49) := by
        have startIdentity : newStart + 49 + 1 = oldStart := by
          simp [newStart, oldStart]
          omega
        simpa [startIdentity] using oldExact
      have orderedLow := exactRange_append_consecutive newExact joinExact
      have ordered := exactRange_append_consecutive orderedLow oldExact'
      have reordered := endpointTwelvePerm_reverse_three
        (consecutiveAbsDifferences (endpointTwelvePairPrefix n (pairs + 1)))
        [joinValue]
        (consecutiveAbsDifferences (endpointTwelvePairBlock n (pairs + 1)))
      have targetStartIdentity :
          n - 50 * (pairs + 1) - 49 = newStart := by
        exact newStartIdentity
      have targetCountIdentity :
          50 * (pairs + 1) + 49 = 49 + 1 + (50 * pairs + 49) := by omega
      rw [targetStartIdentity, targetCountIdentity]
      exact exactRange_of_perm reordered.symm (by
        simpa [List.append_assoc] using ordered)

theorem endpointTwelvePrefix_labels (n pairs : Nat)
    (room : 50 * pairs + 24 ≤ n) :
    (endpointTwelvePrefix n pairs).Perm
      (canonicalRange 0 (25 * pairs + 13) ++
        canonicalRange (n - 25 * pairs - 12) (25 * pairs + 12)) := by
  have oldLabels := endpointTwelvePairPrefix_labels n pairs (by omega)
  have newLabels := endpointTwelveEvenBlock_labels n pairs
  have separated := oldLabels.append newLabels
  let lowOld := canonicalRange 0 (25 * pairs)
  let highOld := canonicalRange (n - 25 * pairs) (25 * pairs)
  let lowNew := canonicalRange (25 * pairs) 13
  let highNew := canonicalRange (n - 25 * pairs - 12) 12
  have reordered :
      (lowOld ++ highOld ++ (lowNew ++ highNew)).Perm
        ((lowOld ++ lowNew) ++ (highNew ++ highOld)) := by
    simpa [List.append_assoc] using
      endpointTwelvePerm_swap_suffix lowOld highOld (lowNew ++ highNew)
  have lowIdentity :
      lowOld ++ lowNew = canonicalRange 0 (25 * pairs + 13) := by
    simpa [lowOld, lowNew] using
      canonicalRange_append 0 (25 * pairs) 13
  have highStartIdentity :
      n - 25 * pairs - 12 + 12 = n - 25 * pairs := by omega
  have highIdentity :
      highNew ++ highOld =
        canonicalRange (n - 25 * pairs - 12) (25 * pairs + 12) := by
    have appended := canonicalRange_append
      (n - 25 * pairs - 12) 12 (25 * pairs)
    have countIdentity : 12 + 25 * pairs = 25 * pairs + 12 := by omega
    rw [countIdentity] at appended
    simpa [highNew, highOld, highStartIdentity] using appended
  rw [lowIdentity, highIdentity] at reordered
  simpa [endpointTwelvePrefix, lowOld, highOld, lowNew, highNew,
    List.append_assoc] using separated.trans reordered

theorem endpointTwelvePrefix_differences (n pairs : Nat)
    (room : 50 * pairs + 24 ≤ n) :
    ExactRange (consecutiveAbsDifferences (endpointTwelvePrefix n pairs))
      (n - 50 * pairs - 24) (50 * pairs + 24) := by
  cases pairs with
  | zero =>
      rw [endpointTwelvePrefix]
      simp only [endpointTwelvePairPrefix, List.nil_append]
      rw [endpointTwelveEvenBlock_differences n 0 (by omega)]
      simpa using canonicalRange_exact (n - 24) 24
  | succ pairs =>
      have oldExact := endpointTwelvePairPrefix_differences n pairs (by omega)
      have newDifferenceIdentity :=
        endpointTwelveEvenBlock_differences n (pairs + 1) (by omega)
      have newExact :
          ExactRange
            (consecutiveAbsDifferences (endpointTwelveEvenBlock n (pairs + 1)))
            (n - 50 * (pairs + 1) - 24) 24 := by
        rw [newDifferenceIdentity]
        exact canonicalRange_exact (n - 50 * (pairs + 1) - 24) 24
      have joined := endpointTwelveDifferences_append_of_ends
        (endpointTwelvePairPrefix_last n pairs)
        (endpointTwelveEvenBlock_head n (pairs + 1))
      have joinIdentity :
          absDiff (n - 25 * pairs - 13) (25 * (pairs + 1) + 12) =
            n - 50 * pairs - 50 := by
        simp [absDiff]
        omega
      rw [joinIdentity] at joined
      rw [endpointTwelvePrefix]
      rw [joined]
      let newStart := n - 50 * pairs - 74
      let joinValue := n - 50 * pairs - 50
      let oldStart := n - 50 * pairs - 49
      have newStartIdentity :
          n - 50 * (pairs + 1) - 24 = newStart := by
        simp [newStart]
        omega
      rw [newStartIdentity] at newExact
      have joinExact : ExactRange [joinValue] (newStart + 24) 1 := by
        have valueIdentity : newStart + 24 = joinValue := by
          simp [newStart, joinValue]
          omega
        rw [valueIdentity]
        rw [← show canonicalRange joinValue 1 = [joinValue] by rfl]
        exact canonicalRange_exact joinValue 1
      have oldExact' :
          ExactRange
            (consecutiveAbsDifferences (endpointTwelvePairPrefix n (pairs + 1)))
            (newStart + 24 + 1) (50 * pairs + 49) := by
        have startIdentity : newStart + 24 + 1 = oldStart := by
          simp [newStart, oldStart]
          omega
        simpa [startIdentity] using oldExact
      have orderedLow := exactRange_append_consecutive newExact joinExact
      have ordered := exactRange_append_consecutive orderedLow oldExact'
      have reordered := endpointTwelvePerm_reverse_three
        (consecutiveAbsDifferences (endpointTwelvePairPrefix n (pairs + 1)))
        [joinValue]
        (consecutiveAbsDifferences (endpointTwelveEvenBlock n (pairs + 1)))
      have targetStartIdentity :
          n - 50 * (pairs + 1) - 24 = newStart := newStartIdentity
      have targetCountIdentity :
          50 * (pairs + 1) + 24 = 24 + 1 + (50 * pairs + 49) := by omega
      rw [targetStartIdentity, targetCountIdentity]
      exact exactRange_of_perm reordered.symm (by
        simpa [List.append_assoc] using ordered)

/-! ## Kernel-checked bounded certificates -/

/-- Direct endpoint-twelve witnesses below the symbolic threshold. -/
def endpointTwelveBaseCertificate : Nat → List Nat
  | 13 => [12, 0, 11, 1, 10, 2, 9, 3, 8, 4, 7, 5, 6]
  | 14 => [12, 0, 13, 2, 11, 1, 9, 3, 10, 5, 8, 4, 6, 7]
  | 15 => [12, 0, 14, 1, 11, 2, 13, 5, 10, 3, 9, 6, 4, 8, 7]
  | 16 => [12, 0, 15, 1, 14, 3, 13, 4, 11, 5, 10, 2, 6, 9, 7, 8]
  | 17 => [12, 0, 16, 1, 15, 2, 13, 3, 11, 4, 10, 6, 9, 14, 5, 7, 8]
  | 18 => [12, 0, 17, 1, 16, 2, 15, 4, 14, 5, 13, 6, 11, 7, 10, 8, 9, 3]
  | 19 => [12, 0, 18, 1, 17, 2, 16, 3, 14, 4, 13, 5, 11, 6, 10, 7, 9, 8, 15]
  | 20 => [12, 0, 19, 1, 18, 2, 17, 3, 16, 5, 15, 6, 14, 7, 13, 10, 11, 9, 4, 8]
  | 21 => [12, 0, 20, 1, 19, 2, 18, 3, 17, 4, 15, 5, 14, 6, 13, 8, 11, 7, 9, 10, 16]
  | 22 => [12, 0, 21, 1, 20, 2, 19, 3, 18, 4, 17, 6, 16, 7, 15, 8, 14, 11, 13, 9, 10, 5]
  | 23 => [12, 0, 22, 1, 21, 2, 20, 3, 19, 4, 18, 5, 16, 6, 15, 7, 14, 9, 10, 8, 11, 17, 13]
  | 24 => [12, 0, 23, 1, 22, 2, 21, 3, 20, 4, 19, 5, 18, 7, 17, 8, 16, 9, 15, 13, 14, 11, 6, 10]
  | 25 => [12, 24, 0, 23, 1, 22, 2, 21, 3, 20, 4, 19, 5, 18, 7, 17, 8, 16, 9, 15, 13, 14, 11, 6, 10]
  | 26 => [12, 25, 0, 24, 1, 23, 2, 22, 3, 21, 4, 20, 5, 19, 7, 18, 8, 17, 9, 16, 10, 6, 11, 14, 15, 13]
  | 27 => [12, 26, 0, 25, 1, 24, 2, 23, 3, 22, 4, 21, 5, 20, 7, 19, 8, 18, 9, 17, 11, 6, 13, 10, 14, 16, 15]
  | 28 => [12, 27, 0, 26, 1, 25, 2, 24, 3, 23, 4, 22, 5, 21, 7, 20, 8, 19, 9, 18, 10, 16, 11, 15, 17, 14, 13, 6]
  | 29 => [12, 28, 0, 27, 1, 26, 2, 25, 3, 24, 4, 23, 5, 22, 7, 21, 8, 20, 9, 19, 10, 18, 14, 17, 11, 16, 15, 13, 6]
  | 30 => [12, 29, 0, 28, 1, 27, 2, 26, 3, 25, 4, 24, 5, 23, 7, 22, 8, 21, 9, 20, 10, 19, 13, 6, 14, 18, 15, 17, 16, 11]
  | 31 => [12, 30, 0, 29, 1, 28, 2, 27, 3, 26, 4, 25, 5, 24, 7, 23, 8, 22, 9, 21, 10, 20, 11, 17, 14, 6, 13, 18, 16, 15, 19]
  | 32 => [12, 31, 0, 30, 1, 29, 2, 28, 3, 27, 4, 26, 5, 25, 7, 24, 8, 23, 9, 22, 10, 21, 11, 20, 14, 6, 13, 18, 15, 19, 17, 16]
  | 33 => [12, 32, 0, 31, 1, 30, 2, 29, 3, 28, 4, 27, 5, 26, 7, 25, 8, 24, 9, 23, 10, 22, 11, 21, 13, 6, 15, 20, 14, 18, 17, 19, 16]
  | 34 => [12, 33, 0, 32, 1, 31, 2, 30, 3, 29, 4, 28, 5, 27, 7, 26, 8, 25, 9, 24, 10, 23, 11, 22, 13, 20, 14, 6, 16, 21, 17, 19, 18, 15]
  | 35 => [12, 34, 0, 33, 1, 32, 2, 31, 3, 30, 4, 29, 5, 28, 7, 27, 8, 26, 9, 25, 10, 24, 11, 23, 13, 22, 15, 21, 16, 19, 20, 18, 14, 6, 17]
  | 36 => [12, 35, 0, 34, 1, 33, 2, 32, 3, 31, 4, 30, 5, 29, 7, 28, 8, 27, 9, 26, 10, 25, 11, 24, 13, 23, 14, 22, 15, 21, 16, 20, 17, 19, 18, 6]
  | 37 => [12, 36, 0, 35, 1, 34, 2, 33, 3, 32, 4, 31, 5, 30, 7, 29, 8, 28, 9, 27, 10, 26, 11, 25, 13, 24, 14, 23, 15, 22, 16, 21, 17, 20, 18, 19, 6]
  | _ => []


theorem endpointTwelveBaseCertificate_isGraceful (n : Nat)
    (lower : 13 ≤ n) (upper : n ≤ 37) :
    IsEndpointTwelveGracefulPermutation n (endpointTwelveBaseCertificate n) := by
  have cases :
      n = 13 ∨ n = 14 ∨ n = 15 ∨ n = 16 ∨ n = 17 ∨
      n = 18 ∨ n = 19 ∨ n = 20 ∨ n = 21 ∨ n = 22 ∨
      n = 23 ∨ n = 24 ∨ n = 25 ∨ n = 26 ∨ n = 27 ∨
      n = 28 ∨ n = 29 ∨ n = 30 ∨ n = 31 ∨ n = 32 ∨
      n = 33 ∨ n = 34 ∨ n = 35 ∨ n = 36 ∨ n = 37 := by
    omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
      checkExactRange_sound _ _ _ rfl⟩

/-- The exact bounded suffix property consumed by the odd-block constructor. -/
def IsEndpointTwelveResidualPermutation (length : Nat) (values : List Nat) : Prop :=
  values.head? = some (length - 13) ∧
  ExactRange values 0 length ∧
  ExactRange (consecutiveAbsDifferences values) 1 (length - 1)

/-- Residual graceful permutations for the complete bounded interval `13..62`. -/
def endpointTwelveResidualCertificate : Nat → List Nat
  | 13 => [0, 12, 1, 11, 2, 10, 3, 9, 4, 8, 5, 7, 6]
  | 14 => [1, 13, 0, 11, 2, 12, 4, 10, 3, 8, 5, 9, 7, 6]
  | 15 => [2, 14, 0, 13, 3, 12, 1, 9, 4, 11, 5, 8, 10, 6, 7]
  | 16 => [3, 15, 0, 14, 1, 12, 2, 11, 4, 10, 5, 13, 9, 6, 8, 7]
  | 17 => [4, 16, 0, 15, 1, 14, 3, 13, 5, 12, 6, 10, 7, 2, 11, 9, 8]
  | 18 => [5, 17, 0, 16, 1, 15, 2, 13, 3, 12, 4, 11, 6, 10, 7, 9, 8, 14]
  | 19 => [6, 18, 0, 17, 1, 16, 2, 15, 4, 14, 5, 13, 7, 12, 8, 11, 9, 10, 3]
  | 20 => [7, 19, 0, 18, 1, 17, 2, 16, 3, 14, 4, 13, 5, 12, 6, 9, 8, 10, 15, 11]
  | 21 => [8, 20, 0, 19, 1, 18, 2, 17, 3, 16, 5, 15, 6, 14, 7, 12, 9, 13, 11, 10, 4]
  | 22 => [9, 21, 0, 20, 1, 19, 2, 18, 3, 17, 4, 15, 5, 14, 6, 13, 7, 10, 8, 12, 11, 16]
  | 23 => [10, 22, 0, 21, 1, 20, 2, 19, 3, 18, 4, 17, 6, 16, 7, 15, 8, 13, 14, 12, 9, 5, 11]
  | 24 => [11, 23, 0, 22, 1, 21, 2, 20, 3, 19, 4, 18, 5, 16, 6, 15, 7, 14, 8, 10, 9, 12, 17, 13]
  | 25 => [12, 24, 0, 23, 1, 22, 2, 21, 3, 20, 4, 19, 5, 18, 7, 17, 8, 16, 9, 15, 13, 14, 11, 6, 10]
  | 26 => [13, 0, 25, 1, 24, 2, 23, 3, 22, 4, 21, 5, 20, 6, 18, 7, 17, 8, 16, 9, 15, 19, 14, 11, 12, 10]
  | 27 => [14, 0, 26, 1, 25, 2, 24, 3, 23, 4, 22, 5, 21, 6, 19, 7, 18, 8, 17, 9, 15, 20, 13, 16, 12, 10, 11]
  | 28 => [15, 0, 27, 1, 26, 2, 25, 3, 24, 4, 23, 5, 22, 6, 20, 7, 19, 8, 18, 9, 17, 11, 16, 12, 10, 13, 14, 21]
  | 29 => [16, 0, 28, 1, 27, 2, 26, 3, 25, 4, 24, 5, 23, 6, 21, 7, 20, 8, 19, 9, 18, 10, 14, 11, 17, 22, 15, 13, 12]
  | 30 => [17, 0, 29, 1, 28, 2, 27, 3, 26, 4, 25, 5, 24, 6, 22, 7, 21, 8, 20, 9, 19, 10, 16, 23, 15, 11, 14, 12, 13, 18]
  | 31 => [18, 0, 30, 1, 29, 2, 28, 3, 27, 4, 26, 5, 25, 6, 23, 7, 22, 8, 21, 9, 20, 10, 19, 13, 16, 24, 17, 12, 14, 15, 11]
  | 32 => [19, 0, 31, 1, 30, 2, 29, 3, 28, 4, 27, 5, 26, 6, 24, 7, 23, 8, 22, 9, 21, 10, 20, 11, 17, 25, 18, 13, 16, 12, 14, 15]
  | 33 => [20, 0, 32, 1, 31, 2, 30, 3, 29, 4, 28, 5, 27, 6, 25, 7, 24, 8, 23, 9, 22, 10, 21, 11, 19, 26, 17, 12, 18, 14, 15, 13, 16]
  | 34 => [21, 0, 33, 1, 32, 2, 31, 3, 30, 4, 29, 5, 28, 6, 26, 7, 25, 8, 24, 9, 23, 10, 22, 11, 20, 13, 19, 27, 17, 12, 16, 18, 15, 14]
  | 35 => [22, 0, 34, 1, 33, 2, 32, 3, 31, 4, 30, 5, 29, 6, 27, 7, 26, 8, 25, 9, 24, 10, 23, 11, 21, 12, 19, 13, 18, 15, 14, 16, 20, 28, 17]
  | 36 => [23, 0, 35, 1, 34, 2, 33, 3, 32, 4, 31, 5, 30, 6, 28, 7, 27, 8, 26, 9, 25, 10, 24, 11, 22, 12, 21, 29, 17, 20, 13, 19, 14, 18, 16, 15]
  | 37 => [24, 0, 36, 1, 35, 2, 34, 3, 33, 4, 32, 5, 31, 6, 29, 7, 28, 8, 27, 9, 26, 10, 25, 11, 23, 12, 22, 13, 21, 14, 20, 15, 19, 16, 18, 17, 30]
  | 38 => [25, 0, 37, 1, 36, 2, 35, 3, 34, 4, 33, 5, 32, 6, 30, 7, 29, 8, 28, 9, 27, 10, 26, 11, 24, 12, 23, 13, 21, 14, 20, 15, 19, 22, 31, 17, 18, 16]
  | 39 => [26, 0, 38, 1, 37, 2, 36, 3, 35, 4, 34, 5, 33, 6, 31, 7, 30, 8, 29, 9, 28, 10, 27, 11, 25, 12, 24, 13, 23, 32, 17, 22, 14, 21, 15, 18, 16, 20, 19]
  | 40 => [27, 0, 39, 1, 38, 2, 37, 3, 36, 4, 35, 5, 34, 6, 32, 7, 31, 8, 30, 9, 29, 10, 28, 11, 26, 12, 25, 13, 24, 15, 23, 33, 17, 22, 16, 19, 20, 18, 14, 21]
  | 41 => [28, 0, 40, 1, 39, 2, 38, 3, 37, 4, 36, 5, 35, 6, 33, 7, 32, 8, 31, 9, 30, 10, 29, 11, 27, 12, 26, 13, 25, 14, 23, 15, 22, 16, 21, 18, 19, 17, 34, 24, 20]
  | 42 => [29, 0, 41, 1, 40, 2, 39, 3, 38, 4, 37, 5, 36, 6, 34, 7, 33, 8, 32, 9, 31, 10, 30, 11, 28, 12, 27, 13, 26, 14, 25, 35, 17, 24, 15, 23, 18, 22, 16, 19, 21, 20]
  | 43 => [30, 0, 42, 1, 41, 2, 40, 3, 39, 4, 38, 5, 37, 6, 35, 7, 34, 8, 33, 9, 32, 10, 31, 11, 29, 12, 28, 13, 27, 14, 26, 16, 25, 36, 17, 24, 18, 23, 15, 19, 22, 20, 21]
  | 44 => [31, 0, 43, 1, 42, 2, 41, 3, 40, 4, 39, 5, 38, 6, 36, 7, 35, 8, 34, 9, 33, 10, 32, 11, 30, 12, 29, 13, 28, 14, 27, 15, 25, 16, 24, 17, 37, 26, 20, 23, 18, 22, 21, 19]
  | 45 => [32, 0, 44, 1, 43, 2, 42, 3, 41, 4, 40, 5, 39, 6, 37, 7, 36, 8, 35, 9, 34, 10, 33, 11, 31, 12, 30, 13, 29, 14, 28, 15, 27, 38, 17, 26, 16, 24, 18, 25, 20, 23, 19, 21, 22]
  | 46 => [33, 0, 45, 1, 44, 2, 43, 3, 42, 4, 41, 5, 40, 6, 38, 7, 37, 8, 36, 9, 35, 10, 34, 11, 32, 12, 31, 13, 30, 14, 29, 15, 28, 17, 39, 27, 18, 26, 16, 23, 19, 25, 20, 22, 21, 24]
  | 47 => [34, 0, 46, 1, 45, 2, 44, 3, 43, 4, 42, 5, 41, 6, 39, 7, 38, 8, 37, 9, 36, 10, 35, 11, 33, 12, 32, 13, 31, 14, 30, 15, 29, 16, 27, 17, 40, 28, 19, 26, 18, 24, 20, 25, 22, 23, 21]
  | 48 => [35, 0, 47, 1, 46, 2, 45, 3, 44, 4, 43, 5, 42, 6, 40, 7, 39, 8, 38, 9, 37, 10, 36, 11, 34, 12, 33, 13, 32, 14, 31, 15, 30, 16, 29, 41, 17, 28, 18, 27, 19, 26, 20, 25, 21, 24, 22, 23]
  | 49 => [36, 0, 48, 1, 47, 2, 46, 3, 45, 4, 44, 5, 43, 6, 41, 7, 40, 8, 39, 9, 38, 10, 37, 11, 35, 12, 34, 13, 33, 14, 32, 15, 31, 16, 30, 18, 29, 42, 17, 27, 19, 28, 21, 26, 20, 24, 23, 25, 22]
  | 50 => [37, 0, 49, 1, 48, 2, 47, 3, 46, 4, 45, 5, 44, 6, 42, 7, 41, 8, 40, 9, 39, 10, 38, 11, 36, 12, 35, 13, 34, 14, 33, 15, 32, 16, 31, 17, 43, 30, 18, 29, 19, 28, 20, 27, 21, 26, 22, 25, 23, 24]
  | 51 => [38, 0, 50, 1, 49, 2, 48, 3, 47, 4, 46, 5, 45, 6, 43, 7, 42, 8, 41, 9, 40, 10, 39, 11, 37, 12, 36, 13, 35, 14, 34, 15, 33, 16, 32, 17, 44, 30, 18, 31, 20, 29, 19, 27, 21, 28, 23, 26, 22, 24, 25]
  | 52 => [39, 0, 51, 1, 50, 2, 49, 3, 48, 4, 47, 5, 46, 6, 44, 7, 43, 8, 42, 9, 41, 10, 40, 11, 38, 12, 37, 13, 36, 14, 35, 15, 34, 16, 33, 17, 45, 30, 18, 32, 19, 29, 20, 31, 23, 28, 21, 27, 24, 22, 26, 25]
  | 53 => [40, 0, 52, 1, 51, 2, 50, 3, 49, 4, 48, 5, 47, 6, 45, 7, 44, 8, 43, 9, 42, 10, 41, 11, 39, 12, 38, 13, 37, 14, 36, 15, 35, 16, 34, 17, 46, 30, 18, 33, 19, 32, 21, 31, 22, 29, 23, 28, 20, 24, 27, 25, 26]
  | 54 => [41, 0, 53, 1, 52, 2, 51, 3, 50, 4, 49, 5, 48, 6, 46, 7, 45, 8, 44, 9, 43, 10, 42, 11, 40, 12, 39, 13, 38, 14, 37, 15, 36, 16, 35, 17, 47, 30, 18, 34, 19, 33, 20, 31, 21, 29, 22, 28, 24, 27, 32, 23, 25, 26]
  | 55 => [42, 0, 54, 1, 53, 2, 52, 3, 51, 4, 50, 5, 49, 6, 47, 7, 46, 8, 45, 9, 44, 10, 43, 11, 41, 12, 40, 13, 39, 14, 38, 15, 37, 16, 36, 17, 48, 30, 18, 35, 19, 34, 20, 33, 22, 32, 23, 31, 24, 29, 25, 28, 26, 27, 21]
  | 56 => [43, 0, 55, 1, 54, 2, 53, 3, 52, 4, 51, 5, 50, 6, 48, 7, 47, 8, 46, 9, 45, 10, 44, 11, 42, 12, 41, 13, 40, 14, 39, 15, 38, 16, 37, 17, 49, 30, 18, 36, 19, 35, 20, 34, 21, 32, 22, 31, 23, 29, 24, 28, 25, 27, 26, 33]
  | 57 => [44, 0, 56, 1, 55, 2, 54, 3, 53, 4, 52, 5, 51, 6, 49, 7, 48, 8, 47, 9, 46, 10, 45, 11, 43, 12, 42, 13, 41, 14, 40, 15, 39, 16, 38, 17, 50, 30, 18, 37, 19, 36, 20, 35, 21, 34, 23, 33, 24, 32, 25, 31, 28, 29, 27, 22, 26]
  | 58 => [45, 0, 57, 1, 56, 2, 55, 3, 54, 4, 53, 5, 52, 6, 50, 7, 49, 8, 48, 9, 47, 10, 46, 11, 44, 12, 43, 13, 42, 14, 41, 15, 40, 16, 39, 17, 51, 30, 18, 38, 19, 37, 20, 36, 21, 35, 22, 33, 23, 32, 24, 31, 26, 29, 25, 27, 28, 34]
  | 59 => [46, 0, 58, 1, 57, 2, 56, 3, 55, 4, 54, 5, 53, 6, 51, 7, 50, 8, 49, 9, 48, 10, 47, 11, 45, 12, 44, 13, 43, 14, 42, 15, 41, 16, 40, 17, 52, 30, 18, 39, 19, 38, 20, 37, 21, 36, 22, 35, 24, 34, 25, 33, 26, 32, 29, 31, 27, 28, 23]
  | 60 => [47, 0, 59, 1, 58, 2, 57, 3, 56, 4, 55, 5, 54, 6, 52, 7, 51, 8, 50, 9, 49, 10, 48, 11, 46, 12, 45, 13, 44, 14, 43, 15, 42, 16, 41, 17, 53, 30, 18, 40, 19, 39, 20, 38, 21, 37, 22, 36, 23, 34, 24, 33, 25, 32, 27, 28, 26, 29, 35, 31]
  | 61 => [48, 0, 60, 1, 59, 2, 58, 3, 57, 4, 56, 5, 55, 6, 53, 7, 52, 8, 51, 9, 50, 10, 49, 11, 47, 12, 46, 13, 45, 14, 44, 15, 43, 16, 42, 17, 54, 30, 18, 41, 19, 40, 20, 39, 21, 38, 22, 37, 23, 36, 25, 35, 26, 34, 27, 33, 31, 32, 29, 24, 28]
  | 62 => [49, 0, 61, 1, 60, 2, 59, 3, 58, 4, 57, 5, 56, 6, 54, 7, 53, 8, 52, 9, 51, 10, 50, 11, 48, 12, 47, 13, 46, 14, 45, 15, 44, 16, 43, 17, 55, 30, 42, 18, 41, 19, 40, 20, 39, 21, 38, 22, 37, 23, 36, 25, 35, 26, 34, 27, 33, 31, 32, 29, 24, 28]
  | _ => []


theorem endpointTwelveResidualCertificate_isGraceful (length : Nat)
    (lower : 13 ≤ length) (upper : length ≤ 62) :
    IsEndpointTwelveResidualPermutation length
      (endpointTwelveResidualCertificate length) := by
  have cases :
      length = 13 ∨ length = 14 ∨ length = 15 ∨ length = 16 ∨
      length = 17 ∨ length = 18 ∨ length = 19 ∨ length = 20 ∨
      length = 21 ∨ length = 22 ∨ length = 23 ∨ length = 24 ∨
      length = 25 ∨ length = 26 ∨ length = 27 ∨ length = 28 ∨
      length = 29 ∨ length = 30 ∨ length = 31 ∨ length = 32 ∨
      length = 33 ∨ length = 34 ∨ length = 35 ∨ length = 36 ∨
      length = 37 ∨ length = 38 ∨ length = 39 ∨ length = 40 ∨
      length = 41 ∨ length = 42 ∨ length = 43 ∨ length = 44 ∨
      length = 45 ∨ length = 46 ∨ length = 47 ∨ length = 48 ∨
      length = 49 ∨ length = 50 ∨ length = 51 ∨ length = 52 ∨
      length = 53 ∨ length = 54 ∨ length = 55 ∨ length = 56 ∨
      length = 57 ∨ length = 58 ∨ length = 59 ∨ length = 60 ∨
      length = 61 ∨ length = 62 := by
    omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl <;>
    exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
      checkExactRange_sound _ _ _ rfl⟩

/-! ## Symbolic join to the bounded residual -/

/-- Translate a residual permutation into the middle label interval. -/
def endpointTwelveTranslate (shift : Nat) (values : List Nat) : List Nat :=
  values.map (fun value => value + shift)

/-- Join the odd-block prefix to its translated residual permutation. -/
def endpointTwelveAssemble (n pairs : Nat) (residual : List Nat) : List Nat :=
  endpointTwelvePrefix n pairs ++
    endpointTwelveTranslate (25 * pairs + 13) residual

theorem endpointTwelveTranslate_labels_exact
    {length : Nat} {values : List Nat}
    (labelsExact : ExactRange values 0 length) (shift : Nat) :
    ExactRange (endpointTwelveTranslate shift values) shift length := by
  have permutation :=
    (exactRange_perm_canonical labelsExact).map
      (fun value => value + shift)
  rw [canonicalRange_map_add] at permutation
  have shiftedPermutation :
      (endpointTwelveTranslate shift values).Perm
        (canonicalRange shift length) := by
    simpa [endpointTwelveTranslate] using permutation
  exact exactRange_of_perm shiftedPermutation.symm
    (canonicalRange_exact shift length)

theorem endpointTwelveTranslate_differences
    (shift : Nat) (values : List Nat) :
    consecutiveAbsDifferences (endpointTwelveTranslate shift values) =
      consecutiveAbsDifferences values := by
  exact consecutiveAbsDifferences_map_add shift values

theorem endpointTwelveTranslate_head
    {length : Nat} {values : List Nat}
    (head : values.head? = some (length - 13)) (shift : Nat) :
    (endpointTwelveTranslate shift values).head? =
      some (length - 13 + shift) := by
  cases values with
  | nil => simp at head
  | cons first rest =>
      simp only [List.head?_cons, Option.some.injEq] at head
      subst first
      simp [endpointTwelveTranslate]

theorem endpointTwelveAssemble_isGraceful
    (n pairs residualLength : Nat)
    (decomposition : n = 50 * pairs + 25 + residualLength)
    (residualLower : 13 ≤ residualLength)
    {residual : List Nat}
    (residualGraceful :
      IsEndpointTwelveResidualPermutation residualLength residual) :
    IsEndpointTwelveGracefulPermutation n
      (endpointTwelveAssemble n pairs residual) := by
  have prefixRoom : 50 * pairs + 24 ≤ n := by omega
  have prefixLabels := endpointTwelvePrefix_labels n pairs prefixRoom
  have prefixDifferences := endpointTwelvePrefix_differences n pairs prefixRoom
  let shift := 25 * pairs + 13
  have suffixLabels := endpointTwelveTranslate_labels_exact
    residualGraceful.2.1 shift
  have suffixDifferences :
      ExactRange
        (consecutiveAbsDifferences (endpointTwelveTranslate shift residual))
        1 (residualLength - 1) := by
    rw [endpointTwelveTranslate_differences]
    exact residualGraceful.2.2
  have suffixHead := endpointTwelveTranslate_head residualGraceful.1 shift
  refine ⟨?_, ?_, ?_⟩
  · simp [endpointTwelveAssemble, endpointTwelvePrefix_head]
  · let low := canonicalRange 0 shift
    let middle := canonicalRange shift residualLength
    let high := canonicalRange (n - 25 * pairs - 12) (25 * pairs + 12)
    have prefixPermutation :
        (endpointTwelvePrefix n pairs).Perm (low ++ high) := by
      simpa [low, high, shift] using prefixLabels
    have suffixPermutation :
        (endpointTwelveTranslate shift residual).Perm middle := by
      exact exactRange_perm_canonical suffixLabels
    have separated := prefixPermutation.append suffixPermutation
    have reordered :
        (low ++ high ++ middle).Perm (low ++ middle ++ high) :=
      endpointTwelvePerm_swap_suffix low high middle
    have middleEndIdentity :
        shift + residualLength = n - 25 * pairs - 12 := by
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
        (shift + residualLength) (25 * pairs + 12)
      have countIdentity :
          shift + residualLength + (25 * pairs + 12) = n := by
        simp [shift]
        omega
      rw [countIdentity] at appended
      simpa [high, middleEndIdentity] using appended
    rw [allIdentity] at reordered
    have assembledPermutation := separated.trans reordered
    exact exactRange_of_perm assembledPermutation.symm
      (canonicalRange_exact 0 n)
  · have joined := endpointTwelveDifferences_append_of_ends
      (endpointTwelvePrefix_last n pairs) suffixHead
    have joinIdentity :
        absDiff (25 * pairs) (residualLength - 13 + shift) =
          residualLength := by
      simp [shift, absDiff]
      omega
    rw [joinIdentity] at joined
    rw [endpointTwelveAssemble, joined]
    let low := consecutiveAbsDifferences (endpointTwelveTranslate shift residual)
    let join := [residualLength]
    let high := consecutiveAbsDifferences (endpointTwelvePrefix n pairs)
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
        1 + (residualLength - 1) + 1 = n - 50 * pairs - 24 := by
      omega
    have highExact :
        ExactRange high (1 + (residualLength - 1) + 1)
          (50 * pairs + 24) := by
      simpa [high, highStartIdentity] using prefixDifferences
    have orderedLow := exactRange_append_consecutive lowExact joinExact
    have ordered := exactRange_append_consecutive orderedLow highExact
    have reordered := endpointTwelvePerm_reverse_three high join low
    have targetCountIdentity :
        residualLength - 1 + 1 + (50 * pairs + 24) = n - 1 := by
      omega
    rw [targetCountIdentity] at ordered
    exact exactRange_of_perm reordered.symm (by
      simpa [low, join, high, List.append_assoc] using ordered)

/-! ## Closed family and unconditional downstream corollaries -/

/-- Number of complete even/odd block pairs used at length `n`. -/
def endpointTwelvePairCount (n : Nat) : Nat :=
  (n - 38) / 50

/-- The bounded residual length, always in `13..62` once `n >= 38`. -/
def endpointTwelveResidualLength (n : Nat) : Nat :=
  13 + (n - 38) % 50

theorem endpointTwelveLength_decomposition (n : Nat) (large : 38 ≤ n) :
    n = 50 * endpointTwelvePairCount n + 25 + endpointTwelveResidualLength n := by
  have division := Nat.mod_add_div (n - 38) 50
  have restored : n - 38 + 38 = n := Nat.sub_add_cancel large
  simp [endpointTwelvePairCount, endpointTwelveResidualLength]
  omega

theorem endpointTwelveResidualLength_bounds (n : Nat) :
    13 ≤ endpointTwelveResidualLength n ∧ endpointTwelveResidualLength n ≤ 62 := by
  have remainderBound := Nat.mod_lt (n - 38) (by omega : 0 < 50)
  simp [endpointTwelveResidualLength]
  omega

/-- The endpoint-twelve family exposed as the sole premise of the `p = 4` tail. -/
theorem endpointTwelveGracefulFamily_closed : EndpointTwelveGracefulFamily := by
  intro n lower
  by_cases small : n ≤ 37
  · exact ⟨endpointTwelveBaseCertificate n,
      endpointTwelveBaseCertificate_isGraceful n lower small⟩
  have large : 38 ≤ n := by omega
  let pairs := endpointTwelvePairCount n
  let residualLength := endpointTwelveResidualLength n
  let residual := endpointTwelveResidualCertificate residualLength
  have residualBounds := endpointTwelveResidualLength_bounds n
  have residualGraceful :
      IsEndpointTwelveResidualPermutation residualLength residual := by
    exact endpointTwelveResidualCertificate_isGraceful residualLength
      residualBounds.1 residualBounds.2
  refine ⟨endpointTwelveAssemble n pairs residual, ?_⟩
  exact endpointTwelveAssemble_isGraceful n pairs residualLength
    (by simpa [pairs, residualLength] using
      endpointTwelveLength_decomposition n large)
    residualBounds.1 residualGraceful

/-- Unconditional closure of the routed `C(4,q)` statement. -/
theorem endpointTwelve_residualCPQ_four_all
    (q : Nat) (atLeastFour : 4 ≤ q) : ResidualCPQ 4 q :=
  residualCPQ_four_all_of_endpointTwelveFamily
    endpointTwelveGracefulFamily_closed q atLeastFour

/-- Unconditional hub-zero closure of the full `S(2,2,2,4,q)` subfamily. -/
theorem endpointTwelve_all_s2224q_hubZero
    (q : Nat) (atLeastFour : 4 ≤ q) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (s2224q q atLeastFour) certificate :=
  endpointTwelveFamily_implies_all_s2224q_hubZero
    endpointTwelveGracefulFamily_closed q atLeastFour

end ProofGraphSpiderUniversal
