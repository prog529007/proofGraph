import ProofGraphSpiderUniversal.TopFiveZipper

/-!
# The mixed-orientation alpha forest rooted at J zero

The checked `J_0` cover has leaf orientations `low, low, high, high, low`.
This module packages an arbitrary five-entry low/high orientation vector,
proves one exact selected-block zipper step, and closes every finite word over
the four selectors that leave raw block zero fixed.  Whole blocks are sorted
only after the recurrence has finished.

No theorem below identifies the generated family with a residual frontier or
claims the universal spider theorem.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Orientation-generic zipper primitives -/

/-- The two possible leaf seams at an inclusive-low alpha cut. -/
inductive AlphaLeafOrientation where
  | low
  | high
  deriving DecidableEq, Repr

/-- Exact leaf value represented by an oriented seam. -/
def AlphaLeafOrientation.leafValue
    (orientation : AlphaLeafOrientation) (cut seam : Nat) : Nat :=
  match orientation with
  | .low => cut + 1 - seam
  | .high => cut + seam

/-- The fresh zipper selected by an orientation. -/
def AlphaLeafOrientation.zipper
    (orientation : AlphaLeafOrientation) (cut seam : Nat) : List Nat :=
  match orientation with
  | .low => alphaLowZipper cut seam
  | .high => alphaHighZipper cut seam

/-- Shift an old block and append the orientation-correct fresh zipper. -/
def AlphaLeafOrientation.extendBlock
    (orientation : AlphaLeafOrientation) (cut seam : Nat)
    (block : List Nat) : List Nat :=
  match orientation with
  | .low => alphaLowExtendBlock cut seam block
  | .high => alphaHighExtendBlock cut seam block

/-- Only a low seam needs the subtraction-side bound. -/
def AlphaLeafOrientation.lowAdmissible
    (orientation : AlphaLeafOrientation) (cut seam : Nat) : Prop :=
  match orientation with
  | .low => seam ≤ cut
  | .high => True

/-- The shifted old leaf from which the fresh zipper differences begin. -/
def AlphaLeafOrientation.bridgeValue
    (orientation : AlphaLeafOrientation) (cut seam : Nat) : Nat :=
  match orientation with
  | .low => cut + 1 - seam
  | .high => cut + 3 * seam

private theorem forestPermOfNodupSubsetLength :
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
        forestPermOfNodupSubsetLength tailNodup erasedNodup tailSubset
          erasedLength.symm
      exact (tailPermutation.cons head).trans
        (List.perm_cons_erase headInRight).symm

private theorem forestShiftValue_low (cut seam value : Nat)
    (low : value ≤ cut) : alphaShiftValue cut seam value = value := by
  simp [alphaShiftValue, low]

private theorem forestShiftValue_high (cut seam value : Nat)
    (high : cut < value) :
    alphaShiftValue cut seam value = value + 2 * seam := by
  simp [alphaShiftValue, Nat.not_le.mpr high]

private theorem forestShiftValue_injective (cut seam : Nat) :
    Function.Injective (alphaShiftValue cut seam) := by
  intro left right equal
  by_cases leftLow : left ≤ cut
  · rw [forestShiftValue_low cut seam left leftLow] at equal
    by_cases rightLow : right ≤ cut
    · simpa [forestShiftValue_low cut seam right rightLow] using equal
    · rw [forestShiftValue_high cut seam right
        (Nat.lt_of_not_ge rightLow)] at equal
      omega
  · rw [forestShiftValue_high cut seam left
      (Nat.lt_of_not_ge leftLow)] at equal
    by_cases rightLow : right ≤ cut
    · rw [forestShiftValue_low cut seam right rightLow] at equal
      omega
    · rw [forestShiftValue_high cut seam right
        (Nat.lt_of_not_ge rightLow)] at equal
      omega

private theorem forestShiftedLabelsAppendPerm
    (M cut seam : Nat) (cutBound : cut ≤ M)
    {old zipper : List Nat}
    (oldPerm : old.Perm (canonicalRange 1 M))
    (zipperPerm : zipper.Perm (canonicalRange (cut + 1) (2 * seam))) :
    (old.map (alphaShiftValue cut seam) ++ zipper).Perm
      (canonicalRange 1 (M + 2 * seam)) := by
  have oldNodup : old.Nodup :=
    (oldPerm.nodup_iff).mpr (canonicalRange_nodup 1 M)
  have shiftedNodup : (old.map (alphaShiftValue cut seam)).Nodup :=
    List.Pairwise.map (alphaShiftValue cut seam)
      (fun left right notEqual equal =>
        notEqual (forestShiftValue_injective cut seam equal)) oldNodup
  have zipperNodup : zipper.Nodup :=
    (zipperPerm.nodup_iff).mpr
      (canonicalRange_nodup (cut + 1) (2 * seam))
  have disjoint : ∀ value ∈ old.map (alphaShiftValue cut seam),
      ∀ fresh ∈ zipper, value ≠ fresh := by
    intro value valueIn fresh freshIn equal
    obtain ⟨original, _originalIn, rfl⟩ := List.mem_map.mp valueIn
    have freshCanonical := zipperPerm.mem_iff.mp freshIn
    have freshBounds := exactRange_value_bounds
      (canonicalRange_exact (cut + 1) (2 * seam)) freshCanonical
    by_cases low : original ≤ cut
    · rw [forestShiftValue_low cut seam original low] at equal
      omega
    · rw [forestShiftValue_high cut seam original
        (Nat.lt_of_not_ge low)] at equal
      omega
  have constructedNodup :
      (old.map (alphaShiftValue cut seam) ++ zipper).Nodup :=
    List.nodup_append.mpr ⟨shiftedNodup, zipperNodup, disjoint⟩
  apply forestPermOfNodupSubsetLength constructedNodup
    (canonicalRange_nodup 1 (M + 2 * seam))
  · intro value valueIn
    simp only [List.mem_append, List.mem_map] at valueIn
    simp only [canonicalRange, List.mem_map, List.mem_range]
    rcases valueIn with ⟨original, originalIn, rfl⟩ | freshIn
    · have originalCanonical := oldPerm.mem_iff.mp originalIn
      have originalBounds := exactRange_value_bounds
        (canonicalRange_exact 1 M) originalCanonical
      by_cases low : original ≤ cut
      · rw [forestShiftValue_low cut seam original low]
        exact ⟨original - 1, by omega, by omega⟩
      · rw [forestShiftValue_high cut seam original
          (Nat.lt_of_not_ge low)]
        exact ⟨original + 2 * seam - 1, by omega, by omega⟩
    · have freshCanonical := zipperPerm.mem_iff.mp freshIn
      have freshBounds := exactRange_value_bounds
        (canonicalRange_exact (cut + 1) (2 * seam)) freshCanonical
      exact ⟨value - 1, by omega, by omega⟩
  · simp only [List.length_append, List.length_map]
    rw [oldPerm.length_eq, zipperPerm.length_eq, canonicalRange_length,
      canonicalRange_length, canonicalRange_length]

private theorem forestShiftHeadsPerm
    (M cut seam : Nat) (edgeLower : 10 ≤ M) (cutBound : cut ≤ M - 5)
    {heads : List Nat}
    (headsPerm : heads.Perm (canonicalRange (M - 4) 5)) :
    (heads.map (alphaShiftValue cut seam)).Perm
      (canonicalRange (M + 2 * seam - 4) 5) := by
  have headsNodup : heads.Nodup :=
    (headsPerm.nodup_iff).mpr (canonicalRange_nodup (M - 4) 5)
  have mappedNodup : (heads.map (alphaShiftValue cut seam)).Nodup :=
    List.Pairwise.map (alphaShiftValue cut seam)
      (fun left right notEqual equal =>
        notEqual (forestShiftValue_injective cut seam equal)) headsNodup
  apply forestPermOfNodupSubsetLength mappedNodup
    (canonicalRange_nodup (M + 2 * seam - 4) 5)
  · intro value valueIn
    obtain ⟨head, headIn, rfl⟩ := List.mem_map.mp valueIn
    have headCanonical := headsPerm.mem_iff.mp headIn
    have headBounds := exactRange_value_bounds
      (canonicalRange_exact (M - 4) 5) headCanonical
    rw [forestShiftValue_high cut seam head (by omega)]
    simp only [canonicalRange, List.mem_map, List.mem_range]
    exact ⟨head + 2 * seam - (M + 2 * seam - 4), by omega, by omega⟩
  · simp only [List.length_map]
    rw [headsPerm.length_eq, canonicalRange_length, canonicalRange_length]

private theorem forestRaisedDifferencesAppendPerm
    (M seam : Nat) (edgeLower : 10 ≤ M)
    {old fresh : List Nat}
    (oldPerm : old.Perm (canonicalRange 1 (M - 5)))
    (freshPerm : fresh.Perm (canonicalRange 1 (2 * seam))) :
    (old.map (fun difference => difference + 2 * seam) ++ fresh).Perm
      (canonicalRange 1 (M + 2 * seam - 5)) := by
  have raised := oldPerm.map (fun difference => difference + 2 * seam)
  rw [canonicalRange_map_add (2 * seam) 1 (M - 5)] at raised
  have combined := raised.append freshPerm
  have swapped :
      (canonicalRange (1 + 2 * seam) (M - 5) ++
          canonicalRange 1 (2 * seam)).Perm
        (canonicalRange 1 (2 * seam) ++
          canonicalRange (1 + 2 * seam) (M - 5)) :=
    List.perm_append_comm
  have joined := canonicalRange_append 1 (2 * seam) (M - 5)
  exact combined.trans <| swapped.trans <| by
    simpa [show 2 * seam + (M - 5) = M + 2 * seam - 5 by omega] using
      List.Perm.of_eq joined

private theorem forestInsertFreshPerm (before fresh after : List Nat) :
    (before ++ fresh ++ after).Perm ((before ++ after) ++ fresh) := by
  have swapped := List.perm_append_comm (l₁ := fresh) (l₂ := after)
  simpa [List.append_assoc] using swapped.append_left before

private theorem forestDifferencesFromAppend (previous : Nat) :
    ∀ left right : List Nat,
      consecutiveAbsDifferencesFrom previous (left ++ right) =
        consecutiveAbsDifferencesFrom previous left ++
          consecutiveAbsDifferencesFrom (left.getLast?.getD previous) right
  | [], right => by simp [consecutiveAbsDifferencesFrom]
  | next :: rest, right => by
      simp only [List.cons_append, consecutiveAbsDifferencesFrom,
        List.cons_append]
      rw [forestDifferencesFromAppend next rest right]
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
          rw [innerIdentity, endpointIdentity]

private theorem forestDifferencesAppendFromLast
    {left : List Nat} (right : List Nat) {last : Nat}
    (leftLast : left.getLast? = some last) :
    consecutiveAbsDifferences (left ++ right) =
      consecutiveAbsDifferences left ++
        consecutiveAbsDifferencesFrom last right := by
  cases left with
  | nil => simp at leftLast
  | cons head tail =>
      simp only [consecutiveAbsDifferences, List.cons_append]
      rw [forestDifferencesFromAppend]
      simp only [List.getLast?_cons] at leftLast
      have endpointIdentity : tail.getLast?.getD head = last :=
        Option.some.inj leftLast
      rw [endpointIdentity]

private theorem forestAcrossCutAppendOfEnds
    (cut : Nat) : ∀ {left right : List Nat} {last first : Nat},
      AlphaAcrossCut cut left → AlphaAcrossCut cut right →
      left.getLast? = some last → right.head? = some first →
      CrossesAlphaCut cut last first → AlphaAcrossCut cut (left ++ right)
  | [], _, _, _, _, _, leftLast, _, _ => by simp at leftLast
  | _ :: _, [], _, _, _, _, _, rightHead, _ => by simp at rightHead
  | [left], first :: rest, last, _, _, rightCrossing, leftLast, rightHead,
      bridge => by
      simp only [List.getLast?_singleton, Option.some.injEq] at leftLast
      simp only [List.head?_cons, Option.some.injEq] at rightHead
      subst last
      subst first
      simpa [AlphaAcrossCut] using ⟨bridge, rightCrossing⟩
  | left :: next :: rest, first :: rightRest, last, _, leftCrossing,
      rightCrossing, leftLast, rightHead, bridge => by
      simp only [AlphaAcrossCut] at leftCrossing ⊢
      exact ⟨leftCrossing.1,
        forestAcrossCutAppendOfEnds cut leftCrossing.2 rightCrossing
          leftLast rightHead bridge⟩

private theorem forestLowZipperHead (cut seam : Nat) (positive : 0 < seam) :
    (alphaLowZipper cut seam).head? = some (cut + seam + 1) := by
  cases seam with
  | zero => omega
  | succ seam =>
      simp [alphaLowZipper, alphaLowOffsets, alphaLowOffsetPairs]
      omega

private theorem forestHighZipperHead (cut seam : Nat) (positive : 0 < seam) :
    (alphaHighZipper cut seam).head? = some (cut + seam) := by
  cases seam with
  | zero => omega
  | succ seam => simp [alphaHighZipper, alphaHighOffsets,
      alphaHighOffsetPairs]

private theorem forestLowOffsetPairsLast
    (low high count : Nat) (positive : 0 < count) (countLe : count ≤ low) :
    (alphaLowOffsetPairs low high count).getLast? =
      some (low - count + 1) := by
  induction count generalizing low high with
  | zero => omega
  | succ count inductionHypothesis =>
      by_cases countZero : count = 0
      · subst count
        simp [alphaLowOffsetPairs]
        omega
      · have countPositive : 0 < count := Nat.pos_of_ne_zero countZero
        have countLePred : count ≤ low - 1 := by omega
        have tail := inductionHypothesis (low - 1) (high + 1)
          countPositive countLePred
        have tailNonempty :
            alphaLowOffsetPairs (low - 1) (high + 1) count ≠ [] := by
          cases count with
          | zero => omega
          | succ count => simp [alphaLowOffsetPairs]
        rw [alphaLowOffsetPairs, List.getLast?_cons_cons,
          List.getLast?_cons_of_ne_nil tailNonempty, tail]
        congr 1
        omega

private theorem forestLowZipperLast (cut seam : Nat) (positive : 0 < seam) :
    (alphaLowZipper cut seam).getLast? = some (cut + 1) := by
  rw [alphaLowZipper, alphaLowOffsets, List.getLast?_map,
    forestLowOffsetPairsLast seam (seam + 1) seam positive (by omega)]
  simp

private theorem forestHighOffsetPairsLast
    (low high count : Nat) (positive : 0 < count) :
    (alphaHighOffsetPairs low high count).getLast? =
      some (high + count - 1) := by
  induction count generalizing low high with
  | zero => omega
  | succ count inductionHypothesis =>
      by_cases countZero : count = 0
      · subst count
        simp [alphaHighOffsetPairs]
      · have countPositive : 0 < count := Nat.pos_of_ne_zero countZero
        have tail := inductionHypothesis (low - 1) (high + 1) countPositive
        have tailNonempty :
            alphaHighOffsetPairs (low - 1) (high + 1) count ≠ [] := by
          cases count with
          | zero => omega
          | succ count => simp [alphaHighOffsetPairs]
        rw [alphaHighOffsetPairs, List.getLast?_cons_cons,
          List.getLast?_cons_of_ne_nil tailNonempty, tail]
        congr 1
        omega

private theorem forestHighZipperLast (cut seam : Nat) (positive : 0 < seam) :
    (alphaHighZipper cut seam).getLast? = some (cut + 2 * seam) := by
  rw [alphaHighZipper, alphaHighOffsets, List.getLast?_map,
    forestHighOffsetPairsLast seam (seam + 1) seam positive]
  simp
  omega

private theorem forestShiftBlockLast
    {cut seam last : Nat} {block : List Nat}
    (lastValue : block.getLast? = some last) :
    (alphaShiftBlock cut seam block).getLast? =
      some (alphaShiftValue cut seam last) := by
  rw [alphaShiftBlock, List.getLast?_map, lastValue]
  rfl

private theorem forestNatAtShiftBlockZero
    (cut seam : Nat) {block : List Nat} (nonempty : block ≠ []) :
    natAt (alphaShiftBlock cut seam block) 0 =
      alphaShiftValue cut seam (natAt block 0) := by
  cases block with
  | nil => exact (nonempty rfl).elim
  | cons head tail => rfl

private theorem forestNatAtExtendBlockZero
    (orientation : AlphaLeafOrientation) (cut seam : Nat)
    {block : List Nat} (nonempty : block ≠ []) :
    natAt (orientation.extendBlock cut seam block) 0 =
      alphaShiftValue cut seam (natAt block 0) := by
  cases orientation
  · cases block with
    | nil => exact (nonempty rfl).elim
    | cons head tail => rfl
  · cases block with
    | nil => exact (nonempty rfl).elim
    | cons head tail => rfl

private theorem forestShiftBlockLength
    (cut seam : Nat) (block : List Nat) :
    (alphaShiftBlock cut seam block).length = block.length := by
  simp [alphaShiftBlock]

private theorem forestExtendBlockLength
    (orientation : AlphaLeafOrientation) (cut seam : Nat)
    (block : List Nat) :
    (orientation.extendBlock cut seam block).length =
      block.length + 2 * seam := by
  cases orientation <;>
    simp [AlphaLeafOrientation.extendBlock, alphaLowExtendBlock,
      alphaHighExtendBlock, alphaShiftBlock,
      (alphaLowZipper_perm cut seam).length_eq,
      (alphaHighZipper_perm cut seam).length_eq, canonicalRange_length]

private theorem forestExtendBlock_eq
    (orientation : AlphaLeafOrientation) (cut seam : Nat)
    (block : List Nat) :
    orientation.extendBlock cut seam block =
      alphaShiftBlock cut seam block ++ orientation.zipper cut seam := by
  cases orientation <;> rfl

private theorem forestZipperPerm
    (orientation : AlphaLeafOrientation) (cut seam : Nat) :
    (orientation.zipper cut seam).Perm
      (canonicalRange (cut + 1) (2 * seam)) := by
  cases orientation
  · exact alphaLowZipper_perm cut seam
  · exact alphaHighZipper_perm cut seam

private theorem forestZipperDifferencesPerm
    (orientation : AlphaLeafOrientation) (cut seam : Nat)
    (positive : 0 < seam) (admissible : orientation.lowAdmissible cut seam) :
    (consecutiveAbsDifferencesFrom (orientation.bridgeValue cut seam)
      (orientation.zipper cut seam)).Perm
        (canonicalRange 1 (2 * seam)) := by
  cases orientation with
  | low =>
      exact alphaLowZipper_differences_perm cut seam positive admissible
  | high =>
      exact alphaHighZipper_differences_perm cut seam positive

private theorem forestExtendBlockDifferences
    (orientation : AlphaLeafOrientation) (cut seam : Nat)
    {block : List Nat} (positive : 0 < seam)
    (admissible : orientation.lowAdmissible cut seam)
    (crossing : AlphaAcrossCut cut block)
    (leaf : block.getLast? = some (orientation.leafValue cut seam)) :
    consecutiveAbsDifferences (orientation.extendBlock cut seam block) =
      (consecutiveAbsDifferences block).map
          (fun difference => difference + 2 * seam) ++
        consecutiveAbsDifferencesFrom (orientation.bridgeValue cut seam)
          (orientation.zipper cut seam) := by
  cases orientation with
  | low =>
      simp only [AlphaLeafOrientation.leafValue] at leaf
      have leafLow : cut + 1 - seam ≤ cut := by omega
      have shiftedLast : (alphaShiftBlock cut seam block).getLast? =
          some (cut + 1 - seam) := by
        rw [forestShiftBlockLast leaf,
          forestShiftValue_low cut seam (cut + 1 - seam) leafLow]
      rw [AlphaLeafOrientation.extendBlock, alphaLowExtendBlock,
        forestDifferencesAppendFromLast (alphaLowZipper cut seam) shiftedLast,
        alphaShift_differences cut seam block crossing]
      rfl
  | high =>
      simp only [AlphaLeafOrientation.leafValue] at leaf
      have shiftedLast : (alphaShiftBlock cut seam block).getLast? =
          some (cut + 3 * seam) := by
        rw [forestShiftBlockLast leaf,
          forestShiftValue_high cut seam (cut + seam) (by omega)]
        congr 1
        omega
      rw [AlphaLeafOrientation.extendBlock, alphaHighExtendBlock,
        forestDifferencesAppendFromLast (alphaHighZipper cut seam) shiftedLast,
        alphaShift_differences cut seam block crossing]
      rfl

private theorem forestExtendBlockCrossing
    (orientation : AlphaLeafOrientation) (cut seam : Nat)
    {block : List Nat} (positive : 0 < seam)
    (admissible : orientation.lowAdmissible cut seam)
    (crossing : AlphaAcrossCut cut block)
    (leaf : block.getLast? = some (orientation.leafValue cut seam)) :
    AlphaAcrossCut (cut + seam)
      (orientation.extendBlock cut seam block) := by
  cases orientation with
  | low =>
      simp only [AlphaLeafOrientation.leafValue] at leaf
      have leafLow : cut + 1 - seam ≤ cut := by omega
      have shiftedLast : (alphaShiftBlock cut seam block).getLast? =
          some (cut + 1 - seam) := by
        rw [forestShiftBlockLast leaf,
          forestShiftValue_low cut seam (cut + 1 - seam) leafLow]
      exact forestAcrossCutAppendOfEnds (cut + seam)
        (alphaShift_preserves_crossing cut seam block crossing)
        (alphaLowZipper_crossing cut seam) shiftedLast
        (forestLowZipperHead cut seam positive) (Or.inl (by omega))
  | high =>
      simp only [AlphaLeafOrientation.leafValue] at leaf
      have shiftedLast : (alphaShiftBlock cut seam block).getLast? =
          some (cut + 3 * seam) := by
        rw [forestShiftBlockLast leaf,
          forestShiftValue_high cut seam (cut + seam) (by omega)]
        congr 1
        omega
      exact forestAcrossCutAppendOfEnds (cut + seam)
        (alphaShift_preserves_crossing cut seam block crossing)
        (alphaHighZipper_crossing cut seam) shiftedLast
        (forestHighZipperHead cut seam positive) (Or.inr (by omega))

private theorem forestExtendBlockLast
    (orientation : AlphaLeafOrientation) (cut seam : Nat)
    {block : List Nat} (positive : 0 < seam) :
    (orientation.extendBlock cut seam block).getLast? =
      some (orientation.leafValue (cut + seam) seam) := by
  cases orientation with
  | low =>
      simp [AlphaLeafOrientation.extendBlock, alphaLowExtendBlock,
        List.getLast?_append, forestLowZipperLast cut seam positive,
        AlphaLeafOrientation.leafValue]
      omega
  | high =>
      simp [AlphaLeafOrientation.extendBlock, alphaHighExtendBlock,
        List.getLast?_append, forestHighZipperLast cut seam positive,
        AlphaLeafOrientation.leafValue]
      omega

private theorem forestShiftedLeaf
    (orientation : AlphaLeafOrientation) (cut selectedSeam seam : Nat)
    (positive : 0 < seam)
    (admissible : orientation.lowAdmissible cut seam)
    {block : List Nat}
    (leaf : block.getLast? = some (orientation.leafValue cut seam)) :
    (alphaShiftBlock cut selectedSeam block).getLast? =
      some (orientation.leafValue (cut + selectedSeam)
        (seam + selectedSeam)) := by
  cases orientation with
  | low =>
      simp only [AlphaLeafOrientation.leafValue] at leaf ⊢
      have leafLow : cut + 1 - seam ≤ cut := by omega
      rw [forestShiftBlockLast leaf,
        forestShiftValue_low cut selectedSeam (cut + 1 - seam) leafLow]
      congr 1
      omega
  | high =>
      simp only [AlphaLeafOrientation.leafValue] at leaf ⊢
      rw [forestShiftBlockLast leaf,
        forestShiftValue_high cut selectedSeam (cut + seam) (by omega)]
      congr 1
      omega

private theorem forestSelectedAdmissible
    (orientation : AlphaLeafOrientation) (cut seam : Nat)
    (admissible : orientation.lowAdmissible cut seam) :
    orientation.lowAdmissible (cut + seam) seam := by
  cases orientation <;> simp_all [AlphaLeafOrientation.lowAdmissible]
    <;> omega

private theorem forestUnselectedAdmissible
    (orientation : AlphaLeafOrientation) (cut selectedSeam seam : Nat)
    (admissible : orientation.lowAdmissible cut seam) :
    orientation.lowAdmissible (cut + selectedSeam)
      (seam + selectedSeam) := by
  cases orientation <;> simp_all [AlphaLeafOrientation.lowAdmissible]
    <;> omega

/-! ## Mixed raw state and the generic selected-block step -/

/-- Exact raw alpha-cover data with an independent low/high orientation on
each of the five blocks. -/
structure MixedAlphaPathCoverState where
  a0 : Nat
  a1 : Nat
  a2 : Nat
  a3 : Nat
  a4 : Nat
  cut : Nat
  h0 : Nat
  h1 : Nat
  h2 : Nat
  h3 : Nat
  h4 : Nat
  orientation0 : AlphaLeafOrientation
  orientation1 : AlphaLeafOrientation
  orientation2 : AlphaLeafOrientation
  orientation3 : AlphaLeafOrientation
  orientation4 : AlphaLeafOrientation
  block0 : List Nat
  block1 : List Nat
  block2 : List Nat
  block3 : List Nat
  block4 : List Nat
  nontrivial0 : 2 ≤ a0
  nontrivial1 : 2 ≤ a1
  nontrivial2 : 2 ≤ a2
  nontrivial3 : 2 ≤ a3
  nontrivial4 : 2 ≤ a4
  length0 : block0.length = a0
  length1 : block1.length = a1
  length2 : block2.length = a2
  length3 : block3.length = a3
  length4 : block4.length = a4
  labelsPerm :
    [block0, block1, block2, block3, block4].flatten.Perm
      (canonicalRange 1 (rawFiveEdgeCount a0 a1 a2 a3 a4))
  headsPerm :
    (fiveBlockHeads block0 block1 block2 block3 block4).Perm
      (canonicalRange (rawFiveEdgeCount a0 a1 a2 a3 a4 - 4) 5)
  internalDifferencesPerm :
    (fiveBlockInternalDifferences block0 block1 block2 block3 block4).flatten.Perm
      (canonicalRange 1 (rawFiveEdgeCount a0 a1 a2 a3 a4 - 5))
  edgeLower : 10 ≤ rawFiveEdgeCount a0 a1 a2 a3 a4
  cutPositive : 1 ≤ cut
  cutBound : cut ≤ rawFiveEdgeCount a0 a1 a2 a3 a4 - 5
  seamPositive0 : 0 < h0
  seamPositive1 : 0 < h1
  seamPositive2 : 0 < h2
  seamPositive3 : 0 < h3
  seamPositive4 : 0 < h4
  admissible0 : orientation0.lowAdmissible cut h0
  admissible1 : orientation1.lowAdmissible cut h1
  admissible2 : orientation2.lowAdmissible cut h2
  admissible3 : orientation3.lowAdmissible cut h3
  admissible4 : orientation4.lowAdmissible cut h4
  crossing0 : AlphaAcrossCut cut block0
  crossing1 : AlphaAcrossCut cut block1
  crossing2 : AlphaAcrossCut cut block2
  crossing3 : AlphaAcrossCut cut block3
  crossing4 : AlphaAcrossCut cut block4
  leaf0 : block0.getLast? = some (orientation0.leafValue cut h0)
  leaf1 : block1.getLast? = some (orientation1.leafValue cut h1)
  leaf2 : block2.getLast? = some (orientation2.leafValue cut h2)
  leaf3 : block3.getLast? = some (orientation3.leafValue cut h3)
  leaf4 : block4.getLast? = some (orientation4.leafValue cut h4)

/-- Raw arm length at a selected block index. -/
def MixedAlphaPathCoverState.armLengthAt
    (state : MixedAlphaPathCoverState) : Fin 5 → Nat
  | ⟨0, _⟩ => state.a0
  | ⟨1, _⟩ => state.a1
  | ⟨2, _⟩ => state.a2
  | ⟨3, _⟩ => state.a3
  | ⟨4, _⟩ => state.a4

/-- Seam at a selected block index. -/
def MixedAlphaPathCoverState.seamAt
    (state : MixedAlphaPathCoverState) : Fin 5 → Nat
  | ⟨0, _⟩ => state.h0
  | ⟨1, _⟩ => state.h1
  | ⟨2, _⟩ => state.h2
  | ⟨3, _⟩ => state.h3
  | ⟨4, _⟩ => state.h4

/-- Leaf orientation at a selected block index. -/
def MixedAlphaPathCoverState.orientationAt
    (state : MixedAlphaPathCoverState) : Fin 5 → AlphaLeafOrientation
  | ⟨0, _⟩ => state.orientation0
  | ⟨1, _⟩ => state.orientation1
  | ⟨2, _⟩ => state.orientation2
  | ⟨3, _⟩ => state.orientation3
  | ⟨4, _⟩ => state.orientation4

private theorem MixedAlphaPathCoverState.block0_nonempty
    (state : MixedAlphaPathCoverState) : state.block0 ≠ [] := by
  intro empty
  have leaf := state.leaf0
  rw [empty] at leaf
  simp at leaf

private theorem MixedAlphaPathCoverState.block1_nonempty
    (state : MixedAlphaPathCoverState) : state.block1 ≠ [] := by
  intro empty
  have leaf := state.leaf1
  rw [empty] at leaf
  simp at leaf

private theorem MixedAlphaPathCoverState.block2_nonempty
    (state : MixedAlphaPathCoverState) : state.block2 ≠ [] := by
  intro empty
  have leaf := state.leaf2
  rw [empty] at leaf
  simp at leaf

private theorem MixedAlphaPathCoverState.block3_nonempty
    (state : MixedAlphaPathCoverState) : state.block3 ≠ [] := by
  intro empty
  have leaf := state.leaf3
  rw [empty] at leaf
  simp at leaf

private theorem MixedAlphaPathCoverState.block4_nonempty
    (state : MixedAlphaPathCoverState) : state.block4 ≠ [] := by
  intro empty
  have leaf := state.leaf4
  rw [empty] at leaf
  simp at leaf

/-- Extend raw block zero using its own orientation and seam.  All other
blocks are alpha-shifted, and all unselected seams grow by the selected seam. -/
private def mixedAlphaStep0
    (state : MixedAlphaPathCoverState) : MixedAlphaPathCoverState := by
  let M := rawFiveEdgeCount state.a0 state.a1 state.a2 state.a3 state.a4
  let extended0 := state.orientation0.extendBlock state.cut state.h0
    state.block0
  let shifted1 := alphaShiftBlock state.cut state.h0 state.block1
  let shifted2 := alphaShiftBlock state.cut state.h0 state.block2
  let shifted3 := alphaShiftBlock state.cut state.h0 state.block3
  let shifted4 := alphaShiftBlock state.cut state.h0 state.block4
  have totalStep :
      rawFiveEdgeCount (state.a0 + 2 * state.h0) state.a1 state.a2
          state.a3 state.a4 = M + 2 * state.h0 := by
    simp [M, rawFiveEdgeCount]
    omega


  have labelsAssembled := forestShiftedLabelsAppendPerm M state.cut state.h0
    (by
      have bound := state.cutBound
      dsimp [M]
      omega)
    state.labelsPerm
    (forestZipperPerm state.orientation0 state.cut state.h0)
  have headsAssembled := forestShiftHeadsPerm M state.cut state.h0
    (by simpa [M] using state.edgeLower)
    (by simpa [M] using state.cutBound) state.headsPerm
  have difference0 := forestExtendBlockDifferences state.orientation0
    state.cut state.h0 state.seamPositive0 state.admissible0 state.crossing0
    state.leaf0
  have difference1 := alphaShift_differences state.cut state.h0 state.block1
    state.crossing1
  have difference2 := alphaShift_differences state.cut state.h0 state.block2
    state.crossing2
  have difference3 := alphaShift_differences state.cut state.h0 state.block3
    state.crossing3
  have difference4 := alphaShift_differences state.cut state.h0 state.block4
    state.crossing4
  have freshDifferences := forestZipperDifferencesPerm state.orientation0
    state.cut state.h0 state.seamPositive0 state.admissible0
  have differencesAssembled := forestRaisedDifferencesAppendPerm M state.h0
    (by simpa [M] using state.edgeLower) state.internalDifferencesPerm
    freshDifferences
  refine {
    a0 := state.a0 + 2 * state.h0
    a1 := state.a1
    a2 := state.a2
    a3 := state.a3
    a4 := state.a4
    cut := state.cut + state.h0
    h0 := state.h0
    h1 := state.h1 + state.h0
    h2 := state.h2 + state.h0
    h3 := state.h3 + state.h0
    h4 := state.h4 + state.h0
    orientation0 := state.orientation0
    orientation1 := state.orientation1
    orientation2 := state.orientation2
    orientation3 := state.orientation3
    orientation4 := state.orientation4
    block0 := extended0
    block1 := shifted1
    block2 := shifted2
    block3 := shifted3
    block4 := shifted4
    nontrivial0 := Nat.le_add_right_of_le state.nontrivial0
    nontrivial1 := state.nontrivial1
    nontrivial2 := state.nontrivial2
    nontrivial3 := state.nontrivial3
    nontrivial4 := state.nontrivial4
    length0 := ?_
    length1 := ?_
    length2 := ?_
    length3 := ?_
    length4 := ?_
    labelsPerm := ?_
    headsPerm := ?_
    internalDifferencesPerm := ?_
    edgeLower := ?_
    cutPositive := ?_
    cutBound := ?_
    seamPositive0 := state.seamPositive0
    seamPositive1 := Nat.add_pos_left state.seamPositive1 state.h0
    seamPositive2 := Nat.add_pos_left state.seamPositive2 state.h0
    seamPositive3 := Nat.add_pos_left state.seamPositive3 state.h0
    seamPositive4 := Nat.add_pos_left state.seamPositive4 state.h0
    admissible0 := forestSelectedAdmissible state.orientation0 state.cut state.h0
      state.admissible0
    admissible1 := forestUnselectedAdmissible state.orientation1 state.cut
      state.h0 state.h1 state.admissible1
    admissible2 := forestUnselectedAdmissible state.orientation2 state.cut
      state.h0 state.h2 state.admissible2
    admissible3 := forestUnselectedAdmissible state.orientation3 state.cut
      state.h0 state.h3 state.admissible3
    admissible4 := forestUnselectedAdmissible state.orientation4 state.cut
      state.h0 state.h4 state.admissible4
    crossing0 := forestExtendBlockCrossing state.orientation0 state.cut
      state.h0 state.seamPositive0 state.admissible0 state.crossing0 state.leaf0
    crossing1 := alphaShift_preserves_crossing state.cut state.h0 state.block1
      state.crossing1
    crossing2 := alphaShift_preserves_crossing state.cut state.h0 state.block2
      state.crossing2
    crossing3 := alphaShift_preserves_crossing state.cut state.h0 state.block3
      state.crossing3
    crossing4 := alphaShift_preserves_crossing state.cut state.h0 state.block4
      state.crossing4
    leaf0 := forestExtendBlockLast state.orientation0 state.cut state.h0
      state.seamPositive0
    leaf1 := forestShiftedLeaf state.orientation1 state.cut state.h0 state.h1
      state.seamPositive1 state.admissible1 state.leaf1
    leaf2 := forestShiftedLeaf state.orientation2 state.cut state.h0 state.h2
      state.seamPositive2 state.admissible2 state.leaf2
    leaf3 := forestShiftedLeaf state.orientation3 state.cut state.h0 state.h3
      state.seamPositive3 state.admissible3 state.leaf3
    leaf4 := forestShiftedLeaf state.orientation4 state.cut state.h0 state.h4
      state.seamPositive4 state.admissible4 state.leaf4
  }
  · simpa [extended0, forestExtendBlockLength] using
      congrArg (fun length => length + 2 * state.h0) state.length0
  · simpa [shifted1, forestShiftBlockLength] using state.length1
  · simpa [shifted2, forestShiftBlockLength] using state.length2
  · simpa [shifted3, forestShiftBlockLength] using state.length3
  · simpa [shifted4, forestShiftBlockLength] using state.length4
  · rw [totalStep]
    have moved := forestInsertFreshPerm
      (alphaShiftBlock state.cut state.h0 state.block0)
      (state.orientation0.zipper state.cut state.h0)
      (alphaShiftBlock state.cut state.h0 state.block1 ++
        alphaShiftBlock state.cut state.h0 state.block2 ++
        alphaShiftBlock state.cut state.h0 state.block3 ++
        alphaShiftBlock state.cut state.h0 state.block4)
    have movedActual :
        [extended0, shifted1, shifted2, shifted3, shifted4].flatten.Perm
          ([state.block0, state.block1, state.block2, state.block3,
              state.block4].flatten.map
                (alphaShiftValue state.cut state.h0) ++
            state.orientation0.zipper state.cut state.h0) := by
      simpa [extended0, shifted1, shifted2, shifted3, shifted4,
        forestExtendBlock_eq, alphaShiftBlock, List.map_append,
        List.append_assoc] using moved
    exact movedActual.trans labelsAssembled
  · rw [totalStep]
    have headIdentity :
        fiveBlockHeads extended0 shifted1 shifted2 shifted3 shifted4 =
          (fiveBlockHeads state.block0 state.block1 state.block2 state.block3
            state.block4).map (alphaShiftValue state.cut state.h0) := by
      simp only [fiveBlockHeads, List.map_cons, List.map_nil, extended0,
        shifted1, shifted2, shifted3, shifted4]
      rw [forestNatAtExtendBlockZero state.orientation0 state.cut state.h0
          state.block0_nonempty,
        forestNatAtShiftBlockZero state.cut state.h0 state.block1_nonempty,
        forestNatAtShiftBlockZero state.cut state.h0 state.block2_nonempty,
        forestNatAtShiftBlockZero state.cut state.h0 state.block3_nonempty,
        forestNatAtShiftBlockZero state.cut state.h0 state.block4_nonempty]
    rw [headIdentity]
    exact headsAssembled
  · rw [totalStep]
    rw [fiveBlockInternalDifferences, difference0, difference1, difference2,
      difference3, difference4]
    have moved := forestInsertFreshPerm
      ((consecutiveAbsDifferences state.block0).map
        (fun difference => difference + 2 * state.h0))
      (consecutiveAbsDifferencesFrom
        (state.orientation0.bridgeValue state.cut state.h0)
        (state.orientation0.zipper state.cut state.h0))
      ((consecutiveAbsDifferences state.block1).map
          (fun difference => difference + 2 * state.h0) ++
        (consecutiveAbsDifferences state.block2).map
          (fun difference => difference + 2 * state.h0) ++
        (consecutiveAbsDifferences state.block3).map
          (fun difference => difference + 2 * state.h0) ++
        (consecutiveAbsDifferences state.block4).map
          (fun difference => difference + 2 * state.h0))
    have movedActual :
        [ (consecutiveAbsDifferences state.block0).map
              (fun difference => difference + 2 * state.h0) ++
            consecutiveAbsDifferencesFrom
              (state.orientation0.bridgeValue state.cut state.h0)
              (state.orientation0.zipper state.cut state.h0),
          (consecutiveAbsDifferences state.block1).map
            (fun difference => difference + 2 * state.h0),
          (consecutiveAbsDifferences state.block2).map
            (fun difference => difference + 2 * state.h0),
          (consecutiveAbsDifferences state.block3).map
            (fun difference => difference + 2 * state.h0),
          (consecutiveAbsDifferences state.block4).map
            (fun difference => difference + 2 * state.h0) ].flatten.Perm
          ((fiveBlockInternalDifferences state.block0 state.block1
              state.block2 state.block3 state.block4).flatten.map
                (fun difference => difference + 2 * state.h0) ++
            consecutiveAbsDifferencesFrom
              (state.orientation0.bridgeValue state.cut state.h0)
              (state.orientation0.zipper state.cut state.h0)) := by
      simpa [fiveBlockInternalDifferences, List.map_append,
        List.append_assoc] using moved
    exact movedActual.trans differencesAssembled
  · rw [totalStep]
    exact Nat.le_add_right_of_le state.edgeLower
  · exact Nat.le_add_right_of_le state.cutPositive
  · rw [totalStep]
    have bound := state.cutBound
    change state.cut ≤ M - 5 at bound
    have lower := state.edgeLower
    change 10 ≤ M at lower
    omega

/-! ## A selected block at any of the five raw indices -/

private def mixedAlphaRotateLeft
    (state : MixedAlphaPathCoverState) : MixedAlphaPathCoverState := by
  have order :
      [state.block1, state.block2, state.block3, state.block4,
          state.block0].Perm
        [state.block0, state.block1, state.block2, state.block3,
          state.block4] := by
    simpa using (List.perm_append_comm
      (l₁ := [state.block0])
      (l₂ := [state.block1, state.block2, state.block3, state.block4])).symm
  refine {
    a0 := state.a1, a1 := state.a2, a2 := state.a3, a3 := state.a4,
    a4 := state.a0, cut := state.cut,
    h0 := state.h1, h1 := state.h2, h2 := state.h3, h3 := state.h4,
    h4 := state.h0,
    orientation0 := state.orientation1,
    orientation1 := state.orientation2,
    orientation2 := state.orientation3,
    orientation3 := state.orientation4,
    orientation4 := state.orientation0,
    block0 := state.block1, block1 := state.block2,
    block2 := state.block3, block3 := state.block4, block4 := state.block0,
    nontrivial0 := state.nontrivial1, nontrivial1 := state.nontrivial2,
    nontrivial2 := state.nontrivial3, nontrivial3 := state.nontrivial4,
    nontrivial4 := state.nontrivial0,
    length0 := state.length1, length1 := state.length2,
    length2 := state.length3, length3 := state.length4,
    length4 := state.length0,
    labelsPerm := ?_, headsPerm := ?_, internalDifferencesPerm := ?_,
    edgeLower := ?_, cutPositive := state.cutPositive, cutBound := ?_,
    seamPositive0 := state.seamPositive1,
    seamPositive1 := state.seamPositive2,
    seamPositive2 := state.seamPositive3,
    seamPositive3 := state.seamPositive4,
    seamPositive4 := state.seamPositive0,
    admissible0 := state.admissible1, admissible1 := state.admissible2,
    admissible2 := state.admissible3, admissible3 := state.admissible4,
    admissible4 := state.admissible0,
    crossing0 := state.crossing1, crossing1 := state.crossing2,
    crossing2 := state.crossing3, crossing3 := state.crossing4,
    crossing4 := state.crossing0,
    leaf0 := state.leaf1, leaf1 := state.leaf2, leaf2 := state.leaf3,
    leaf3 := state.leaf4, leaf4 := state.leaf0
  }
  · simpa [rawFiveEdgeCount, Nat.add_assoc, Nat.add_comm,
      Nat.add_left_comm] using order.flatten.trans state.labelsPerm
  · have headOrder := order.map (fun block => natAt block 0)
    simpa [fiveBlockHeads, rawFiveEdgeCount, Nat.add_assoc, Nat.add_comm,
      Nat.add_left_comm] using headOrder.trans state.headsPerm
  · have differenceOrder := order.map consecutiveAbsDifferences
    simpa [fiveBlockInternalDifferences, rawFiveEdgeCount, Nat.add_assoc,
      Nat.add_comm, Nat.add_left_comm] using
        differenceOrder.flatten.trans state.internalDifferencesPerm
  · simpa [rawFiveEdgeCount, Nat.add_assoc, Nat.add_comm,
      Nat.add_left_comm] using state.edgeLower
  · simpa [rawFiveEdgeCount, Nat.add_assoc, Nat.add_comm,
      Nat.add_left_comm] using state.cutBound

private def mixedAlphaRotateRight
    (state : MixedAlphaPathCoverState) : MixedAlphaPathCoverState := by
  have order :
      [state.block4, state.block0, state.block1, state.block2,
          state.block3].Perm
        [state.block0, state.block1, state.block2, state.block3,
          state.block4] := by
    simpa using (List.perm_append_comm
      (l₁ := [state.block4])
      (l₂ := [state.block0, state.block1, state.block2, state.block3]))
  refine {
    a0 := state.a4, a1 := state.a0, a2 := state.a1, a3 := state.a2,
    a4 := state.a3, cut := state.cut,
    h0 := state.h4, h1 := state.h0, h2 := state.h1, h3 := state.h2,
    h4 := state.h3,
    orientation0 := state.orientation4,
    orientation1 := state.orientation0,
    orientation2 := state.orientation1,
    orientation3 := state.orientation2,
    orientation4 := state.orientation3,
    block0 := state.block4, block1 := state.block0,
    block2 := state.block1, block3 := state.block2, block4 := state.block3,
    nontrivial0 := state.nontrivial4, nontrivial1 := state.nontrivial0,
    nontrivial2 := state.nontrivial1, nontrivial3 := state.nontrivial2,
    nontrivial4 := state.nontrivial3,
    length0 := state.length4, length1 := state.length0,
    length2 := state.length1, length3 := state.length2,
    length4 := state.length3,
    labelsPerm := ?_, headsPerm := ?_, internalDifferencesPerm := ?_,
    edgeLower := ?_, cutPositive := state.cutPositive, cutBound := ?_,
    seamPositive0 := state.seamPositive4,
    seamPositive1 := state.seamPositive0,
    seamPositive2 := state.seamPositive1,
    seamPositive3 := state.seamPositive2,
    seamPositive4 := state.seamPositive3,
    admissible0 := state.admissible4, admissible1 := state.admissible0,
    admissible2 := state.admissible1, admissible3 := state.admissible2,
    admissible4 := state.admissible3,
    crossing0 := state.crossing4, crossing1 := state.crossing0,
    crossing2 := state.crossing1, crossing3 := state.crossing2,
    crossing4 := state.crossing3,
    leaf0 := state.leaf4, leaf1 := state.leaf0, leaf2 := state.leaf1,
    leaf3 := state.leaf2, leaf4 := state.leaf3
  }
  · simpa [rawFiveEdgeCount, Nat.add_assoc, Nat.add_comm,
      Nat.add_left_comm] using order.flatten.trans state.labelsPerm
  · have headOrder := order.map (fun block => natAt block 0)
    simpa [fiveBlockHeads, rawFiveEdgeCount, Nat.add_assoc, Nat.add_comm,
      Nat.add_left_comm] using headOrder.trans state.headsPerm
  · have differenceOrder := order.map consecutiveAbsDifferences
    simpa [fiveBlockInternalDifferences, rawFiveEdgeCount, Nat.add_assoc,
      Nat.add_comm, Nat.add_left_comm] using
        differenceOrder.flatten.trans state.internalDifferencesPerm
  · simpa [rawFiveEdgeCount, Nat.add_assoc, Nat.add_comm,
      Nat.add_left_comm] using state.edgeLower
  · simpa [rawFiveEdgeCount, Nat.add_assoc, Nat.add_comm,
      Nat.add_left_comm] using state.cutBound

private def mixedAlphaRotateLeft2 (state : MixedAlphaPathCoverState) :=
  mixedAlphaRotateLeft (mixedAlphaRotateLeft state)

private def mixedAlphaRotateLeft3 (state : MixedAlphaPathCoverState) :=
  mixedAlphaRotateLeft (mixedAlphaRotateLeft2 state)

private def mixedAlphaRotateLeft4 (state : MixedAlphaPathCoverState) :=
  mixedAlphaRotateLeft (mixedAlphaRotateLeft3 state)

private def mixedAlphaRotateRight2 (state : MixedAlphaPathCoverState) :=
  mixedAlphaRotateRight (mixedAlphaRotateRight state)

private def mixedAlphaRotateRight3 (state : MixedAlphaPathCoverState) :=
  mixedAlphaRotateRight (mixedAlphaRotateRight2 state)

private def mixedAlphaRotateRight4 (state : MixedAlphaPathCoverState) :=
  mixedAlphaRotateRight (mixedAlphaRotateRight3 state)

private def mixedAlphaStep1 (state : MixedAlphaPathCoverState) :=
  mixedAlphaRotateRight (mixedAlphaStep0 (mixedAlphaRotateLeft state))

private def mixedAlphaStep2 (state : MixedAlphaPathCoverState) :=
  mixedAlphaRotateRight2 (mixedAlphaStep0 (mixedAlphaRotateLeft2 state))

private def mixedAlphaStep3 (state : MixedAlphaPathCoverState) :=
  mixedAlphaRotateRight3 (mixedAlphaStep0 (mixedAlphaRotateLeft3 state))

private def mixedAlphaStep4 (state : MixedAlphaPathCoverState) :=
  mixedAlphaRotateRight4 (mixedAlphaStep0 (mixedAlphaRotateLeft4 state))

/-- Apply the exact low/high zipper at an arbitrary selected raw block. -/
def MixedAlphaPathCoverState.stepAt
    (state : MixedAlphaPathCoverState) : Fin 5 → MixedAlphaPathCoverState
  | ⟨0, _⟩ => mixedAlphaStep0 state
  | ⟨1, _⟩ => mixedAlphaStep1 state
  | ⟨2, _⟩ => mixedAlphaStep2 state
  | ⟨3, _⟩ => mixedAlphaStep3 state
  | ⟨4, _⟩ => mixedAlphaStep4 state

private theorem forestFin5Cases {motive : Fin 5 → Prop}
    (case0 : motive ⟨0, by omega⟩)
    (case1 : motive ⟨1, by omega⟩)
    (case2 : motive ⟨2, by omega⟩)
    (case3 : motive ⟨3, by omega⟩)
    (case4 : motive ⟨4, by omega⟩) :
    ∀ index, motive index
  | ⟨0, _⟩ => case0
  | ⟨1, _⟩ => case1
  | ⟨2, _⟩ => case2
  | ⟨3, _⟩ => case3
  | ⟨4, _⟩ => case4

/-- The selected seam is added to the cut. -/
theorem MixedAlphaPathCoverState.stepAt_cut
    (state : MixedAlphaPathCoverState) (selected : Fin 5) :
    (state.stepAt selected).cut = state.cut + state.seamAt selected := by
  apply forestFin5Cases (index := selected) <;> rfl

/-- Exactly the selected arm grows by twice its seam. -/
theorem MixedAlphaPathCoverState.stepAt_armLengthAt
    (state : MixedAlphaPathCoverState) (selected other : Fin 5) :
    (state.stepAt selected).armLengthAt other =
      if other = selected then
        state.armLengthAt other + 2 * state.seamAt selected
      else state.armLengthAt other := by
  apply forestFin5Cases (index := selected) (motive := fun selected =>
    ∀ other, (state.stepAt selected).armLengthAt other =
      if other = selected then
        state.armLengthAt other + 2 * state.seamAt selected
      else state.armLengthAt other) <;>
    intro other <;> apply forestFin5Cases (index := other) <;>
    simp [MixedAlphaPathCoverState.stepAt,
      MixedAlphaPathCoverState.armLengthAt,
      MixedAlphaPathCoverState.seamAt, mixedAlphaStep1, mixedAlphaStep2,
      mixedAlphaStep3, mixedAlphaStep4, mixedAlphaStep0,
      mixedAlphaRotateLeft, mixedAlphaRotateRight, mixedAlphaRotateLeft2,
      mixedAlphaRotateLeft3, mixedAlphaRotateLeft4, mixedAlphaRotateRight2,
      mixedAlphaRotateRight3, mixedAlphaRotateRight4]

/-- The selected seam itself is preserved and every other seam grows by it. -/
theorem MixedAlphaPathCoverState.stepAt_seamAt
    (state : MixedAlphaPathCoverState) (selected other : Fin 5) :
    (state.stepAt selected).seamAt other =
      if other = selected then state.seamAt other
      else state.seamAt other + state.seamAt selected := by
  apply forestFin5Cases (index := selected) (motive := fun selected =>
    ∀ other, (state.stepAt selected).seamAt other =
      if other = selected then state.seamAt other
      else state.seamAt other + state.seamAt selected) <;>
    intro other <;> apply forestFin5Cases (index := other) <;>
    simp [MixedAlphaPathCoverState.stepAt,
      MixedAlphaPathCoverState.seamAt, mixedAlphaStep1, mixedAlphaStep2,
      mixedAlphaStep3, mixedAlphaStep4, mixedAlphaStep0,
      mixedAlphaRotateLeft, mixedAlphaRotateRight, mixedAlphaRotateLeft2,
      mixedAlphaRotateLeft3, mixedAlphaRotateLeft4, mixedAlphaRotateRight2,
      mixedAlphaRotateRight3, mixedAlphaRotateRight4]

/-- A zipper step never changes any block's leaf orientation. -/
theorem MixedAlphaPathCoverState.stepAt_orientationAt
    (state : MixedAlphaPathCoverState) (selected other : Fin 5) :
    (state.stepAt selected).orientationAt other = state.orientationAt other := by
  apply forestFin5Cases (index := selected) (motive := fun selected =>
    ∀ other, (state.stepAt selected).orientationAt other =
      state.orientationAt other) <;>
    intro other <;> apply forestFin5Cases (index := other) <;>
    simp [MixedAlphaPathCoverState.stepAt,
      MixedAlphaPathCoverState.orientationAt, mixedAlphaStep1,
      mixedAlphaStep2, mixedAlphaStep3, mixedAlphaStep4, mixedAlphaStep0,
      mixedAlphaRotateLeft, mixedAlphaRotateRight, mixedAlphaRotateLeft2,
      mixedAlphaRotateLeft3, mixedAlphaRotateLeft4, mixedAlphaRotateRight2,
      mixedAlphaRotateRight3, mixedAlphaRotateRight4]

theorem MixedAlphaPathCoverState.stepAt_length_selected
    (state : MixedAlphaPathCoverState) (selected : Fin 5) :
    (state.stepAt selected).armLengthAt selected =
      state.armLengthAt selected + 2 * state.seamAt selected := by
  simpa using state.stepAt_armLengthAt selected selected

theorem MixedAlphaPathCoverState.stepAt_length_other
    (state : MixedAlphaPathCoverState) (selected other : Fin 5)
    (different : other ≠ selected) :
    (state.stepAt selected).armLengthAt other = state.armLengthAt other := by
  simpa [different] using state.stepAt_armLengthAt selected other

theorem MixedAlphaPathCoverState.stepAt_seam_selected
    (state : MixedAlphaPathCoverState) (selected : Fin 5) :
    (state.stepAt selected).seamAt selected = state.seamAt selected := by
  simpa using state.stepAt_seamAt selected selected

theorem MixedAlphaPathCoverState.stepAt_seam_other
    (state : MixedAlphaPathCoverState) (selected other : Fin 5)
    (different : other ≠ selected) :
    (state.stepAt selected).seamAt other =
      state.seamAt other + state.seamAt selected := by
  simpa [different] using state.stepAt_seamAt selected other

/-! ## The LLHHL base and four-letter word semantics -/

def MixedAlphaPathCoverState.armLengths
    (state : MixedAlphaPathCoverState) : List Nat :=
  [state.a0, state.a1, state.a2, state.a3, state.a4]

def MixedAlphaPathCoverState.seams
    (state : MixedAlphaPathCoverState) : List Nat :=
  [state.h0, state.h1, state.h2, state.h3, state.h4]

def MixedAlphaPathCoverState.orientations
    (state : MixedAlphaPathCoverState) : List AlphaLeafOrientation :=
  [state.orientation0, state.orientation1, state.orientation2,
    state.orientation3, state.orientation4]

/-- Literal `J_0` cover retaining all five oriented seams. -/
def terminalJAlphaBaseState : MixedAlphaPathCoverState where
  a0 := 2
  a1 := 2
  a2 := 3
  a3 := 3
  a4 := 24
  cut := 16
  h0 := 15
  h1 := 14
  h2 := 13
  h3 := 12
  h4 := 16
  orientation0 := .low
  orientation1 := .low
  orientation2 := .high
  orientation3 := .high
  orientation4 := .low
  block0 := [31, 2]
  block1 := [30, 3]
  block2 := [33, 5, 29]
  block3 := [32, 6, 28]
  block4 := [34, 16, 17, 15, 18, 14, 19, 13, 20, 12, 21, 11,
    22, 10, 23, 9, 24, 8, 25, 4, 27, 7, 26, 1]
  nontrivial0 := by decide
  nontrivial1 := by decide
  nontrivial2 := by decide
  nontrivial3 := by decide
  nontrivial4 := by decide
  length0 := by decide
  length1 := by decide
  length2 := by decide
  length3 := by decide
  length4 := by decide
  labelsPerm := by decide
  headsPerm := by decide
  internalDifferencesPerm := by decide
  edgeLower := by decide
  cutPositive := by decide
  cutBound := by decide
  seamPositive0 := by decide
  seamPositive1 := by decide
  seamPositive2 := by decide
  seamPositive3 := by decide
  seamPositive4 := by decide
  admissible0 := by simp [AlphaLeafOrientation.lowAdmissible]
  admissible1 := by simp [AlphaLeafOrientation.lowAdmissible]
  admissible2 := trivial
  admissible3 := trivial
  admissible4 := by simp [AlphaLeafOrientation.lowAdmissible]
  crossing0 := by simp [AlphaAcrossCut, CrossesAlphaCut]
  crossing1 := by simp [AlphaAcrossCut, CrossesAlphaCut]
  crossing2 := by simp [AlphaAcrossCut, CrossesAlphaCut]
  crossing3 := by simp [AlphaAcrossCut, CrossesAlphaCut]
  crossing4 := by simp [AlphaAcrossCut, CrossesAlphaCut]
  leaf0 := by decide
  leaf1 := by decide
  leaf2 := by decide
  leaf3 := by decide
  leaf4 := by decide

theorem terminalJAlphaBaseState_orientations :
    terminalJAlphaBaseState.orientations =
      [.low, .low, .high, .high, .low] :=
  rfl

inductive TerminalJAlphaGenerator where
  | arm1
  | arm2
  | arm3
  | arm4
  deriving DecidableEq, Repr

def TerminalJAlphaGenerator.toFin : TerminalJAlphaGenerator → Fin 5
  | .arm1 => ⟨1, by omega⟩
  | .arm2 => ⟨2, by omega⟩
  | .arm3 => ⟨3, by omega⟩
  | .arm4 => ⟨4, by omega⟩

def MixedAlphaPathCoverState.step
    (state : MixedAlphaPathCoverState)
    (generator : TerminalJAlphaGenerator) : MixedAlphaPathCoverState :=
  state.stepAt generator.toFin

def terminalJAlphaRun :
    MixedAlphaPathCoverState → List TerminalJAlphaGenerator →
      MixedAlphaPathCoverState
  | state, [] => state
  | state, generator :: rest => terminalJAlphaRun (state.step generator) rest

def terminalJAlphaWordState (word : List TerminalJAlphaGenerator) :
    MixedAlphaPathCoverState :=
  terminalJAlphaRun terminalJAlphaBaseState word

@[simp] theorem terminalJAlphaRun_nil (state : MixedAlphaPathCoverState) :
    terminalJAlphaRun state [] = state := rfl

@[simp] theorem terminalJAlphaRun_cons
    (state : MixedAlphaPathCoverState) (generator : TerminalJAlphaGenerator)
    (rest : List TerminalJAlphaGenerator) :
    terminalJAlphaRun state (generator :: rest) =
      terminalJAlphaRun (state.step generator) rest := rfl

theorem terminalJAlphaWordState_closed
    (word : List TerminalJAlphaGenerator) :
    let state := terminalJAlphaWordState word
    [state.block0, state.block1, state.block2, state.block3,
      state.block4].flatten.Perm
        (canonicalRange 1
          (rawFiveEdgeCount state.a0 state.a1 state.a2 state.a3 state.a4)) := by
  exact (terminalJAlphaWordState word).labelsPerm

theorem terminalJAlphaWordState_arm0
    (word : List TerminalJAlphaGenerator) :
    (terminalJAlphaWordState word).a0 = 2 := by
  have runFixed : ∀ (state : MixedAlphaPathCoverState)
      (word : List TerminalJAlphaGenerator),
      (terminalJAlphaRun state word).a0 = state.a0 := by
    intro state word
    induction word generalizing state with
    | nil => rfl
    | cons generator rest inductionHypothesis =>
        rw [terminalJAlphaRun_cons, inductionHypothesis]
        cases generator <;> rfl
  exact runFixed terminalJAlphaBaseState word

theorem terminalJAlphaRun_arm4_metadata
    (state : MixedAlphaPathCoverState) (steps : Nat) :
    let result := terminalJAlphaRun state
      (List.replicate steps TerminalJAlphaGenerator.arm4)
    result.a0 = state.a0 ∧ result.a1 = state.a1 ∧
      result.a2 = state.a2 ∧ result.a3 = state.a3 ∧
      result.a4 = state.a4 + steps * (2 * state.h4) ∧
      result.h4 = state.h4 := by
  induction steps generalizing state with
  | zero =>
      simp only [List.replicate_zero, terminalJAlphaRun_nil, Nat.zero_mul,
        Nat.add_zero]
      simp
  | succ steps inductionHypothesis =>
      simp only [List.replicate_succ, terminalJAlphaRun_cons]
      have next := inductionHypothesis
        (state.step TerminalJAlphaGenerator.arm4)
      have step0 : (state.step TerminalJAlphaGenerator.arm4).a0 = state.a0 :=
        rfl
      have step1 : (state.step TerminalJAlphaGenerator.arm4).a1 = state.a1 :=
        rfl
      have step2 : (state.step TerminalJAlphaGenerator.arm4).a2 = state.a2 :=
        rfl
      have step3 : (state.step TerminalJAlphaGenerator.arm4).a3 = state.a3 :=
        rfl
      have step4 : (state.step TerminalJAlphaGenerator.arm4).a4 =
          state.a4 + 2 * state.h4 := by rfl
      have seam4 : (state.step TerminalJAlphaGenerator.arm4).h4 = state.h4 :=
        rfl
      rw [step0, step1, step2, step3, step4, seam4] at next
      rcases next with ⟨n0, n1, n2, n3, n4, nh4⟩
      refine ⟨n0, n1, n2, n3, ?_, nh4⟩
      simpa [Nat.succ_mul, Nat.add_assoc, Nat.add_comm,
        Nat.add_left_comm] using n4

theorem terminalJAlphaWordState_pureJ_metadata (steps : Nat) :
    (terminalJAlphaWordState
      (List.replicate steps TerminalJAlphaGenerator.arm4)).armLengths =
        [2, 2, 3, 3, 24 + 32 * steps] := by
  have metadata := terminalJAlphaRun_arm4_metadata terminalJAlphaBaseState steps
  rcases metadata with ⟨h0, h1, h2, h3, h4, _seam⟩
  change [
    (terminalJAlphaRun terminalJAlphaBaseState
      (List.replicate steps TerminalJAlphaGenerator.arm4)).a0,
    (terminalJAlphaRun terminalJAlphaBaseState
      (List.replicate steps TerminalJAlphaGenerator.arm4)).a1,
    (terminalJAlphaRun terminalJAlphaBaseState
      (List.replicate steps TerminalJAlphaGenerator.arm4)).a2,
    (terminalJAlphaRun terminalJAlphaBaseState
      (List.replicate steps TerminalJAlphaGenerator.arm4)).a3,
    (terminalJAlphaRun terminalJAlphaBaseState
      (List.replicate steps TerminalJAlphaGenerator.arm4)).a4] = _
  rw [h0, h1, h2, h3, h4]
  simp [terminalJAlphaBaseState]
  omega

/-! ## Canonical whole-block sorting -/

structure MixedAlphaArm where
  length : Nat
  block : List Nat
  blockLength : block.length = length
  nontrivial : 2 ≤ length

def MixedAlphaPathCoverState.arms
    (state : MixedAlphaPathCoverState) : List MixedAlphaArm :=
  [ { length := state.a0, block := state.block0,
      blockLength := state.length0, nontrivial := state.nontrivial0 },
    { length := state.a1, block := state.block1,
      blockLength := state.length1, nontrivial := state.nontrivial1 },
    { length := state.a2, block := state.block2,
      blockLength := state.length2, nontrivial := state.nontrivial2 },
    { length := state.a3, block := state.block3,
      blockLength := state.length3, nontrivial := state.nontrivial3 },
    { length := state.a4, block := state.block4,
      blockLength := state.length4, nontrivial := state.nontrivial4 } ]

def mixedAlphaArmLE (left right : MixedAlphaArm) : Bool :=
  decide (left.length ≤ right.length)

def MixedAlphaPathCoverState.sortedArms
    (state : MixedAlphaPathCoverState) : List MixedAlphaArm :=
  state.arms.mergeSort mixedAlphaArmLE

theorem MixedAlphaPathCoverState.sortedArms_perm
    (state : MixedAlphaPathCoverState) :
    state.sortedArms.Perm state.arms := by
  exact List.mergeSort_perm state.arms mixedAlphaArmLE

theorem MixedAlphaPathCoverState.sortedArms_pairwise
    (state : MixedAlphaPathCoverState) :
    state.sortedArms.Pairwise
      (fun left right => left.length ≤ right.length) := by
  have sortedBoolean := List.pairwise_mergeSort
    (le := mixedAlphaArmLE)
    (fun left middle right leftMiddle middleRight => by
      simp only [mixedAlphaArmLE, decide_eq_true_eq] at leftMiddle middleRight ⊢
      exact Nat.le_trans leftMiddle middleRight)
    (fun left right => by
      simp only [mixedAlphaArmLE, Bool.or_eq_true, decide_eq_true_eq]
      exact Nat.le_total left.length right.length)
    state.arms
  simpa [MixedAlphaPathCoverState.sortedArms, mixedAlphaArmLE] using
    sortedBoolean

private theorem mixedAlphaSortedArms_length
    (state : MixedAlphaPathCoverState) : state.sortedArms.length = 5 := by
  rw [state.sortedArms_perm.length_eq]
  rfl

private theorem mixedAlphaArmBlocks_perm
    (state : MixedAlphaPathCoverState) :
    (state.sortedArms.map MixedAlphaArm.block).Perm
      [state.block0, state.block1, state.block2, state.block3,
        state.block4] := by
  simpa [MixedAlphaPathCoverState.arms] using
    state.sortedArms_perm.map MixedAlphaArm.block

private theorem mixedAlphaSortedEdgeCount
    (state : MixedAlphaPathCoverState)
    (arm0 arm1 arm2 arm3 arm4 : MixedAlphaArm)
    (sortedShape : state.sortedArms = [arm0, arm1, arm2, arm3, arm4]) :
    rawFiveEdgeCount arm0.length arm1.length arm2.length arm3.length
        arm4.length =
      rawFiveEdgeCount state.a0 state.a1 state.a2 state.a3 state.a4 := by
  have blockOrder := mixedAlphaArmBlocks_perm state
  rw [sortedShape] at blockOrder
  simp only [List.map_cons, List.map_nil] at blockOrder
  have flattenedLength := blockOrder.flatten.length_eq
  simp only [List.flatten_cons, List.flatten_nil, List.append_nil,
    List.length_append] at flattenedLength
  have length0 := arm0.blockLength
  have length1 := arm1.blockLength
  have length2 := arm2.blockLength
  have length3 := arm3.blockLength
  have length4 := arm4.blockLength
  have rawLength0 := state.length0
  have rawLength1 := state.length1
  have rawLength2 := state.length2
  have rawLength3 := state.length3
  have rawLength4 := state.length4
  simp only [rawFiveEdgeCount]
  omega

private def mixedAlphaReorderedCover
    (state : MixedAlphaPathCoverState) (spider : FiveArmSpider)
    (block0 block1 block2 block3 block4 : List Nat)
    (blockOrder :
      [block0, block1, block2, block3, block4].Perm
        [state.block0, state.block1, state.block2, state.block3,
          state.block4])
    (edgeCount : spider.edgeCount =
      rawFiveEdgeCount state.a0 state.a1 state.a2 state.a3 state.a4)
    (length0 : block0.length = spider.l0)
    (length1 : block1.length = spider.l1)
    (length2 : block2.length = spider.l2)
    (length3 : block3.length = spider.l3)
    (length4 : block4.length = spider.l4) :
    TopFivePathCoverData spider where
  block0 := block0
  block1 := block1
  block2 := block2
  block3 := block3
  block4 := block4
  length0 := length0
  length1 := length1
  length2 := length2
  length3 := length3
  length4 := length4
  labelsPerm := by
    rw [edgeCount]
    exact blockOrder.flatten.trans state.labelsPerm
  headsPerm := by
    rw [edgeCount]
    have headOrder := blockOrder.map (fun block => natAt block 0)
    simpa [fiveBlockHeads] using headOrder.trans state.headsPerm
  internalDifferencesPerm := by
    rw [edgeCount]
    have differenceOrder := blockOrder.map consecutiveAbsDifferences
    simpa [fiveBlockInternalDifferences] using
      differenceOrder.flatten.trans state.internalDifferencesPerm

structure MixedAlphaSortedInterpretation
    (state : MixedAlphaPathCoverState) where
  spider : FiveArmSpider
  block0 : List Nat
  block1 : List Nat
  block2 : List Nat
  block3 : List Nat
  block4 : List Nat
  blockOrder :
    [block0, block1, block2, block3, block4].Perm
      [state.block0, state.block1, state.block2, state.block3, state.block4]
  edgeCount : spider.edgeCount =
    rawFiveEdgeCount state.a0 state.a1 state.a2 state.a3 state.a4
  length0 : block0.length = spider.l0
  length1 : block1.length = spider.l1
  length2 : block2.length = spider.l2
  length3 : block3.length = spider.l3
  length4 : block4.length = spider.l4

def MixedAlphaSortedInterpretation.cover
    {state : MixedAlphaPathCoverState}
    (interpretation : MixedAlphaSortedInterpretation state) :
    TopFivePathCoverData interpretation.spider :=
  mixedAlphaReorderedCover state interpretation.spider
    interpretation.block0 interpretation.block1 interpretation.block2
    interpretation.block3 interpretation.block4 interpretation.blockOrder
    interpretation.edgeCount interpretation.length0 interpretation.length1
    interpretation.length2 interpretation.length3 interpretation.length4

private def mixedAlphaInterpretationOfFive
    (state : MixedAlphaPathCoverState)
    (arm0 arm1 arm2 arm3 arm4 : MixedAlphaArm)
    (sortedShape : state.sortedArms = [arm0, arm1, arm2, arm3, arm4])
    (ordered01 : arm0.length ≤ arm1.length)
    (ordered12 : arm1.length ≤ arm2.length)
    (ordered23 : arm2.length ≤ arm3.length)
    (ordered34 : arm3.length ≤ arm4.length) :
    MixedAlphaSortedInterpretation state := by
  let spider := alphaProfileSpider
    arm0.length arm1.length arm2.length arm3.length arm4.length
    arm0.nontrivial arm1.nontrivial arm2.nontrivial arm3.nontrivial
    arm4.nontrivial ordered01 ordered12 ordered23 ordered34
  refine {
    spider := spider
    block0 := arm0.block
    block1 := arm1.block
    block2 := arm2.block
    block3 := arm3.block
    block4 := arm4.block
    blockOrder := ?_
    edgeCount := ?_
    length0 := ?_
    length1 := ?_
    length2 := ?_
    length3 := ?_
    length4 := ?_
  }
  · have blocks := mixedAlphaArmBlocks_perm state
    rw [sortedShape] at blocks
    simpa using blocks
  · have count := mixedAlphaSortedEdgeCount state arm0 arm1 arm2 arm3 arm4
      sortedShape
    simpa [spider, alphaProfileSpider, FiveArmSpider.edgeCount,
      FiveArmSpider.armLengths, rawFiveEdgeCount] using count
  · simpa [spider, alphaProfileSpider] using arm0.blockLength
  · simpa [spider, alphaProfileSpider] using arm1.blockLength
  · simpa [spider, alphaProfileSpider] using arm2.blockLength
  · simpa [spider, alphaProfileSpider] using arm3.blockLength
  · simpa [spider, alphaProfileSpider] using arm4.blockLength

def MixedAlphaPathCoverState.sortedInterpretation
    (state : MixedAlphaPathCoverState) : MixedAlphaSortedInterpretation state := by
  have lengthFive := mixedAlphaSortedArms_length state
  have sorted := state.sortedArms_pairwise
  generalize shape : state.sortedArms = arms at lengthFive sorted
  cases arms with
  | nil => simp at lengthFive
  | cons arm0 tail0 =>
      cases tail0 with
      | nil => simp at lengthFive
      | cons arm1 tail1 =>
          cases tail1 with
          | nil => simp at lengthFive
          | cons arm2 tail2 =>
              cases tail2 with
              | nil => simp at lengthFive
              | cons arm3 tail3 =>
                  cases tail3 with
                  | nil => simp at lengthFive
                  | cons arm4 tail4 =>
                      cases tail4 with
                      | nil =>
                          simp only [List.pairwise_cons, List.mem_cons,
                            List.not_mem_nil, or_false, forall_eq_or_imp,
                            forall_eq] at sorted
                          exact mixedAlphaInterpretationOfFive state
                            arm0 arm1 arm2 arm3 arm4 shape
                            sorted.1.1 sorted.2.1.1 sorted.2.2.1.1
                            sorted.2.2.2.1
                      | cons arm5 tail5 => simp at lengthFive

def MixedAlphaPathCoverState.sortedSpider
    (state : MixedAlphaPathCoverState) : FiveArmSpider :=
  state.sortedInterpretation.spider

def MixedAlphaPathCoverState.sortedCover
    (state : MixedAlphaPathCoverState) :
    TopFivePathCoverData state.sortedSpider :=
  state.sortedInterpretation.cover

theorem MixedAlphaPathCoverState.topFivePathCover_sorted
    (state : MixedAlphaPathCoverState) : TopFivePathCover state.sortedSpider :=
  ⟨state.sortedCover⟩

theorem MixedAlphaPathCoverState.hubZeroGraceful_sorted
    (state : MixedAlphaPathCoverState) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful state.sortedSpider certificate :=
  topFivePathCover_implies_hubZeroGraceful state.topFivePathCover_sorted

/-- Every finite word over blocks one through four has an exact sorted cover. -/
theorem topFivePathCover_terminalJAlphaWord
    (word : List TerminalJAlphaGenerator) :
    TopFivePathCover (terminalJAlphaWordState word).sortedSpider :=
  (terminalJAlphaWordState word).topFivePathCover_sorted

/-- Every finite terminal-J alpha word is hub-zero graceful after sorting. -/
theorem terminalJAlphaWord_hubZeroGraceful
    (word : List TerminalJAlphaGenerator) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful
        (terminalJAlphaWordState word).sortedSpider certificate :=
  (terminalJAlphaWordState word).hubZeroGraceful_sorted

end ProofGraphSpiderUniversal
