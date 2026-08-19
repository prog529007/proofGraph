import ProofGraphSpiderUniversal.TopFiveZipper

/-!
# All five alpha-zipper generators

This module completes the four low-seam generators left open by
`TopFiveZipper`.  It also gives exact iteration on each generator and raw
finite-word semantics for the full branching recurrence.  Whole-block sorted
interpretations are promoted for the four new simple rays; together with the
inherited fifth ray, this covers all five one-generator families.

No statement here covers the residual as a whole, identifies the generated
family with the entire residual, or proves the universal spider theorem.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Local assembly lemmas

The original module deliberately kept its constructor internals private.
The low generator needs the same elementary label, difference, and append
bookkeeping, so the small kernel is repeated here under round-seven names.
-/

private theorem zipperAllPermOfNodupSubsetLength :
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
        zipperAllPermOfNodupSubsetLength tailNodup erasedNodup tailSubset
          erasedLength.symm
      exact (tailPermutation.cons head).trans
        (List.perm_cons_erase headInRight).symm

private theorem zipperAllShiftValue_low (cut half value : Nat)
    (low : value ≤ cut) : alphaShiftValue cut half value = value := by
  simp [alphaShiftValue, low]

private theorem zipperAllShiftValue_high (cut half value : Nat)
    (high : cut < value) : alphaShiftValue cut half value = value + 2 * half := by
  simp [alphaShiftValue, Nat.not_le.mpr high]

private theorem zipperAllShiftValue_injective (cut half : Nat) :
    Function.Injective (alphaShiftValue cut half) := by
  intro left right equal
  by_cases leftLow : left ≤ cut
  · rw [zipperAllShiftValue_low cut half left leftLow] at equal
    by_cases rightLow : right ≤ cut
    · simpa [zipperAllShiftValue_low cut half right rightLow] using equal
    · rw [zipperAllShiftValue_high cut half right
        (Nat.lt_of_not_ge rightLow)] at equal
      omega
  · rw [zipperAllShiftValue_high cut half left
      (Nat.lt_of_not_ge leftLow)] at equal
    by_cases rightLow : right ≤ cut
    · rw [zipperAllShiftValue_low cut half right rightLow] at equal
      omega
    · rw [zipperAllShiftValue_high cut half right
        (Nat.lt_of_not_ge rightLow)] at equal
      omega

private theorem zipperAllShiftedLabelsAppendPerm
    (M cut half : Nat) (cutBound : cut ≤ M)
    {old zipper : List Nat}
    (oldPerm : old.Perm (canonicalRange 1 M))
    (zipperPerm : zipper.Perm (canonicalRange (cut + 1) (2 * half))) :
    (old.map (alphaShiftValue cut half) ++ zipper).Perm
      (canonicalRange 1 (M + 2 * half)) := by
  have oldNodup : old.Nodup :=
    (oldPerm.nodup_iff).mpr (canonicalRange_nodup 1 M)
  have shiftedNodup : (old.map (alphaShiftValue cut half)).Nodup :=
    List.Pairwise.map (alphaShiftValue cut half)
      (fun left right notEqual equal =>
        notEqual (zipperAllShiftValue_injective cut half equal)) oldNodup
  have zipperNodup : zipper.Nodup :=
    (zipperPerm.nodup_iff).mpr
      (canonicalRange_nodup (cut + 1) (2 * half))
  have disjoint : ∀ value ∈ old.map (alphaShiftValue cut half),
      ∀ fresh ∈ zipper, value ≠ fresh := by
    intro value valueIn fresh freshIn equal
    obtain ⟨original, _originalIn, rfl⟩ := List.mem_map.mp valueIn
    have freshCanonical := zipperPerm.mem_iff.mp freshIn
    have freshBounds := exactRange_value_bounds
      (canonicalRange_exact (cut + 1) (2 * half)) freshCanonical
    by_cases low : original ≤ cut
    · rw [zipperAllShiftValue_low cut half original low] at equal
      omega
    · rw [zipperAllShiftValue_high cut half original
        (Nat.lt_of_not_ge low)] at equal
      omega
  have constructedNodup :
      (old.map (alphaShiftValue cut half) ++ zipper).Nodup :=
    List.nodup_append.mpr ⟨shiftedNodup, zipperNodup, disjoint⟩
  apply zipperAllPermOfNodupSubsetLength constructedNodup
    (canonicalRange_nodup 1 (M + 2 * half))
  · intro value valueIn
    simp only [List.mem_append, List.mem_map] at valueIn
    simp only [canonicalRange, List.mem_map, List.mem_range]
    rcases valueIn with ⟨original, originalIn, rfl⟩ | freshIn
    · have originalCanonical := oldPerm.mem_iff.mp originalIn
      have originalBounds := exactRange_value_bounds
        (canonicalRange_exact 1 M) originalCanonical
      by_cases low : original ≤ cut
      · rw [zipperAllShiftValue_low cut half original low]
        exact ⟨original - 1, by omega, by omega⟩
      · rw [zipperAllShiftValue_high cut half original
          (Nat.lt_of_not_ge low)]
        exact ⟨original + 2 * half - 1, by omega, by omega⟩
    · have freshCanonical := zipperPerm.mem_iff.mp freshIn
      have freshBounds := exactRange_value_bounds
        (canonicalRange_exact (cut + 1) (2 * half)) freshCanonical
      exact ⟨value - 1, by omega, by omega⟩
  · simp only [List.length_append, List.length_map]
    rw [oldPerm.length_eq, zipperPerm.length_eq, canonicalRange_length,
      canonicalRange_length, canonicalRange_length]

private theorem zipperAllShiftHeadsPerm
    (M cut half : Nat) (edgeLower : 10 ≤ M) (cutBound : cut ≤ M - 5)
    {heads : List Nat}
    (headsPerm : heads.Perm (canonicalRange (M - 4) 5)) :
    (heads.map (alphaShiftValue cut half)).Perm
      (canonicalRange (M + 2 * half - 4) 5) := by
  have headsNodup : heads.Nodup :=
    (headsPerm.nodup_iff).mpr (canonicalRange_nodup (M - 4) 5)
  have mappedNodup : (heads.map (alphaShiftValue cut half)).Nodup :=
    List.Pairwise.map (alphaShiftValue cut half)
      (fun left right notEqual equal =>
        notEqual (zipperAllShiftValue_injective cut half equal)) headsNodup
  apply zipperAllPermOfNodupSubsetLength mappedNodup
    (canonicalRange_nodup (M + 2 * half - 4) 5)
  · intro value valueIn
    obtain ⟨head, headIn, rfl⟩ := List.mem_map.mp valueIn
    have headCanonical := headsPerm.mem_iff.mp headIn
    have headBounds := exactRange_value_bounds
      (canonicalRange_exact (M - 4) 5) headCanonical
    rw [zipperAllShiftValue_high cut half head (by omega)]
    simp only [canonicalRange, List.mem_map, List.mem_range]
    exact ⟨head + 2 * half - (M + 2 * half - 4), by omega, by omega⟩
  · simp only [List.length_map]
    rw [headsPerm.length_eq, canonicalRange_length, canonicalRange_length]

private theorem zipperAllRaisedDifferencesAppendPerm
    (M half : Nat) (edgeLower : 10 ≤ M)
    {old fresh : List Nat}
    (oldPerm : old.Perm (canonicalRange 1 (M - 5)))
    (freshPerm : fresh.Perm (canonicalRange 1 (2 * half))) :
    (old.map (fun difference => difference + 2 * half) ++ fresh).Perm
      (canonicalRange 1 (M + 2 * half - 5)) := by
  have raised := oldPerm.map (fun difference => difference + 2 * half)
  rw [canonicalRange_map_add (2 * half) 1 (M - 5)] at raised
  have combined := raised.append freshPerm
  have swapped :
      (canonicalRange (1 + 2 * half) (M - 5) ++
          canonicalRange 1 (2 * half)).Perm
        (canonicalRange 1 (2 * half) ++
          canonicalRange (1 + 2 * half) (M - 5)) :=
    List.perm_append_comm
  have joined := canonicalRange_append 1 (2 * half) (M - 5)
  exact combined.trans <| swapped.trans <| by
    simpa [show 2 * half + (M - 5) = M + 2 * half - 5 by omega] using
      List.Perm.of_eq joined

private theorem zipperAllInsertFreshPerm (before fresh after : List Nat) :
    (before ++ fresh ++ after).Perm ((before ++ after) ++ fresh) := by
  have swapped := List.perm_append_comm (l₁ := fresh) (l₂ := after)
  simpa [List.append_assoc] using swapped.append_left before

private theorem zipperAllDifferencesFromAppend (previous : Nat) :
    ∀ left right : List Nat,
      consecutiveAbsDifferencesFrom previous (left ++ right) =
        consecutiveAbsDifferencesFrom previous left ++
          consecutiveAbsDifferencesFrom (left.getLast?.getD previous) right
  | [], right => by simp [consecutiveAbsDifferencesFrom]
  | next :: rest, right => by
      simp only [List.cons_append, consecutiveAbsDifferencesFrom,
        List.cons_append]
      rw [zipperAllDifferencesFromAppend next rest right]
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

private theorem zipperAllDifferencesAppendFromLast
    {left : List Nat} (right : List Nat) {last : Nat}
    (leftLast : left.getLast? = some last) :
    consecutiveAbsDifferences (left ++ right) =
      consecutiveAbsDifferences left ++
        consecutiveAbsDifferencesFrom last right := by
  cases left with
  | nil => simp at leftLast
  | cons head tail =>
      simp only [consecutiveAbsDifferences, List.cons_append]
      rw [zipperAllDifferencesFromAppend]
      simp only [List.getLast?_cons] at leftLast
      have endpointIdentity : tail.getLast?.getD head = last :=
        Option.some.inj leftLast
      rw [endpointIdentity]

private theorem zipperAllAcrossCutAppendOfEnds
    (cut : Nat) : ∀ {left right : List Nat} {last first : Nat},
      AlphaAcrossCut cut left → AlphaAcrossCut cut right →
      left.getLast? = some last → right.head? = some first →
      CrossesAlphaCut cut last first →
      AlphaAcrossCut cut (left ++ right)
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
        zipperAllAcrossCutAppendOfEnds cut leftCrossing.2 rightCrossing
          leftLast rightHead bridge⟩

private theorem zipperAllLowZipperHead
    (cut half : Nat) (positive : 0 < half) :
    (alphaLowZipper cut half).head? = some (cut + half + 1) := by
  cases half with
  | zero => omega
  | succ half =>
      simp [alphaLowZipper, alphaLowOffsets, alphaLowOffsetPairs]
      omega

private theorem zipperAllLowOffsetPairsLast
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

private theorem zipperAllLowZipperLast
    (cut half : Nat) (positive : 0 < half) :
    (alphaLowZipper cut half).getLast? = some (cut + 1) := by
  rw [alphaLowZipper, alphaLowOffsets, List.getLast?_map,
    zipperAllLowOffsetPairsLast half (half + 1) half positive (by omega)]
  simp

private theorem zipperAllShiftBlockLast
    {cut half last : Nat} {block : List Nat}
    (lastValue : block.getLast? = some last) :
    (alphaShiftBlock cut half block).getLast? =
      some (alphaShiftValue cut half last) := by
  rw [alphaShiftBlock, List.getLast?_map, lastValue]
  rfl

private theorem zipperAllNatAtShiftBlockZero
    (cut half : Nat) {block : List Nat} (nonempty : block ≠ []) :
    natAt (alphaShiftBlock cut half block) 0 =
      alphaShiftValue cut half (natAt block 0) := by
  cases block with
  | nil => exact (nonempty rfl).elim
  | cons head tail => rfl

private theorem zipperAllNatAtLowExtendBlockZero
    (cut half : Nat) {block : List Nat} (nonempty : block ≠ []) :
    natAt (alphaLowExtendBlock cut half block) 0 =
      alphaShiftValue cut half (natAt block 0) := by
  cases block with
  | nil => exact (nonempty rfl).elim
  | cons head tail => rfl

private theorem zipperAllShiftBlockLength
    (cut half : Nat) (block : List Nat) :
    (alphaShiftBlock cut half block).length = block.length := by
  simp [alphaShiftBlock]

private theorem zipperAllLowExtendBlockLength
    (cut half : Nat) (block : List Nat) :
    (alphaLowExtendBlock cut half block).length = block.length + 2 * half := by
  have zipperLength := (alphaLowZipper_perm cut half).length_eq
  simp only [alphaLowExtendBlock, List.length_append,
    zipperAllShiftBlockLength]
  rw [zipperLength, canonicalRange_length]

private theorem zipperAllLowExtendBlockDifferences
    (cut half : Nat) {block : List Nat}
    (positive : 0 < half) (bounded : half ≤ cut)
    (crossing : AlphaAcrossCut cut block)
    (leaf : block.getLast? = some (cut + 1 - half)) :
    consecutiveAbsDifferences (alphaLowExtendBlock cut half block) =
      (consecutiveAbsDifferences block).map
          (fun difference => difference + 2 * half) ++
        consecutiveAbsDifferencesFrom (cut + 1 - half)
          (alphaLowZipper cut half) := by
  have leafLow : cut + 1 - half ≤ cut := by omega
  have shiftedLast : (alphaShiftBlock cut half block).getLast? =
      some (cut + 1 - half) := by
    rw [zipperAllShiftBlockLast leaf,
      zipperAllShiftValue_low cut half (cut + 1 - half) leafLow]
  rw [alphaLowExtendBlock,
    zipperAllDifferencesAppendFromLast (alphaLowZipper cut half) shiftedLast,
    alphaShift_differences cut half block crossing]

private theorem zipperAllLowExtendBlockCrossing
    (cut half : Nat) {block : List Nat}
    (positive : 0 < half) (bounded : half ≤ cut)
    (crossing : AlphaAcrossCut cut block)
    (leaf : block.getLast? = some (cut + 1 - half)) :
    AlphaAcrossCut (cut + half) (alphaLowExtendBlock cut half block) := by
  have leafLow : cut + 1 - half ≤ cut := by omega
  have shiftedLast : (alphaShiftBlock cut half block).getLast? =
      some (cut + 1 - half) := by
    rw [zipperAllShiftBlockLast leaf,
      zipperAllShiftValue_low cut half (cut + 1 - half) leafLow]
  exact zipperAllAcrossCutAppendOfEnds (cut + half)
    (alphaShift_preserves_crossing cut half block crossing)
    (alphaLowZipper_crossing cut half) shiftedLast
    (zipperAllLowZipperHead cut half positive) (Or.inl (by omega))

private theorem zipperAllBlockNonempty
    {a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 : Nat}
    (_data : AlphaTopFivePathCoverData a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4)
    {block : List Nat} {leaf : Nat}
    (leafValue : block.getLast? = some leaf) : block ≠ [] := by
  intro empty
  rw [empty] at leafValue
  simp at leafValue

/-! ## The first low-seam generator -/

/-- Append the exact low zipper to block zero. -/
def alphaTopFive_step0
    {a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 : Nat}
    (data : AlphaTopFivePathCoverData
      a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4) :
    AlphaTopFivePathCoverData
      (a0 + 2 * h0) a1 a2 a3 a4 (cut + h0)
      h0 (h1 + h0) (h2 + h0) (h3 + h0) (h4 + h0) := by
  let M := rawFiveEdgeCount a0 a1 a2 a3 a4
  let extended0 := alphaLowExtendBlock cut h0 data.block0
  let shifted1 := alphaShiftBlock cut h0 data.block1
  let shifted2 := alphaShiftBlock cut h0 data.block2
  let shifted3 := alphaShiftBlock cut h0 data.block3
  let shifted4 := alphaShiftBlock cut h0 data.block4
  have totalStep :
      rawFiveEdgeCount (a0 + 2 * h0) a1 a2 a3 a4 = M + 2 * h0 := by
    simp [M, rawFiveEdgeCount]
    omega
  have labelsAssembled := zipperAllShiftedLabelsAppendPerm M cut h0
    (by
      have bound := data.cutBound
      dsimp [M]
      omega)
    data.labelsPerm (alphaLowZipper_perm cut h0)
  have headsAssembled := zipperAllShiftHeadsPerm M cut h0
    (by simpa [M] using data.edgeLower) (by simpa [M] using data.cutBound)
    data.headsPerm
  have difference0 := zipperAllLowExtendBlockDifferences cut h0
    data.seamPositive0 data.lowBound0 data.crossing0 data.leaf0
  have difference1 := alphaShift_differences cut h0 data.block1 data.crossing1
  have difference2 := alphaShift_differences cut h0 data.block2 data.crossing2
  have difference3 := alphaShift_differences cut h0 data.block3 data.crossing3
  have difference4 := alphaShift_differences cut h0 data.block4 data.crossing4
  have freshDifferences := alphaLowZipper_differences_perm cut h0
    data.seamPositive0 data.lowBound0
  have differencesAssembled := zipperAllRaisedDifferencesAppendPerm M h0
    (by simpa [M] using data.edgeLower) data.internalDifferencesPerm
    freshDifferences
  refine {
    block0 := extended0
    block1 := shifted1
    block2 := shifted2
    block3 := shifted3
    block4 := shifted4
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
    seamPositive0 := data.seamPositive0
    seamPositive1 := ?_
    seamPositive2 := ?_
    seamPositive3 := ?_
    seamPositive4 := ?_
    lowBound0 := ?_
    lowBound1 := ?_
    lowBound2 := ?_
    lowBound3 := ?_
    crossing0 := zipperAllLowExtendBlockCrossing cut h0
      data.seamPositive0 data.lowBound0 data.crossing0 data.leaf0
    crossing1 := alphaShift_preserves_crossing cut h0 data.block1 data.crossing1
    crossing2 := alphaShift_preserves_crossing cut h0 data.block2 data.crossing2
    crossing3 := alphaShift_preserves_crossing cut h0 data.block3 data.crossing3
    crossing4 := alphaShift_preserves_crossing cut h0 data.block4 data.crossing4
    leaf0 := ?_
    leaf1 := ?_
    leaf2 := ?_
    leaf3 := ?_
    leaf4 := ?_
  }
  · simpa [extended0, zipperAllLowExtendBlockLength] using
      congrArg (fun length => length + 2 * h0) data.length0
  · simpa [shifted1, zipperAllShiftBlockLength] using data.length1
  · simpa [shifted2, zipperAllShiftBlockLength] using data.length2
  · simpa [shifted3, zipperAllShiftBlockLength] using data.length3
  · simpa [shifted4, zipperAllShiftBlockLength] using data.length4
  · rw [totalStep]
    have moved := zipperAllInsertFreshPerm
      (alphaShiftBlock cut h0 data.block0) (alphaLowZipper cut h0)
      (alphaShiftBlock cut h0 data.block1 ++
        alphaShiftBlock cut h0 data.block2 ++
        alphaShiftBlock cut h0 data.block3 ++
        alphaShiftBlock cut h0 data.block4)
    have movedActual :
        [extended0, shifted1, shifted2, shifted3, shifted4].flatten.Perm
          ([data.block0, data.block1, data.block2, data.block3,
              data.block4].flatten.map (alphaShiftValue cut h0) ++
            alphaLowZipper cut h0) := by
      simpa [extended0, shifted1, shifted2, shifted3, shifted4,
        alphaShiftBlock, alphaLowExtendBlock, List.map_append,
        List.append_assoc] using moved
    exact movedActual.trans labelsAssembled
  · rw [totalStep]
    have headIdentity :
        fiveBlockHeads extended0 shifted1 shifted2 shifted3 shifted4 =
          (fiveBlockHeads data.block0 data.block1 data.block2 data.block3
            data.block4).map (alphaShiftValue cut h0) := by
      simp only [fiveBlockHeads, List.map_cons, List.map_nil, extended0,
        shifted1, shifted2, shifted3, shifted4]
      rw [zipperAllNatAtLowExtendBlockZero cut h0
          (zipperAllBlockNonempty data data.leaf0),
        zipperAllNatAtShiftBlockZero cut h0
          (zipperAllBlockNonempty data data.leaf1),
        zipperAllNatAtShiftBlockZero cut h0
          (zipperAllBlockNonempty data data.leaf2),
        zipperAllNatAtShiftBlockZero cut h0
          (zipperAllBlockNonempty data data.leaf3),
        zipperAllNatAtShiftBlockZero cut h0
          (zipperAllBlockNonempty data data.leaf4)]
    rw [headIdentity]
    exact headsAssembled
  · rw [totalStep]
    rw [fiveBlockInternalDifferences, difference0, difference1, difference2,
      difference3, difference4]
    have moved := zipperAllInsertFreshPerm
      ((consecutiveAbsDifferences data.block0).map
        (fun difference => difference + 2 * h0))
      (consecutiveAbsDifferencesFrom (cut + 1 - h0)
        (alphaLowZipper cut h0))
      ((consecutiveAbsDifferences data.block1).map
          (fun difference => difference + 2 * h0) ++
        (consecutiveAbsDifferences data.block2).map
          (fun difference => difference + 2 * h0) ++
        (consecutiveAbsDifferences data.block3).map
          (fun difference => difference + 2 * h0) ++
        (consecutiveAbsDifferences data.block4).map
          (fun difference => difference + 2 * h0))
    have movedActual :
        [(consecutiveAbsDifferences data.block0).map
              (fun difference => difference + 2 * h0) ++
            consecutiveAbsDifferencesFrom (cut + 1 - h0)
              (alphaLowZipper cut h0),
          (consecutiveAbsDifferences data.block1).map
            (fun difference => difference + 2 * h0),
          (consecutiveAbsDifferences data.block2).map
            (fun difference => difference + 2 * h0),
          (consecutiveAbsDifferences data.block3).map
            (fun difference => difference + 2 * h0),
          (consecutiveAbsDifferences data.block4).map
            (fun difference => difference + 2 * h0)].flatten.Perm
          ((fiveBlockInternalDifferences data.block0 data.block1 data.block2
              data.block3 data.block4).flatten.map
                (fun difference => difference + 2 * h0) ++
            consecutiveAbsDifferencesFrom (cut + 1 - h0)
              (alphaLowZipper cut h0)) := by
      simpa [fiveBlockInternalDifferences, List.map_append,
        List.append_assoc] using moved
    exact movedActual.trans differencesAssembled
  · rw [totalStep]
    exact Nat.le_add_right_of_le data.edgeLower
  · exact Nat.le_add_right_of_le data.cutPositive
  · rw [totalStep]
    have bound := data.cutBound
    change cut ≤ M - 5 at bound
    have lower := data.edgeLower
    change 10 ≤ M at lower
    omega
  · exact Nat.add_pos_left data.seamPositive1 h0
  · exact Nat.add_pos_left data.seamPositive2 h0
  · exact Nat.add_pos_left data.seamPositive3 h0
  · exact Nat.add_pos_left data.seamPositive4 h0
  · exact Nat.le_add_right_of_le data.lowBound0
  · exact Nat.add_le_add_right data.lowBound1 h0
  · exact Nat.add_le_add_right data.lowBound2 h0
  · exact Nat.add_le_add_right data.lowBound3 h0
  · simp only [extended0, alphaLowExtendBlock, List.getLast?_append]
    rw [zipperAllLowZipperLast cut h0 data.seamPositive0]
    simp only [Option.some_or]
    congr 1
    omega
  · have leafLow : cut + 1 - h1 ≤ cut := by
      have := data.seamPositive1
      omega
    simp only [shifted1]
    rw [zipperAllShiftBlockLast data.leaf1,
      zipperAllShiftValue_low cut h0 (cut + 1 - h1) leafLow]
    congr 1
    have := data.lowBound1
    omega
  · have leafLow : cut + 1 - h2 ≤ cut := by
      have := data.seamPositive2
      omega
    simp only [shifted2]
    rw [zipperAllShiftBlockLast data.leaf2,
      zipperAllShiftValue_low cut h0 (cut + 1 - h2) leafLow]
    congr 1
    have := data.lowBound2
    omega
  · have leafLow : cut + 1 - h3 ≤ cut := by
      have := data.seamPositive3
      omega
    simp only [shifted3]
    rw [zipperAllShiftBlockLast data.leaf3,
      zipperAllShiftValue_low cut h0 (cut + 1 - h3) leafLow]
    congr 1
    have := data.lowBound3
    omega
  · simp only [shifted4]
    rw [zipperAllShiftBlockLast data.leaf4,
      zipperAllShiftValue_high cut h0 (cut + h4) (by
        have := data.seamPositive4
        omega)]
    congr 1
    omega

/-- Proposition-level one-step preservation wrapper for generator zero. -/
theorem alphaTopFive_step0_exists
    {a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 : Nat}
    (data : AlphaTopFivePathCoverData
      a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4) :
    Nonempty (AlphaTopFivePathCoverData
      (a0 + 2 * h0) a1 a2 a3 a4 (cut + h0)
      h0 (h1 + h0) (h2 + h0) (h3 + h0) (h4 + h0)) :=
  ⟨alphaTopFive_step0 data⟩

/-! ## Low-block symmetries and the remaining generators -/

private def zipperAllSwap01
    {a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 : Nat}
    (data : AlphaTopFivePathCoverData
      a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4) :
    AlphaTopFivePathCoverData
      a1 a0 a2 a3 a4 cut h1 h0 h2 h3 h4 := by
  have order :
      [data.block1, data.block0, data.block2, data.block3,
          data.block4].Perm
        [data.block0, data.block1, data.block2, data.block3, data.block4] :=
    List.Perm.swap data.block0 data.block1
      [data.block2, data.block3, data.block4]
  refine {
    block0 := data.block1
    block1 := data.block0
    block2 := data.block2
    block3 := data.block3
    block4 := data.block4
    length0 := data.length1
    length1 := data.length0
    length2 := data.length2
    length3 := data.length3
    length4 := data.length4
    labelsPerm := ?_
    headsPerm := ?_
    internalDifferencesPerm := ?_
    edgeLower := ?_
    cutPositive := data.cutPositive
    cutBound := ?_
    seamPositive0 := data.seamPositive1
    seamPositive1 := data.seamPositive0
    seamPositive2 := data.seamPositive2
    seamPositive3 := data.seamPositive3
    seamPositive4 := data.seamPositive4
    lowBound0 := data.lowBound1
    lowBound1 := data.lowBound0
    lowBound2 := data.lowBound2
    lowBound3 := data.lowBound3
    crossing0 := data.crossing1
    crossing1 := data.crossing0
    crossing2 := data.crossing2
    crossing3 := data.crossing3
    crossing4 := data.crossing4
    leaf0 := data.leaf1
    leaf1 := data.leaf0
    leaf2 := data.leaf2
    leaf3 := data.leaf3
    leaf4 := data.leaf4
  }
  · simpa [rawFiveEdgeCount, Nat.add_assoc, Nat.add_comm,
      Nat.add_left_comm] using order.flatten.trans data.labelsPerm
  · have headOrder := order.map (fun block => natAt block 0)
    simpa [fiveBlockHeads, rawFiveEdgeCount, Nat.add_assoc, Nat.add_comm,
      Nat.add_left_comm] using headOrder.trans data.headsPerm
  · have differenceOrder := order.map consecutiveAbsDifferences
    simpa [fiveBlockInternalDifferences, rawFiveEdgeCount, Nat.add_assoc,
      Nat.add_comm, Nat.add_left_comm] using
        differenceOrder.flatten.trans data.internalDifferencesPerm
  · simpa [rawFiveEdgeCount, Nat.add_assoc, Nat.add_comm,
      Nat.add_left_comm] using data.edgeLower
  · simpa [rawFiveEdgeCount, Nat.add_assoc, Nat.add_comm,
      Nat.add_left_comm] using data.cutBound

private def zipperAllSwap12
    {a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 : Nat}
    (data : AlphaTopFivePathCoverData
      a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4) :
    AlphaTopFivePathCoverData
      a0 a2 a1 a3 a4 cut h0 h2 h1 h3 h4 := by
  have order :
      [data.block0, data.block2, data.block1, data.block3,
          data.block4].Perm
        [data.block0, data.block1, data.block2, data.block3, data.block4] :=
    (List.Perm.swap data.block1 data.block2
      [data.block3, data.block4]).cons data.block0
  refine {
    block0 := data.block0
    block1 := data.block2
    block2 := data.block1
    block3 := data.block3
    block4 := data.block4
    length0 := data.length0
    length1 := data.length2
    length2 := data.length1
    length3 := data.length3
    length4 := data.length4
    labelsPerm := ?_
    headsPerm := ?_
    internalDifferencesPerm := ?_
    edgeLower := ?_
    cutPositive := data.cutPositive
    cutBound := ?_
    seamPositive0 := data.seamPositive0
    seamPositive1 := data.seamPositive2
    seamPositive2 := data.seamPositive1
    seamPositive3 := data.seamPositive3
    seamPositive4 := data.seamPositive4
    lowBound0 := data.lowBound0
    lowBound1 := data.lowBound2
    lowBound2 := data.lowBound1
    lowBound3 := data.lowBound3
    crossing0 := data.crossing0
    crossing1 := data.crossing2
    crossing2 := data.crossing1
    crossing3 := data.crossing3
    crossing4 := data.crossing4
    leaf0 := data.leaf0
    leaf1 := data.leaf2
    leaf2 := data.leaf1
    leaf3 := data.leaf3
    leaf4 := data.leaf4
  }
  · simpa [rawFiveEdgeCount, Nat.add_assoc, Nat.add_comm,
      Nat.add_left_comm] using order.flatten.trans data.labelsPerm
  · have headOrder := order.map (fun block => natAt block 0)
    simpa [fiveBlockHeads, rawFiveEdgeCount, Nat.add_assoc, Nat.add_comm,
      Nat.add_left_comm] using headOrder.trans data.headsPerm
  · have differenceOrder := order.map consecutiveAbsDifferences
    simpa [fiveBlockInternalDifferences, rawFiveEdgeCount, Nat.add_assoc,
      Nat.add_comm, Nat.add_left_comm] using
        differenceOrder.flatten.trans data.internalDifferencesPerm
  · simpa [rawFiveEdgeCount, Nat.add_assoc, Nat.add_comm,
      Nat.add_left_comm] using data.edgeLower
  · simpa [rawFiveEdgeCount, Nat.add_assoc, Nat.add_comm,
      Nat.add_left_comm] using data.cutBound

private def zipperAllSwap23
    {a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 : Nat}
    (data : AlphaTopFivePathCoverData
      a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4) :
    AlphaTopFivePathCoverData
      a0 a1 a3 a2 a4 cut h0 h1 h3 h2 h4 := by
  have order :
      [data.block0, data.block1, data.block3, data.block2,
          data.block4].Perm
        [data.block0, data.block1, data.block2, data.block3, data.block4] :=
    (List.Perm.swap data.block2 data.block3 [data.block4]).append_left
      [data.block0, data.block1]
  refine {
    block0 := data.block0
    block1 := data.block1
    block2 := data.block3
    block3 := data.block2
    block4 := data.block4
    length0 := data.length0
    length1 := data.length1
    length2 := data.length3
    length3 := data.length2
    length4 := data.length4
    labelsPerm := ?_
    headsPerm := ?_
    internalDifferencesPerm := ?_
    edgeLower := ?_
    cutPositive := data.cutPositive
    cutBound := ?_
    seamPositive0 := data.seamPositive0
    seamPositive1 := data.seamPositive1
    seamPositive2 := data.seamPositive3
    seamPositive3 := data.seamPositive2
    seamPositive4 := data.seamPositive4
    lowBound0 := data.lowBound0
    lowBound1 := data.lowBound1
    lowBound2 := data.lowBound3
    lowBound3 := data.lowBound2
    crossing0 := data.crossing0
    crossing1 := data.crossing1
    crossing2 := data.crossing3
    crossing3 := data.crossing2
    crossing4 := data.crossing4
    leaf0 := data.leaf0
    leaf1 := data.leaf1
    leaf2 := data.leaf3
    leaf3 := data.leaf2
    leaf4 := data.leaf4
  }
  · simpa [rawFiveEdgeCount, Nat.add_assoc, Nat.add_comm,
      Nat.add_left_comm] using order.flatten.trans data.labelsPerm
  · have headOrder := order.map (fun block => natAt block 0)
    simpa [fiveBlockHeads, rawFiveEdgeCount, Nat.add_assoc, Nat.add_comm,
      Nat.add_left_comm] using headOrder.trans data.headsPerm
  · have differenceOrder := order.map consecutiveAbsDifferences
    simpa [fiveBlockInternalDifferences, rawFiveEdgeCount, Nat.add_assoc,
      Nat.add_comm, Nat.add_left_comm] using
        differenceOrder.flatten.trans data.internalDifferencesPerm
  · simpa [rawFiveEdgeCount, Nat.add_assoc, Nat.add_comm,
      Nat.add_left_comm] using data.edgeLower
  · simpa [rawFiveEdgeCount, Nat.add_assoc, Nat.add_comm,
      Nat.add_left_comm] using data.cutBound

private def zipperAllSwap02
    {a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 : Nat}
    (data : AlphaTopFivePathCoverData
      a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4) :
    AlphaTopFivePathCoverData
      a2 a1 a0 a3 a4 cut h2 h1 h0 h3 h4 :=
  zipperAllSwap01 (zipperAllSwap12 (zipperAllSwap01 data))

private def zipperAllSwap03
    {a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 : Nat}
    (data : AlphaTopFivePathCoverData
      a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4) :
    AlphaTopFivePathCoverData
      a3 a1 a2 a0 a4 cut h3 h1 h2 h0 h4 :=
  zipperAllSwap01
    (zipperAllSwap12
      (zipperAllSwap23
        (zipperAllSwap12
          (zipperAllSwap01 data))))

/-- Append the exact low zipper to block one. -/
def alphaTopFive_step1
    {a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 : Nat}
    (data : AlphaTopFivePathCoverData
      a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4) :
    AlphaTopFivePathCoverData
      a0 (a1 + 2 * h1) a2 a3 a4 (cut + h1)
      (h0 + h1) h1 (h2 + h1) (h3 + h1) (h4 + h1) :=
  zipperAllSwap01 (alphaTopFive_step0 (zipperAllSwap01 data))

/-- Append the exact low zipper to block two. -/
def alphaTopFive_step2
    {a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 : Nat}
    (data : AlphaTopFivePathCoverData
      a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4) :
    AlphaTopFivePathCoverData
      a0 a1 (a2 + 2 * h2) a3 a4 (cut + h2)
      (h0 + h2) (h1 + h2) h2 (h3 + h2) (h4 + h2) :=
  zipperAllSwap02 (alphaTopFive_step0 (zipperAllSwap02 data))

/-- Append the exact low zipper to block three. -/
def alphaTopFive_step3
    {a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 : Nat}
    (data : AlphaTopFivePathCoverData
      a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4) :
    AlphaTopFivePathCoverData
      a0 a1 a2 (a3 + 2 * h3) a4 (cut + h3)
      (h0 + h3) (h1 + h3) (h2 + h3) h3 (h4 + h3) :=
  zipperAllSwap03 (alphaTopFive_step0 (zipperAllSwap03 data))

/-- Proposition-level one-step preservation wrapper for generator one. -/
theorem alphaTopFive_step1_exists
    {a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 : Nat}
    (data : AlphaTopFivePathCoverData
      a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4) :
    Nonempty (AlphaTopFivePathCoverData
      a0 (a1 + 2 * h1) a2 a3 a4 (cut + h1)
      (h0 + h1) h1 (h2 + h1) (h3 + h1) (h4 + h1)) :=
  ⟨alphaTopFive_step1 data⟩

/-- Proposition-level one-step preservation wrapper for generator two. -/
theorem alphaTopFive_step2_exists
    {a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 : Nat}
    (data : AlphaTopFivePathCoverData
      a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4) :
    Nonempty (AlphaTopFivePathCoverData
      a0 a1 (a2 + 2 * h2) a3 a4 (cut + h2)
      (h0 + h2) (h1 + h2) h2 (h3 + h2) (h4 + h2)) :=
  ⟨alphaTopFive_step2 data⟩

/-- Proposition-level one-step preservation wrapper for generator three. -/
theorem alphaTopFive_step3_exists
    {a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 : Nat}
    (data : AlphaTopFivePathCoverData
      a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4) :
    Nonempty (AlphaTopFivePathCoverData
      a0 a1 a2 (a3 + 2 * h3) a4 (cut + h3)
      (h0 + h3) (h1 + h3) (h2 + h3) h3 (h4 + h3)) :=
  ⟨alphaTopFive_step3 data⟩

/-! ## Exact iteration on the four low generators -/

/-- Iterate generator zero; its selected seam remains fixed. -/
def alphaTopFive_step0_iterate
    {a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 : Nat} :
    (steps : Nat) →
    AlphaTopFivePathCoverData a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 →
    AlphaTopFivePathCoverData
      (a0 + steps * (2 * h0)) a1 a2 a3 a4 (cut + steps * h0)
      h0 (h1 + steps * h0) (h2 + steps * h0) (h3 + steps * h0)
      (h4 + steps * h0)
  | 0, data => by simpa using data
  | steps + 1, data => by
      have next := alphaTopFive_step0 (alphaTopFive_step0_iterate steps data)
      simpa [Nat.succ_mul, Nat.add_assoc, Nat.add_comm, Nat.add_left_comm]
        using next

/-- Iterate generator one; its selected seam remains fixed. -/
def alphaTopFive_step1_iterate
    {a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 : Nat} :
    (steps : Nat) →
    AlphaTopFivePathCoverData a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 →
    AlphaTopFivePathCoverData
      a0 (a1 + steps * (2 * h1)) a2 a3 a4 (cut + steps * h1)
      (h0 + steps * h1) h1 (h2 + steps * h1) (h3 + steps * h1)
      (h4 + steps * h1)
  | 0, data => by simpa using data
  | steps + 1, data => by
      have next := alphaTopFive_step1 (alphaTopFive_step1_iterate steps data)
      simpa [Nat.succ_mul, Nat.add_assoc, Nat.add_comm, Nat.add_left_comm]
        using next

/-- Iterate generator two; its selected seam remains fixed. -/
def alphaTopFive_step2_iterate
    {a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 : Nat} :
    (steps : Nat) →
    AlphaTopFivePathCoverData a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 →
    AlphaTopFivePathCoverData
      a0 a1 (a2 + steps * (2 * h2)) a3 a4 (cut + steps * h2)
      (h0 + steps * h2) (h1 + steps * h2) h2 (h3 + steps * h2)
      (h4 + steps * h2)
  | 0, data => by simpa using data
  | steps + 1, data => by
      have next := alphaTopFive_step2 (alphaTopFive_step2_iterate steps data)
      simpa [Nat.succ_mul, Nat.add_assoc, Nat.add_comm, Nat.add_left_comm]
        using next

/-- Iterate generator three; its selected seam remains fixed. -/
def alphaTopFive_step3_iterate
    {a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 : Nat} :
    (steps : Nat) →
    AlphaTopFivePathCoverData a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 →
    AlphaTopFivePathCoverData
      a0 a1 a2 (a3 + steps * (2 * h3)) a4 (cut + steps * h3)
      (h0 + steps * h3) (h1 + steps * h3) (h2 + steps * h3) h3
      (h4 + steps * h3)
  | 0, data => by simpa using data
  | steps + 1, data => by
      have next := alphaTopFive_step3 (alphaTopFive_step3_iterate steps data)
      simpa [Nat.succ_mul, Nat.add_assoc, Nat.add_comm, Nat.add_left_comm]
        using next

/-- The first one-generator state after `steps` repetitions. -/
def alphaTopFiveRay0Data (steps : Nat) :
    AlphaTopFivePathCoverData
      (2 + 30 * steps) 4 6 8 11 (15 + 15 * steps)
      15 (13 + 15 * steps) (12 + 15 * steps) (14 + 15 * steps)
      (11 + 15 * steps) := by
  simpa [Nat.mul_comm, Nat.mul_left_comm, Nat.mul_assoc] using
    alphaTopFive_step0_iterate steps alphaTopFiveBaseData

/-- The second one-generator state after `steps` repetitions. -/
def alphaTopFiveRay1Data (steps : Nat) :
    AlphaTopFivePathCoverData
      2 (4 + 26 * steps) 6 8 11 (15 + 13 * steps)
      (15 + 13 * steps) 13 (12 + 13 * steps) (14 + 13 * steps)
      (11 + 13 * steps) := by
  simpa [Nat.mul_comm, Nat.mul_left_comm, Nat.mul_assoc] using
    alphaTopFive_step1_iterate steps alphaTopFiveBaseData

/-- The third one-generator state after `steps` repetitions. -/
def alphaTopFiveRay2Data (steps : Nat) :
    AlphaTopFivePathCoverData
      2 4 (6 + 24 * steps) 8 11 (15 + 12 * steps)
      (15 + 12 * steps) (13 + 12 * steps) 12 (14 + 12 * steps)
      (11 + 12 * steps) := by
  simpa [Nat.mul_comm, Nat.mul_left_comm, Nat.mul_assoc] using
    alphaTopFive_step2_iterate steps alphaTopFiveBaseData

/-- The fourth one-generator state after `steps` repetitions. -/
def alphaTopFiveRay3Data (steps : Nat) :
    AlphaTopFivePathCoverData
      2 4 6 (8 + 28 * steps) 11 (15 + 14 * steps)
      (15 + 14 * steps) (13 + 14 * steps) (12 + 14 * steps) 14
      (11 + 14 * steps) := by
  simpa [Nat.mul_comm, Nat.mul_left_comm, Nat.mul_assoc] using
    alphaTopFive_step3_iterate steps alphaTopFiveBaseData

/-! ## Raw finite-word branching semantics -/

/-- One of the five exact alpha-zipper generators. -/
inductive AlphaZipperGenerator where
  | arm0
  | arm1
  | arm2
  | arm3
  | arm4
  deriving DecidableEq, Repr

/-- A raw alpha-cover state packages its ten numeric indices with the exact
cover carrying those indices.  The arm order is intentionally not sorted. -/
structure AlphaZipperState where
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
  nontrivial0 : 2 ≤ a0
  nontrivial1 : 2 ≤ a1
  nontrivial2 : 2 ≤ a2
  nontrivial3 : 2 ≤ a3
  nontrivial4 : 2 ≤ a4
  data : AlphaTopFivePathCoverData a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4

/-- Raw arm profile of a branching state. -/
def AlphaZipperState.armLengths (state : AlphaZipperState) : List Nat :=
  [state.a0, state.a1, state.a2, state.a3, state.a4]

/-- Seam vector of a branching state. -/
def AlphaZipperState.seams (state : AlphaZipperState) : List Nat :=
  [state.h0, state.h1, state.h2, state.h3, state.h4]

/-- Apply one chosen exact generator to a raw state. -/
def AlphaZipperState.step
    (state : AlphaZipperState) : AlphaZipperGenerator → AlphaZipperState
  | .arm0 => {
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
      nontrivial0 := Nat.le_add_right_of_le state.nontrivial0
      nontrivial1 := state.nontrivial1
      nontrivial2 := state.nontrivial2
      nontrivial3 := state.nontrivial3
      nontrivial4 := state.nontrivial4
      data := alphaTopFive_step0 state.data
    }
  | .arm1 => {
      a0 := state.a0
      a1 := state.a1 + 2 * state.h1
      a2 := state.a2
      a3 := state.a3
      a4 := state.a4
      cut := state.cut + state.h1
      h0 := state.h0 + state.h1
      h1 := state.h1
      h2 := state.h2 + state.h1
      h3 := state.h3 + state.h1
      h4 := state.h4 + state.h1
      nontrivial0 := state.nontrivial0
      nontrivial1 := Nat.le_add_right_of_le state.nontrivial1
      nontrivial2 := state.nontrivial2
      nontrivial3 := state.nontrivial3
      nontrivial4 := state.nontrivial4
      data := alphaTopFive_step1 state.data
    }
  | .arm2 => {
      a0 := state.a0
      a1 := state.a1
      a2 := state.a2 + 2 * state.h2
      a3 := state.a3
      a4 := state.a4
      cut := state.cut + state.h2
      h0 := state.h0 + state.h2
      h1 := state.h1 + state.h2
      h2 := state.h2
      h3 := state.h3 + state.h2
      h4 := state.h4 + state.h2
      nontrivial0 := state.nontrivial0
      nontrivial1 := state.nontrivial1
      nontrivial2 := Nat.le_add_right_of_le state.nontrivial2
      nontrivial3 := state.nontrivial3
      nontrivial4 := state.nontrivial4
      data := alphaTopFive_step2 state.data
    }
  | .arm3 => {
      a0 := state.a0
      a1 := state.a1
      a2 := state.a2
      a3 := state.a3 + 2 * state.h3
      a4 := state.a4
      cut := state.cut + state.h3
      h0 := state.h0 + state.h3
      h1 := state.h1 + state.h3
      h2 := state.h2 + state.h3
      h3 := state.h3
      h4 := state.h4 + state.h3
      nontrivial0 := state.nontrivial0
      nontrivial1 := state.nontrivial1
      nontrivial2 := state.nontrivial2
      nontrivial3 := Nat.le_add_right_of_le state.nontrivial3
      nontrivial4 := state.nontrivial4
      data := alphaTopFive_step3 state.data
    }
  | .arm4 => {
      a0 := state.a0
      a1 := state.a1
      a2 := state.a2
      a3 := state.a3
      a4 := state.a4 + 2 * state.h4
      cut := state.cut + state.h4
      h0 := state.h0 + state.h4
      h1 := state.h1 + state.h4
      h2 := state.h2 + state.h4
      h3 := state.h3 + state.h4
      h4 := state.h4
      nontrivial0 := state.nontrivial0
      nontrivial1 := state.nontrivial1
      nontrivial2 := state.nontrivial2
      nontrivial3 := state.nontrivial3
      nontrivial4 := Nat.le_add_right_of_le state.nontrivial4
      data := alphaTopFive_step4 state.data
    }

/-- The checked threshold base as a raw branching state. -/
def alphaTopFiveBaseState : AlphaZipperState where
  a0 := 2
  a1 := 4
  a2 := 6
  a3 := 8
  a4 := 11
  cut := 15
  h0 := 15
  h1 := 13
  h2 := 12
  h3 := 14
  h4 := 11
  nontrivial0 := by omega
  nontrivial1 := by omega
  nontrivial2 := by omega
  nontrivial3 := by omega
  nontrivial4 := by omega
  data := alphaTopFiveBaseData

/-- Execute a finite generator word from an arbitrary raw state, left to
right. -/
def alphaTopFive_run :
    AlphaZipperState → List AlphaZipperGenerator → AlphaZipperState
  | state, [] => state
  | state, generator :: rest => alphaTopFive_run (state.step generator) rest

/-- Execute a finite generator word from the exact threshold base. -/
def alphaTopFiveWordState (word : List AlphaZipperGenerator) :
    AlphaZipperState :=
  alphaTopFive_run alphaTopFiveBaseState word

@[simp] theorem alphaTopFive_run_nil (state : AlphaZipperState) :
    alphaTopFive_run state [] = state :=
  rfl

@[simp] theorem alphaTopFive_run_cons
    (state : AlphaZipperState) (generator : AlphaZipperGenerator)
    (rest : List AlphaZipperGenerator) :
    alphaTopFive_run state (generator :: rest) =
      alphaTopFive_run (state.step generator) rest :=
  rfl

/-- Every finite word retains exact alpha-cover data at its computed raw
indices. -/
theorem alphaTopFiveWordState_closed (word : List AlphaZipperGenerator) :
    let state := alphaTopFiveWordState word
    Nonempty (AlphaTopFivePathCoverData
      state.a0 state.a1 state.a2 state.a3 state.a4 state.cut
      state.h0 state.h1 state.h2 state.h3 state.h4) := by
  exact ⟨(alphaTopFiveWordState word).data⟩

/-! ## Exact whole-block sorted interpretation -/

private def zipperAllReorderedCover
    {a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4 : Nat}
    (data : AlphaTopFivePathCoverData
      a0 a1 a2 a3 a4 cut h0 h1 h2 h3 h4)
    (spider : FiveArmSpider)
    (block0 block1 block2 block3 block4 : List Nat)
    (blockOrder :
      [block0, block1, block2, block3, block4].Perm
        [data.block0, data.block1, data.block2, data.block3, data.block4])
    (edgeCount : spider.edgeCount = rawFiveEdgeCount a0 a1 a2 a3 a4)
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
    exact blockOrder.flatten.trans data.labelsPerm
  headsPerm := by
    rw [edgeCount]
    have headOrder := blockOrder.map (fun block => natAt block 0)
    simpa [fiveBlockHeads] using headOrder.trans data.headsPerm
  internalDifferencesPerm := by
    rw [edgeCount]
    have differenceOrder := blockOrder.map consecutiveAbsDifferences
    simpa [fiveBlockInternalDifferences] using
      differenceOrder.flatten.trans data.internalDifferencesPerm

/-- An explicit sorted whole-block interpretation of a raw branching state.
This separates the exact recurrence closure from the finite sorting witness. -/
structure AlphaZipperSortedInterpretation (state : AlphaZipperState) where
  spider : FiveArmSpider
  block0 : List Nat
  block1 : List Nat
  block2 : List Nat
  block3 : List Nat
  block4 : List Nat
  blockOrder :
    [block0, block1, block2, block3, block4].Perm
      [state.data.block0, state.data.block1, state.data.block2,
        state.data.block3, state.data.block4]
  edgeCount :
    spider.edgeCount =
      rawFiveEdgeCount state.a0 state.a1 state.a2 state.a3 state.a4
  length0 : block0.length = spider.l0
  length1 : block1.length = spider.l1
  length2 : block2.length = spider.l2
  length3 : block3.length = spider.l3
  length4 : block4.length = spider.l4

/-- Turn an explicit sorted whole-block interpretation into exact top-five
cover data. -/
def AlphaZipperSortedInterpretation.cover
    {state : AlphaZipperState}
    (interpretation : AlphaZipperSortedInterpretation state) :
    TopFivePathCoverData interpretation.spider :=
  zipperAllReorderedCover state.data interpretation.spider
    interpretation.block0 interpretation.block1 interpretation.block2
    interpretation.block3 interpretation.block4 interpretation.blockOrder
    interpretation.edgeCount interpretation.length0 interpretation.length1
    interpretation.length2 interpretation.length3 interpretation.length4

/-- Every explicit sorted interpretation of a raw state has a top-five path
cover. -/
theorem AlphaZipperSortedInterpretation.topFivePathCover
    {state : AlphaZipperState}
    (interpretation : AlphaZipperSortedInterpretation state) :
    TopFivePathCover interpretation.spider :=
  ⟨interpretation.cover⟩

/-- Every explicit sorted interpretation of a raw state is hub-zero
graceful. -/
theorem AlphaZipperSortedInterpretation.hubZeroGraceful
    {state : AlphaZipperState}
    (interpretation : AlphaZipperSortedInterpretation state) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful interpretation.spider certificate :=
  topFivePathCover_implies_hubZeroGraceful interpretation.topFivePathCover

/-! ## Sorted interpretations of the four new simple rays -/

/-- Sorted profile `sort(2+30t,4,6,8,11)`. -/
def alphaTopFiveRay0Spider : Nat → FiveArmSpider
  | 0 =>
      alphaProfileSpider 2 4 6 8 11
        (by omega) (by omega) (by omega) (by omega) (by omega)
        (by omega) (by omega) (by omega) (by omega)
  | steps + 1 =>
      alphaProfileSpider 4 6 8 11 (2 + 30 * (steps + 1))
        (by omega) (by omega) (by omega) (by omega) (by omega)
        (by omega) (by omega) (by omega) (by omega)

/-- Sorted profile `sort(2,4+26t,6,8,11)`. -/
def alphaTopFiveRay1Spider : Nat → FiveArmSpider
  | 0 =>
      alphaProfileSpider 2 4 6 8 11
        (by omega) (by omega) (by omega) (by omega) (by omega)
        (by omega) (by omega) (by omega) (by omega)
  | steps + 1 =>
      alphaProfileSpider 2 6 8 11 (4 + 26 * (steps + 1))
        (by omega) (by omega) (by omega) (by omega) (by omega)
        (by omega) (by omega) (by omega) (by omega)

/-- Sorted profile `sort(2,4,6+24t,8,11)`. -/
def alphaTopFiveRay2Spider : Nat → FiveArmSpider
  | 0 =>
      alphaProfileSpider 2 4 6 8 11
        (by omega) (by omega) (by omega) (by omega) (by omega)
        (by omega) (by omega) (by omega) (by omega)
  | steps + 1 =>
      alphaProfileSpider 2 4 8 11 (6 + 24 * (steps + 1))
        (by omega) (by omega) (by omega) (by omega) (by omega)
        (by omega) (by omega) (by omega) (by omega)

/-- Sorted profile `sort(2,4,6,8+28t,11)`. -/
def alphaTopFiveRay3Spider : Nat → FiveArmSpider
  | 0 =>
      alphaProfileSpider 2 4 6 8 11
        (by omega) (by omega) (by omega) (by omega) (by omega)
        (by omega) (by omega) (by omega) (by omega)
  | steps + 1 =>
      alphaProfileSpider 2 4 6 11 (8 + 28 * (steps + 1))
        (by omega) (by omega) (by omega) (by omega) (by omega)
        (by omega) (by omega) (by omega) (by omega)

/-- Concrete top-five cover on the first sorted ray. -/
def alphaTopFiveRay0Cover :
    (steps : Nat) → TopFivePathCoverData (alphaTopFiveRay0Spider steps)
  | 0 =>
      (alphaTopFiveRay0Data 0).toTopFivePathCoverData
        (by omega) (by omega) (by omega) (by omega) (by omega)
        (by omega) (by omega) (by omega) (by omega)
  | steps + 1 => by
      let data := alphaTopFiveRay0Data (steps + 1)
      apply zipperAllReorderedCover data (alphaTopFiveRay0Spider (steps + 1))
        data.block1 data.block2 data.block3 data.block4 data.block0
      · simpa using (List.perm_append_comm
          (l₁ := [data.block1, data.block2, data.block3, data.block4])
          (l₂ := [data.block0]))
      · simp [alphaTopFiveRay0Spider, alphaProfileSpider,
          FiveArmSpider.edgeCount, FiveArmSpider.armLengths,
          rawFiveEdgeCount]
        omega
      · simpa [alphaTopFiveRay0Spider, alphaProfileSpider] using data.length1
      · simpa [alphaTopFiveRay0Spider, alphaProfileSpider] using data.length2
      · simpa [alphaTopFiveRay0Spider, alphaProfileSpider] using data.length3
      · simpa [alphaTopFiveRay0Spider, alphaProfileSpider] using data.length4
      · simpa [alphaTopFiveRay0Spider, alphaProfileSpider] using data.length0

/-- Concrete top-five cover on the second sorted ray. -/
def alphaTopFiveRay1Cover :
    (steps : Nat) → TopFivePathCoverData (alphaTopFiveRay1Spider steps)
  | 0 =>
      (alphaTopFiveRay1Data 0).toTopFivePathCoverData
        (by omega) (by omega) (by omega) (by omega) (by omega)
        (by omega) (by omega) (by omega) (by omega)
  | steps + 1 => by
      let data := alphaTopFiveRay1Data (steps + 1)
      apply zipperAllReorderedCover data (alphaTopFiveRay1Spider (steps + 1))
        data.block0 data.block2 data.block3 data.block4 data.block1
      · have move := List.perm_append_comm
          (l₁ := [data.block2, data.block3, data.block4])
          (l₂ := [data.block1])
        simpa using move.cons data.block0
      · simp [alphaTopFiveRay1Spider, alphaProfileSpider,
          FiveArmSpider.edgeCount, FiveArmSpider.armLengths,
          rawFiveEdgeCount]
        omega
      · simpa [alphaTopFiveRay1Spider, alphaProfileSpider] using data.length0
      · simpa [alphaTopFiveRay1Spider, alphaProfileSpider] using data.length2
      · simpa [alphaTopFiveRay1Spider, alphaProfileSpider] using data.length3
      · simpa [alphaTopFiveRay1Spider, alphaProfileSpider] using data.length4
      · simpa [alphaTopFiveRay1Spider, alphaProfileSpider] using data.length1

/-- Concrete top-five cover on the third sorted ray. -/
def alphaTopFiveRay2Cover :
    (steps : Nat) → TopFivePathCoverData (alphaTopFiveRay2Spider steps)
  | 0 =>
      (alphaTopFiveRay2Data 0).toTopFivePathCoverData
        (by omega) (by omega) (by omega) (by omega) (by omega)
        (by omega) (by omega) (by omega) (by omega)
  | steps + 1 => by
      let data := alphaTopFiveRay2Data (steps + 1)
      apply zipperAllReorderedCover data (alphaTopFiveRay2Spider (steps + 1))
        data.block0 data.block1 data.block3 data.block4 data.block2
      · have move := List.perm_append_comm
          (l₁ := [data.block3, data.block4]) (l₂ := [data.block2])
        simpa using move.append_left [data.block0, data.block1]
      · simp [alphaTopFiveRay2Spider, alphaProfileSpider,
          FiveArmSpider.edgeCount, FiveArmSpider.armLengths,
          rawFiveEdgeCount]
        omega
      · simpa [alphaTopFiveRay2Spider, alphaProfileSpider] using data.length0
      · simpa [alphaTopFiveRay2Spider, alphaProfileSpider] using data.length1
      · simpa [alphaTopFiveRay2Spider, alphaProfileSpider] using data.length3
      · simpa [alphaTopFiveRay2Spider, alphaProfileSpider] using data.length4
      · simpa [alphaTopFiveRay2Spider, alphaProfileSpider] using data.length2

/-- Concrete top-five cover on the fourth sorted ray. -/
def alphaTopFiveRay3Cover :
    (steps : Nat) → TopFivePathCoverData (alphaTopFiveRay3Spider steps)
  | 0 =>
      (alphaTopFiveRay3Data 0).toTopFivePathCoverData
        (by omega) (by omega) (by omega) (by omega) (by omega)
        (by omega) (by omega) (by omega) (by omega)
  | steps + 1 => by
      let data := alphaTopFiveRay3Data (steps + 1)
      apply zipperAllReorderedCover data (alphaTopFiveRay3Spider (steps + 1))
        data.block0 data.block1 data.block2 data.block4 data.block3
      · exact (List.Perm.swap data.block3 data.block4 []).append_left
          [data.block0, data.block1, data.block2]
      · simp [alphaTopFiveRay3Spider, alphaProfileSpider,
          FiveArmSpider.edgeCount, FiveArmSpider.armLengths,
          rawFiveEdgeCount]
        omega
      · simpa [alphaTopFiveRay3Spider, alphaProfileSpider] using data.length0
      · simpa [alphaTopFiveRay3Spider, alphaProfileSpider] using data.length1
      · simpa [alphaTopFiveRay3Spider, alphaProfileSpider] using data.length2
      · simpa [alphaTopFiveRay3Spider, alphaProfileSpider] using data.length4
      · simpa [alphaTopFiveRay3Spider, alphaProfileSpider] using data.length3

/-- Every first-ray profile has an exact top-five path cover. -/
theorem topFivePathCover_alphaRay0 (steps : Nat) :
    TopFivePathCover (alphaTopFiveRay0Spider steps) :=
  ⟨alphaTopFiveRay0Cover steps⟩

/-- Every second-ray profile has an exact top-five path cover. -/
theorem topFivePathCover_alphaRay1 (steps : Nat) :
    TopFivePathCover (alphaTopFiveRay1Spider steps) :=
  ⟨alphaTopFiveRay1Cover steps⟩

/-- Every third-ray profile has an exact top-five path cover. -/
theorem topFivePathCover_alphaRay2 (steps : Nat) :
    TopFivePathCover (alphaTopFiveRay2Spider steps) :=
  ⟨alphaTopFiveRay2Cover steps⟩

/-- Every fourth-ray profile has an exact top-five path cover. -/
theorem topFivePathCover_alphaRay3 (steps : Nat) :
    TopFivePathCover (alphaTopFiveRay3Spider steps) :=
  ⟨alphaTopFiveRay3Cover steps⟩

/-- Every first-ray profile has a hub-zero graceful labeling. -/
theorem alphaRay0_hubZeroGraceful (steps : Nat) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (alphaTopFiveRay0Spider steps) certificate :=
  topFivePathCover_implies_hubZeroGraceful (topFivePathCover_alphaRay0 steps)

/-- Every second-ray profile has a hub-zero graceful labeling. -/
theorem alphaRay1_hubZeroGraceful (steps : Nat) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (alphaTopFiveRay1Spider steps) certificate :=
  topFivePathCover_implies_hubZeroGraceful (topFivePathCover_alphaRay1 steps)

/-- Every third-ray profile has a hub-zero graceful labeling. -/
theorem alphaRay2_hubZeroGraceful (steps : Nat) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (alphaTopFiveRay2Spider steps) certificate :=
  topFivePathCover_implies_hubZeroGraceful (topFivePathCover_alphaRay2 steps)

/-- Every fourth-ray profile has a hub-zero graceful labeling. -/
theorem alphaRay3_hubZeroGraceful (steps : Nat) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (alphaTopFiveRay3Spider steps) certificate :=
  topFivePathCover_implies_hubZeroGraceful (topFivePathCover_alphaRay3 steps)

end ProofGraphSpiderUniversal
