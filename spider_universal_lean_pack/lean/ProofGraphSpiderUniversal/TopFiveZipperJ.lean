import ProofGraphSpiderUniversal.TopFiveZipper

/-!
# The terminal-boundary J alpha-zipper family

The exact base for `J_t = (2,2,3,3,24+32t)` has three low-oriented leaves
and two high-oriented leaves.  It therefore does not inhabit the older
`AlphaTopFivePathCoverData`, whose intentionally stronger invariant fixes four
low leaves and one high leaf.

This module uses a smaller carrier for the one recurrence needed here.  It
tracks alpha crossing on all five blocks, but records a leaf orientation only
for the designated fourth block.  The other four leaf orientations are
genuinely unconstrained.  Extending that designated low seam proves the J
family and nothing about the remaining residual frontier.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Local alpha assembly -/

private theorem jAlphaPermOfNodupSubsetLength :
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
        jAlphaPermOfNodupSubsetLength tailNodup erasedNodup tailSubset
          erasedLength.symm
      exact (tailPermutation.cons head).trans
        (List.perm_cons_erase headInRight).symm

private theorem jAlphaShiftValue_low (cut half value : Nat)
    (low : value ≤ cut) : alphaShiftValue cut half value = value := by
  simp [alphaShiftValue, low]

private theorem jAlphaShiftValue_high (cut half value : Nat)
    (high : cut < value) : alphaShiftValue cut half value = value + 2 * half := by
  simp [alphaShiftValue, Nat.not_le.mpr high]

private theorem jAlphaShiftValue_injective (cut half : Nat) :
    Function.Injective (alphaShiftValue cut half) := by
  intro left right equal
  by_cases leftLow : left ≤ cut
  · rw [jAlphaShiftValue_low cut half left leftLow] at equal
    by_cases rightLow : right ≤ cut
    · simpa [jAlphaShiftValue_low cut half right rightLow] using equal
    · rw [jAlphaShiftValue_high cut half right
        (Nat.lt_of_not_ge rightLow)] at equal
      omega
  · rw [jAlphaShiftValue_high cut half left
      (Nat.lt_of_not_ge leftLow)] at equal
    by_cases rightLow : right ≤ cut
    · rw [jAlphaShiftValue_low cut half right rightLow] at equal
      omega
    · rw [jAlphaShiftValue_high cut half right
        (Nat.lt_of_not_ge rightLow)] at equal
      omega

private theorem jAlphaShiftedLabelsAppendPerm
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
        notEqual (jAlphaShiftValue_injective cut half equal)) oldNodup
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
    · rw [jAlphaShiftValue_low cut half original low] at equal
      omega
    · rw [jAlphaShiftValue_high cut half original
        (Nat.lt_of_not_ge low)] at equal
      omega
  have constructedNodup :
      (old.map (alphaShiftValue cut half) ++ zipper).Nodup :=
    List.nodup_append.mpr ⟨shiftedNodup, zipperNodup, disjoint⟩
  apply jAlphaPermOfNodupSubsetLength constructedNodup
    (canonicalRange_nodup 1 (M + 2 * half))
  · intro value valueIn
    simp only [List.mem_append, List.mem_map] at valueIn
    simp only [canonicalRange, List.mem_map, List.mem_range]
    rcases valueIn with ⟨original, originalIn, rfl⟩ | freshIn
    · have originalCanonical := oldPerm.mem_iff.mp originalIn
      have originalBounds := exactRange_value_bounds
        (canonicalRange_exact 1 M) originalCanonical
      by_cases low : original ≤ cut
      · rw [jAlphaShiftValue_low cut half original low]
        exact ⟨original - 1, by omega, by omega⟩
      · rw [jAlphaShiftValue_high cut half original
          (Nat.lt_of_not_ge low)]
        exact ⟨original + 2 * half - 1, by omega, by omega⟩
    · have freshCanonical := zipperPerm.mem_iff.mp freshIn
      have freshBounds := exactRange_value_bounds
        (canonicalRange_exact (cut + 1) (2 * half)) freshCanonical
      exact ⟨value - 1, by omega, by omega⟩
  · simp only [List.length_append, List.length_map]
    rw [oldPerm.length_eq, zipperPerm.length_eq, canonicalRange_length,
      canonicalRange_length, canonicalRange_length]

private theorem jAlphaShiftHeadsPerm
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
        notEqual (jAlphaShiftValue_injective cut half equal)) headsNodup
  apply jAlphaPermOfNodupSubsetLength mappedNodup
    (canonicalRange_nodup (M + 2 * half - 4) 5)
  · intro value valueIn
    obtain ⟨head, headIn, rfl⟩ := List.mem_map.mp valueIn
    have headCanonical := headsPerm.mem_iff.mp headIn
    have headBounds := exactRange_value_bounds
      (canonicalRange_exact (M - 4) 5) headCanonical
    rw [jAlphaShiftValue_high cut half head (by omega)]
    simp only [canonicalRange, List.mem_map, List.mem_range]
    exact ⟨head + 2 * half - (M + 2 * half - 4), by omega, by omega⟩
  · simp only [List.length_map]
    rw [headsPerm.length_eq, canonicalRange_length, canonicalRange_length]

private theorem jAlphaRaisedDifferencesAppendPerm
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

private theorem jAlphaDifferencesFromAppend (previous : Nat) :
    ∀ left right : List Nat,
      consecutiveAbsDifferencesFrom previous (left ++ right) =
        consecutiveAbsDifferencesFrom previous left ++
          consecutiveAbsDifferencesFrom (left.getLast?.getD previous) right
  | [], right => by simp [consecutiveAbsDifferencesFrom]
  | next :: rest, right => by
      simp only [List.cons_append, consecutiveAbsDifferencesFrom,
        List.cons_append]
      rw [jAlphaDifferencesFromAppend next rest right]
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

private theorem jAlphaDifferencesAppendFromLast
    {left : List Nat} (right : List Nat) {last : Nat}
    (leftLast : left.getLast? = some last) :
    consecutiveAbsDifferences (left ++ right) =
      consecutiveAbsDifferences left ++
        consecutiveAbsDifferencesFrom last right := by
  cases left with
  | nil => simp at leftLast
  | cons head tail =>
      simp only [consecutiveAbsDifferences, List.cons_append]
      rw [jAlphaDifferencesFromAppend]
      simp only [List.getLast?_cons] at leftLast
      have endpointIdentity : tail.getLast?.getD head = last :=
        Option.some.inj leftLast
      rw [endpointIdentity]

private theorem jAlphaAcrossCutAppendOfEnds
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
        jAlphaAcrossCutAppendOfEnds cut leftCrossing.2 rightCrossing
          leftLast rightHead bridge⟩

private theorem jAlphaLowZipperHead
    (cut half : Nat) (positive : 0 < half) :
    (alphaLowZipper cut half).head? = some (cut + half + 1) := by
  cases half with
  | zero => omega
  | succ half =>
      simp [alphaLowZipper, alphaLowOffsets, alphaLowOffsetPairs]
      omega

private theorem jAlphaLowOffsetPairsLast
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

private theorem jAlphaLowZipperLast
    (cut half : Nat) (positive : 0 < half) :
    (alphaLowZipper cut half).getLast? = some (cut + 1) := by
  rw [alphaLowZipper, alphaLowOffsets, List.getLast?_map,
    jAlphaLowOffsetPairsLast half (half + 1) half positive (by omega)]
  simp

private theorem jAlphaShiftBlockLast
    {cut half last : Nat} {block : List Nat}
    (lastValue : block.getLast? = some last) :
    (alphaShiftBlock cut half block).getLast? =
      some (alphaShiftValue cut half last) := by
  rw [alphaShiftBlock, List.getLast?_map, lastValue]
  rfl

private theorem jAlphaNatAtShiftBlockZero
    (cut half : Nat) {block : List Nat} (nonempty : block ≠ []) :
    natAt (alphaShiftBlock cut half block) 0 =
      alphaShiftValue cut half (natAt block 0) := by
  cases block with
  | nil => exact (nonempty rfl).elim
  | cons head tail => rfl

private theorem jAlphaNatAtLowExtendBlockZero
    (cut half : Nat) {block : List Nat} (nonempty : block ≠ []) :
    natAt (alphaLowExtendBlock cut half block) 0 =
      alphaShiftValue cut half (natAt block 0) := by
  cases block with
  | nil => exact (nonempty rfl).elim
  | cons head tail => rfl

private theorem jAlphaShiftBlockLength
    (cut half : Nat) (block : List Nat) :
    (alphaShiftBlock cut half block).length = block.length := by
  simp [alphaShiftBlock]

private theorem jAlphaLowExtendBlockLength
    (cut half : Nat) (block : List Nat) :
    (alphaLowExtendBlock cut half block).length = block.length + 2 * half := by
  have zipperLength := (alphaLowZipper_perm cut half).length_eq
  simp only [alphaLowExtendBlock, List.length_append,
    jAlphaShiftBlockLength]
  rw [zipperLength, canonicalRange_length]

private theorem jAlphaLowExtendBlockDifferences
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
    rw [jAlphaShiftBlockLast leaf,
      jAlphaShiftValue_low cut half (cut + 1 - half) leafLow]
  rw [alphaLowExtendBlock,
    jAlphaDifferencesAppendFromLast (alphaLowZipper cut half) shiftedLast,
    alphaShift_differences cut half block crossing]

private theorem jAlphaLowExtendBlockCrossing
    (cut half : Nat) {block : List Nat}
    (positive : 0 < half) (bounded : half ≤ cut)
    (crossing : AlphaAcrossCut cut block)
    (leaf : block.getLast? = some (cut + 1 - half)) :
    AlphaAcrossCut (cut + half) (alphaLowExtendBlock cut half block) := by
  have leafLow : cut + 1 - half ≤ cut := by omega
  have shiftedLast : (alphaShiftBlock cut half block).getLast? =
      some (cut + 1 - half) := by
    rw [jAlphaShiftBlockLast leaf,
      jAlphaShiftValue_low cut half (cut + 1 - half) leafLow]
  exact jAlphaAcrossCutAppendOfEnds (cut + half)
    (alphaShift_preserves_crossing cut half block crossing)
    (alphaLowZipper_crossing cut half) shiftedLast
    (jAlphaLowZipperHead cut half positive) (Or.inl (by omega))

/-! ## A carrier with one designated low seam -/

/-- Exact raw top-five alpha data whose only oriented leaf invariant is the
low seam on block four.  In particular, this structure says nothing about
the leaf orientations of blocks zero through three. -/
structure AlphaFixedLowPathCoverData
    (a0 a1 a2 a3 a4 cut h : Nat) where
  block0 : List Nat
  block1 : List Nat
  block2 : List Nat
  block3 : List Nat
  block4 : List Nat
  length0 : block0.length = a0
  length1 : block1.length = a1
  length2 : block2.length = a2
  length3 : block3.length = a3
  length4 : block4.length = a4
  nonempty0 : block0 ≠ []
  nonempty1 : block1 ≠ []
  nonempty2 : block2 ≠ []
  nonempty3 : block3 ≠ []
  nonempty4 : block4 ≠ []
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
  seamPositive : 0 < h
  seamBound : h ≤ cut
  crossing0 : AlphaAcrossCut cut block0
  crossing1 : AlphaAcrossCut cut block1
  crossing2 : AlphaAcrossCut cut block2
  crossing3 : AlphaAcrossCut cut block3
  crossing4 : AlphaAcrossCut cut block4
  leaf4 : block4.getLast? = some (cut + 1 - h)

/-- Append the exact even low zipper to the designated fourth block.  The
other four leaf orientations are neither assumed nor produced. -/
def alphaFixedLow_step4
    {a0 a1 a2 a3 a4 cut h : Nat}
    (data : AlphaFixedLowPathCoverData a0 a1 a2 a3 a4 cut h) :
    AlphaFixedLowPathCoverData
      a0 a1 a2 a3 (a4 + 2 * h) (cut + h) h := by
  let M := rawFiveEdgeCount a0 a1 a2 a3 a4
  let shifted0 := alphaShiftBlock cut h data.block0
  let shifted1 := alphaShiftBlock cut h data.block1
  let shifted2 := alphaShiftBlock cut h data.block2
  let shifted3 := alphaShiftBlock cut h data.block3
  let extended4 := alphaLowExtendBlock cut h data.block4
  have totalStep :
      rawFiveEdgeCount a0 a1 a2 a3 (a4 + 2 * h) = M + 2 * h := by
    simp [M, rawFiveEdgeCount]
    omega
  have labelsAssembled := jAlphaShiftedLabelsAppendPerm M cut h
    (by
      have bound := data.cutBound
      dsimp [M]
      omega)
    data.labelsPerm (alphaLowZipper_perm cut h)
  have headsAssembled := jAlphaShiftHeadsPerm M cut h
    (by simpa [M] using data.edgeLower) (by simpa [M] using data.cutBound)
    data.headsPerm
  have difference0 := alphaShift_differences cut h data.block0 data.crossing0
  have difference1 := alphaShift_differences cut h data.block1 data.crossing1
  have difference2 := alphaShift_differences cut h data.block2 data.crossing2
  have difference3 := alphaShift_differences cut h data.block3 data.crossing3
  have difference4 := jAlphaLowExtendBlockDifferences cut h
    data.seamPositive data.seamBound data.crossing4 data.leaf4
  have freshDifferences := alphaLowZipper_differences_perm cut h
    data.seamPositive data.seamBound
  have differencesAssembled := jAlphaRaisedDifferencesAppendPerm M h
    (by simpa [M] using data.edgeLower) data.internalDifferencesPerm
    freshDifferences
  refine {
    block0 := shifted0
    block1 := shifted1
    block2 := shifted2
    block3 := shifted3
    block4 := extended4
    length0 := ?_
    length1 := ?_
    length2 := ?_
    length3 := ?_
    length4 := ?_
    nonempty0 := ?_
    nonempty1 := ?_
    nonempty2 := ?_
    nonempty3 := ?_
    nonempty4 := ?_
    labelsPerm := ?_
    headsPerm := ?_
    internalDifferencesPerm := ?_
    edgeLower := ?_
    cutPositive := ?_
    cutBound := ?_
    seamPositive := data.seamPositive
    seamBound := ?_
    crossing0 := alphaShift_preserves_crossing cut h data.block0 data.crossing0
    crossing1 := alphaShift_preserves_crossing cut h data.block1 data.crossing1
    crossing2 := alphaShift_preserves_crossing cut h data.block2 data.crossing2
    crossing3 := alphaShift_preserves_crossing cut h data.block3 data.crossing3
    crossing4 := jAlphaLowExtendBlockCrossing cut h data.seamPositive
      data.seamBound data.crossing4 data.leaf4
    leaf4 := ?_
  }
  · simpa [shifted0, jAlphaShiftBlockLength] using data.length0
  · simpa [shifted1, jAlphaShiftBlockLength] using data.length1
  · simpa [shifted2, jAlphaShiftBlockLength] using data.length2
  · simpa [shifted3, jAlphaShiftBlockLength] using data.length3
  · simpa [extended4, jAlphaLowExtendBlockLength] using
      congrArg (fun length => length + 2 * h) data.length4
  · simpa [shifted0, alphaShiftBlock] using data.nonempty0
  · simpa [shifted1, alphaShiftBlock] using data.nonempty1
  · simpa [shifted2, alphaShiftBlock] using data.nonempty2
  · simpa [shifted3, alphaShiftBlock] using data.nonempty3
  · simp [extended4, alphaLowExtendBlock, alphaShiftBlock,
      data.nonempty4]
  · rw [totalStep]
    have actual :
        [shifted0, shifted1, shifted2, shifted3, extended4].flatten =
          [data.block0, data.block1, data.block2, data.block3,
              data.block4].flatten.map (alphaShiftValue cut h) ++
            alphaLowZipper cut h := by
      simp [shifted0, shifted1, shifted2, shifted3, extended4,
        alphaShiftBlock, alphaLowExtendBlock, List.map_append,
        List.append_assoc]
    rw [actual]
    exact labelsAssembled
  · rw [totalStep]
    have headIdentity :
        fiveBlockHeads shifted0 shifted1 shifted2 shifted3 extended4 =
          (fiveBlockHeads data.block0 data.block1 data.block2 data.block3
            data.block4).map (alphaShiftValue cut h) := by
      simp only [fiveBlockHeads, List.map_cons, List.map_nil, shifted0,
        shifted1, shifted2, shifted3, extended4]
      rw [jAlphaNatAtShiftBlockZero cut h data.nonempty0,
        jAlphaNatAtShiftBlockZero cut h data.nonempty1,
        jAlphaNatAtShiftBlockZero cut h data.nonempty2,
        jAlphaNatAtShiftBlockZero cut h data.nonempty3,
        jAlphaNatAtLowExtendBlockZero cut h data.nonempty4]
    rw [headIdentity]
    exact headsAssembled
  · rw [totalStep]
    rw [fiveBlockInternalDifferences, difference0, difference1, difference2,
      difference3, difference4]
    have actual :
        [(consecutiveAbsDifferences data.block0).map
            (fun difference => difference + 2 * h),
          (consecutiveAbsDifferences data.block1).map
            (fun difference => difference + 2 * h),
          (consecutiveAbsDifferences data.block2).map
            (fun difference => difference + 2 * h),
          (consecutiveAbsDifferences data.block3).map
            (fun difference => difference + 2 * h),
          (consecutiveAbsDifferences data.block4).map
              (fun difference => difference + 2 * h) ++
            consecutiveAbsDifferencesFrom (cut + 1 - h)
              (alphaLowZipper cut h)].flatten =
          (fiveBlockInternalDifferences data.block0 data.block1 data.block2
              data.block3 data.block4).flatten.map
                (fun difference => difference + 2 * h) ++
            consecutiveAbsDifferencesFrom (cut + 1 - h)
              (alphaLowZipper cut h) := by
      simp [fiveBlockInternalDifferences, List.map_append, List.append_assoc]
    rw [actual]
    exact differencesAssembled
  · rw [totalStep]
    exact Nat.le_add_right_of_le data.edgeLower
  · exact Nat.le_add_right_of_le data.cutPositive
  · rw [totalStep]
    have bound := data.cutBound
    change cut ≤ M - 5 at bound
    have lower := data.edgeLower
    change 10 ≤ M at lower
    omega
  · exact Nat.le_add_right_of_le data.seamBound
  · simp only [extended4, alphaLowExtendBlock, List.getLast?_append]
    rw [jAlphaLowZipperLast cut h data.seamPositive]
    simp only [Option.some_or]
    congr 1
    omega

/-- Iterate the fixed low seam on block four. -/
def alphaFixedLow_step4_iterate
    {a0 a1 a2 a3 a4 cut h : Nat} :
    (steps : Nat) →
    AlphaFixedLowPathCoverData a0 a1 a2 a3 a4 cut h →
    AlphaFixedLowPathCoverData
      a0 a1 a2 a3 (a4 + steps * (2 * h)) (cut + steps * h) h
  | 0, data => by simpa using data
  | steps + 1, data => by
      have next := alphaFixedLow_step4 (alphaFixedLow_step4_iterate steps data)
      simpa [Nat.succ_mul, Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using
        next

/-! ## Exact J base and iteration -/

/-- The checked total-34, cut-16 base, with only its repeatable long-arm seam
encoded as an oriented invariant. -/
def alphaJBaseData :
    AlphaFixedLowPathCoverData 2 2 3 3 24 16 16 where
  block0 := [31, 2]
  block1 := [30, 3]
  block2 := [33, 5, 29]
  block3 := [32, 6, 28]
  block4 := [34, 16, 17, 15, 18, 14, 19, 13, 20, 12, 21, 11,
    22, 10, 23, 9, 24, 8, 25, 4, 27, 7, 26, 1]
  length0 := by decide
  length1 := by decide
  length2 := by decide
  length3 := by decide
  length4 := by decide
  nonempty0 := by decide
  nonempty1 := by decide
  nonempty2 := by decide
  nonempty3 := by decide
  nonempty4 := by decide
  labelsPerm := by decide
  headsPerm := by decide
  internalDifferencesPerm := by decide
  edgeLower := by decide
  cutPositive := by decide
  cutBound := by decide
  seamPositive := by decide
  seamBound := by decide
  crossing0 := by simp [AlphaAcrossCut, CrossesAlphaCut]
  crossing1 := by simp [AlphaAcrossCut, CrossesAlphaCut]
  crossing2 := by simp [AlphaAcrossCut, CrossesAlphaCut]
  crossing3 := by simp [AlphaAcrossCut, CrossesAlphaCut]
  crossing4 := by simp [AlphaAcrossCut, CrossesAlphaCut]
  leaf4 := by decide

/-- The exact J data after `steps` repetitions of the seam-16 zipper. -/
def alphaJData (steps : Nat) :
    AlphaFixedLowPathCoverData
      2 2 3 3 (24 + 32 * steps) (16 + 16 * steps) 16 := by
  simpa [Nat.mul_comm, Nat.mul_left_comm, Nat.mul_assoc] using
    alphaFixedLow_step4_iterate steps alphaJBaseData

/-- Forget the single oriented seam once a sorted profile is available. -/
def AlphaFixedLowPathCoverData.toTopFivePathCoverData
    {a0 a1 a2 a3 a4 cut h : Nat}
    (data : AlphaFixedLowPathCoverData a0 a1 a2 a3 a4 cut h)
    (nontrivial0 : 2 ≤ a0) (nontrivial1 : 2 ≤ a1)
    (nontrivial2 : 2 ≤ a2) (nontrivial3 : 2 ≤ a3)
    (nontrivial4 : 2 ≤ a4)
    (ordered01 : a0 ≤ a1) (ordered12 : a1 ≤ a2)
    (ordered23 : a2 ≤ a3) (ordered34 : a3 ≤ a4) :
    TopFivePathCoverData
      (alphaProfileSpider a0 a1 a2 a3 a4 nontrivial0 nontrivial1
        nontrivial2 nontrivial3 nontrivial4 ordered01 ordered12 ordered23
        ordered34) where
  block0 := data.block0
  block1 := data.block1
  block2 := data.block2
  block3 := data.block3
  block4 := data.block4
  length0 := data.length0
  length1 := data.length1
  length2 := data.length2
  length3 := data.length3
  length4 := data.length4
  labelsPerm := by
    simpa [alphaProfileSpider, FiveArmSpider.edgeCount,
      FiveArmSpider.armLengths, rawFiveEdgeCount] using data.labelsPerm
  headsPerm := by
    simpa [alphaProfileSpider, FiveArmSpider.edgeCount,
      FiveArmSpider.armLengths, rawFiveEdgeCount] using data.headsPerm
  internalDifferencesPerm := by
    simpa [alphaProfileSpider, FiveArmSpider.edgeCount,
      FiveArmSpider.armLengths, rawFiveEdgeCount] using
        data.internalDifferencesPerm

/-- Sorted profile `J_t = (2,2,3,3,24+32t)`. -/
def alphaJSpider (steps : Nat) : FiveArmSpider :=
  alphaProfileSpider 2 2 3 3 (24 + 32 * steps)
    (by omega) (by omega) (by omega) (by omega) (by omega)
    (by omega) (by omega) (by omega) (by omega)

/-- Concrete exact top-five cover for `J_t`. -/
def alphaJCover (steps : Nat) : TopFivePathCoverData (alphaJSpider steps) :=
  (alphaJData steps).toTopFivePathCoverData
    (by omega) (by omega) (by omega) (by omega) (by omega)
    (by omega) (by omega) (by omega) (by omega)

/-- Every member of the J ray has an exact top-five path cover. -/
theorem topFivePathCover_J (steps : Nat) :
    TopFivePathCover (alphaJSpider steps) :=
  ⟨alphaJCover steps⟩

/-- Every member of the J ray is hub-zero graceful. -/
theorem J_hubZeroGraceful (steps : Nat) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (alphaJSpider steps) certificate :=
  topFivePathCover_implies_hubZeroGraceful (topFivePathCover_J steps)

end ProofGraphSpiderUniversal
