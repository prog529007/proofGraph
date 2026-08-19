import ProofGraphSpiderUniversal.TopFiveZipper

/-!
# The repeatable complement refresh

This module formalizes the nine-vertex recurrence discovered in the
authority-inert round-seven structural report.  Its generic input carries the
four-leaf premise explicitly.  The recurrence is intentionally stated first
over a raw, possibly unsorted, five-block profile; a separate whole-block
interpretation transports it to the sorted `FiveArmSpider` API.

Only the exact complement-refresh family is promoted here.  This file does
not identify that family with a residual frontier and does not prove a
five-arm or six-arm universal statement.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Raw exact data and the construction -/

/-- Reflection-with-shift used by the nine-vertex refresh. -/
def complementRefreshValue (M value : Nat) : Nat :=
  M + 5 - value

/-- A refreshed block whose old leaf is one of the four distinguished low
labels. -/
def complementRefreshExtendedBlock (M leaf : Nat) (block : List Nat) :
    List Nat :=
  (natAt block 0 + 9) ::
    (block.map (complementRefreshValue M) ++ [leaf])

/-- The one refreshed block which receives no appended low leaf. -/
def complementRefreshPlainBlock (M : Nat) (block : List Nat) : List Nat :=
  (natAt block 0 + 9) :: block.map (complementRefreshValue M)

/--
Exact TopFive data over a raw, not necessarily sorted, five-arm profile,
together with the four associated leaves required by the recurrence.

The leaf values remain attached to blocks zero through three.  Their order is
arbitrary, but their multiset must be exactly `{1,2,3,4}`.  The fifth block is
not assigned a distinguished leaf.
-/
structure ComplementRefreshData (a0 a1 a2 a3 a4 : Nat) where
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
  nontrivial0 : 2 ≤ a0
  nontrivial1 : 2 ≤ a1
  nontrivial2 : 2 ≤ a2
  nontrivial3 : 2 ≤ a3
  nontrivial4 : 2 ≤ a4
  labelsPerm :
    [block0, block1, block2, block3, block4].flatten.Perm
      (canonicalRange 1 (rawFiveEdgeCount a0 a1 a2 a3 a4))
  headsPerm :
    (fiveBlockHeads block0 block1 block2 block3 block4).Perm
      (canonicalRange (rawFiveEdgeCount a0 a1 a2 a3 a4 - 4) 5)
  internalDifferencesPerm :
    (fiveBlockInternalDifferences block0 block1 block2 block3 block4).flatten.Perm
      (canonicalRange 1 (rawFiveEdgeCount a0 a1 a2 a3 a4 - 5))
  leaf0 : Nat
  leaf1 : Nat
  leaf2 : Nat
  leaf3 : Nat
  leavesPerm : [leaf0, leaf1, leaf2, leaf3].Perm [1, 2, 3, 4]
  leafAt0 : block0.getLast? = some leaf0
  leafAt1 : block1.getLast? = some leaf1
  leafAt2 : block2.getLast? = some leaf2
  leafAt3 : block3.getLast? = some leaf3

/-- Total edge count carried by raw refresh data. -/
def ComplementRefreshData.edgeCount
    {a0 a1 a2 a3 a4 : Nat}
    (_data : ComplementRefreshData a0 a1 a2 a3 a4) : Nat :=
  rawFiveEdgeCount a0 a1 a2 a3 a4

private theorem refreshPermOfNodupSubsetLength :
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
        refreshPermOfNodupSubsetLength tailNodup erasedNodup tailSubset
          erasedLength.symm
      exact (tailPermutation.cons head).trans
        (List.perm_cons_erase headInRight).symm

private theorem refreshEdgeLower
    {a0 a1 a2 a3 a4 : Nat}
    (data : ComplementRefreshData a0 a1 a2 a3 a4) :
    10 ≤ rawFiveEdgeCount a0 a1 a2 a3 a4 := by
  have h0 := data.nontrivial0
  have h1 := data.nontrivial1
  have h2 := data.nontrivial2
  have h3 := data.nontrivial3
  have h4 := data.nontrivial4
  simp only [rawFiveEdgeCount]
  omega

private theorem refreshBlock4Nonempty
    {a0 a1 a2 a3 a4 : Nat}
    (data : ComplementRefreshData a0 a1 a2 a3 a4) : data.block4 ≠ [] := by
  intro empty
  have length4 := data.length4
  rw [empty] at length4
  simp at length4
  have lower := data.nontrivial4
  omega

private theorem refreshHeadOfCons (head : Nat) (tail : List Nat) :
    natAt (head :: tail) 0 = head :=
  rfl

private theorem refreshExtendedLength (M leaf : Nat) (block : List Nat) :
    (complementRefreshExtendedBlock M leaf block).length = block.length + 2 := by
  simp [complementRefreshExtendedBlock]

private theorem refreshPlainLength (M : Nat) (block : List Nat) :
    (complementRefreshPlainBlock M block).length = block.length + 1 := by
  simp [complementRefreshPlainBlock]

private theorem refreshExtendedLast (M leaf : Nat) (block : List Nat) :
    (complementRefreshExtendedBlock M leaf block).getLast? = some leaf := by
  rw [complementRefreshExtendedBlock, List.getLast?_cons,
    List.getLast?_append]
  simp

/-! The proof kernel below is developed before the public one-step theorem. -/

private theorem complementRefreshValue_injective_on_range
    (M : Nat) {left right : Nat}
    (leftBound : left ≤ M) (rightBound : right ≤ M)
    (equal : complementRefreshValue M left =
      complementRefreshValue M right) :
    left = right := by
  simp only [complementRefreshValue] at equal
  omega

private theorem complementRefreshMappedLabelsPerm
    (M : Nat) {old : List Nat}
    (oldPerm : old.Perm (canonicalRange 1 M)) :
    (old.map (complementRefreshValue M)).Perm (canonicalRange 5 M) := by
  have oldNodup : old.Nodup :=
    (oldPerm.nodup_iff).mpr (canonicalRange_nodup 1 M)
  have oldBounds : ∀ value ∈ old, 1 ≤ value ∧ value ≤ M := by
    intro value valueIn
    have canonical := oldPerm.mem_iff.mp valueIn
    have bounds := exactRange_value_bounds (canonicalRange_exact 1 M) canonical
    omega
  have mappedNodup : (old.map (complementRefreshValue M)).Nodup := by
    change (old.map (complementRefreshValue M)).Pairwise (· ≠ ·)
    rw [List.pairwise_map]
    exact oldNodup.imp_of_mem (by
      intro left right leftIn rightIn notEqual equal
      exact notEqual (complementRefreshValue_injective_on_range M
        (oldBounds left leftIn).2 (oldBounds right rightIn).2 equal))
  apply refreshPermOfNodupSubsetLength mappedNodup
    (canonicalRange_nodup 5 M)
  · intro value valueIn
    obtain ⟨original, originalIn, rfl⟩ := List.mem_map.mp valueIn
    have bounds := oldBounds original originalIn
    simp only [canonicalRange, List.mem_map, List.mem_range]
    refine ⟨complementRefreshValue M original - 5, ?_, ?_⟩
    · simp only [complementRefreshValue]
      omega
    · simp only [complementRefreshValue]
      omega
  · simp only [List.length_map]
    rw [oldPerm.length_eq, canonicalRange_length, canonicalRange_length]

private theorem complementRefreshMappedBlockLast
    (M leaf : Nat) {block : List Nat}
    (lastValue : block.getLast? = some leaf) :
    (block.map (complementRefreshValue M)).getLast? =
      some (complementRefreshValue M leaf) := by
  rw [List.getLast?_map, lastValue]
  rfl

private theorem complementRefreshMappedBlockHead
    (M : Nat) {block : List Nat} (nonempty : block ≠ []) :
    natAt (block.map (complementRefreshValue M)) 0 =
      complementRefreshValue M (natAt block 0) := by
  cases block with
  | nil => exact (nonempty rfl).elim
  | cons head tail => rfl

private theorem refreshAppendFourLeavesPerm
    (xs0 xs1 xs2 xs3 xs4 : List Nat) (z0 z1 z2 z3 : Nat) :
    (xs0 ++ [z0] ++ xs1 ++ [z1] ++ xs2 ++ [z2] ++
        xs3 ++ [z3] ++ xs4).Perm
      ((xs0 ++ xs1 ++ xs2 ++ xs3 ++ xs4) ++ [z0, z1, z2, z3]) := by
  rw [List.perm_iff_count]
  intro value
  simp only [List.count_append, List.count_cons, List.count_nil]
  omega

private theorem complementRefreshShiftedHeadsPerm
    (M : Nat) (edgeLower : 10 ≤ M) {heads : List Nat}
    (headsPerm : heads.Perm (canonicalRange (M - 4) 5)) :
    (heads.map fun head => head + 9).Perm (canonicalRange (M + 5) 5) := by
  have mapped := headsPerm.map (fun head => head + 9)
  rw [canonicalRange_map_add 9 (M - 4) 5] at mapped
  simpa [show M - 4 + 9 = M + 5 by omega, Nat.add_comm] using mapped

private theorem complementRefreshLabelsPerm
    (M : Nat) (edgeLower : 10 ≤ M)
    {block0 block1 block2 block3 block4 : List Nat}
    {leaf0 leaf1 leaf2 leaf3 : Nat}
    (labelsPerm :
      [block0, block1, block2, block3, block4].flatten.Perm
        (canonicalRange 1 M))
    (headsPerm :
      (fiveBlockHeads block0 block1 block2 block3 block4).Perm
        (canonicalRange (M - 4) 5))
    (leavesPerm : [leaf0, leaf1, leaf2, leaf3].Perm [1, 2, 3, 4]) :
    [complementRefreshExtendedBlock M leaf0 block0,
      complementRefreshExtendedBlock M leaf1 block1,
      complementRefreshExtendedBlock M leaf2 block2,
      complementRefreshExtendedBlock M leaf3 block3,
      complementRefreshPlainBlock M block4].flatten.Perm
        (canonicalRange 1 (M + 9)) := by
  let mapped0 := block0.map (complementRefreshValue M)
  let mapped1 := block1.map (complementRefreshValue M)
  let mapped2 := block2.map (complementRefreshValue M)
  let mapped3 := block3.map (complementRefreshValue M)
  let mapped4 := block4.map (complementRefreshValue M)
  let freshHeads :=
    (fiveBlockHeads block0 block1 block2 block3 block4).map
      (fun head => head + 9)
  have interleaved :
      [complementRefreshExtendedBlock M leaf0 block0,
        complementRefreshExtendedBlock M leaf1 block1,
        complementRefreshExtendedBlock M leaf2 block2,
        complementRefreshExtendedBlock M leaf3 block3,
        complementRefreshPlainBlock M block4].flatten.Perm
      (freshHeads ++
        (mapped0 ++ [leaf0] ++ mapped1 ++ [leaf1] ++ mapped2 ++ [leaf2] ++
          mapped3 ++ [leaf3] ++ mapped4)) := by
    have separated := interleaveHeads_perm freshHeads
      [mapped0 ++ [leaf0], mapped1 ++ [leaf1], mapped2 ++ [leaf2],
        mapped3 ++ [leaf3], mapped4] (by rfl)
    simpa [complementRefreshExtendedBlock, complementRefreshPlainBlock,
      freshHeads, mapped0, mapped1, mapped2, mapped3, mapped4,
      fiveBlockHeads, interleaveHeads] using separated
  have tailOrder := refreshAppendFourLeavesPerm
    mapped0 mapped1 mapped2 mapped3 mapped4 leaf0 leaf1 leaf2 leaf3
  have ordered :
      (freshHeads ++
        (mapped0 ++ [leaf0] ++ mapped1 ++ [leaf1] ++ mapped2 ++ [leaf2] ++
          mapped3 ++ [leaf3] ++ mapped4)).Perm
      (freshHeads ++
        ((mapped0 ++ mapped1 ++ mapped2 ++ mapped3 ++ mapped4) ++
          [leaf0, leaf1, leaf2, leaf3])) :=
    tailOrder.append_left freshHeads
  have mappedOld :
      (mapped0 ++ mapped1 ++ mapped2 ++ mapped3 ++ mapped4).Perm
        (canonicalRange 5 M) := by
    have transformed := complementRefreshMappedLabelsPerm M labelsPerm
    simpa [mapped0, mapped1, mapped2, mapped3, mapped4, List.map_append,
      List.map_flatten] using transformed
  have freshHeadsPerm : freshHeads.Perm (canonicalRange (M + 5) 5) :=
    complementRefreshShiftedHeadsPerm M edgeLower headsPerm
  have lowLeavesPerm :
      [leaf0, leaf1, leaf2, leaf3].Perm (canonicalRange 1 4) := by
    have rangeIdentity : canonicalRange 1 4 = [1, 2, 3, 4] := by decide
    rw [rangeIdentity]
    exact leavesPerm
  have componentPerm := freshHeadsPerm.append (mappedOld.append lowLeavesPerm)
  have reorderedTarget :
      (canonicalRange (M + 5) 5 ++
        (canonicalRange 5 M ++ canonicalRange 1 4)).Perm
      (canonicalRange 1 4 ++
        canonicalRange 5 M ++ canonicalRange (M + 5) 5) := by
    have outer := List.perm_append_comm
      (l₁ := canonicalRange (M + 5) 5)
      (l₂ := canonicalRange 5 M ++ canonicalRange 1 4)
    have inner := (List.perm_append_comm
      (l₁ := canonicalRange 5 M)
      (l₂ := canonicalRange 1 4)).append_right
        (canonicalRange (M + 5) 5)
    simpa [List.append_assoc] using outer.trans inner
  have joinedLow :
      canonicalRange 1 4 ++ canonicalRange 5 M =
        canonicalRange 1 (M + 4) := by
    simpa [Nat.add_comm] using canonicalRange_append 1 4 M
  have joinedHigh :
      canonicalRange 1 (M + 4) ++ canonicalRange (M + 5) 5 =
        canonicalRange 1 (M + 9) := by
    simpa [Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using
      canonicalRange_append 1 (M + 4) 5
  have joinedAll :
      canonicalRange 1 4 ++ canonicalRange 5 M ++
          canonicalRange (M + 5) 5 =
        canonicalRange 1 (M + 9) := by
    rw [joinedLow, joinedHigh]
  exact interleaved.trans <| ordered.trans <| componentPerm.trans <|
    reorderedTarget.trans <| by
      exact List.Perm.of_eq joinedAll

/-! ## Difference preservation and the nine fresh seams -/

private theorem complementRefreshValue_absDiff
    (M left right : Nat) (leftBound : left ≤ M) (rightBound : right ≤ M) :
    absDiff (complementRefreshValue M left)
        (complementRefreshValue M right) =
      absDiff left right := by
  simp only [complementRefreshValue, absDiff]
  omega

private theorem complementRefreshDifferencesFrom
    (M previous : Nat) : ∀ rest : List Nat,
    previous ≤ M → (∀ value ∈ rest, value ≤ M) →
    consecutiveAbsDifferencesFrom (complementRefreshValue M previous)
        (rest.map (complementRefreshValue M)) =
      consecutiveAbsDifferencesFrom previous rest
  | [], _, _ => rfl
  | next :: rest, previousBound, restBound => by
      have nextBound : next ≤ M := restBound next List.mem_cons_self
      have tailBound : ∀ value ∈ rest, value ≤ M := by
        intro value valueIn
        exact restBound value (List.mem_cons_of_mem next valueIn)
      simp only [List.map_cons, consecutiveAbsDifferencesFrom]
      rw [complementRefreshValue_absDiff M previous next previousBound
        nextBound]
      exact congrArg (fun tail => absDiff previous next :: tail)
        (complementRefreshDifferencesFrom M next rest nextBound tailBound)

private theorem complementRefreshBlockDifferences
    (M : Nat) (block : List Nat)
    (bounded : ∀ value ∈ block, value ≤ M) :
    consecutiveAbsDifferences (block.map (complementRefreshValue M)) =
      consecutiveAbsDifferences block := by
  cases block with
  | nil => rfl
  | cons head tail =>
      simp only [List.map_cons, consecutiveAbsDifferences]
      exact complementRefreshDifferencesFrom M head tail
        (bounded head List.mem_cons_self)
        (by
          intro value valueIn
          exact bounded value (List.mem_cons_of_mem head valueIn))

private theorem refreshDifferencesFromAppend (previous : Nat) :
    ∀ left right : List Nat,
      consecutiveAbsDifferencesFrom previous (left ++ right) =
        consecutiveAbsDifferencesFrom previous left ++
          consecutiveAbsDifferencesFrom (left.getLast?.getD previous) right
  | [], right => by simp [consecutiveAbsDifferencesFrom]
  | next :: rest, right => by
      simp only [List.cons_append, consecutiveAbsDifferencesFrom,
        List.cons_append]
      rw [refreshDifferencesFromAppend next rest right]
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

private theorem refreshDifferencesAppendFromLast
    {left : List Nat} (right : List Nat) {last : Nat}
    (leftLast : left.getLast? = some last) :
    consecutiveAbsDifferences (left ++ right) =
      consecutiveAbsDifferences left ++
        consecutiveAbsDifferencesFrom last right := by
  cases left with
  | nil => simp at leftLast
  | cons head tail =>
      simp only [consecutiveAbsDifferences, List.cons_append]
      rw [refreshDifferencesFromAppend]
      simp only [List.getLast?_cons] at leftLast
      have endpointIdentity : tail.getLast?.getD head = last :=
        Option.some.inj leftLast
      rw [endpointIdentity]

private theorem refreshPrefixedDifferences
    (M : Nat) {block : List Nat} (nonempty : block ≠ []) :
    consecutiveAbsDifferences
        ((natAt block 0 + 9) :: block.map (complementRefreshValue M)) =
      absDiff (natAt block 0 + 9)
          (complementRefreshValue M (natAt block 0)) ::
        consecutiveAbsDifferences (block.map (complementRefreshValue M)) := by
  cases block with
  | nil => exact (nonempty rfl).elim
  | cons head tail => rfl

private theorem refreshPrefixedLast
    (M leaf : Nat) {block : List Nat}
    (lastValue : block.getLast? = some leaf) :
    ((natAt block 0 + 9) :: block.map (complementRefreshValue M)).getLast? =
      some (complementRefreshValue M leaf) := by
  have mappedLast := complementRefreshMappedBlockLast M leaf lastValue
  have mappedNonempty : block.map (complementRefreshValue M) ≠ [] := by
    intro empty
    rw [List.map_eq_nil_iff] at empty
    subst block
    simp at lastValue
  rw [List.getLast?_cons_of_ne_nil mappedNonempty, mappedLast]

private theorem complementRefreshExtendedDifferences
    (M leaf : Nat) {block : List Nat}
    (nonempty : block ≠ [])
    (lastValue : block.getLast? = some leaf)
    (bounded : ∀ value ∈ block, value ≤ M) :
    consecutiveAbsDifferences
        (complementRefreshExtendedBlock M leaf block) =
      absDiff (natAt block 0 + 9)
          (complementRefreshValue M (natAt block 0)) ::
        (consecutiveAbsDifferences block ++
          [absDiff (complementRefreshValue M leaf) leaf]) := by
  have appended := refreshDifferencesAppendFromLast [leaf]
    (refreshPrefixedLast M leaf lastValue)
  rw [complementRefreshExtendedBlock]
  change consecutiveAbsDifferences
      (((natAt block 0 + 9) :: block.map (complementRefreshValue M)) ++
        [leaf]) = _
  rw [appended, refreshPrefixedDifferences M nonempty,
    complementRefreshBlockDifferences M block bounded]
  simp [consecutiveAbsDifferencesFrom]

private theorem complementRefreshPlainDifferences
    (M : Nat) {block : List Nat}
    (nonempty : block ≠ [])
    (bounded : ∀ value ∈ block, value ≤ M) :
    consecutiveAbsDifferences (complementRefreshPlainBlock M block) =
      absDiff (natAt block 0 + 9)
          (complementRefreshValue M (natAt block 0)) ::
        consecutiveAbsDifferences block := by
  rw [complementRefreshPlainBlock, refreshPrefixedDifferences M nonempty,
    complementRefreshBlockDifferences M block bounded]

/-- The new seam between a fresh head and the complemented old head. -/
def complementRefreshHeadSeam (M head : Nat) : Nat :=
  absDiff (head + 9) (complementRefreshValue M head)

/-- The new seam between a complemented distinguished leaf and that same
low leaf. -/
def complementRefreshTailSeam (M leaf : Nat) : Nat :=
  absDiff (complementRefreshValue M leaf) leaf

private theorem complementRefreshHeadSeamsPerm
    (M : Nat) (edgeLower : 10 ≤ M) {heads : List Nat}
    (headsPerm : heads.Perm (canonicalRange (M - 4) 5)) :
    (heads.map (complementRefreshHeadSeam M)).Perm
      [M - 4, M - 2, M, M + 2, M + 4] := by
  have mapped := headsPerm.map (complementRefreshHeadSeam M)
  have targetIdentity :
      (canonicalRange (M - 4) 5).map (complementRefreshHeadSeam M) =
        [M - 4, M - 2, M, M + 2, M + 4] := by
    change
      [complementRefreshHeadSeam M (M - 4 + 0),
        complementRefreshHeadSeam M (M - 4 + 1),
        complementRefreshHeadSeam M (M - 4 + 2),
        complementRefreshHeadSeam M (M - 4 + 3),
        complementRefreshHeadSeam M (M - 4 + 4)] = _
    have seam0 : complementRefreshHeadSeam M (M - 4 + 0) = M - 4 := by
      simp only [complementRefreshHeadSeam, complementRefreshValue, absDiff]
      omega
    have seam1 : complementRefreshHeadSeam M (M - 4 + 1) = M - 2 := by
      simp only [complementRefreshHeadSeam, complementRefreshValue, absDiff]
      omega
    have seam2 : complementRefreshHeadSeam M (M - 4 + 2) = M := by
      simp only [complementRefreshHeadSeam, complementRefreshValue, absDiff]
      omega
    have seam3 : complementRefreshHeadSeam M (M - 4 + 3) = M + 2 := by
      simp only [complementRefreshHeadSeam, complementRefreshValue, absDiff]
      omega
    have seam4 : complementRefreshHeadSeam M (M - 4 + 4) = M + 4 := by
      simp only [complementRefreshHeadSeam, complementRefreshValue, absDiff]
      omega
    rw [seam0, seam1, seam2, seam3, seam4]
  rw [targetIdentity] at mapped
  exact mapped

private theorem complementRefreshTailSeamsPerm
    (M : Nat) (edgeLower : 10 ≤ M)
    {leaf0 leaf1 leaf2 leaf3 : Nat}
    (leavesPerm : [leaf0, leaf1, leaf2, leaf3].Perm [1, 2, 3, 4]) :
    ([leaf0, leaf1, leaf2, leaf3].map
      (complementRefreshTailSeam M)).Perm
        [M + 3, M + 1, M - 1, M - 3] := by
  have mapped := leavesPerm.map (complementRefreshTailSeam M)
  have targetIdentity :
      [1, 2, 3, 4].map (complementRefreshTailSeam M) =
        [M + 3, M + 1, M - 1, M - 3] := by
    simp [complementRefreshTailSeam, complementRefreshValue, absDiff]
    omega
  rw [targetIdentity] at mapped
  exact mapped

private theorem complementRefreshFreshPatternPerm
    (d0 d1 d2 d3 d4 d5 d6 d7 d8 : Nat) :
    ([d0, d2, d4, d6, d8] ++ [d7, d5, d3, d1]).Perm
      [d0, d1, d2, d3, d4, d5, d6, d7, d8] := by
  rw [List.perm_iff_count]
  intro value
  simp only [List.count_append, List.count_cons, List.count_nil]
  omega

private theorem complementRefreshFreshSeamsPerm
    (M : Nat) (edgeLower : 10 ≤ M)
    {heads : List Nat} {leaf0 leaf1 leaf2 leaf3 : Nat}
    (headsPerm : heads.Perm (canonicalRange (M - 4) 5))
    (leavesPerm : [leaf0, leaf1, leaf2, leaf3].Perm [1, 2, 3, 4]) :
    (heads.map (complementRefreshHeadSeam M) ++
      [leaf0, leaf1, leaf2, leaf3].map
        (complementRefreshTailSeam M)).Perm
      (canonicalRange (M - 4) 9) := by
  have components := (complementRefreshHeadSeamsPerm M edgeLower headsPerm).append
    (complementRefreshTailSeamsPerm M edgeLower leavesPerm)
  have pattern := complementRefreshFreshPatternPerm
    (M - 4) (M - 3) (M - 2) (M - 1) M
      (M + 1) (M + 2) (M + 3) (M + 4)
  have rangeIdentity :
      [M - 4, M - 3, M - 2, M - 1, M,
        M + 1, M + 2, M + 3, M + 4] =
        canonicalRange (M - 4) 9 := by
    change _ =
      [M - 4 + 0, M - 4 + 1, M - 4 + 2,
        M - 4 + 3, M - 4 + 4, M - 4 + 5,
        M - 4 + 6, M - 4 + 7, M - 4 + 8]
    have step1 : M - 4 + 1 = M - 3 := by omega
    have step2 : M - 4 + 2 = M - 2 := by omega
    have step3 : M - 4 + 3 = M - 1 := by omega
    have step4 : M - 4 + 4 = M := by omega
    have step5 : M - 4 + 5 = M + 1 := by omega
    have step6 : M - 4 + 6 = M + 2 := by omega
    have step7 : M - 4 + 7 = M + 3 := by omega
    have step8 : M - 4 + 8 = M + 4 := by omega
    rw [step1, step2, step3, step4, step5, step6, step7, step8]
    simp
  exact components.trans <| pattern.trans <| List.Perm.of_eq rangeIdentity

private theorem complementRefreshDifferencesOrderPerm
    (d0 d1 d2 d3 d4 : List Nat)
    (h0 h1 h2 h3 h4 t0 t1 t2 t3 : Nat) :
    [h0 :: (d0 ++ [t0]), h1 :: (d1 ++ [t1]),
        h2 :: (d2 ++ [t2]), h3 :: (d3 ++ [t3]), h4 :: d4].flatten.Perm
      ((d0 ++ d1 ++ d2 ++ d3 ++ d4) ++
        ([h0, h1, h2, h3, h4] ++ [t0, t1, t2, t3])) := by
  rw [List.perm_iff_count]
  intro value
  simp only [List.flatten_cons, List.flatten_nil, List.append_nil,
    List.count_append, List.count_cons, List.count_nil]
  omega

private theorem complementRefreshInternalDifferencesPerm
    (M : Nat) (edgeLower : 10 ≤ M)
    {block0 block1 block2 block3 block4 : List Nat}
    {leaf0 leaf1 leaf2 leaf3 : Nat}
    (nonempty0 : block0 ≠ []) (nonempty1 : block1 ≠ [])
    (nonempty2 : block2 ≠ []) (nonempty3 : block3 ≠ [])
    (nonempty4 : block4 ≠ [])
    (leafAt0 : block0.getLast? = some leaf0)
    (leafAt1 : block1.getLast? = some leaf1)
    (leafAt2 : block2.getLast? = some leaf2)
    (leafAt3 : block3.getLast? = some leaf3)
    (bounded0 : ∀ value ∈ block0, value ≤ M)
    (bounded1 : ∀ value ∈ block1, value ≤ M)
    (bounded2 : ∀ value ∈ block2, value ≤ M)
    (bounded3 : ∀ value ∈ block3, value ≤ M)
    (bounded4 : ∀ value ∈ block4, value ≤ M)
    (oldPerm :
      (fiveBlockInternalDifferences block0 block1 block2 block3
        block4).flatten.Perm (canonicalRange 1 (M - 5)))
    (headsPerm :
      (fiveBlockHeads block0 block1 block2 block3 block4).Perm
        (canonicalRange (M - 4) 5))
    (leavesPerm : [leaf0, leaf1, leaf2, leaf3].Perm [1, 2, 3, 4]) :
    (fiveBlockInternalDifferences
      (complementRefreshExtendedBlock M leaf0 block0)
      (complementRefreshExtendedBlock M leaf1 block1)
      (complementRefreshExtendedBlock M leaf2 block2)
      (complementRefreshExtendedBlock M leaf3 block3)
      (complementRefreshPlainBlock M block4)).flatten.Perm
        (canonicalRange 1 (M + 9 - 5)) := by
  let d0 := consecutiveAbsDifferences block0
  let d1 := consecutiveAbsDifferences block1
  let d2 := consecutiveAbsDifferences block2
  let d3 := consecutiveAbsDifferences block3
  let d4 := consecutiveAbsDifferences block4
  let h0 := complementRefreshHeadSeam M (natAt block0 0)
  let h1 := complementRefreshHeadSeam M (natAt block1 0)
  let h2 := complementRefreshHeadSeam M (natAt block2 0)
  let h3 := complementRefreshHeadSeam M (natAt block3 0)
  let h4 := complementRefreshHeadSeam M (natAt block4 0)
  let t0 := complementRefreshTailSeam M leaf0
  let t1 := complementRefreshTailSeam M leaf1
  let t2 := complementRefreshTailSeam M leaf2
  let t3 := complementRefreshTailSeam M leaf3
  have difference0 := complementRefreshExtendedDifferences M leaf0
    nonempty0 leafAt0 bounded0
  have difference1 := complementRefreshExtendedDifferences M leaf1
    nonempty1 leafAt1 bounded1
  have difference2 := complementRefreshExtendedDifferences M leaf2
    nonempty2 leafAt2 bounded2
  have difference3 := complementRefreshExtendedDifferences M leaf3
    nonempty3 leafAt3 bounded3
  have difference4 := complementRefreshPlainDifferences M nonempty4 bounded4
  have order := complementRefreshDifferencesOrderPerm
    d0 d1 d2 d3 d4 h0 h1 h2 h3 h4 t0 t1 t2 t3
  have oldPerm' : (d0 ++ d1 ++ d2 ++ d3 ++ d4).Perm
      (canonicalRange 1 (M - 5)) := by
    simpa [d0, d1, d2, d3, d4, fiveBlockInternalDifferences] using oldPerm
  have freshPerm :
      ([h0, h1, h2, h3, h4] ++ [t0, t1, t2, t3]).Perm
        (canonicalRange (M - 4) 9) := by
    have fresh := complementRefreshFreshSeamsPerm M edgeLower
      headsPerm leavesPerm
    simpa [h0, h1, h2, h3, h4, t0, t1, t2, t3,
      fiveBlockHeads] using fresh
  have components := oldPerm'.append freshPerm
  have joined :
      canonicalRange 1 (M - 5) ++ canonicalRange (M - 4) 9 =
        canonicalRange 1 (M + 9 - 5) := by
    have base := canonicalRange_append 1 (M - 5) 9
    simpa [show 1 + (M - 5) = M - 4 by omega,
      show M - 5 + 9 = M + 9 - 5 by omega] using base
  rw [fiveBlockInternalDifferences, difference0, difference1, difference2,
    difference3, difference4]
  simpa [d0, d1, d2, d3, d4, h0, h1, h2, h3, h4,
    t0, t1, t2, t3, complementRefreshHeadSeam,
    complementRefreshTailSeam] using
      order.trans (components.trans (List.Perm.of_eq joined))

/-! ## Public generic recurrence -/

/-- Admit a sorted exact TopFive witness into the raw recurrence only after
the caller supplies the four-leaf premise and its block association. -/
def ComplementRefreshData.ofTopFive
    {spider : FiveArmSpider} (cover : TopFivePathCoverData spider)
    (leaf0 leaf1 leaf2 leaf3 : Nat)
    (leavesPerm : [leaf0, leaf1, leaf2, leaf3].Perm [1, 2, 3, 4])
    (leafAt0 : cover.block0.getLast? = some leaf0)
    (leafAt1 : cover.block1.getLast? = some leaf1)
    (leafAt2 : cover.block2.getLast? = some leaf2)
    (leafAt3 : cover.block3.getLast? = some leaf3) :
    ComplementRefreshData spider.l0 spider.l1 spider.l2 spider.l3 spider.l4 where
  block0 := cover.block0
  block1 := cover.block1
  block2 := cover.block2
  block3 := cover.block3
  block4 := cover.block4
  length0 := cover.length0
  length1 := cover.length1
  length2 := cover.length2
  length3 := cover.length3
  length4 := cover.length4
  nontrivial0 := spider.l0_nontrivial
  nontrivial1 := spider.l1_nontrivial
  nontrivial2 := spider.l2_nontrivial
  nontrivial3 := spider.l3_nontrivial
  nontrivial4 := spider.l4_nontrivial
  labelsPerm := by
    simpa [FiveArmSpider.edgeCount, FiveArmSpider.armLengths,
      rawFiveEdgeCount] using cover.labelsPerm
  headsPerm := by
    simpa [FiveArmSpider.edgeCount, FiveArmSpider.armLengths,
      rawFiveEdgeCount] using cover.headsPerm
  internalDifferencesPerm := by
    simpa [FiveArmSpider.edgeCount, FiveArmSpider.armLengths,
      rawFiveEdgeCount] using cover.internalDifferencesPerm
  leaf0 := leaf0
  leaf1 := leaf1
  leaf2 := leaf2
  leaf3 := leaf3
  leavesPerm := leavesPerm
  leafAt0 := leafAt0
  leafAt1 := leafAt1
  leafAt2 := leafAt2
  leafAt3 := leafAt3

/-- One exact nine-vertex complement refresh.  Four associated arms grow by
two, the unassociated fifth arm grows by one, and the same four low leaves are
retained literally, making the operation repeatable. -/
def complementRefreshStep
    {a0 a1 a2 a3 a4 : Nat}
    (data : ComplementRefreshData a0 a1 a2 a3 a4) :
    ComplementRefreshData
      (a0 + 2) (a1 + 2) (a2 + 2) (a3 + 2) (a4 + 1) := by
  let M := rawFiveEdgeCount a0 a1 a2 a3 a4
  let refreshed0 := complementRefreshExtendedBlock M data.leaf0 data.block0
  let refreshed1 := complementRefreshExtendedBlock M data.leaf1 data.block1
  let refreshed2 := complementRefreshExtendedBlock M data.leaf2 data.block2
  let refreshed3 := complementRefreshExtendedBlock M data.leaf3 data.block3
  let refreshed4 := complementRefreshPlainBlock M data.block4
  have edgeLower : 10 ≤ M := by simpa [M] using refreshEdgeLower data
  have totalStep :
      rawFiveEdgeCount (a0 + 2) (a1 + 2) (a2 + 2) (a3 + 2) (a4 + 1) =
        M + 9 := by
    simp [M, rawFiveEdgeCount]
    omega
  have nonempty0 : data.block0 ≠ [] := by
    intro empty
    have leaf := data.leafAt0
    rw [empty] at leaf
    simp at leaf
  have nonempty1 : data.block1 ≠ [] := by
    intro empty
    have leaf := data.leafAt1
    rw [empty] at leaf
    simp at leaf
  have nonempty2 : data.block2 ≠ [] := by
    intro empty
    have leaf := data.leafAt2
    rw [empty] at leaf
    simp at leaf
  have nonempty3 : data.block3 ≠ [] := by
    intro empty
    have leaf := data.leafAt3
    rw [empty] at leaf
    simp at leaf
  have nonempty4 : data.block4 ≠ [] := refreshBlock4Nonempty data
  let oldLabels :=
    [data.block0, data.block1, data.block2, data.block3, data.block4].flatten
  have oldBounds : ∀ value ∈ oldLabels, value ≤ M := by
    intro value valueIn
    have canonical := data.labelsPerm.mem_iff.mp valueIn
    have bounds := exactRange_value_bounds (canonicalRange_exact 1 M) canonical
    omega
  have bounded0 : ∀ value ∈ data.block0, value ≤ M := by
    intro value valueIn
    exact oldBounds value (by simp [oldLabels, valueIn])
  have bounded1 : ∀ value ∈ data.block1, value ≤ M := by
    intro value valueIn
    exact oldBounds value (by simp [oldLabels, valueIn])
  have bounded2 : ∀ value ∈ data.block2, value ≤ M := by
    intro value valueIn
    exact oldBounds value (by simp [oldLabels, valueIn])
  have bounded3 : ∀ value ∈ data.block3, value ≤ M := by
    intro value valueIn
    exact oldBounds value (by simp [oldLabels, valueIn])
  have bounded4 : ∀ value ∈ data.block4, value ≤ M := by
    intro value valueIn
    exact oldBounds value (by simp [oldLabels, valueIn])
  have labels := complementRefreshLabelsPerm M edgeLower data.labelsPerm
    data.headsPerm data.leavesPerm
  have heads := complementRefreshShiftedHeadsPerm M edgeLower data.headsPerm
  have differences := complementRefreshInternalDifferencesPerm M edgeLower
    nonempty0 nonempty1 nonempty2 nonempty3 nonempty4
    data.leafAt0 data.leafAt1 data.leafAt2 data.leafAt3
    bounded0 bounded1 bounded2 bounded3 bounded4
    data.internalDifferencesPerm data.headsPerm data.leavesPerm
  refine {
    block0 := refreshed0
    block1 := refreshed1
    block2 := refreshed2
    block3 := refreshed3
    block4 := refreshed4
    length0 := ?_
    length1 := ?_
    length2 := ?_
    length3 := ?_
    length4 := ?_
    nontrivial0 := ?_
    nontrivial1 := ?_
    nontrivial2 := ?_
    nontrivial3 := ?_
    nontrivial4 := ?_
    labelsPerm := ?_
    headsPerm := ?_
    internalDifferencesPerm := ?_
    leaf0 := data.leaf0
    leaf1 := data.leaf1
    leaf2 := data.leaf2
    leaf3 := data.leaf3
    leavesPerm := data.leavesPerm
    leafAt0 := ?_
    leafAt1 := ?_
    leafAt2 := ?_
    leafAt3 := ?_
  }
  · change (complementRefreshExtendedBlock M data.leaf0 data.block0).length = _
    rw [refreshExtendedLength, data.length0]
  · change (complementRefreshExtendedBlock M data.leaf1 data.block1).length = _
    rw [refreshExtendedLength, data.length1]
  · change (complementRefreshExtendedBlock M data.leaf2 data.block2).length = _
    rw [refreshExtendedLength, data.length2]
  · change (complementRefreshExtendedBlock M data.leaf3 data.block3).length = _
    rw [refreshExtendedLength, data.length3]
  · change (complementRefreshPlainBlock M data.block4).length = _
    rw [refreshPlainLength, data.length4]
  · exact Nat.le_add_right_of_le data.nontrivial0
  · exact Nat.le_add_right_of_le data.nontrivial1
  · exact Nat.le_add_right_of_le data.nontrivial2
  · exact Nat.le_add_right_of_le data.nontrivial3
  · exact Nat.le_add_right_of_le data.nontrivial4
  · rw [totalStep]
    simpa [refreshed0, refreshed1, refreshed2, refreshed3, refreshed4] using
      labels
  · rw [totalStep]
    have headIdentity :
        fiveBlockHeads refreshed0 refreshed1 refreshed2 refreshed3 refreshed4 =
          (fiveBlockHeads data.block0 data.block1 data.block2 data.block3
            data.block4).map (fun head => head + 9) := by
      simp [refreshed0, refreshed1, refreshed2, refreshed3, refreshed4,
        fiveBlockHeads, complementRefreshExtendedBlock,
        complementRefreshPlainBlock, refreshHeadOfCons]
    rw [headIdentity]
    simpa [show M + 9 - 4 = M + 5 by omega] using heads
  · rw [totalStep]
    simpa [refreshed0, refreshed1, refreshed2, refreshed3, refreshed4] using
      differences
  · simpa [refreshed0] using
      refreshExtendedLast M data.leaf0 data.block0
  · simpa [refreshed1] using
      refreshExtendedLast M data.leaf1 data.block1
  · simpa [refreshed2] using
      refreshExtendedLast M data.leaf2 data.block2
  · simpa [refreshed3] using
      refreshExtendedLast M data.leaf3 data.block3

/-- Proposition-level wrapper for the generic repeatable step. -/
theorem complementRefreshStep_exists
    {a0 a1 a2 a3 a4 : Nat}
    (data : ComplementRefreshData a0 a1 a2 a3 a4) :
    Nonempty (ComplementRefreshData
      (a0 + 2) (a1 + 2) (a2 + 2) (a3 + 2) (a4 + 1)) :=
  ⟨complementRefreshStep data⟩

/-- Exact iteration of the repeatable refresh. -/
def complementRefreshIterate
    {a0 a1 a2 a3 a4 : Nat} :
    (steps : Nat) → ComplementRefreshData a0 a1 a2 a3 a4 →
      ComplementRefreshData
        (a0 + 2 * steps) (a1 + 2 * steps) (a2 + 2 * steps)
        (a3 + 2 * steps) (a4 + steps)
  | 0, data => by simpa using data
  | steps + 1, data => by
      have next := complementRefreshStep (complementRefreshIterate steps data)
      simpa [Nat.mul_succ, Nat.add_assoc, Nat.add_comm,
        Nat.add_left_comm] using next

/-! ## Explicit whole-block sorting bridge -/

private def complementRefreshReorderedCover
    {a0 a1 a2 a3 a4 : Nat}
    (data : ComplementRefreshData a0 a1 a2 a3 a4)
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

/-- A supplied sorted whole-block interpretation of raw refresh data.  No
sorting of entries inside a block is permitted. -/
structure ComplementRefreshSortedInterpretation
    {a0 a1 a2 a3 a4 : Nat}
    (data : ComplementRefreshData a0 a1 a2 a3 a4) where
  spider : FiveArmSpider
  block0 : List Nat
  block1 : List Nat
  block2 : List Nat
  block3 : List Nat
  block4 : List Nat
  blockOrder :
    [block0, block1, block2, block3, block4].Perm
      [data.block0, data.block1, data.block2, data.block3, data.block4]
  edgeCount : spider.edgeCount = rawFiveEdgeCount a0 a1 a2 a3 a4
  length0 : block0.length = spider.l0
  length1 : block1.length = spider.l1
  length2 : block2.length = spider.l2
  length3 : block3.length = spider.l3
  length4 : block4.length = spider.l4

/-- Transport a raw recurrence witness through an explicit whole-block
sorting interpretation. -/
def ComplementRefreshSortedInterpretation.cover
    {a0 a1 a2 a3 a4 : Nat}
    {data : ComplementRefreshData a0 a1 a2 a3 a4}
    (interpretation : ComplementRefreshSortedInterpretation data) :
    TopFivePathCoverData interpretation.spider :=
  complementRefreshReorderedCover data interpretation.spider
    interpretation.block0 interpretation.block1 interpretation.block2
    interpretation.block3 interpretation.block4 interpretation.blockOrder
    interpretation.edgeCount interpretation.length0 interpretation.length1
    interpretation.length2 interpretation.length3 interpretation.length4

/-- Every supplied sorted interpretation has an exact TopFive path cover. -/
theorem ComplementRefreshSortedInterpretation.topFivePathCover
    {a0 a1 a2 a3 a4 : Nat}
    {data : ComplementRefreshData a0 a1 a2 a3 a4}
    (interpretation : ComplementRefreshSortedInterpretation data) :
    TopFivePathCover interpretation.spider :=
  ⟨interpretation.cover⟩

/-- Every supplied sorted interpretation is hub-zero graceful. -/
theorem ComplementRefreshSortedInterpretation.hubZeroGraceful
    {a0 a1 a2 a3 a4 : Nat}
    {data : ComplementRefreshData a0 a1 a2 a3 a4}
    (interpretation : ComplementRefreshSortedInterpretation data) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful interpretation.spider certificate :=
  topFivePathCover_implies_hubZeroGraceful interpretation.topFivePathCover

/-! ## The explicit `G_t` family -/

/-- The reviewed `(2,4,6,8,11)` base, with distinguished leaves attached to
blocks as `(1,3,4,2)`. -/
def complementRefreshBaseData : ComplementRefreshData 2 4 6 8 11 where
  block0 := [27, 1]
  block1 := [31, 7, 25, 3]
  block2 := [29, 6, 21, 8, 24, 4]
  block3 := [28, 9, 20, 10, 19, 11, 23, 2]
  block4 := [30, 5, 22, 15, 16, 14, 17, 13, 18, 12, 26]
  length0 := by decide
  length1 := by decide
  length2 := by decide
  length3 := by decide
  length4 := by decide
  nontrivial0 := by decide
  nontrivial1 := by decide
  nontrivial2 := by decide
  nontrivial3 := by decide
  nontrivial4 := by decide
  labelsPerm := by decide
  headsPerm := by decide
  internalDifferencesPerm := by decide
  leaf0 := 1
  leaf1 := 3
  leaf2 := 4
  leaf3 := 2
  leavesPerm := by decide
  leafAt0 := by decide
  leafAt1 := by decide
  leafAt2 := by decide
  leafAt3 := by decide

/-- Raw ordered complement-refresh data after `steps` repetitions. -/
def complementRefreshGData (steps : Nat) :
    ComplementRefreshData
      (2 + 2 * steps) (4 + 2 * steps) (6 + 2 * steps)
      (8 + 2 * steps) (11 + steps) :=
  complementRefreshIterate steps complementRefreshBaseData

/--
The sorted profile `G_t = sort(2+2t,4+2t,6+2t,8+2t,11+t)`.

The fifth raw arm crosses the four even arms at the four audited boundaries,
so the definition retains all five exact sorting regimes rather than hiding a
sorting computation.
-/
def complementRefreshGSpider (steps : Nat) : FiveArmSpider :=
  if early : steps ≤ 3 then
    alphaProfileSpider
      (2 + 2 * steps) (4 + 2 * steps) (6 + 2 * steps)
      (8 + 2 * steps) (11 + steps)
      (by omega) (by omega) (by omega) (by omega) (by omega)
      (by omega) (by omega) (by omega) (by omega)
  else if middleOne : steps ≤ 5 then
    alphaProfileSpider
      (2 + 2 * steps) (4 + 2 * steps) (6 + 2 * steps)
      (11 + steps) (8 + 2 * steps)
      (by omega) (by omega) (by omega) (by omega) (by omega)
      (by omega) (by omega) (by omega) (by omega)
  else if middleTwo : steps ≤ 7 then
    alphaProfileSpider
      (2 + 2 * steps) (4 + 2 * steps) (11 + steps)
      (6 + 2 * steps) (8 + 2 * steps)
      (by omega) (by omega) (by omega) (by omega) (by omega)
      (by omega) (by omega) (by omega) (by omega)
  else if middleThree : steps ≤ 9 then
    alphaProfileSpider
      (2 + 2 * steps) (11 + steps) (4 + 2 * steps)
      (6 + 2 * steps) (8 + 2 * steps)
      (by omega) (by omega) (by omega) (by omega) (by omega)
      (by omega) (by omega) (by omega) (by omega)
  else
    alphaProfileSpider
      (11 + steps) (2 + 2 * steps) (4 + 2 * steps)
      (6 + 2 * steps) (8 + 2 * steps)
      (by omega) (by omega) (by omega) (by omega) (by omega)
      (by omega) (by omega) (by omega) (by omega)

/-- Exact five-regime statement of the sorted arm order. -/
theorem complementRefreshGSpider_armLengths (steps : Nat) :
    (complementRefreshGSpider steps).armLengths =
      if steps ≤ 3 then
        [2 + 2 * steps, 4 + 2 * steps, 6 + 2 * steps,
          8 + 2 * steps, 11 + steps]
      else if steps ≤ 5 then
        [2 + 2 * steps, 4 + 2 * steps, 6 + 2 * steps,
          11 + steps, 8 + 2 * steps]
      else if steps ≤ 7 then
        [2 + 2 * steps, 4 + 2 * steps, 11 + steps,
          6 + 2 * steps, 8 + 2 * steps]
      else if steps ≤ 9 then
        [2 + 2 * steps, 11 + steps, 4 + 2 * steps,
          6 + 2 * steps, 8 + 2 * steps]
      else
        [11 + steps, 2 + 2 * steps, 4 + 2 * steps,
          6 + 2 * steps, 8 + 2 * steps] := by
  by_cases early : steps ≤ 3
  · simp [complementRefreshGSpider, early, alphaProfileSpider,
      FiveArmSpider.armLengths]
  · by_cases middleOne : steps ≤ 5
    · simp [complementRefreshGSpider, early, middleOne, alphaProfileSpider,
        FiveArmSpider.armLengths]
    · by_cases middleTwo : steps ≤ 7
      · simp [complementRefreshGSpider, early, middleOne, middleTwo,
          alphaProfileSpider, FiveArmSpider.armLengths]
      · by_cases middleThree : steps ≤ 9
        · simp [complementRefreshGSpider, early, middleOne, middleTwo,
            middleThree, alphaProfileSpider, FiveArmSpider.armLengths]
        · simp [complementRefreshGSpider, early, middleOne, middleTwo,
            middleThree, alphaProfileSpider, FiveArmSpider.armLengths]

/-- The base profile is exactly `(2,4,6,8,11)`. -/
@[simp] theorem complementRefreshGSpider_zero_lengths :
    (complementRefreshGSpider 0).armLengths = [2, 4, 6, 8, 11] := by
  simpa using complementRefreshGSpider_armLengths 0

private theorem complementRefreshOrder34
    (b0 b1 b2 b3 b4 : List Nat) :
    [b0, b1, b2, b4, b3].Perm [b0, b1, b2, b3, b4] := by
  rw [List.perm_iff_count]
  intro value
  simp only [List.count_cons, List.count_nil]
  omega

private theorem complementRefreshOrder423
    (b0 b1 b2 b3 b4 : List Nat) :
    [b0, b1, b4, b2, b3].Perm [b0, b1, b2, b3, b4] := by
  rw [List.perm_iff_count]
  intro value
  simp only [List.count_cons, List.count_nil]
  omega

private theorem complementRefreshOrder413
    (b0 b1 b2 b3 b4 : List Nat) :
    [b0, b4, b1, b2, b3].Perm [b0, b1, b2, b3, b4] := by
  rw [List.perm_iff_count]
  intro value
  simp only [List.count_cons, List.count_nil]
  omega

private theorem complementRefreshOrder40123
    (b0 b1 b2 b3 b4 : List Nat) :
    [b4, b0, b1, b2, b3].Perm [b0, b1, b2, b3, b4] := by
  rw [List.perm_iff_count]
  intro value
  simp only [List.count_cons, List.count_nil]
  omega

/-- The exact whole-block sorting witness for every member of `G`. -/
def complementRefreshGInterpretation (steps : Nat) :
    ComplementRefreshSortedInterpretation (complementRefreshGData steps) := by
  let data := complementRefreshGData steps
  by_cases early : steps ≤ 3
  · refine {
      spider := complementRefreshGSpider steps
      block0 := data.block0
      block1 := data.block1
      block2 := data.block2
      block3 := data.block3
      block4 := data.block4
      blockOrder := List.Perm.refl _
      edgeCount := ?_
      length0 := ?_
      length1 := ?_
      length2 := ?_
      length3 := ?_
      length4 := ?_
    }
    · simp [complementRefreshGSpider, early, alphaProfileSpider,
        FiveArmSpider.edgeCount, FiveArmSpider.armLengths, rawFiveEdgeCount]
    · simpa [data, complementRefreshGSpider, early, alphaProfileSpider] using
        data.length0
    · simpa [data, complementRefreshGSpider, early, alphaProfileSpider] using
        data.length1
    · simpa [data, complementRefreshGSpider, early, alphaProfileSpider] using
        data.length2
    · simpa [data, complementRefreshGSpider, early, alphaProfileSpider] using
        data.length3
    · simpa [data, complementRefreshGSpider, early, alphaProfileSpider] using
        data.length4
  · by_cases middleOne : steps ≤ 5
    · refine {
        spider := complementRefreshGSpider steps
        block0 := data.block0
        block1 := data.block1
        block2 := data.block2
        block3 := data.block4
        block4 := data.block3
        blockOrder := complementRefreshOrder34 _ _ _ _ _
        edgeCount := ?_
        length0 := ?_
        length1 := ?_
        length2 := ?_
        length3 := ?_
        length4 := ?_
      }
      · simp [complementRefreshGSpider, early, middleOne,
          alphaProfileSpider, FiveArmSpider.edgeCount,
          FiveArmSpider.armLengths, rawFiveEdgeCount]
        omega
      · simpa [data, complementRefreshGSpider, early, middleOne,
          alphaProfileSpider] using data.length0
      · simpa [data, complementRefreshGSpider, early, middleOne,
          alphaProfileSpider] using data.length1
      · simpa [data, complementRefreshGSpider, early, middleOne,
          alphaProfileSpider] using data.length2
      · simpa [data, complementRefreshGSpider, early, middleOne,
          alphaProfileSpider] using data.length4
      · simpa [data, complementRefreshGSpider, early, middleOne,
          alphaProfileSpider] using data.length3
    · by_cases middleTwo : steps ≤ 7
      · refine {
          spider := complementRefreshGSpider steps
          block0 := data.block0
          block1 := data.block1
          block2 := data.block4
          block3 := data.block2
          block4 := data.block3
          blockOrder := complementRefreshOrder423 _ _ _ _ _
          edgeCount := ?_
          length0 := ?_
          length1 := ?_
          length2 := ?_
          length3 := ?_
          length4 := ?_
        }
        · simp [complementRefreshGSpider, early, middleOne, middleTwo,
            alphaProfileSpider, FiveArmSpider.edgeCount,
            FiveArmSpider.armLengths, rawFiveEdgeCount]
          omega
        · simpa [data, complementRefreshGSpider, early, middleOne, middleTwo,
            alphaProfileSpider] using data.length0
        · simpa [data, complementRefreshGSpider, early, middleOne, middleTwo,
            alphaProfileSpider] using data.length1
        · simpa [data, complementRefreshGSpider, early, middleOne, middleTwo,
            alphaProfileSpider] using data.length4
        · simpa [data, complementRefreshGSpider, early, middleOne, middleTwo,
            alphaProfileSpider] using data.length2
        · simpa [data, complementRefreshGSpider, early, middleOne, middleTwo,
            alphaProfileSpider] using data.length3
      · by_cases middleThree : steps ≤ 9
        · refine {
            spider := complementRefreshGSpider steps
            block0 := data.block0
            block1 := data.block4
            block2 := data.block1
            block3 := data.block2
            block4 := data.block3
            blockOrder := complementRefreshOrder413 _ _ _ _ _
            edgeCount := ?_
            length0 := ?_
            length1 := ?_
            length2 := ?_
            length3 := ?_
            length4 := ?_
          }
          · simp [complementRefreshGSpider, early, middleOne, middleTwo,
              middleThree, alphaProfileSpider, FiveArmSpider.edgeCount,
              FiveArmSpider.armLengths, rawFiveEdgeCount]
            omega
          · simpa [data, complementRefreshGSpider, early, middleOne,
              middleTwo, middleThree, alphaProfileSpider] using data.length0
          · simpa [data, complementRefreshGSpider, early, middleOne,
              middleTwo, middleThree, alphaProfileSpider] using data.length4
          · simpa [data, complementRefreshGSpider, early, middleOne,
              middleTwo, middleThree, alphaProfileSpider] using data.length1
          · simpa [data, complementRefreshGSpider, early, middleOne,
              middleTwo, middleThree, alphaProfileSpider] using data.length2
          · simpa [data, complementRefreshGSpider, early, middleOne,
              middleTwo, middleThree, alphaProfileSpider] using data.length3

        · refine {
            spider := complementRefreshGSpider steps
            block0 := data.block4
            block1 := data.block0
            block2 := data.block1
            block3 := data.block2
            block4 := data.block3
            blockOrder := complementRefreshOrder40123 _ _ _ _ _
            edgeCount := ?_
            length0 := ?_
            length1 := ?_
            length2 := ?_
            length3 := ?_
            length4 := ?_
          }
          · simp [complementRefreshGSpider, early, middleOne, middleTwo,
              middleThree, alphaProfileSpider, FiveArmSpider.edgeCount,
              FiveArmSpider.armLengths, rawFiveEdgeCount]
            omega
          · simpa [data, complementRefreshGSpider, early, middleOne,
              middleTwo, middleThree, alphaProfileSpider] using data.length4
          · simpa [data, complementRefreshGSpider, early, middleOne,
              middleTwo, middleThree, alphaProfileSpider] using data.length0
          · simpa [data, complementRefreshGSpider, early, middleOne,
              middleTwo, middleThree, alphaProfileSpider] using data.length1
          · simpa [data, complementRefreshGSpider, early, middleOne,
              middleTwo, middleThree, alphaProfileSpider] using data.length2
          · simpa [data, complementRefreshGSpider, early, middleOne,
              middleTwo, middleThree, alphaProfileSpider] using data.length3

/-- The sorting interpretation targets the named `G_t` spider literally. -/
@[simp] theorem complementRefreshGInterpretation_spider (steps : Nat) :
    (complementRefreshGInterpretation steps).spider =
      complementRefreshGSpider steps := by
  by_cases early : steps ≤ 3
  · simp [complementRefreshGInterpretation, early]
  · by_cases middleOne : steps ≤ 5
    · simp [complementRefreshGInterpretation, early, middleOne]
    · by_cases middleTwo : steps ≤ 7
      · simp [complementRefreshGInterpretation, early, middleOne, middleTwo]
      · by_cases middleThree : steps ≤ 9
        · simp [complementRefreshGInterpretation, early, middleOne, middleTwo,
            middleThree]
        · simp [complementRefreshGInterpretation, early, middleOne, middleTwo,
            middleThree]

/-- Concrete exact TopFive cover for the sorted `G_t` profile. -/
def complementRefreshGCover (steps : Nat) :
    TopFivePathCoverData (complementRefreshGSpider steps) := by
  simpa using (complementRefreshGInterpretation steps).cover

/-- Every member of the complement-refresh family has an exact TopFive path
cover. -/
theorem topFivePathCover_complementRefreshG (steps : Nat) :
    TopFivePathCover (complementRefreshGSpider steps) :=
  ⟨complementRefreshGCover steps⟩

/-- Consequently every member of `G` has a hub-zero graceful labeling. -/
theorem complementRefreshG_hubZeroGraceful (steps : Nat) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (complementRefreshGSpider steps) certificate :=
  topFivePathCover_implies_hubZeroGraceful
    (topFivePathCover_complementRefreshG steps)

end ProofGraphSpiderUniversal
