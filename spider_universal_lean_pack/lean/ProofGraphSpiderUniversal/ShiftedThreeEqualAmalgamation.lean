import ProofGraphSpiderUniversal.InteriorEndpointFamily
import ProofGraphSpiderUniversal.TerminalA0A1A2ThreeComplete

/-!
# Shifted three-equal-arm blocks and an alpha-gap amalgamation

This module kernel-checks the three-equal-arm specialization of the shifted
Delta-plus-one formula.  It is generic in the arm length, the gap, and the
supplied prescribed-endpoint graceful permutation.  It then packages an
explicit depth-parity, root-zero two-arm alpha carrier and proves the exact
bridge into the project's deterministic sorted five-arm semantics.

The final section closes the diagonal family `S(3,3,n,n,n)` for every
`n >= 3`.  Nothing here proves the arbitrary-number-of-equal-arms formula,
the published arbitrary-endpoint path theorem, or the full
`S(a,b,n,n,n)` family.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Alternating shifts -/

/-- Add `evenShift` at list positions `0,2,4,...` and `oddShift` at positions
`1,3,5,...`.  Positions are zero-based; on a spider arm, position zero has
depth one from the hub. -/
def alternatingShift (evenShift oddShift : Nat) : List Nat → List Nat
  | [] => []
  | value :: rest =>
      (value + evenShift) :: alternatingShift oddShift evenShift rest

@[simp] theorem alternatingShift_nil (evenShift oddShift : Nat) :
    alternatingShift evenShift oddShift [] = [] := rfl

@[simp] theorem alternatingShift_cons
    (evenShift oddShift value : Nat) (rest : List Nat) :
    alternatingShift evenShift oddShift (value :: rest) =
      (value + evenShift) :: alternatingShift oddShift evenShift rest := rfl

theorem alternatingShift_length (evenShift oddShift : Nat) :
    ∀ values : List Nat,
      (alternatingShift evenShift oddShift values).length = values.length
  | [] => rfl
  | _ :: rest => by
      simp [alternatingShift, alternatingShift_length oddShift evenShift rest]

mutual
  /-- Labels at depths `1,3,5,...` from the hub. -/
  def oddDepthLabels : List Nat → List Nat
    | [] => []
    | value :: rest => value :: evenDepthLabels rest

  /-- Labels at depths `2,4,6,...` from the hub. -/
  def evenDepthLabels : List Nat → List Nat
    | [] => []
    | _ :: rest => oddDepthLabels rest
end

/-! ## The three-equal-arm block -/

/-- The first outer arm alternates between the bottom and top label blocks. -/
def shiftedThreeArm0 (n s : Nat) (values : List Nat) : List Nat :=
  alternatingShift s (s + 2 * n) values

/-- The middle arm is a uniform translate of the graceful path. -/
def shiftedThreeArm1 (n s : Nat) (values : List Nat) : List Nat :=
  values.map (fun value => value + (s + n))

/-- The second outer arm swaps the two alternating label blocks. -/
def shiftedThreeArm2 (n s : Nat) (values : List Nat) : List Nat :=
  alternatingShift (s + 2 * n) s values

/-- Exact semantic payload of a shifted three-equal-arm block.  The hub is
implicit and has label zero. -/
structure ShiftedThreeEqualBlock (n s : Nat) where
  arm0 : List Nat
  arm1 : List Nat
  arm2 : List Nat
  length0 : arm0.length = n
  length1 : arm1.length = n
  length2 : arm2.length = n
  labelsExact :
    ExactRange ([arm0, arm1, arm2].flatten) s (3 * n)
  differencesExact :
    ExactRange
      ([pathDifferences 0 arm0, pathDifferences 0 arm1,
        pathDifferences 0 arm2].flatten) 1 (3 * n)

private theorem alternatingShift_pair_perm
    (low high : Nat) : ∀ values : List Nat,
    (alternatingShift low high values ++
      alternatingShift high low values).Perm
      (values.map (fun value => value + low) ++
        values.map (fun value => value + high))
  | [] => .nil
  | value :: rest => by
      simp only [alternatingShift, List.map_cons]
      have tail := alternatingShift_pair_perm high low rest
      have moveSecond :
          ((value + low) :: alternatingShift high low rest ++
              (value + high) :: alternatingShift low high rest).Perm
            ((value + low) :: (value + high) ::
              (alternatingShift high low rest ++
                alternatingShift low high rest)) := by
        apply List.Perm.cons
        exact List.perm_middle
          (l₁ := alternatingShift high low rest)
          (l₂ := alternatingShift low high rest)
          (a := value + high)
      have tailMoved :
          ((value + low) :: (value + high) ::
              (alternatingShift high low rest ++
                alternatingShift low high rest)).Perm
            ((value + low) :: (value + high) ::
              (rest.map (fun item => item + high) ++
                rest.map (fun item => item + low))) :=
        tail.cons (value + high) |>.cons (value + low)
      have reorderTail :
          ((value + low) :: (value + high) ::
              (rest.map (fun item => item + high) ++
                rest.map (fun item => item + low))).Perm
            ((value + low) :: rest.map (fun item => item + low) ++
              (value + high) :: rest.map (fun item => item + high)) := by
        apply List.Perm.cons
        simpa [List.append_assoc] using
          (List.Perm.cons (value + high)
            (List.perm_append_comm :
              (rest.map (fun item => item + high) ++
                rest.map (fun item => item + low)).Perm
              (rest.map (fun item => item + low) ++
                rest.map (fun item => item + high))))
            |>.trans
              (List.perm_middle
                (l₁ := rest.map (fun item => item + low))
                (l₂ := rest.map (fun item => item + high))
                (a := value + high)).symm
      exact moveSecond.trans (tailMoved.trans reorderTail)

private theorem shiftedThree_labels_perm
    (n s : Nat) {values : List Nat}
    (labelsExact : ExactRange values 0 n) :
    [shiftedThreeArm0 n s values, shiftedThreeArm1 n s values,
      shiftedThreeArm2 n s values].flatten.Perm
      (canonicalRange s (3 * n)) := by
  have sourcePerm := exactRange_perm_canonical labelsExact
  have outer := alternatingShift_pair_perm s (s + 2 * n) values
  have outerMapped := sourcePerm.map (fun value => value + s) |>.append
    (sourcePerm.map (fun value => value + (s + 2 * n)))
  have middleMapped := sourcePerm.map (fun value => value + (s + n))
  have outerRanges :
      (values.map (fun value => value + s) ++
        values.map (fun value => value + (s + 2 * n))).Perm
        (canonicalRange s n ++ canonicalRange (s + 2 * n) n) := by
    rw [canonicalRange_map_add s 0 n,
      canonicalRange_map_add (s + 2 * n) 0 n] at outerMapped
    simpa using outerMapped
  have middleRange :
      (shiftedThreeArm1 n s values).Perm (canonicalRange (s + n) n) := by
    rw [canonicalRange_map_add (s + n) 0 n] at middleMapped
    simpa [shiftedThreeArm1] using middleMapped
  have separated :
      (shiftedThreeArm0 n s values ++ shiftedThreeArm2 n s values).Perm
        (canonicalRange s n ++ canonicalRange (s + 2 * n) n) :=
    outer.trans outerRanges
  have allSeparated :
      (shiftedThreeArm0 n s values ++ shiftedThreeArm2 n s values ++
        shiftedThreeArm1 n s values).Perm
        (canonicalRange s n ++ canonicalRange (s + 2 * n) n ++
          canonicalRange (s + n) n) :=
    separated.append middleRange
  have sourceReorder :
      (shiftedThreeArm0 n s values ++ shiftedThreeArm1 n s values ++
        shiftedThreeArm2 n s values).Perm
        (shiftedThreeArm0 n s values ++ shiftedThreeArm2 n s values ++
          shiftedThreeArm1 n s values) := by
    simpa [List.append_assoc] using
      (List.Perm.append_left (shiftedThreeArm0 n s values)
        (List.perm_append_comm :
          (shiftedThreeArm1 n s values ++ shiftedThreeArm2 n s values).Perm
            (shiftedThreeArm2 n s values ++ shiftedThreeArm1 n s values)))
  have rangeReorder :
      (canonicalRange s n ++ canonicalRange (s + 2 * n) n ++
          canonicalRange (s + n) n).Perm
        (canonicalRange s n ++ canonicalRange (s + n) n ++
          canonicalRange (s + 2 * n) n) := by
    simpa [List.append_assoc] using
      (List.Perm.append_left (canonicalRange s n)
        (List.perm_append_comm :
          (canonicalRange (s + 2 * n) n ++ canonicalRange (s + n) n).Perm
            (canonicalRange (s + n) n ++ canonicalRange (s + 2 * n) n)))
  have rangesJoin :
      canonicalRange s n ++ canonicalRange (s + n) n ++
          canonicalRange (s + 2 * n) n =
        canonicalRange s (3 * n) := by
    rw [canonicalRange_append]
    have startIdentity : s + (n + n) = s + 2 * n := by omega
    rw [← startIdentity, canonicalRange_append]
    congr 1
    omega
  simpa [shiftedThreeArm0, shiftedThreeArm1, shiftedThreeArm2,
    List.append_assoc, rangesJoin] using
      sourceReorder.trans (allSeparated.trans rangeReorder)

private theorem shiftedOuter_absDiff_pair
    (n s left right : Nat) (leftBound : left < n) (rightBound : right < n) :
    [absDiff (left + s) (right + (s + 2 * n)),
      absDiff (left + (s + 2 * n)) (right + s)].Perm
      [2 * n - absDiff left right, 2 * n + absDiff left right] := by
  by_cases order : left ≤ right
  · have difference : absDiff left right = right - left := by
      simp [absDiff]
      omega
    rw [difference]
    have first :
        absDiff (left + s) (right + (s + 2 * n)) =
          2 * n + (right - left) := by
      simp [absDiff]
      omega
    have second :
        absDiff (left + (s + 2 * n)) (right + s) =
          2 * n - (right - left) := by
      simp [absDiff]
      omega
    rw [first, second]
    exact List.Perm.swap _ _ []
  · have reverse : right < left := Nat.lt_of_not_ge order
    have difference : absDiff left right = left - right := by
      simp [absDiff]
      omega
    rw [difference]
    have first :
        absDiff (left + s) (right + (s + 2 * n)) =
          2 * n - (left - right) := by
      simp [absDiff]
      omega
    have second :
        absDiff (left + (s + 2 * n)) (right + s) =
          2 * n + (left - right) := by
      simp [absDiff]
      omega
    rw [first, second]

private def outerDifferencePairs (n : Nat) : List Nat → List Nat
  | [] => []
  | [_] => []
  | left :: right :: rest =>
      (2 * n - absDiff left right) ::
        (2 * n + absDiff left right) ::
          outerDifferencePairs n (right :: rest)

private theorem outerDifferencePairs_eq_flatMap (n : Nat) :
    ∀ values : List Nat,
      outerDifferencePairs n values =
        (consecutiveAbsDifferences values).flatMap
          (fun difference => [2 * n - difference, 2 * n + difference])
  | [] => rfl
  | [_] => rfl
  | left :: right :: rest => by
      simp [outerDifferencePairs, consecutiveAbsDifferences,
        consecutiveAbsDifferencesFrom,
        outerDifferencePairs_eq_flatMap n (right :: rest)]

private theorem shiftedOuter_differences_perm
    (n s : Nat) {values : List Nat}
    (labelsExact : ExactRange values 0 n) :
    (consecutiveAbsDifferences (shiftedThreeArm0 n s values) ++
      consecutiveAbsDifferences (shiftedThreeArm2 n s values)).Perm
      (outerDifferencePairs n values) := by
  have bounds : ∀ value ∈ values, value < n := by
    intro value member
    exact exactRange_zero_value_le labelsExact member
  clear labelsExact
  induction values with
  | nil => simp [shiftedThreeArm0, shiftedThreeArm2,
      consecutiveAbsDifferences, outerDifferencePairs]
  | cons left tail inductionHypothesis =>
      cases tail with
      | nil => simp [shiftedThreeArm0, shiftedThreeArm2,
          consecutiveAbsDifferences, consecutiveAbsDifferencesFrom,
          outerDifferencePairs]
      | cons right rest =>
          have leftBound : left < n := bounds left (by simp)
          have rightBound : right < n := bounds right (by simp)
          have tailExactBounds : ∀ value ∈ right :: rest, value < n := by
            intro value member
            exact bounds value (by simp [member])
          have tailPermutation := inductionHypothesis tailExactBounds
          change
            ((absDiff (left + s) (right + (s + 2 * n)) ::
                consecutiveAbsDifferences
                  (alternatingShift (s + 2 * n) s (right :: rest))) ++
              (absDiff (left + (s + 2 * n)) (right + s) ::
                consecutiveAbsDifferences
                  (alternatingShift s (s + 2 * n) (right :: rest)))).Perm
              ((2 * n - absDiff left right) ::
                (2 * n + absDiff left right) ::
                  outerDifferencePairs n (right :: rest))
          let first := absDiff (left + s) (right + (s + 2 * n))
          let second := absDiff (left + (s + 2 * n)) (right + s)
          let tail0 := consecutiveAbsDifferences
            (alternatingShift (s + 2 * n) s (right :: rest))
          let tail2 := consecutiveAbsDifferences
            (alternatingShift s (s + 2 * n) (right :: rest))
          have gather :
              (first :: tail0 ++ second :: tail2).Perm
                (first :: second :: (tail0 ++ tail2)) := by
            apply List.Perm.cons
            exact List.perm_middle (l₁ := tail0) (l₂ := tail2) (a := second)
          have pair := shiftedOuter_absDiff_pair n s left right
            leftBound rightBound
          have pairWithTail := pair.append_right (tail0 ++ tail2)
          have tailSwap :
              (tail0 ++ tail2).Perm (outerDifferencePairs n (right :: rest)) := by
            have swapped : (tail0 ++ tail2).Perm (tail2 ++ tail0) :=
              List.perm_append_comm
            exact swapped.trans (by
              simpa [tail0, tail2, shiftedThreeArm0, shiftedThreeArm2] using
                tailPermutation)
          exact gather.trans (pairWithTail.trans
            (tailSwap.cons (2 * n + absDiff left right) |>.cons
              (2 * n - absDiff left right)))

private theorem flatMap_pairs_perm_maps (first second : Nat → Nat) :
    ∀ values : List Nat,
      (values.flatMap (fun value => [first value, second value])).Perm
        (values.map first ++ values.map second)
  | [] => .nil
  | value :: rest => by
      simp only [List.flatMap_cons, List.map_cons, List.cons_append]
      have tail := flatMap_pairs_perm_maps first second rest
      have transported := tail.cons (second value) |>.cons (first value)
      have insertSecond :
          (first value :: second value ::
              (rest.map first ++ rest.map second)).Perm
            (first value :: rest.map first ++
              second value :: rest.map second) := by
        apply List.Perm.cons
        exact (List.perm_middle
          (l₁ := rest.map first) (l₂ := rest.map second)
          (a := second value)).symm
      exact transported.trans insertSecond

private theorem exactRange_map_twoN_sub
    (n : Nat) {differences : List Nat}
    (exact : ExactRange differences 1 (n - 1)) :
    ExactRange (differences.map (fun difference => 2 * n - difference))
      (n + 1) (n - 1) := by
  refine ⟨by simpa using exact.1, ?_, ?_⟩
  · apply (distinct_iff_nodup _).2
    have sourceNodup := (distinct_iff_nodup differences).1 exact.2.1
    apply List.pairwise_map.mpr
    exact sourceNodup.imp_of_mem (by
      intro left right leftMember rightMember notEqual equal
      have leftBounds := exactRange_value_bounds exact leftMember
      have rightBounds := exactRange_value_bounds exact rightMember
      apply notEqual
      omega)
  · intro offset
    apply (occurs_iff_mem _ _).2
    have offsetBound := offset.isLt
    have nPositive : 1 ≤ n := by omega
    let sourceOffset : Fin (n - 1) :=
      ⟨n - 2 - offset.val, by omega⟩
    have sourceOccurs := exact.2.2 sourceOffset
    have sourceMember := (occurs_iff_mem _ _).1 sourceOccurs
    apply List.mem_map.mpr
    refine ⟨1 + sourceOffset.val, sourceMember, ?_⟩
    dsimp [sourceOffset]
    omega

private theorem exactRange_map_twoN_add
    (n : Nat) {differences : List Nat}
    (exact : ExactRange differences 1 (n - 1)) :
    ExactRange (differences.map (fun difference => 2 * n + difference))
      (2 * n + 1) (n - 1) := by
  apply exactRange_iff_perm_canonical.mpr
  have mapped := (exactRange_perm_canonical exact).map
    (fun difference => difference + 2 * n)
  rw [canonicalRange_map_add (2 * n) 1 (n - 1)] at mapped
  simpa [Nat.add_comm] using mapped

private theorem outerDifferencePairs_perm_ranges
    (n : Nat) {values : List Nat}
    (differencesExact :
      ExactRange (consecutiveAbsDifferences values) 1 (n - 1)) :
    (outerDifferencePairs n values).Perm
      (canonicalRange (n + 1) (n - 1) ++
        canonicalRange (2 * n + 1) (n - 1)) := by
  rw [outerDifferencePairs_eq_flatMap]
  have separated := flatMap_pairs_perm_maps
    (fun difference => 2 * n - difference)
    (fun difference => 2 * n + difference)
    (consecutiveAbsDifferences values)
  have lowPerm := exactRange_perm_canonical
    (exactRange_map_twoN_sub n differencesExact)
  have highPerm := exactRange_perm_canonical
    (exactRange_map_twoN_add n differencesExact)
  exact separated.trans (lowPerm.append highPerm)

private theorem shiftedThreeArm0_head
    (n s : Nat) {values : List Nat}
    (head : values.head? = some (n - s)) (sAtMost : s ≤ n) :
    (shiftedThreeArm0 n s values).head? = some n := by
  cases values with
  | nil => simp at head
  | cons first rest =>
      simp only [List.head?_cons, Option.some.injEq] at head
      subst first
      simp [shiftedThreeArm0, alternatingShift]
      omega

private theorem shiftedThreeArm1_head
    (n s : Nat) {values : List Nat}
    (head : values.head? = some (n - s)) (sAtMost : s ≤ n) :
    (shiftedThreeArm1 n s values).head? = some (2 * n) := by
  cases values with
  | nil => simp at head
  | cons first rest =>
      simp only [List.head?_cons, Option.some.injEq] at head
      subst first
      simp [shiftedThreeArm1]
      omega

private theorem shiftedThreeArm2_head
    (n s : Nat) {values : List Nat}
    (head : values.head? = some (n - s)) (sAtMost : s ≤ n) :
    (shiftedThreeArm2 n s values).head? = some (3 * n) := by
  cases values with
  | nil => simp at head
  | cons first rest =>
      simp only [List.head?_cons, Option.some.injEq] at head
      subst first
      simp [shiftedThreeArm2, alternatingShift]
      omega

private theorem pathDifferences_of_positive_head
    {head : Nat} {values : List Nat}
    (starts : values.head? = some head) :
    pathDifferences 0 values =
      head :: consecutiveAbsDifferences values := by
  have decomposed := pathDifferences_eq_cons_consecutive 0 head starts
  simpa [absDiff] using decomposed

private theorem shiftedThree_differences_perm_ordered
    (n s : Nat) (nPositive : 1 ≤ n) (sAtMost : s ≤ n)
    {values : List Nat}
    (graceful : IsInteriorEndpointGracefulPermutation n (n - s) values) :
    [pathDifferences 0 (shiftedThreeArm0 n s values),
      pathDifferences 0 (shiftedThreeArm1 n s values),
      pathDifferences 0 (shiftedThreeArm2 n s values)].flatten.Perm
      (canonicalRange 1 (3 * n)) := by
  let internal0 := consecutiveAbsDifferences (shiftedThreeArm0 n s values)
  let internal1 := consecutiveAbsDifferences (shiftedThreeArm1 n s values)
  let internal2 := consecutiveAbsDifferences (shiftedThreeArm2 n s values)
  have head0 := shiftedThreeArm0_head n s graceful.1 sAtMost
  have head1 := shiftedThreeArm1_head n s graceful.1 sAtMost
  have head2 := shiftedThreeArm2_head n s graceful.1 sAtMost
  have path0 := pathDifferences_of_positive_head head0
  have path1 := pathDifferences_of_positive_head head1
  have path2 := pathDifferences_of_positive_head head2
  have middleDifferences :
      consecutiveAbsDifferences (shiftedThreeArm1 n s values) =
        consecutiveAbsDifferences values := by
    exact consecutiveAbsDifferences_map_add (s + n) values
  have internal1Exact : ExactRange internal1 1 (n - 1) := by
    simpa [internal1, middleDifferences] using graceful.2.2
  have outerPerm := shiftedOuter_differences_perm n s graceful.2.1
  have outerRanges := outerDifferencePairs_perm_ranges n graceful.2.2
  have outerToRanges :
      (internal0 ++ internal2).Perm
        (canonicalRange (n + 1) (n - 1) ++
          canonicalRange (2 * n + 1) (n - 1)) := by
    exact outerPerm.trans outerRanges
  let low := canonicalRange 1 (n - 1)
  let firstGap := [n]
  let middle := canonicalRange (n + 1) (n - 1)
  let secondGap := [2 * n]
  let high := canonicalRange (2 * n + 1) (n - 1)
  let lastGap := [3 * n]
  have lowExact : ExactRange low 1 (n - 1) := canonicalRange_exact _ _
  have firstGapExact : ExactRange firstGap (1 + (n - 1)) 1 := by
    have start : 1 + (n - 1) = n := by omega
    rw [start]
    exact canonicalRange_exact n 1
  have throughFirst := exactRange_append_consecutive lowExact firstGapExact
  have middleStart : 1 + ((n - 1) + 1) = n + 1 := by omega
  have middleExact :
      ExactRange middle (1 + ((n - 1) + 1)) (n - 1) := by
    rw [middleStart]
    exact canonicalRange_exact _ _
  have throughMiddle := exactRange_append_consecutive throughFirst middleExact
  have secondStart :
      1 + ((n - 1) + 1 + (n - 1)) = 2 * n := by omega
  have secondGapExact :
      ExactRange secondGap (1 + ((n - 1) + 1 + (n - 1))) 1 := by
    rw [secondStart]
    simpa [secondGap, canonicalRange] using canonicalRange_exact (2 * n) 1
  have throughSecond := exactRange_append_consecutive throughMiddle secondGapExact
  have highStart :
      1 + ((n - 1) + 1 + (n - 1) + 1) = 2 * n + 1 := by omega
  have highExact :
      ExactRange high (1 + ((n - 1) + 1 + (n - 1) + 1)) (n - 1) := by
    rw [highStart]
    exact canonicalRange_exact _ _
  have throughHigh := exactRange_append_consecutive throughSecond highExact
  have lastStart :
      1 + ((n - 1) + 1 + (n - 1) + 1 + (n - 1)) = 3 * n := by
    omega
  have lastGapExact :
      ExactRange lastGap
        (1 + ((n - 1) + 1 + (n - 1) + 1 + (n - 1))) 1 := by
    rw [lastStart]
    simpa [lastGap, canonicalRange] using canonicalRange_exact (3 * n) 1
  have orderedExact := exactRange_append_consecutive throughHigh lastGapExact
  have orderedCount :
      n - 1 + 1 + (n - 1) + 1 + (n - 1) + 1 = 3 * n := by omega
  rw [orderedCount] at orderedExact
  have actualShape :
      [pathDifferences 0 (shiftedThreeArm0 n s values),
        pathDifferences 0 (shiftedThreeArm1 n s values),
        pathDifferences 0 (shiftedThreeArm2 n s values)].flatten =
        n :: internal0 ++ (2 * n) :: internal1 ++ (3 * n) :: internal2 := by
    simp only [List.flatten_cons, List.flatten_nil, List.append_nil]
    rw [path0, path1, path2]
    simp [internal0, internal1, internal2, List.append_assoc]
  rw [actualShape]
  have actualToGrouped :
      (n :: internal0 ++ (2 * n) :: internal1 ++ (3 * n) :: internal2).Perm
        (internal1 ++ [n] ++ (internal0 ++ internal2) ++
          [2 * n] ++ [3 * n]) := by
    -- This is only a fixed regrouping of five disjoint chunks.
    have chunkOrder :
        [[n], internal0, [2 * n], internal1, [3 * n], internal2].Perm
          [internal1, [n], internal0, internal2, [2 * n], [3 * n]] := by
      have moveInternal1 :
          [[n], internal0, [2 * n], internal1, [3 * n], internal2].Perm
            [internal1, [n], internal0, [2 * n], [3 * n], internal2] :=
        List.perm_middle
          (l₁ := [[n], internal0, [2 * n]])
          (l₂ := [[3 * n], internal2]) (a := internal1)
      have moveInternal2Tail :
          [[2 * n], [3 * n], internal2].Perm
            [internal2, [2 * n], [3 * n]] :=
        List.perm_middle
          (l₁ := [[2 * n], [3 * n]]) (l₂ := []) (a := internal2)
      have moveInternal2 :=
        List.Perm.append_left [internal1, [n], internal0]
          moveInternal2Tail
      exact moveInternal1.trans moveInternal2
    simpa [List.append_assoc] using chunkOrder.flatten
  have replaced :=
    (exactRange_perm_canonical internal1Exact).append
      (List.Perm.cons n
        (outerToRanges.append (List.Perm.refl ([2 * n] ++ [3 * n]))))
  have groupedToRanges :
      (internal1 ++ [n] ++ (internal0 ++ internal2) ++
          [2 * n] ++ [3 * n]).Perm
        (low ++ [n] ++ (middle ++ high) ++ [2 * n] ++ [3 * n]) := by
    simpa [low, middle, high, List.append_assoc] using replaced
  have interleaveGaps :
      (low ++ [n] ++ (middle ++ high) ++ [2 * n] ++ [3 * n]).Perm
        (low ++ firstGap ++ middle ++ secondGap ++ high ++ lastGap) := by
    have chunkOrder :
        [low, [n], middle, high, [2 * n], [3 * n]].Perm
          [low, firstGap, middle, secondGap, high, lastGap] := by
      dsimp [firstGap, secondGap, lastGap]
      exact List.Perm.cons low <| List.Perm.cons [n] <|
        List.Perm.cons middle <| List.Perm.swap [2 * n] high [[3 * n]]
    simpa [List.append_assoc] using chunkOrder.flatten
  have orderedPerm := exactRange_perm_canonical orderedExact
  exact actualToGrouped.trans <| groupedToRanges.trans <|
    interleaveGaps.trans orderedPerm

/-- Kernel-checked shifted/gapped three-equal-arm construction. -/
def shiftedThreeEqualBlock_of_endpoint
    (n s : Nat) (nPositive : 1 ≤ n) (_sPositive : 1 ≤ s)
    (sAtMost : s ≤ n) {values : List Nat}
    (graceful : IsInteriorEndpointGracefulPermutation n (n - s) values) :
    ShiftedThreeEqualBlock n s := by
  refine
    { arm0 := shiftedThreeArm0 n s values
      arm1 := shiftedThreeArm1 n s values
      arm2 := shiftedThreeArm2 n s values
      length0 := ?_
      length1 := ?_
      length2 := ?_
      labelsExact := ?_
      differencesExact := ?_ }
  · simpa [shiftedThreeArm0, alternatingShift_length] using graceful.2.1.1
  · simpa [shiftedThreeArm1] using graceful.2.1.1
  · simpa [shiftedThreeArm2, alternatingShift_length] using graceful.2.1.1
  · exact exactRange_iff_perm_canonical.mpr
      (shiftedThree_labels_perm n s graceful.2.1)
  · exact exactRange_iff_perm_canonical.mpr
      (shiftedThree_differences_perm_ordered n s nPositive sAtMost graceful)

/-- Proposition-valued existence wrapper around the explicit constructor. -/
theorem exists_shiftedThreeEqualBlock_of_endpoint
    (n s : Nat) (nPositive : 1 ≤ n) (sPositive : 1 ≤ s)
    (sAtMost : s ≤ n) {values : List Nat}
    (graceful : IsInteriorEndpointGracefulPermutation n (n - s) values) :
    Nonempty (ShiftedThreeEqualBlock n s) :=
  ⟨shiftedThreeEqualBlock_of_endpoint n s nPositive sPositive sAtMost
    graceful⟩

/-! ## An explicit depth-parity alpha carrier -/

/-- A root-zero alpha labeling of the path obtained from two arms.  Depth one
from the hub is the high side and depth two is the low side.  The parity
accessors are fields of the semantic payload, rather than an informal
convention. -/
structure RootZeroAlphaTwoArmCarrier (a b s : Nat) where
  arm0 : List Nat
  arm1 : List Nat
  length0 : arm0.length = a
  length1 : arm1.length = b
  sPositive : 1 ≤ s
  sAtMostVertices : s ≤ a + b + 1
  labelsExact : ExactRange (0 :: (arm0 ++ arm1)) 0 (a + b + 1)
  lowDepthLabelsExact :
    ExactRange
      (0 :: (evenDepthLabels arm0 ++ evenDepthLabels arm1)) 0 s
  highDepthLabelsExact :
    ExactRange
      (oddDepthLabels arm0 ++ oddDepthLabels arm1) s (a + b + 1 - s)
  arm0AcrossCut : AlphaAcrossCut (s - 1) (0 :: arm0)
  arm1AcrossCut : AlphaAcrossCut (s - 1) (0 :: arm1)
  differencesExact :
    ExactRange (pathDifferences 0 arm0 ++ pathDifferences 0 arm1)
      1 (a + b)

/-- The sorted five-arm graph produced by adjoining three arms of length `n`
to a sorted two-arm core. -/
def alphaGapFiveArmSpider (a b n : Nat)
    (aNontrivial : 2 ≤ a) (aAtMostB : a ≤ b) (bAtMostN : b ≤ n) :
    FiveArmSpider where
  l0 := a
  l1 := b
  l2 := n
  l3 := n
  l4 := n
  l0_nontrivial := aNontrivial
  l1_nontrivial := by omega
  l2_nontrivial := by omega
  l3_nontrivial := by omega
  l4_nontrivial := by omega
  ordered01 := aAtMostB
  ordered12 := bAtMostN
  ordered23 := Nat.le_refl n
  ordered34 := Nat.le_refl n

/-- Raise exactly the high, odd-depth side of one carrier arm. -/
def alphaGapLiftArm (s gap : Nat) (arm : List Nat) : List Nat :=
  terminalThreeShiftBlock (s - 1) gap arm

/-- Concrete hub-first certificate used by the amalgamation theorem. -/
def alphaGapAmalgamationCertificate
    {a b s n : Nat} (core : RootZeroAlphaTwoArmCarrier a b s)
    (block : ShiftedThreeEqualBlock n s) : GracefulCertificate :=
  fiveBlockCertificate
    (alphaGapLiftArm s (3 * n) core.arm0)
    (alphaGapLiftArm s (3 * n) core.arm1)
    block.arm0 block.arm1 block.arm2

private theorem alphaCarrier_nonhub_perm
    {a b s : Nat} (core : RootZeroAlphaTwoArmCarrier a b s) :
    (core.arm0 ++ core.arm1).Perm (canonicalRange 1 (a + b)) := by
  have allPerm := exactRange_perm_canonical core.labelsExact
  have targetShape :
      canonicalRange 0 (a + b + 1) = 0 :: canonicalRange 1 (a + b) := by
    have joined := canonicalRange_append 0 1 (a + b)
    rw [show canonicalRange 0 1 = [0] by rfl] at joined
    have count : 1 + (a + b) = a + b + 1 := by omega
    rw [count] at joined
    exact joined.symm
  rw [targetShape] at allPerm
  exact List.Perm.cons_inv allPerm

private theorem alphaGap_lifted_labels_perm
    {a b s n : Nat} (core : RootZeroAlphaTwoArmCarrier a b s)
    (block : ShiftedThreeEqualBlock n s) :
    (alphaGapLiftArm s (3 * n) core.arm0 ++
        alphaGapLiftArm s (3 * n) core.arm1 ++
        block.arm0 ++ block.arm1 ++ block.arm2).Perm
      (canonicalRange 1 (a + b + 3 * n)) := by
  let old := core.arm0 ++ core.arm1
  let fresh := [block.arm0, block.arm1, block.arm2].flatten
  have oldPerm : old.Perm (canonicalRange 1 (a + b)) := by
    exact alphaCarrier_nonhub_perm core
  have freshPerm : fresh.Perm (canonicalRange s (3 * n)) := by
    exact exactRange_perm_canonical block.labelsExact
  have cutBound : s - 1 ≤ a + b := by
    have bound := core.sAtMostVertices
    omega
  have inserted := terminalThreeShiftedLabels_append_perm
    (old := old) (fresh := fresh)
    (a + b) (s - 1) (3 * n) cutBound oldPerm (by
      have positive := core.sPositive
      simpa [show s - 1 + 1 = s by omega] using freshPerm)
  simpa [old, fresh, alphaGapLiftArm, terminalThreeShiftBlock,
    List.map_append, List.append_assoc] using inserted

private theorem alphaGap_core_differences_exact
    {a b s n : Nat} (core : RootZeroAlphaTwoArmCarrier a b s) :
    ExactRange
      (pathDifferences 0 (alphaGapLiftArm s (3 * n) core.arm0) ++
        pathDifferences 0 (alphaGapLiftArm s (3 * n) core.arm1))
      (3 * n + 1) (a + b) := by
  have shifted0 := terminalThreeShift_pathDifferences
    (s - 1) (3 * n) core.arm0 core.arm0AcrossCut
  have shifted1 := terminalThreeShift_pathDifferences
    (s - 1) (3 * n) core.arm1 core.arm1AcrossCut
  have mapped := (exactRange_perm_canonical core.differencesExact).map
    (fun difference => difference + 3 * n)
  rw [canonicalRange_map_add (3 * n) 1 (a + b)] at mapped
  have mappedExact :
      ExactRange
        ((pathDifferences 0 core.arm0 ++
          pathDifferences 0 core.arm1).map
            (fun difference => difference + 3 * n))
        (3 * n + 1) (a + b) := by
    apply exactRange_iff_perm_canonical.mpr
    simpa [Nat.add_comm] using mapped
  rw [List.map_append] at mappedExact
  simpa [alphaGapLiftArm] using (by
    rw [shifted0, shifted1]
    exact mappedExact)

private theorem alphaGap_all_differences_perm
    {a b s n : Nat} (core : RootZeroAlphaTwoArmCarrier a b s)
    (block : ShiftedThreeEqualBlock n s) :
    (pathDifferences 0 (alphaGapLiftArm s (3 * n) core.arm0) ++
        pathDifferences 0 (alphaGapLiftArm s (3 * n) core.arm1) ++
        pathDifferences 0 block.arm0 ++ pathDifferences 0 block.arm1 ++
        pathDifferences 0 block.arm2).Perm
      (canonicalRange 1 (a + b + 3 * n)) := by
  let coreDifferences :=
    pathDifferences 0 (alphaGapLiftArm s (3 * n) core.arm0) ++
      pathDifferences 0 (alphaGapLiftArm s (3 * n) core.arm1)
  let blockDifferences :=
    [pathDifferences 0 block.arm0, pathDifferences 0 block.arm1,
      pathDifferences 0 block.arm2].flatten
  have coreExact : ExactRange coreDifferences (1 + 3 * n) (a + b) := by
    have exact := alphaGap_core_differences_exact (n := n) core
    simpa [coreDifferences, Nat.add_comm] using exact
  have blockExact : ExactRange blockDifferences 1 (3 * n) := by
    exact block.differencesExact
  have orderedExact := exactRange_append_consecutive blockExact coreExact
  have orderedPerm := exactRange_perm_canonical orderedExact
  have swap : (coreDifferences ++ blockDifferences).Perm
      (blockDifferences ++ coreDifferences) := List.perm_append_comm
  simpa [coreDifferences, blockDifferences, List.append_assoc,
    Nat.add_comm, Nat.add_left_comm] using swap.trans orderedPerm

/-- Exact alpha-gap bridge for a two-arm root-zero alpha carrier and a shifted
three-equal-arm block. -/
theorem rootZeroAlphaTwoArm_amalgamate_shiftedThree
    {a b s n : Nat} (aNontrivial : 2 ≤ a) (aAtMostB : a ≤ b)
    (bAtMostN : b ≤ n) (_sAtMostN : s ≤ n)
    (core : RootZeroAlphaTwoArmCarrier a b s)
    (block : ShiftedThreeEqualBlock n s) :
    IsHubZeroGraceful
      (alphaGapFiveArmSpider a b n aNontrivial aAtMostB bAtMostN)
      (alphaGapAmalgamationCertificate core block) := by
  let spider := alphaGapFiveArmSpider a b n aNontrivial aAtMostB bAtMostN
  apply fiveBlockCertificate_hubZero spider
  · change (alphaGapLiftArm s (3 * n) core.arm0).length = a
    simpa [alphaGapLiftArm, terminalThreeShiftBlock] using core.length0
  · change (alphaGapLiftArm s (3 * n) core.arm1).length = b
    simpa [alphaGapLiftArm, terminalThreeShiftBlock] using core.length1
  · exact block.length0
  · exact block.length1
  · exact block.length2
  · have labels := alphaGap_lifted_labels_perm core block
    have countIdentity : a + (b + (n + (n + n))) = a + b + 3 * n := by
      omega
    simpa [spider, alphaGapFiveArmSpider, FiveArmSpider.edgeCount,
      FiveArmSpider.armLengths, List.append_assoc, countIdentity] using labels
  · have differences := alphaGap_all_differences_perm core block
    have countIdentity : a + (b + (n + (n + n))) = a + b + 3 * n := by
      omega
    simpa [spider, alphaGapFiveArmSpider, FiveArmSpider.edgeCount,
      FiveArmSpider.armLengths, List.append_assoc, countIdentity] using differences

/-! ## A fixed endpoint-two family -/

/-- Five residue bases for the `+5` endpoint-two recurrence. -/
def endpointTwoBaseCertificate : Nat → List Nat
  | 4 => [2, 1, 3, 0]
  | 5 => [2, 1, 3, 0, 4]
  | 6 => [2, 0, 5, 1, 4, 3]
  | 7 => [2, 4, 3, 0, 6, 1, 5]
  | 8 => [2, 3, 5, 1, 6, 0, 7, 4]
  | _ => []

theorem endpointTwoBaseCertificate_isGraceful (n : Nat)
    (lower : 4 ≤ n) (upper : n ≤ 8) :
    IsInteriorEndpointGracefulPermutation n 2
      (endpointTwoBaseCertificate n) := by
  have cases : n = 4 ∨ n = 5 ∨ n = 6 ∨ n = 7 ∨ n = 8 := by omega
  rcases cases with rfl | rfl | rfl | rfl | rfl <;>
    exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
      checkExactRange_sound _ _ _ rfl⟩

/-- Every length at least four has a graceful permutation beginning at two. -/
theorem endpointTwoGraceful_all (n : Nat) (lower : 4 ≤ n) :
    ∃ values : List Nat,
      IsInteriorEndpointGracefulPermutation n 2 values := by
  induction n using Nat.strongRecOn with
  | ind n inductionHypothesis =>
      by_cases base : n ≤ 8
      · exact ⟨endpointTwoBaseCertificate n,
          endpointTwoBaseCertificate_isGraceful n lower base⟩
      · let residualLength := n - 5
        have residualLower : 4 ≤ residualLength := by
          simp [residualLength]
          omega
        have residualLt : residualLength < n := by
          simp [residualLength]
          omega
        obtain ⟨values, graceful⟩ :=
          inductionHypothesis residualLength residualLt residualLower
        have stepped := interiorEndpointGraceful_step residualLength 2
          (by omega) (by omega) ⟨values, graceful⟩
        have reconstruct : residualLength + 2 * 2 + 1 = n := by
          simp [residualLength]
          omega
        rw [reconstruct] at stepped
        exact stepped

/-- Reflection converts the endpoint-two family into the endpoint `n-3`
family required by gap `s=3`; the boundary `n=3` is explicit. -/
theorem endpointNMinusThreeGraceful_all (n : Nat) (lower : 3 ≤ n) :
    ∃ values : List Nat,
      IsInteriorEndpointGracefulPermutation n (n - 3) values := by
  by_cases boundary : n = 3
  · subst n
    exact ⟨[0, 2, 1], rfl, checkExactRange_sound _ _ _ rfl,
      checkExactRange_sound _ _ _ rfl⟩
  · have atLeastFour : 4 ≤ n := by omega
    obtain ⟨values, graceful⟩ := endpointTwoGraceful_all n atLeastFour
    let reflected := interiorEndpointReflect n values
    have reflectedGraceful := interiorEndpointReflect_isGraceful graceful
    have endpointIdentity : n - 1 - 2 = n - 3 := by omega
    rw [endpointIdentity] at reflectedGraceful
    exact ⟨reflected, reflectedGraceful⟩

/-! ## The explicit `P_7` core and diagonal family -/

/-- The reviewed root-zero alpha path `[5,1,6,0,3,2,4]`, split outward from
its central zero into two length-three arms. -/
def diagonalP7Core : RootZeroAlphaTwoArmCarrier 3 3 3 where
  arm0 := [6, 1, 5]
  arm1 := [3, 2, 4]
  length0 := rfl
  length1 := rfl
  sPositive := by decide
  sAtMostVertices := by decide
  labelsExact := checkExactRange_sound _ _ _ rfl
  lowDepthLabelsExact := checkExactRange_sound _ _ _ rfl
  highDepthLabelsExact := checkExactRange_sound _ _ _ rfl
  arm0AcrossCut := by
    simp [AlphaAcrossCut, CrossesAlphaCut]
  arm1AcrossCut := by
    simp [AlphaAcrossCut, CrossesAlphaCut]
  differencesExact := checkExactRange_sound _ _ _ rfl

/-- The sorted five-arm diagonal `S(3,3,n,n,n)`. -/
def diagonalThreeSpider (n : Nat) (lower : 3 ≤ n) : FiveArmSpider :=
  alphaGapFiveArmSpider 3 3 n (by decide) (by decide) lower

@[simp] theorem diagonalThreeSpider_armLengths (n : Nat) (lower : 3 ≤ n) :
    (diagonalThreeSpider n lower).armLengths = [3, 3, n, n, n] := rfl

@[simp] theorem diagonalThreeSpider_edgeCount (n : Nat) (lower : 3 ≤ n) :
    (diagonalThreeSpider n lower).edgeCount = 3 * n + 6 := by
  simp [diagonalThreeSpider, alphaGapFiveArmSpider,
    FiveArmSpider.edgeCount, FiveArmSpider.armLengths]
  omega

/-- Unconditional kernel-checked hub-zero gracefulness of
`S(3,3,n,n,n)` for every `n >= 3`. -/
theorem diagonalThree_hubZero_all (n : Nat) (lower : 3 ≤ n) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (diagonalThreeSpider n lower) certificate := by
  obtain ⟨values, graceful⟩ := endpointNMinusThreeGraceful_all n lower
  let block := shiftedThreeEqualBlock_of_endpoint n 3
    (by omega) (by decide) lower graceful
  let certificate := alphaGapAmalgamationCertificate diagonalP7Core block
  refine ⟨certificate, ?_⟩
  have amalgamated := rootZeroAlphaTwoArm_amalgamate_shiftedThree
    (a := 3) (b := 3) (s := 3) (n := n)
    (by decide) (by decide) lower lower diagonalP7Core block
  simpa [diagonalThreeSpider, certificate] using amalgamated

end ProofGraphSpiderUniversal
