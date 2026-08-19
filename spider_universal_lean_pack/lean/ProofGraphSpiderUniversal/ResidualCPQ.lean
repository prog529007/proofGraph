import ProofGraphSpiderUniversal.OneOutlierQ

/-!
# The residual `C(p,q)` route

This module formalizes the exact sparse two-block predicate isolated by the
round-2 residual-spider node and proves its bridge to the established
hub-zero five-arm semantics.  The later `p = 4` construction keeps its
arbitrary-endpoint graceful-permutation input as an explicit proposition.

Nothing in this file creates ProofGraph authority or closes the universal
five-arm premise.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders
open scoped List

/-! ## Exact routed predicate -/

/-- The sparse residual label set `{4,...,p+q+2} ∪ {p+q+5}`. -/
def residualCPQLabels (p q : Nat) : List Nat :=
  canonicalRange 4 (p + q - 1) ++ [p + q + 5]

/-- The sparse residual difference set `{1,...,p+q-1} ∪ {p+q+1}`. -/
def residualCPQDifferences (p q : Nat) : List Nat :=
  canonicalRange 1 (p + q - 1) ++ [p + q + 1]

/--
An exact `C(p,q)` witness.  The two list lengths retain the prescribed cut
between the ordered `p`- and `q`-blocks; each block is traversed outward from
the common hub label `0`.
-/
def IsResidualCPQWitness (p q : Nat) (pBlock qBlock : List Nat) : Prop :=
  pBlock.length = p ∧
  qBlock.length = q ∧
  (pBlock ++ qBlock).Perm (residualCPQLabels p q) ∧
  (pathDifferences 0 pBlock ++ pathDifferences 0 qBlock).Perm
    (residualCPQDifferences p q)

/-- Existence form of the routed sparse two-block statement `C(p,q)`. -/
def ResidualCPQ (p q : Nat) : Prop :=
  ∃ pBlock qBlock : List Nat, IsResidualCPQWitness p q pBlock qBlock

/-! ## Exact bridge to `S(2,2,2,p,q)` -/

/-- The sorted five-arm spider `S(2,2,2,p,q)`. -/
def s222pq (p q : Nat) (pNontrivial : 2 ≤ p) (ordered : p ≤ q) :
    FiveArmSpider where
  l0 := 2
  l1 := 2
  l2 := 2
  l3 := p
  l4 := q
  l0_nontrivial := Nat.le_refl 2
  l1_nontrivial := Nat.le_refl 2
  l2_nontrivial := Nat.le_refl 2
  l3_nontrivial := pNontrivial
  l4_nontrivial := Nat.le_trans pNontrivial ordered
  ordered01 := Nat.le_refl 2
  ordered12 := Nat.le_refl 2
  ordered23 := pNontrivial
  ordered34 := ordered

/-- Hub plus the three source-prescribed two-arm blocks. -/
def s222pqFixedLabels (p q : Nat) : List Nat :=
  [0, p + q + 6, 1, p + q + 4, 2, p + q + 3, 3]

/-- The source-prescribed certificate assembled from a `C(p,q)` witness. -/
def s222pqCertificate (p q : Nat) (pBlock qBlock : List Nat) :
    GracefulCertificate where
  labels := s222pqFixedLabels p q ++ pBlock ++ qBlock

private theorem cpqFixedLabelPattern_perm
    (a b d : Nat) :
    [0, d, 1, b, 2, a, 3].Perm [0, 1, 2, 3, a, b, d] := by
  apply List.Perm.cons
  calc
    [d, 1, b, 2, a, 3] ~
        1 :: [d, b, 2, a, 3] := by
      simpa using (List.perm_middle
        (l₁ := [d]) (l₂ := [b, 2, a, 3]) (a := 1))
    _ ~ 1 :: 2 :: [d, b, a, 3] := by
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [d, b]) (l₂ := [a, 3]) (a := 2))
    _ ~ 1 :: 2 :: 3 :: [d, b, a] := by
      apply List.Perm.cons
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [d, b, a]) (l₂ := []) (a := 3))
    _ ~ 1 :: 2 :: 3 :: a :: [d, b] := by
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [d, b]) (l₂ := []) (a := a))
    _ ~ 1 :: 2 :: 3 :: a :: b :: [d] := by
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [d]) (l₂ := []) (a := b))

theorem s222pqCertificate_labels_perm (p q : Nat)
    (pNontrivial : 2 ≤ p) (ordered : p ≤ q)
    {pBlock qBlock : List Nat}
    (witness : IsResidualCPQWitness p q pBlock qBlock) :
    (s222pqCertificate p q pBlock qBlock).labels.Perm
      (canonicalRange 0 (p + q + 7)) := by
  let n := p + q
  let middle := canonicalRange 4 (n - 1)
  let low := canonicalRange 0 4
  let high := canonicalRange (n + 3) 4
  have nLarge : 4 ≤ n := by
    dsimp [n]
    omega
  have fixedPermutation :
      (s222pqFixedLabels p q).Perm
        (low ++ [n + 3, n + 4, n + 6]) := by
    have raw := cpqFixedLabelPattern_perm (n + 3) (n + 4) (n + 6)
    change
      [0, p + q + 6, 1, p + q + 4, 2, p + q + 3, 3].Perm
        ([0, 1, 2, 3] ++ [n + 3, n + 4, n + 6])
    simpa [n, Nat.add_assoc,
      Nat.add_comm, Nat.add_left_comm] using raw
  have residualPermutation :
      (pBlock ++ qBlock).Perm (middle ++ [n + 5]) := by
    simpa [residualCPQLabels, middle, n, Nat.add_assoc,
      Nat.add_comm, Nat.add_left_comm] using witness.2.2.1
  have separated :
      (s222pqCertificate p q pBlock qBlock).labels.Perm
        ((low ++ [n + 3, n + 4, n + 6]) ++
          (middle ++ [n + 5])) := by
    simpa [s222pqCertificate, List.append_assoc] using
      fixedPermutation.append residualPermutation
  have reordered :
      ((low ++ [n + 3, n + 4, n + 6]) ++
          (middle ++ [n + 5])).Perm
        (low ++ middle ++ high) := by
    have moveMiddle :
        ([n + 3, n + 4, n + 6] ++ middle).Perm
          (middle ++ [n + 3, n + 4, n + 6]) :=
      List.perm_append_comm
    have withOutlier := moveMiddle.append_right [n + 5]
    have swapLast :
        [n + 3, n + 4, n + 6, n + 5].Perm
          [n + 3, n + 4, n + 5, n + 6] := by
      exact (List.Perm.swap (n + 6) (n + 5) []).symm.cons (n + 4) |>.cons (n + 3)
    have afterSwap := swapLast.append_left middle
    have firstMove :
        ((low ++ [n + 3, n + 4, n + 6]) ++
            (middle ++ [n + 5])).Perm
          (low ++ middle ++ [n + 3, n + 4, n + 6, n + 5]) := by
      simpa [List.append_assoc] using withOutlier.append_left low
    have secondMove :
        (low ++ middle ++ [n + 3, n + 4, n + 6, n + 5]).Perm
          (low ++ middle ++ high) := by
      change
        (low ++ middle ++ [n + 3, n + 4, n + 6, n + 5]).Perm
          (low ++ middle ++ [n + 3, n + 4, n + 5, n + 6])
      simpa [List.append_assoc] using afterSwap.append_left low
    exact firstMove.trans secondMove
  have lowMiddle : low ++ middle = canonicalRange 0 (n + 3) := by
    have count : 4 + (n - 1) = n + 3 := by omega
    simpa [low, middle, count] using canonicalRange_append 0 4 (n - 1)
  have allLabels : low ++ middle ++ high = canonicalRange 0 (n + 7) := by
    rw [lowMiddle]
    simpa [high] using canonicalRange_append 0 (n + 3) 4
  have total : n + 7 = p + q + 7 := by simp [n]
  rw [← total]
  exact separated.trans <| reordered.trans <| List.Perm.of_eq allLabels

private theorem armEdges_endpoint_lt (start length : Nat)
    (startPositive : 0 < start) {edge : Nat × Nat}
    (member : edge ∈ armEdges start length) :
    edge.1 < start + length ∧ edge.2 < start + length := by
  cases length with
  | zero => simp [armEdges] at member
  | succ tailLength =>
      simp only [armEdges, List.mem_cons, List.mem_map, List.mem_range]
        at member
      rcases member with rfl | ⟨offset, offsetLt, rfl⟩
      · simp
        omega
      · constructor <;> omega

private theorem armDifferences_append_trailing
    {labels trailing : List Nat} {start length : Nat}
    (startPositive : 0 < start)
    (labelsLength : labels.length = start + length) :
    (armEdges start length).map
        (edgeDifference (labels ++ trailing)) =
      (armEdges start length).map (edgeDifference labels) := by
  apply List.map_congr_left
  intro edge edgeMember
  have bounds := armEdges_endpoint_lt start length startPositive edgeMember
  unfold edgeDifference
  rw [natAt_append_left, natAt_append_left]
  · simpa [labelsLength] using bounds.2
  · simpa [labelsLength] using bounds.1

/-- The six fixed differences, in the graph's deterministic edge order. -/
def s222pqFixedDifferences (p q : Nat) : List Nat :=
  [p + q + 6, p + q + 5, p + q + 4,
    p + q + 2, p + q + 3, p + q]

theorem s222pqCertificate_edgeDifferences (p q : Nat)
    (pNontrivial : 2 ≤ p) (ordered : p ≤ q)
    {pBlock qBlock : List Nat}
    (witness : IsResidualCPQWitness p q pBlock qBlock) :
    (s222pq p q pNontrivial ordered).edgeDifferences
        (s222pqCertificate p q pBlock qBlock) =
      s222pqFixedDifferences p q ++
        pathDifferences 0 pBlock ++ pathDifferences 0 qBlock := by
  have fixedLength : (s222pqFixedLabels p q).length = 7 := rfl
  have pLength : pBlock.length = p := witness.1
  have qLength : qBlock.length = q := witness.2.1
  have pArmTruncated := armDifferences_append_eq_pathDifferences
    (initial := s222pqFixedLabels p q) (suffix := pBlock)
    (start := 7) (length := p) (by omega) fixedLength pLength
  have pPrefixLength :
      (s222pqFixedLabels p q ++ pBlock).length = 7 + p := by
    simp [fixedLength, pLength]
  have pTrailing := armDifferences_append_trailing
    (labels := s222pqFixedLabels p q ++ pBlock) (trailing := qBlock)
    (start := 7) (length := p) (by omega) pPrefixLength
  have pArm :
      (armEdges 7 p).map
          (edgeDifference
            (s222pqFixedLabels p q ++ pBlock ++ qBlock)) =
        pathDifferences 0 pBlock := by
    calc
      _ = (armEdges 7 p).map
          (edgeDifference (s222pqFixedLabels p q ++ pBlock)) := pTrailing
      _ = pathDifferences (natAt (s222pqFixedLabels p q) 0) pBlock :=
        pArmTruncated
      _ = pathDifferences 0 pBlock := by
        simp [s222pqFixedLabels, natAt]
  have qInitialLength :
      (s222pqFixedLabels p q ++ pBlock).length = 7 + p := by
    simp [fixedLength, pLength]
  have qArm := armDifferences_append_eq_pathDifferences
    (initial := s222pqFixedLabels p q ++ pBlock) (suffix := qBlock)
    (start := 7 + p) (length := q) (by omega) qInitialLength qLength
  have qArmResult :
      (armEdges (7 + p) q).map
          (edgeDifference
            (s222pqFixedLabels p q ++ pBlock ++ qBlock)) =
        pathDifferences 0 qBlock := by
    calc
      _ = pathDifferences
          (natAt (s222pqFixedLabels p q ++ pBlock) 0) qBlock := qArm
      _ = pathDifferences 0 qBlock := by
        simp [s222pqFixedLabels, natAt]
  have pArmAssociated :
      (armEdges 7 p).map
          (edgeDifference
            (s222pqFixedLabels p q ++ (pBlock ++ qBlock))) =
        pathDifferences 0 pBlock := by
    simpa [List.append_assoc] using pArm
  have qArmAssociated :
      (armEdges (7 + p) q).map
          (edgeDifference
            (s222pqFixedLabels p q ++ (pBlock ++ qBlock))) =
        pathDifferences 0 qBlock := by
    simpa [List.append_assoc] using qArmResult
  change
    ((armEdges 1 2 ++ armEdges 3 2 ++ armEdges 5 2 ++
        armEdges 7 p ++ armEdges (7 + p) q).map
      (edgeDifference
        (s222pqFixedLabels p q ++ pBlock ++ qBlock))) = _
  simp only [List.map_append, List.append_assoc]
  rw [pArmAssociated, qArmAssociated]
  simp only [armEdges, List.range_succ, List.range_zero,
    List.map_nil, List.map_cons, List.nil_append, List.cons_append,
    edgeDifference, s222pqFixedDifferences, s222pqFixedLabels, natAt,
    absDiff]
  congr 1 <;> try omega
  congr 1 <;> try omega
  congr 1 <;> try omega
  congr 1 <;> try omega
  congr 1 <;> try omega
  congr 1 <;> try omega

private theorem cpqFixedDifferencePattern_perm
    (d0 d2 d3 d4 d5 d6 : Nat) :
    [d6, d5, d4, d2, d3, d0].Perm [d0, d2, d3, d4, d5, d6] := by
  calc
    [d6, d5, d4, d2, d3, d0] ~
        d0 :: [d6, d5, d4, d2, d3] := by
      simpa using (List.perm_middle
        (l₁ := [d6, d5, d4, d2, d3]) (l₂ := []) (a := d0))
    _ ~ d0 :: d2 :: [d6, d5, d4, d3] := by
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [d6, d5, d4]) (l₂ := [d3]) (a := d2))
    _ ~ d0 :: d2 :: d3 :: [d6, d5, d4] := by
      apply List.Perm.cons
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [d6, d5, d4]) (l₂ := []) (a := d3))
    _ ~ d0 :: d2 :: d3 :: d4 :: [d6, d5] := by
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [d6, d5]) (l₂ := []) (a := d4))
    _ ~ d0 :: d2 :: d3 :: d4 :: d5 :: [d6] := by
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [d6]) (l₂ := []) (a := d5))

theorem s222pqCertificate_edgeDifferences_perm (p q : Nat)
    (pNontrivial : 2 ≤ p) (ordered : p ≤ q)
    {pBlock qBlock : List Nat}
    (witness : IsResidualCPQWitness p q pBlock qBlock) :
    ((s222pq p q pNontrivial ordered).edgeDifferences
      (s222pqCertificate p q pBlock qBlock)).Perm
        (canonicalRange 1 (p + q + 6)) := by
  let n := p + q
  let low := canonicalRange 1 (n - 1)
  let high := canonicalRange n 7
  have nLarge : 4 ≤ n := by
    dsimp [n]
    omega
  have fixedPermutation :
      (s222pqFixedDifferences p q).Perm
        [n, n + 2, n + 3, n + 4, n + 5, n + 6] := by
    have raw := cpqFixedDifferencePattern_perm
      n (n + 2) (n + 3) (n + 4) (n + 5) (n + 6)
    simpa [s222pqFixedDifferences, n, Nat.add_assoc,
      Nat.add_comm, Nat.add_left_comm] using raw
  have residualPermutation :
      (pathDifferences 0 pBlock ++ pathDifferences 0 qBlock).Perm
        (low ++ [n + 1]) := by
    simpa [residualCPQDifferences, low, n, Nat.add_assoc,
      Nat.add_comm, Nat.add_left_comm] using witness.2.2.2
  rw [s222pqCertificate_edgeDifferences p q pNontrivial ordered witness]
  have separated := fixedPermutation.append residualPermutation
  have reordered :
      ([n, n + 2, n + 3, n + 4, n + 5, n + 6] ++
          (low ++ [n + 1])).Perm
        (low ++ high) := by
    have moved :
        ([n, n + 2, n + 3, n + 4, n + 5, n + 6] ++ low).Perm
          (low ++ [n, n + 2, n + 3, n + 4, n + 5, n + 6]) :=
      List.perm_append_comm
    have withOutlier := moved.append_right [n + 1]
    have tailPermutation :
        [n, n + 2, n + 3, n + 4, n + 5, n + 6, n + 1].Perm
          [n, n + 1, n + 2, n + 3, n + 4, n + 5, n + 6] := by
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [n + 2, n + 3, n + 4, n + 5, n + 6])
        (l₂ := []) (a := n + 1))
    have afterTail := tailPermutation.append_left low
    have firstMove :
        ([n, n + 2, n + 3, n + 4, n + 5, n + 6] ++
            (low ++ [n + 1])).Perm
          (low ++ [n, n + 2, n + 3, n + 4, n + 5, n + 6, n + 1]) := by
      simpa [List.append_assoc] using withOutlier
    have secondMove :
        (low ++ [n, n + 2, n + 3, n + 4, n + 5, n + 6, n + 1]).Perm
          (low ++ high) := by
      change
        (low ++ [n, n + 2, n + 3, n + 4, n + 5, n + 6, n + 1]).Perm
          (low ++ [n, n + 1, n + 2, n + 3, n + 4, n + 5, n + 6])
      simpa [List.append_assoc] using afterTail
    exact firstMove.trans secondMove
  have allDifferences : low ++ high = canonicalRange 1 (n + 6) := by
    have start : 1 + (n - 1) = n := by omega
    have count : (n - 1) + 7 = n + 6 := by omega
    simpa [low, high, start, count] using
      canonicalRange_append 1 (n - 1) 7
  have total : n + 6 = p + q + 6 := by simp [n]
  rw [← total]
  exact separated.trans <| reordered.trans <| List.Perm.of_eq allDifferences

/--
The exact formal bridge advertised by the residual round-2 node.  The block
order, three fixed two-arms, and hub-first numeric vertex convention are all
consumed here.
-/
theorem residualCPQWitness_implies_s222pq_hubZero (p q : Nat)
    (pNontrivial : 2 ≤ p) (ordered : p ≤ q)
    {pBlock qBlock : List Nat}
    (witness : IsResidualCPQWitness p q pBlock qBlock) :
    IsHubZeroGraceful (s222pq p q pNontrivial ordered)
      (s222pqCertificate p q pBlock qBlock) := by
  refine ⟨?_, ?_, ?_⟩
  · simp [s222pqCertificate, s222pqFixedLabels]
  · have permutation :=
      s222pqCertificate_labels_perm p q pNontrivial ordered witness
    have exact := exactRange_of_perm permutation.symm
      (canonicalRange_exact 0 (p + q + 7))
    have vertexCount :
        (s222pq p q pNontrivial ordered).vertexCount = p + q + 7 := by
      simp [s222pq, FiveArmSpider.vertexCount, FiveArmSpider.edgeCount,
        FiveArmSpider.armLengths]
      omega
    simpa [vertexCount] using exact
  · have permutation :=
      s222pqCertificate_edgeDifferences_perm p q pNontrivial ordered witness
    have exact := exactRange_of_perm permutation.symm
      (canonicalRange_exact 1 (p + q + 6))
    have edgeCount :
        (s222pq p q pNontrivial ordered).edgeCount = p + q + 6 := by
      simp [s222pq, FiveArmSpider.edgeCount, FiveArmSpider.armLengths]
      omega
    simpa [edgeCount] using exact

theorem residualCPQ_implies_exists_s222pq_hubZero (p q : Nat)
    (pNontrivial : 2 ≤ p) (ordered : p ≤ q)
    (route : ResidualCPQ p q) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (s222pq p q pNontrivial ordered) certificate := by
  obtain ⟨pBlock, qBlock, witness⟩ := route
  exact ⟨s222pqCertificate p q pBlock qBlock,
    residualCPQWitness_implies_s222pq_hubZero
      p q pNontrivial ordered witness⟩

/-! ## The complete finite base range for `p = 4` -/

/-- All twenty-six complete block pairs displayed in the reviewed report. -/
def residualCPQFourBaseBlocks : Nat → List Nat × List Nat
  | 4 => ([9, 13, 6, 8], [5, 4, 10, 7])
  | 5 => ([10, 4, 11, 8], [5, 9, 7, 6, 14])
  | 6 => ([11, 4, 12, 8], [9, 15, 10, 7, 5, 6])
  | 7 => ([12, 4, 13, 6], [10, 16, 11, 7, 9, 8, 5])
  | 8 => ([13, 4, 14, 6], [11, 17, 10, 5, 7, 8, 12, 9])
  | 9 => ([14, 4, 15, 6], [12, 5, 11, 7, 9, 8, 13, 10, 18])
  | 10 => ([15, 4, 16, 6], [13, 5, 12, 9, 11, 7, 8, 14, 19, 10])
  | 11 => ([16, 4, 17, 6], [14, 5, 15, 9, 12, 20, 13, 8, 10, 11, 7])
  | 12 => ([17, 4, 18, 6], [15, 5, 16, 7, 13, 21, 14, 9, 12, 8, 10, 11])
  | 13 => ([18, 4, 19, 6], [16, 5, 17, 7, 15, 22, 13, 8, 14, 10, 11, 9, 12])
  | 14 => ([19, 4, 20, 6], [17, 5, 18, 7, 16, 9, 15, 23, 13, 8, 12, 14, 11, 10])
  | 15 => ([20, 4, 21, 6], [18, 5, 19, 7, 17, 8, 15, 9, 14, 11, 10, 12, 16, 24, 13])
  | 16 => ([21, 4, 22, 6], [19, 5, 20, 7, 18, 8, 17, 25, 13, 16, 9, 15, 10, 14, 12, 11])
  | 17 => ([22, 4, 23, 6], [20, 5, 21, 7, 19, 8, 18, 9, 17, 10, 16, 11, 15, 12, 14, 13, 26])
  | 18 => ([23, 4, 24, 6], [21, 5, 22, 7, 20, 8, 19, 9, 17, 10, 16, 11, 15, 18, 27, 13, 14, 12])
  | 19 => ([24, 4, 25, 6], [22, 5, 23, 7, 21, 8, 20, 9, 19, 28, 13, 18, 10, 17, 11, 14, 12, 16, 15])
  | 20 => ([25, 4, 26, 6], [23, 5, 24, 7, 22, 8, 21, 9, 20, 11, 19, 29, 13, 18, 12, 15, 16, 14, 10, 17])
  | 21 => ([26, 4, 27, 6], [24, 5, 25, 7, 23, 8, 22, 9, 21, 10, 19, 11, 18, 12, 17, 14, 15, 13, 30, 20, 16])
  | 22 => ([27, 4, 28, 6], [25, 5, 26, 7, 24, 8, 23, 9, 22, 10, 21, 31, 13, 20, 11, 19, 14, 18, 12, 15, 17, 16])
  | 23 => ([28, 4, 29, 6], [26, 5, 27, 7, 25, 8, 24, 9, 23, 10, 22, 12, 21, 32, 13, 20, 14, 19, 11, 15, 18, 16, 17])
  | 24 => ([29, 4, 30, 6], [27, 5, 28, 7, 26, 8, 25, 9, 24, 10, 23, 11, 21, 12, 20, 13, 33, 22, 16, 19, 14, 18, 17, 15])
  | 25 => ([30, 4, 31, 6], [28, 5, 29, 7, 27, 8, 26, 9, 25, 10, 24, 11, 23, 34, 13, 22, 12, 20, 14, 21, 16, 19, 15, 17, 18])
  | 26 => ([31, 4, 32, 6], [29, 5, 30, 7, 28, 8, 27, 9, 26, 10, 25, 11, 24, 13, 35, 23, 14, 22, 12, 19, 15, 21, 16, 18, 17, 20])
  | 27 => ([32, 4, 33, 6], [30, 5, 31, 7, 29, 8, 28, 9, 27, 10, 26, 11, 25, 12, 23, 13, 36, 24, 15, 22, 14, 20, 16, 21, 18, 19, 17])
  | 28 => ([33, 4, 34, 6], [31, 5, 32, 7, 30, 8, 29, 9, 28, 10, 27, 11, 26, 12, 25, 37, 13, 24, 14, 23, 15, 22, 16, 21, 17, 20, 18, 19])
  | 29 => ([34, 4, 35, 6], [32, 5, 33, 7, 31, 8, 30, 9, 29, 10, 28, 11, 27, 12, 26, 14, 25, 38, 13, 23, 15, 24, 17, 22, 16, 20, 19, 21, 18])
  | _ => ([], [])

theorem residualCPQ_of_kernel_checks (p q : Nat)
    (pBlock qBlock : List Nat)
    (pLength : pBlock.length = p)
    (qLength : qBlock.length = q)
    (labelsAccepted :
      (pBlock ++ qBlock).isPerm (residualCPQLabels p q) = true)
    (differencesAccepted :
      (pathDifferences 0 pBlock ++ pathDifferences 0 qBlock).isPerm
        (residualCPQDifferences p q) = true) :
    ResidualCPQ p q := by
  exact ⟨pBlock, qBlock, pLength, qLength,
    List.isPerm_iff.mp labelsAccepted,
    List.isPerm_iff.mp differencesAccepted⟩

private theorem residualCPQFourBase_of_kernel_checks (q : Nat)
    (pLength : (residualCPQFourBaseBlocks q).1.length = 4)
    (qLength : (residualCPQFourBaseBlocks q).2.length = q)
    (labelsAccepted :
      ((residualCPQFourBaseBlocks q).1 ++
        (residualCPQFourBaseBlocks q).2).isPerm
          (residualCPQLabels 4 q) = true)
    (differencesAccepted :
      (pathDifferences 0 (residualCPQFourBaseBlocks q).1 ++
        pathDifferences 0 (residualCPQFourBaseBlocks q).2).isPerm
          (residualCPQDifferences 4 q) = true) :
    ResidualCPQ 4 q :=
  residualCPQ_of_kernel_checks 4 q
    (residualCPQFourBaseBlocks q).1 (residualCPQFourBaseBlocks q).2
    pLength qLength labelsAccepted differencesAccepted

/-- Every displayed `4 ≤ q ≤ 29` base, checked by kernel reduction. -/
theorem residualCPQ_four_through_twentyNine (q : Nat)
    (lower : 4 ≤ q) (upper : q ≤ 29) : ResidualCPQ 4 q := by
  have cases :
      q = 4 ∨ q = 5 ∨ q = 6 ∨ q = 7 ∨ q = 8 ∨ q = 9 ∨
      q = 10 ∨ q = 11 ∨ q = 12 ∨ q = 13 ∨ q = 14 ∨
      q = 15 ∨ q = 16 ∨ q = 17 ∨ q = 18 ∨ q = 19 ∨
      q = 20 ∨ q = 21 ∨ q = 22 ∨ q = 23 ∨ q = 24 ∨
      q = 25 ∨ q = 26 ∨ q = 27 ∨ q = 28 ∨ q = 29 := by
    omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    exact residualCPQFourBase_of_kernel_checks _ rfl rfl rfl rfl

/-! ## Symbolic `p = 4` tail with an explicit endpoint input -/

/-- A graceful permutation of `0,...,n-1` beginning at exactly `12`. -/
def IsEndpointTwelveGracefulPermutation (n : Nat) (values : List Nat) : Prop :=
  values.head? = some 12 ∧
  ExactRange values 0 n ∧
  ExactRange (consecutiveAbsDifferences values) 1 (n - 1)

/--
The only external mathematical input of the symbolic `p=4` tail.  Its scope
is exactly the suffix lengths consumed when `q ≥ 30`.
-/
def EndpointTwelveGracefulFamily : Prop :=
  ∀ n : Nat, 13 ≤ n →
    ∃ values : List Nat, IsEndpointTwelveGracefulPermutation n values

/-- The fixed four-block `P_q` from the reviewed construction. -/
def residualCPQFourPBlock (q : Nat) : List Nat :=
  [q + 5, 4, q + 6, 6]

/-- High entries of the normalized alternating prefix. -/
def residualCPQFourPrefixHigh (q : Nat) : Nat → Nat
  | 0 => q - 2
  | 1 => q - 6
  | 2 => q - 1
  | 3 => q - 3
  | 4 => q - 4
  | 5 => q - 5
  | 6 => q - 7
  | _ => q - 8

/-- Low entries of the normalized alternating prefix. -/
def residualCPQFourPrefixLow : Nat → Nat
  | 0 => 0
  | 1 => 3
  | 2 => 2
  | 3 => 4
  | 4 => 6
  | 5 => 7
  | 6 => 8
  | _ => 5

/-- The normalized seventeen-term prefix `H_q`. -/
def residualCPQFourPrefix (q : Nat) : List Nat :=
  pairSequence (residualCPQFourPrefixHigh q)
      residualCPQFourPrefixLow 0 8 ++
    [q + 4]

/-- Definitional agreement with the exact displayed prefix in the report. -/
theorem residualCPQFourPrefix_eq_displayed (q : Nat) :
    residualCPQFourPrefix q =
      [q - 2, 0, q - 6, 3, q - 1, 2, q - 3, 4, q - 4,
        6, q - 5, 7, q - 7, 8, q - 8, 5, q + 4] := by
  rfl

/-- Append the endpoint-12 suffix after translating it by nine. -/
def assembleResidualCPQFourNormalized (q : Nat) (suffix : List Nat) :
    List Nat :=
  residualCPQFourPrefix q ++ suffix.map (fun value => value + 9)

/-- Translate the complete normalized path by five to obtain the `q`-block. -/
def assembleResidualCPQFourQBlock (q : Nat) (suffix : List Nat) : List Nat :=
  (assembleResidualCPQFourNormalized q suffix).map
    (fun value => value + 5)

private theorem residualCPQFourHighPattern_perm
    (h0 h1 h2 h3 h4 h5 h6 h7 : Nat) :
    [h6, h2, h7, h5, h4, h3, h1, h0].Perm
      [h0, h1, h2, h3, h4, h5, h6, h7] := by
  calc
    [h6, h2, h7, h5, h4, h3, h1, h0] ~
        h0 :: [h6, h2, h7, h5, h4, h3, h1] := by
      simpa using (List.perm_middle
        (l₁ := [h6, h2, h7, h5, h4, h3, h1]) (l₂ := []) (a := h0))
    _ ~ h0 :: h1 :: [h6, h2, h7, h5, h4, h3] := by
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [h6, h2, h7, h5, h4, h3]) (l₂ := []) (a := h1))
    _ ~ h0 :: h1 :: h2 :: [h6, h7, h5, h4, h3] := by
      apply List.Perm.cons
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [h6]) (l₂ := [h7, h5, h4, h3]) (a := h2))
    _ ~ h0 :: h1 :: h2 :: h3 :: [h6, h7, h5, h4] := by
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [h6, h7, h5, h4]) (l₂ := []) (a := h3))
    _ ~ h0 :: h1 :: h2 :: h3 :: h4 :: [h6, h7, h5] := by
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [h6, h7, h5]) (l₂ := []) (a := h4))
    _ ~ h0 :: h1 :: h2 :: h3 :: h4 :: h5 :: [h6, h7] := by
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [h6, h7]) (l₂ := []) (a := h5))

private theorem residualCPQFourLowPattern_perm
    (l0 l1 l2 l3 l4 l5 l6 l7 : Nat) :
    [l0, l2, l1, l3, l5, l6, l7, l4].Perm
      [l0, l1, l2, l3, l4, l5, l6, l7] := by
  apply List.Perm.cons
  calc
    [l2, l1, l3, l5, l6, l7, l4] ~
        l1 :: [l2, l3, l5, l6, l7, l4] := by
      simpa using (List.perm_middle
        (l₁ := [l2]) (l₂ := [l3, l5, l6, l7, l4]) (a := l1))
    _ ~ l1 :: l2 :: l3 :: l4 :: [l5, l6, l7] := by
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [l5, l6, l7]) (l₂ := []) (a := l4))

theorem residualCPQFourPrefix_labels_perm (q : Nat) (large : 30 ≤ q) :
    (residualCPQFourPrefix q).Perm
      ([0] ++ canonicalRange 2 7 ++
        canonicalRange (q - 8) 8 ++ [q + 4]) := by
  have split := pairSequence_perm_sampled
    (residualCPQFourPrefixHigh q) residualCPQFourPrefixLow 0 8
  have highSampled :
      sampledSequence (residualCPQFourPrefixHigh q) 0 8 =
        [q - 2, q - 6, q - 1, q - 3, q - 4, q - 5, q - 7, q - 8] := by
    rfl
  have lowSampled :
      sampledSequence residualCPQFourPrefixLow 0 8 =
        [0, 3, 2, 4, 6, 7, 8, 5] := by
    rfl
  rw [highSampled, lowSampled] at split
  have highPermutation :
      [q - 2, q - 6, q - 1, q - 3, q - 4, q - 5, q - 7, q - 8].Perm
        (canonicalRange (q - 8) 8) := by
    change
      [q - 2, q - 6, q - 1, q - 3, q - 4, q - 5, q - 7, q - 8].Perm
        [q - 8, q - 8 + 1, q - 8 + 2, q - 8 + 3,
          q - 8 + 4, q - 8 + 5, q - 8 + 6, q - 8 + 7]
    have h1 : q - 7 = q - 8 + 1 := by omega
    have h2 : q - 6 = q - 8 + 2 := by omega
    have h3 : q - 5 = q - 8 + 3 := by omega
    have h4 : q - 4 = q - 8 + 4 := by omega
    have h5 : q - 3 = q - 8 + 5 := by omega
    have h6 : q - 2 = q - 8 + 6 := by omega
    have h7 : q - 1 = q - 8 + 7 := by omega
    rw [h1, h2, h3, h4, h5, h6, h7]
    exact residualCPQFourHighPattern_perm
      (q - 8) (q - 8 + 1) (q - 8 + 2) (q - 8 + 3)
      (q - 8 + 4) (q - 8 + 5) (q - 8 + 6) (q - 8 + 7)
  have lowPermutation :
      [0, 3, 2, 4, 6, 7, 8, 5].Perm
        ([0] ++ canonicalRange 2 7) := by
    change [0, 3, 2, 4, 6, 7, 8, 5].Perm [0, 2, 3, 4, 5, 6, 7, 8]
    exact residualCPQFourLowPattern_perm 0 2 3 4 5 6 7 8
  have separated := (highPermutation.append lowPermutation).append_right [q + 4]
  have swapped :
      (canonicalRange (q - 8) 8 ++ ([0] ++ canonicalRange 2 7)).Perm
        (([0] ++ canonicalRange 2 7) ++ canonicalRange (q - 8) 8) :=
    List.perm_append_comm
  have reordered := swapped.append_right [q + 4]
  simpa [residualCPQFourPrefix, List.append_assoc] using
    (split.append_right [q + 4]).trans (separated.trans reordered)

theorem assembleResidualCPQFourNormalized_labels_perm
    (q : Nat) (large : 30 ≤ q) {suffix : List Nat}
    (suffixExact : ExactRange suffix 0 (q - 17)) :
    (assembleResidualCPQFourNormalized q suffix).Perm
      ([0] ++ canonicalRange 2 (q - 2) ++ [q + 4]) := by
  let low := canonicalRange 2 7
  let middle := canonicalRange 9 (q - 17)
  let high := canonicalRange (q - 8) 8
  let outlier := [q + 4]
  have prefixPermutation :
      (residualCPQFourPrefix q).Perm ([0] ++ low ++ high ++ outlier) := by
    simpa [low, high, outlier, List.append_assoc] using
      residualCPQFourPrefix_labels_perm q large
  have suffixPermutation :
      (suffix.map (fun value => value + 9)).Perm middle := by
    have mapped :=
      (exactRange_perm_canonical suffixExact).map (fun value => value + 9)
    rw [canonicalRange_map_add] at mapped
    simpa [middle, Nat.add_comm] using mapped
  have separated :
      (assembleResidualCPQFourNormalized q suffix).Perm
        (([0] ++ low ++ high ++ outlier) ++ middle) := by
    exact prefixPermutation.append suffixPermutation
  have reordered :
      (([0] ++ low ++ high ++ outlier) ++ middle).Perm
        ([0] ++ low ++ middle ++ high ++ outlier) := by
    have moveMiddle :
        (high ++ outlier ++ middle).Perm (middle ++ high ++ outlier) := by
      simpa [List.append_assoc] using
        (List.perm_append_comm (l₁ := high ++ outlier) (l₂ := middle))
    apply List.Perm.cons
    simpa [List.append_assoc] using moveMiddle.append_left low
  have lowMiddle : low ++ middle = canonicalRange 2 (q - 10) := by
    have start : 2 + 7 = 9 := by omega
    have count : 7 + (q - 17) = q - 10 := by omega
    simpa [low, middle, start, count] using
      canonicalRange_append 2 7 (q - 17)
  have allOrdinary :
      low ++ middle ++ high = canonicalRange 2 (q - 2) := by
    rw [lowMiddle]
    have start : 2 + (q - 10) = q - 8 := by omega
    have count : (q - 10) + 8 = q - 2 := by omega
    simpa [high, start, count] using
      canonicalRange_append 2 (q - 10) 8
  exact separated.trans <| reordered.trans <| by
    simp [outlier, allOrdinary]

theorem assembleResidualCPQFourQBlock_labels_perm
    (q : Nat) (large : 30 ≤ q) {suffix : List Nat}
    (suffixExact : ExactRange suffix 0 (q - 17)) :
    (assembleResidualCPQFourQBlock q suffix).Perm
      ([5] ++ canonicalRange 7 (q - 2) ++ [q + 9]) := by
  have mapped :=
    (assembleResidualCPQFourNormalized_labels_perm q large suffixExact).map
      (fun value => value + 5)
  simp only [List.map_append, List.map_singleton] at mapped
  rw [canonicalRange_map_add] at mapped
  simpa [assembleResidualCPQFourQBlock, Nat.add_comm,
    Nat.add_left_comm, Nat.add_assoc] using mapped

private theorem residualCPQFourPPattern_perm (a b : Nat) :
    [a, 4, b, 6].Perm [4, 6, a, b] := by
  calc
    [a, 4, b, 6] ~ 4 :: [a, b, 6] := by
      simpa using (List.perm_middle (l₁ := [a]) (l₂ := [b, 6]) (a := 4))
    _ ~ 4 :: 6 :: [a, b] := by
      apply List.Perm.cons
      simpa using (List.perm_middle (l₁ := [a, b]) (l₂ := []) (a := 6))

theorem residualCPQFour_assembled_labels_perm
    (q : Nat) (large : 30 ≤ q) {suffix : List Nat}
    (suffixExact : ExactRange suffix 0 (q - 17)) :
    (residualCPQFourPBlock q ++
      assembleResidualCPQFourQBlock q suffix).Perm
        (residualCPQLabels 4 q) := by
  let middle := canonicalRange 7 (q - 2)
  have pPermutation :
      (residualCPQFourPBlock q).Perm [4, 6, q + 5, q + 6] := by
    exact residualCPQFourPPattern_perm (q + 5) (q + 6)
  have qPermutation :
      (assembleResidualCPQFourQBlock q suffix).Perm
        ([5] ++ middle ++ [q + 9]) := by
    simpa [middle] using
      assembleResidualCPQFourQBlock_labels_perm q large suffixExact
  have separated := pPermutation.append qPermutation
  have moveFive :
      ([4, 6, q + 5, q + 6] ++ ([5] ++ middle ++ [q + 9])).Perm
        ([4, 5, 6, q + 5, q + 6] ++ middle ++ [q + 9]) := by
    apply List.Perm.cons
    simpa [List.append_assoc] using
      (List.perm_middle
        (l₁ := [6, q + 5, q + 6])
        (l₂ := middle ++ [q + 9]) (a := 5))
  have moveMiddle :
      ([4, 5, 6, q + 5, q + 6] ++ middle ++ [q + 9]).Perm
        ([4, 5, 6] ++ middle ++ [q + 5, q + 6] ++ [q + 9]) := by
    have swapped :
        ([q + 5, q + 6] ++ middle).Perm
          (middle ++ [q + 5, q + 6]) := List.perm_append_comm
    simpa [List.append_assoc] using
      (swapped.append_left [4, 5, 6]).append_right [q + 9]
  have ordinary :
      [4, 5, 6] ++ middle ++ [q + 5, q + 6] =
        canonicalRange 4 (q + 3) := by
    have first :
        [4, 5, 6] ++ middle = canonicalRange 4 (q + 1) := by
      change canonicalRange 4 3 ++ canonicalRange 7 (q - 2) = _
      have count : 3 + (q - 2) = q + 1 := by omega
      simpa [count] using canonicalRange_append 4 3 (q - 2)
    rw [first]
    change canonicalRange 4 (q + 1) ++ canonicalRange (q + 5) 2 = _
    have start : 4 + (q + 1) = q + 5 := by omega
    have count : q + 1 + 2 = q + 3 := by omega
    simpa [start, count] using canonicalRange_append 4 (q + 1) 2
  have totalCount : 4 + q - 1 = q + 3 := by omega
  have outlier : 4 + q + 5 = q + 9 := by omega
  have constructed := separated.trans (moveFive.trans moveMiddle)
  have normalized :
      ([4, 5, 6] ++ middle ++ [q + 5, q + 6] ++ [q + 9]) =
        canonicalRange 4 (q + 3) ++ [q + 9] := by
    rw [ordinary]
  have final := constructed.trans (List.Perm.of_eq normalized)
  simpa [residualCPQLabels, totalCount, outlier] using final

/-- Prefix-internal differences followed by the endpoint-12 suffix join. -/
def residualCPQFourTopDifferences (q : Nat) : List Nat :=
  [q - 2, q - 6, q - 9, q - 4, q - 3, q - 5,
    q - 7, q - 8, q - 10, q - 11, q - 12, q - 14,
    q - 15, q - 16, q - 13, q - 1, q - 17]

private def residualCPQFourTopDifferenceOffsets : List Nat :=
  [15, 11, 8, 13, 14, 12, 10, 9, 7, 6, 5, 3, 2, 1, 4, 16, 0]

private theorem residualCPQFourTopDifferenceOffsets_perm :
    residualCPQFourTopDifferenceOffsets.Perm (canonicalRange 0 17) := by
  exact List.isPerm_iff.mp rfl

theorem residualCPQFourTopDifferences_exact (q : Nat) (large : 30 ≤ q) :
    ExactRange (residualCPQFourTopDifferences q) (q - 17) 17 := by
  have mapped := residualCPQFourTopDifferenceOffsets_perm.map
    (fun offset => offset + (q - 17))
  rw [canonicalRange_map_add] at mapped
  have sourceIdentity :
      residualCPQFourTopDifferenceOffsets.map
          (fun offset => offset + (q - 17)) =
        residualCPQFourTopDifferences q := by
    simp [residualCPQFourTopDifferenceOffsets,
      residualCPQFourTopDifferences]
    all_goals omega
  rw [sourceIdentity] at mapped
  simpa [Nat.add_comm] using
    (exactRange_iff_perm_canonical.mpr mapped)

theorem assembleResidualCPQFourQBlock_differences
    (q : Nat) (large : 30 ≤ q) {suffix : List Nat}
    (startsAtTwelve : suffix.head? = some 12) :
    consecutiveAbsDifferences (assembleResidualCPQFourQBlock q suffix) =
      residualCPQFourTopDifferences q ++
        consecutiveAbsDifferences suffix := by
  rw [assembleResidualCPQFourQBlock,
    consecutiveAbsDifferences_map_add]
  cases suffix with
  | nil => simp at startsAtTwelve
  | cons first rest =>
      simp only [List.head?_cons, Option.some.injEq] at startsAtTwelve
      subst first
      simp only [assembleResidualCPQFourNormalized, List.map_cons]
      rw [residualCPQFourPrefix_eq_displayed]
      simp only [List.cons_append, List.nil_append,
        consecutiveAbsDifferences, consecutiveAbsDifferencesFrom]
      rw [consecutiveAbsDifferencesFrom_map_add]
      simp only [residualCPQFourTopDifferences, List.cons_append,
        List.nil_append]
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
      congr 1 <;> try omega
      congr 1 <;> try omega
      congr 1 <;> try omega
      congr 1 <;> try omega

theorem assembleResidualCPQFourQBlock_differences_exact
    (q : Nat) (large : 30 ≤ q) {suffix : List Nat}
    (suffixGraceful :
      IsEndpointTwelveGracefulPermutation (q - 17) suffix) :
    ExactRange
      (consecutiveAbsDifferences
        (assembleResidualCPQFourQBlock q suffix))
      1 (q - 1) := by
  have suffixExact :
      ExactRange (consecutiveAbsDifferences suffix) 1 (q - 18) := by
    have count : (q - 17) - 1 = q - 18 := by omega
    simpa [count] using suffixGraceful.2.2
  have topExact := residualCPQFourTopDifferences_exact q large
  have topStart : 1 + (q - 18) = q - 17 := by omega
  rw [← topStart] at topExact
  have ascending :
      ExactRange
        (consecutiveAbsDifferences suffix ++
          residualCPQFourTopDifferences q)
        1 ((q - 18) + 17) :=
    exactRange_append_consecutive suffixExact topExact
  have reordered :
      ExactRange
        (residualCPQFourTopDifferences q ++
          consecutiveAbsDifferences suffix)
        1 ((q - 18) + 17) :=
    exactRange_of_perm
      (List.perm_append_comm
        (l₁ := consecutiveAbsDifferences suffix)
        (l₂ := residualCPQFourTopDifferences q))
      ascending
  rw [assembleResidualCPQFourQBlock_differences q large suffixGraceful.1]
  have total : (q - 18) + 17 = q - 1 := by omega
  simpa [total] using reordered

theorem pathDifferences_map_add_of_head
    (shift first : Nat) {values : List Nat}
    (startsAt : values.head? = some first) :
    pathDifferences 0 (values.map (fun value => value + shift)) =
      (first + shift) :: consecutiveAbsDifferences values := by
  cases values with
  | nil => simp at startsAt
  | cons head tail =>
      simp only [List.head?_cons, Option.some.injEq] at startsAt
      subst head
      simp only [List.map_cons, pathDifferences, consecutiveAbsDifferences]
      rw [pathDifferences_eq_consecutiveAbsDifferencesFrom]
      rw [consecutiveAbsDifferencesFrom_map_add]
      simp [absDiff]

theorem assembleResidualCPQFourNormalized_head (q : Nat) (suffix : List Nat) :
    (assembleResidualCPQFourNormalized q suffix).head? = some (q - 2) := by
  rfl

theorem assembleResidualCPQFourQBlock_pathDifferences
    (q : Nat) (large : 30 ≤ q) (suffix : List Nat) :
    pathDifferences 0 (assembleResidualCPQFourQBlock q suffix) =
      (q + 3) ::
        consecutiveAbsDifferences (assembleResidualCPQFourQBlock q suffix) := by
  have translated := pathDifferences_map_add_of_head 5 (q - 2)
    (assembleResidualCPQFourNormalized_head q suffix)
  have first : q - 2 + 5 = q + 3 := by omega
  simpa [assembleResidualCPQFourQBlock, first,
    consecutiveAbsDifferences_map_add] using translated

private theorem residualCPQFourDifferencePattern_perm
    (h0 h1 h2 h3 outlier : Nat) :
    [outlier, h1, h2, h0, h3].Perm [h0, h1, h2, h3, outlier] := by
  calc
    [outlier, h1, h2, h0, h3] ~
        h0 :: [outlier, h1, h2, h3] := by
      simpa using (List.perm_middle
        (l₁ := [outlier, h1, h2]) (l₂ := [h3]) (a := h0))
    _ ~ h0 :: h1 :: [outlier, h2, h3] := by
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [outlier]) (l₂ := [h2, h3]) (a := h1))
    _ ~ h0 :: h1 :: h2 :: [outlier, h3] := by
      apply List.Perm.cons
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [outlier]) (l₂ := [h3]) (a := h2))
    _ ~ h0 :: h1 :: h2 :: h3 :: [outlier] := by
      apply List.Perm.cons
      apply List.Perm.cons
      apply List.Perm.cons
      simpa using (List.perm_middle
        (l₁ := [outlier]) (l₂ := []) (a := h3))

theorem residualCPQFour_assembled_differences_perm
    (q : Nat) (large : 30 ≤ q) {suffix : List Nat}
    (suffixGraceful :
      IsEndpointTwelveGracefulPermutation (q - 17) suffix) :
    (pathDifferences 0 (residualCPQFourPBlock q) ++
      pathDifferences 0
        (assembleResidualCPQFourQBlock q suffix)).Perm
      (residualCPQDifferences 4 q) := by
  have pPath :
      pathDifferences 0 (residualCPQFourPBlock q) =
        [q + 5, q + 1, q + 2, q] := by
    simp [residualCPQFourPBlock, pathDifferences, absDiff]
    all_goals omega
  have qPath := assembleResidualCPQFourQBlock_pathDifferences q large suffix
  have internalExact :=
    assembleResidualCPQFourQBlock_differences_exact
      q large suffixGraceful
  have internalPermutation := exactRange_perm_canonical internalExact
  rw [pPath, qPath]
  have fixedPermutation :
      [q + 5, q + 1, q + 2, q, q + 3].Perm
        [q, q + 1, q + 2, q + 3, q + 5] :=
    residualCPQFourDifferencePattern_perm
      q (q + 1) (q + 2) (q + 3) (q + 5)
  have separated := fixedPermutation.append internalPermutation
  have moved :
      ([q, q + 1, q + 2, q + 3, q + 5] ++
          canonicalRange 1 (q - 1)).Perm
        (canonicalRange 1 (q - 1) ++
          [q, q + 1, q + 2, q + 3, q + 5]) :=
    List.perm_append_comm
  have lowHigh :
      canonicalRange 1 (q - 1) ++ [q, q + 1, q + 2, q + 3] =
        canonicalRange 1 (q + 3) := by
    change canonicalRange 1 (q - 1) ++ canonicalRange q 4 = _
    have start : 1 + (q - 1) = q := by omega
    have count : (q - 1) + 4 = q + 3 := by omega
    simpa [start, count] using canonicalRange_append 1 (q - 1) 4
  have targetIdentity :
      canonicalRange 1 (q - 1) ++
          [q, q + 1, q + 2, q + 3, q + 5] =
        residualCPQDifferences 4 q := by
    rw [show canonicalRange 1 (q - 1) ++
        [q, q + 1, q + 2, q + 3, q + 5] =
      (canonicalRange 1 (q - 1) ++ [q, q + 1, q + 2, q + 3]) ++
        [q + 5] by simp]
    rw [lowHigh]
    have count : 4 + q - 1 = q + 3 := by omega
    have outlier : 4 + q + 1 = q + 5 := by omega
    simp [residualCPQDifferences, count, outlier]
  exact separated.trans <| moved.trans <| List.Perm.of_eq targetIdentity

/-- The complete symbolic `q ≥ 30` witness from an endpoint-12 suffix. -/
theorem assembleResidualCPQFour_isWitness
    (q : Nat) (large : 30 ≤ q) {suffix : List Nat}
    (suffixGraceful :
      IsEndpointTwelveGracefulPermutation (q - 17) suffix) :
    IsResidualCPQWitness 4 q
      (residualCPQFourPBlock q)
      (assembleResidualCPQFourQBlock q suffix) := by
  refine ⟨rfl, ?_, ?_, ?_⟩
  · have suffixLength : suffix.length = q - 17 := suffixGraceful.2.1.1
    simp [assembleResidualCPQFourQBlock,
      assembleResidualCPQFourNormalized, residualCPQFourPrefix,
      pairSequence_length, suffixLength]
    omega
  · exact residualCPQFour_assembled_labels_perm
      q large suffixGraceful.2.1
  · exact residualCPQFour_assembled_differences_perm
      q large suffixGraceful

theorem residualCPQ_four_of_endpointTwelve
    (q : Nat) (large : 30 ≤ q) {suffix : List Nat}
    (suffixGraceful :
      IsEndpointTwelveGracefulPermutation (q - 17) suffix) :
    ResidualCPQ 4 q :=
  ⟨residualCPQFourPBlock q,
    assembleResidualCPQFourQBlock q suffix,
    assembleResidualCPQFour_isWitness q large suffixGraceful⟩

/--
The complete `p=4` ray.  Only `q ≥ 30` consumes the explicitly named
endpoint-12 family; the twenty-six lower cases are closed by certificates.
-/
theorem residualCPQ_four_all_of_endpointTwelveFamily
    (family : EndpointTwelveGracefulFamily)
    (q : Nat) (atLeastFour : 4 ≤ q) : ResidualCPQ 4 q := by
  by_cases base : q ≤ 29
  · exact residualCPQ_four_through_twentyNine q atLeastFour base
  have large : 30 ≤ q := by omega
  have suffixLong : 13 ≤ q - 17 := by omega
  obtain ⟨suffix, suffixGraceful⟩ := family (q - 17) suffixLong
  exact residualCPQ_four_of_endpointTwelve q large suffixGraceful

/-- The `S(2,2,2,4,q)` profile, retaining its sorted-order proof. -/
def s2224q (q : Nat) (atLeastFour : 4 ≤ q) : FiveArmSpider :=
  s222pq 4 q (by decide) atLeastFour

/-- The whole `p=4` spider slice follows through the exact `C → spider` bridge. -/
theorem endpointTwelveFamily_implies_all_s2224q_hubZero
    (family : EndpointTwelveGracefulFamily)
    (q : Nat) (atLeastFour : 4 ≤ q) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (s2224q q atLeastFour) certificate := by
  exact residualCPQ_implies_exists_s222pq_hubZero
    4 q (by decide) atLeastFour
      (residualCPQ_four_all_of_endpointTwelveFamily family q atLeastFour)

end ProofGraphSpiderUniversal
