import ProofGraphSpiderUniversal.WaleckiCuts

/-!
# The top-five rooted path-cover reduction

This module formalizes the proof-level reduction isolated by the round-five
five-arm core discovery node.  It does not assert that the path cover exists
for every five-arm spider.  Rather, it defines the stronger path-cover data,
turns any such data into the project's deterministic certificate, and proves
that the certificate is hub-zero graceful.

The five heads are constrained only as a set (implemented by `List.Perm`): no
head is assigned to a particular arm.  All subtraction bounds used by the
normal form follow from the existing assumption that every arm has length at
least two.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Exact path-cover data -/

/-- The labels at the five path roots, in arm-block order. -/
def fiveBlockHeads (block0 block1 block2 block3 block4 : List Nat) : List Nat :=
  [natAt block0 0, natAt block1 0, natAt block2 0,
    natAt block3 0, natAt block4 0]

/-- The five lists of within-block consecutive differences. -/
def fiveBlockInternalDifferences
    (block0 block1 block2 block3 block4 : List Nat) : List (List Nat) :=
  [consecutiveAbsDifferences block0, consecutiveAbsDifferences block1,
    consecutiveAbsDifferences block2, consecutiveAbsDifferences block3,
    consecutiveAbsDifferences block4]

/--
Concrete witness for the stronger rooted-path-cover normal form.

The blocks are ordered by the project's existing arm order.  Their flattening
uses every nonzero label exactly once; their heads are, in arbitrary order,
exactly the five largest labels; and their internal edges use exactly the
remaining differences.
-/
structure TopFivePathCoverData (spider : FiveArmSpider) where
  block0 : List Nat
  block1 : List Nat
  block2 : List Nat
  block3 : List Nat
  block4 : List Nat
  length0 : block0.length = spider.l0
  length1 : block1.length = spider.l1
  length2 : block2.length = spider.l2
  length3 : block3.length = spider.l3
  length4 : block4.length = spider.l4
  labelsPerm :
    [block0, block1, block2, block3, block4].flatten.Perm
      (canonicalRange 1 spider.edgeCount)
  headsPerm :
    (fiveBlockHeads block0 block1 block2 block3 block4).Perm
      (canonicalRange (spider.edgeCount - 4) 5)
  internalDifferencesPerm :
    (fiveBlockInternalDifferences block0 block1 block2 block3 block4).flatten.Perm
      (canonicalRange 1 (spider.edgeCount - 5))

/-- Existence form of the exact top-five rooted path-cover statement. -/
def TopFivePathCover (spider : FiveArmSpider) : Prop :=
  Nonempty (TopFivePathCoverData spider)

/-- The deterministic hub-first, contiguous-arm certificate encoded by a
path-cover witness. -/
def TopFivePathCoverData.certificate {spider : FiveArmSpider}
    (cover : TopFivePathCoverData spider) : GracefulCertificate :=
  fiveBlockCertificate cover.block0 cover.block1 cover.block2 cover.block3
    cover.block4

/-! ## Arithmetic and list-shape lemmas -/

/-- Five arms of length at least two have at least ten edges. -/
theorem fiveArm_edgeCount_atLeastTen (spider : FiveArmSpider) :
    10 ≤ spider.edgeCount := by
  have h0 := spider.l0_nontrivial
  have h1 := spider.l1_nontrivial
  have h2 := spider.l2_nontrivial
  have h3 := spider.l3_nontrivial
  have h4 := spider.l4_nontrivial
  simp only [FiveArmSpider.edgeCount, FiveArmSpider.armLengths, List.sum_cons,
    List.sum_nil, Nat.add_zero]
  omega

private theorem pathDifferences_zero_eq_head_cons_internal
    {block : List Nat} (nonempty : block ≠ []) :
    pathDifferences 0 block =
      natAt block 0 :: consecutiveAbsDifferences block := by
  cases block with
  | nil => exact (nonempty rfl).elim
  | cons head tail =>
      simp [pathDifferences, consecutiveAbsDifferences, natAt, absDiff,
        pathDifferences_eq_consecutiveAbsDifferencesFrom]

private theorem fivePathDifferences_eq_interleave
    (block0 block1 block2 block3 block4 : List Nat)
    (nonempty0 : block0 ≠ []) (nonempty1 : block1 ≠ [])
    (nonempty2 : block2 ≠ []) (nonempty3 : block3 ≠ [])
    (nonempty4 : block4 ≠ []) :
    [pathDifferences 0 block0, pathDifferences 0 block1,
      pathDifferences 0 block2, pathDifferences 0 block3,
      pathDifferences 0 block4].flatten =
      interleaveHeads (fiveBlockHeads block0 block1 block2 block3 block4)
        (fiveBlockInternalDifferences block0 block1 block2 block3 block4) := by
  rw [pathDifferences_zero_eq_head_cons_internal nonempty0,
    pathDifferences_zero_eq_head_cons_internal nonempty1,
    pathDifferences_zero_eq_head_cons_internal nonempty2,
    pathDifferences_zero_eq_head_cons_internal nonempty3,
    pathDifferences_zero_eq_head_cons_internal nonempty4]
  simp [fiveBlockHeads, fiveBlockInternalDifferences, interleaveHeads]

private theorem topFiveCanonicalRanges_join (spider : FiveArmSpider) :
    canonicalRange 1 (spider.edgeCount - 5) ++
        canonicalRange (spider.edgeCount - 4) 5 =
      canonicalRange 1 spider.edgeCount := by
  have lowerBound := fiveArm_edgeCount_atLeastTen spider
  have joined := canonicalRange_append 1 (spider.edgeCount - 5) 5
  simpa [show 1 + (spider.edgeCount - 5) = spider.edgeCount - 4 by omega,
    show spider.edgeCount - 5 + 5 = spider.edgeCount by omega] using joined

/-! ## Soundness bridge -/

/-- The five hub-edge differences followed by all internal differences are
exactly `1,...,M`, irrespective of which arm receives which top label. -/
theorem TopFivePathCoverData.pathDifferencesPerm
    {spider : FiveArmSpider} (cover : TopFivePathCoverData spider) :
    [pathDifferences 0 cover.block0, pathDifferences 0 cover.block1,
      pathDifferences 0 cover.block2, pathDifferences 0 cover.block3,
      pathDifferences 0 cover.block4].flatten.Perm
        (canonicalRange 1 spider.edgeCount) := by
  have nonempty0 : cover.block0 ≠ [] := by
    intro empty
    have length0 := cover.length0
    rw [empty] at length0
    simp at length0
    have lower := spider.l0_nontrivial
    omega
  have nonempty1 : cover.block1 ≠ [] := by
    intro empty
    have length1 := cover.length1
    rw [empty] at length1
    simp at length1
    have lower := spider.l1_nontrivial
    omega
  have nonempty2 : cover.block2 ≠ [] := by
    intro empty
    have length2 := cover.length2
    rw [empty] at length2
    simp at length2
    have lower := spider.l2_nontrivial
    omega
  have nonempty3 : cover.block3 ≠ [] := by
    intro empty
    have length3 := cover.length3
    rw [empty] at length3
    simp at length3
    have lower := spider.l3_nontrivial
    omega
  have nonempty4 : cover.block4 ≠ [] := by
    intro empty
    have length4 := cover.length4
    rw [empty] at length4
    simp at length4
    have lower := spider.l4_nontrivial
    omega
  rw [fivePathDifferences_eq_interleave cover.block0 cover.block1
    cover.block2 cover.block3 cover.block4 nonempty0 nonempty1 nonempty2
    nonempty3 nonempty4]
  have separated := interleaveHeads_perm
    (fiveBlockHeads cover.block0 cover.block1 cover.block2 cover.block3
      cover.block4)
    (fiveBlockInternalDifferences cover.block0 cover.block1 cover.block2
      cover.block3 cover.block4) (by rfl)
  have ranged := cover.headsPerm.append cover.internalDifferencesPerm
  have swapped :
      (canonicalRange (spider.edgeCount - 4) 5 ++
          canonicalRange 1 (spider.edgeCount - 5)).Perm
        (canonicalRange 1 (spider.edgeCount - 5) ++
          canonicalRange (spider.edgeCount - 4) 5) :=
    List.perm_append_comm
  exact separated.trans <| ranged.trans <| swapped.trans <|
    List.Perm.of_eq (topFiveCanonicalRanges_join spider)

/-- Every exact top-five path cover yields a hub-zero graceful certificate in
the existing deterministic numeric vertex and edge order. -/
theorem TopFivePathCoverData.isHubZeroGraceful
    {spider : FiveArmSpider} (cover : TopFivePathCoverData spider) :
    IsHubZeroGraceful spider cover.certificate := by
  simpa [TopFivePathCoverData.certificate] using
    fiveBlockCertificate_hubZero spider cover.block0 cover.block1 cover.block2
      cover.block3 cover.block4 cover.length0 cover.length1 cover.length2
      cover.length3 cover.length4 cover.labelsPerm cover.pathDifferencesPerm

/-- The proof-level reduction: existence of the stronger rooted path cover
implies existence of a hub-zero graceful labeling. -/
theorem topFivePathCover_implies_hubZeroGraceful
    {spider : FiveArmSpider} (cover : TopFivePathCover spider) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful spider certificate := by
  rcases cover with ⟨data⟩
  exact ⟨data.certificate, data.isHubZeroGraceful⟩

/-! ## Converse inside the exact five-block representation -/

/--
Once the five block lengths, the nonzero vertex-label permutation, and the
top-five head set are fixed, the path-cover difference condition is equivalent
to hub-zero gracefulness of the corresponding deterministic certificate.

This is the converse claimed only inside the normal form.  It is not an
existence theorem: all block data and the top-five-head hypothesis remain
explicit inputs.
-/
theorem fiveBlock_internalDifferences_perm_iff_hubZeroGraceful
    {spider : FiveArmSpider}
    {block0 block1 block2 block3 block4 : List Nat}
    (length0 : block0.length = spider.l0)
    (length1 : block1.length = spider.l1)
    (length2 : block2.length = spider.l2)
    (length3 : block3.length = spider.l3)
    (length4 : block4.length = spider.l4)
    (labelsPerm :
      [block0, block1, block2, block3, block4].flatten.Perm
        (canonicalRange 1 spider.edgeCount))
    (headsPerm :
      (fiveBlockHeads block0 block1 block2 block3 block4).Perm
        (canonicalRange (spider.edgeCount - 4) 5)) :
    (fiveBlockInternalDifferences block0 block1 block2 block3 block4).flatten.Perm
        (canonicalRange 1 (spider.edgeCount - 5)) ↔
      IsHubZeroGraceful spider
        (fiveBlockCertificate block0 block1 block2 block3 block4) := by
  constructor
  · intro internalDifferencesPerm
    let cover : TopFivePathCoverData spider := {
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
      labelsPerm := labelsPerm
      headsPerm := headsPerm
      internalDifferencesPerm := internalDifferencesPerm
    }
    simpa [cover, TopFivePathCoverData.certificate] using
      cover.isHubZeroGraceful
  · intro graceful
    have nonempty0 : block0 ≠ [] := by
      intro empty
      have equation := length0
      rw [empty] at equation
      simp at equation
      have lower := spider.l0_nontrivial
      omega
    have nonempty1 : block1 ≠ [] := by
      intro empty
      have equation := length1
      rw [empty] at equation
      simp at equation
      have lower := spider.l1_nontrivial
      omega
    have nonempty2 : block2 ≠ [] := by
      intro empty
      have equation := length2
      rw [empty] at equation
      simp at equation
      have lower := spider.l2_nontrivial
      omega
    have nonempty3 : block3 ≠ [] := by
      intro empty
      have equation := length3
      rw [empty] at equation
      simp at equation
      have lower := spider.l3_nontrivial
      omega
    have nonempty4 : block4 ≠ [] := by
      intro empty
      have equation := length4
      rw [empty] at equation
      simp at equation
      have lower := spider.l4_nontrivial
      omega
    have edgeExact := graceful.2.2
    rw [fiveBlockCertificate_edgeDifferences spider block0 block1 block2
      block3 block4 length0 length1 length2 length3 length4] at edgeExact
    have fullPermutation :
        [pathDifferences 0 block0, pathDifferences 0 block1,
          pathDifferences 0 block2, pathDifferences 0 block3,
          pathDifferences 0 block4].flatten.Perm
            (canonicalRange 1 spider.edgeCount) := by
      simpa [List.append_assoc] using exactRange_perm_canonical edgeExact
    rw [fivePathDifferences_eq_interleave block0 block1 block2 block3 block4
      nonempty0 nonempty1 nonempty2 nonempty3 nonempty4] at fullPermutation
    have separated := interleaveHeads_perm
      (fiveBlockHeads block0 block1 block2 block3 block4)
      (fiveBlockInternalDifferences block0 block1 block2 block3 block4)
      (by rfl)
    have organized :
        (fiveBlockHeads block0 block1 block2 block3 block4 ++
          (fiveBlockInternalDifferences block0 block1 block2 block3
            block4).flatten).Perm
          (canonicalRange 1 spider.edgeCount) :=
      separated.symm.trans fullPermutation
    have canonicalToTopThenInternal :
        (canonicalRange 1 spider.edgeCount).Perm
          (canonicalRange (spider.edgeCount - 4) 5 ++
            canonicalRange 1 (spider.edgeCount - 5)) := by
      exact (List.Perm.of_eq (topFiveCanonicalRanges_join spider).symm).trans
        List.perm_append_comm
    have whole := organized.trans canonicalToTopThenInternal
    apply List.perm_iff_count.mpr
    intro value
    have wholeCount := whole.count_eq value
    have headCount := headsPerm.count_eq value
    simp only [List.count_append] at wholeCount
    omega

/-! ## Three finite representation probes from the discovery report -/

def topFiveCoreSpider14 : FiveArmSpider where
  l0 := 2
  l1 := 2
  l2 := 3
  l3 := 3
  l4 := 4
  l0_nontrivial := by decide
  l1_nontrivial := by decide
  l2_nontrivial := by decide
  l3_nontrivial := by decide
  l4_nontrivial := by decide
  ordered01 := by decide
  ordered12 := by decide
  ordered23 := by decide
  ordered34 := by decide

def topFiveCoreCover14 : TopFivePathCoverData topFiveCoreSpider14 where
  block0 := [12, 8]
  block1 := [10, 1]
  block2 := [14, 9, 2]
  block3 := [11, 3, 6]
  block4 := [13, 7, 5, 4]
  length0 := by decide
  length1 := by decide
  length2 := by decide
  length3 := by decide
  length4 := by decide
  labelsPerm := by decide
  headsPerm := by decide
  internalDifferencesPerm := by decide

theorem topFiveCoreCover14_hubZeroGraceful :
    IsHubZeroGraceful topFiveCoreSpider14 topFiveCoreCover14.certificate :=
  topFiveCoreCover14.isHubZeroGraceful

def topFiveCoreSpider25 : FiveArmSpider where
  l0 := 3
  l1 := 4
  l2 := 5
  l3 := 6
  l4 := 7
  l0_nontrivial := by decide
  l1_nontrivial := by decide
  l2_nontrivial := by decide
  l3_nontrivial := by decide
  l4_nontrivial := by decide
  ordered01 := by decide
  ordered12 := by decide
  ordered23 := by decide
  ordered34 := by decide

def topFiveCoreCover25 : TopFivePathCoverData topFiveCoreSpider25 where
  block0 := [22, 8, 10]
  block1 := [23, 13, 14, 7]
  block2 := [25, 17, 4, 16, 5]
  block3 := [24, 15, 11, 6, 12, 9]
  block4 := [21, 1, 20, 2, 19, 3, 18]
  length0 := by decide
  length1 := by decide
  length2 := by decide
  length3 := by decide
  length4 := by decide
  labelsPerm := by decide
  headsPerm := by decide
  internalDifferencesPerm := by decide

theorem topFiveCoreCover25_hubZeroGraceful :
    IsHubZeroGraceful topFiveCoreSpider25 topFiveCoreCover25.certificate :=
  topFiveCoreCover25.isHubZeroGraceful

def topFiveCoreSpider30 : FiveArmSpider where
  l0 := 5
  l1 := 6
  l2 := 6
  l3 := 6
  l4 := 7
  l0_nontrivial := by decide
  l1_nontrivial := by decide
  l2_nontrivial := by decide
  l3_nontrivial := by decide
  l4_nontrivial := by decide
  ordered01 := by decide
  ordered12 := by decide
  ordered23 := by decide
  ordered34 := by decide

def topFiveCoreCover30 : TopFivePathCoverData topFiveCoreSpider30 where
  block0 := [28, 14, 11, 15, 9]
  block1 := [30, 22, 4, 21, 5, 20]
  block2 := [29, 19, 6, 18, 7, 16]
  block3 := [27, 8, 13, 12, 10, 17]
  block4 := [26, 1, 25, 2, 24, 3, 23]
  length0 := by decide
  length1 := by decide
  length2 := by decide
  length3 := by decide
  length4 := by decide
  labelsPerm := by decide
  headsPerm := by decide
  internalDifferencesPerm := by decide

theorem topFiveCoreCover30_hubZeroGraceful :
    IsHubZeroGraceful topFiveCoreSpider30 topFiveCoreCover30.certificate :=
  topFiveCoreCover30.isHubZeroGraceful

end ProofGraphSpiderUniversal
