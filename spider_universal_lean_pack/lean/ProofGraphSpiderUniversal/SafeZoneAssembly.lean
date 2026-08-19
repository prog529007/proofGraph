import ProofGraphSpiderUniversal.SafeZoneArithmetic

/-!
# Generic Safe-Zone assembly layer

This module isolates the representation proof from the parity construction.
`IsValidSafeZoneCandidate` asks only for canonical Safe-Zone arithmetic.  The
main theorem then proves that such a candidate assembles *every* hub-zero
residual certificate, including arbitrary permutations of its labels.

No theorem in this file constructs a valid candidate for every spider, so the
campaign's `SafeZoneAssemblyObligation` is intentionally still open here.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Exact-range concatenation -/

theorem canonicalRange_append_adjacent (start leftCount rightCount : Nat) :
    canonicalRange start leftCount ++
        canonicalRange (start + leftCount) rightCount =
      canonicalRange start (leftCount + rightCount) := by
  simp only [canonicalRange, ← List.range'_eq_map_range]
  symm
  apply (List.range'_eq_append_iff).2
  refine ⟨leftCount, by omega, rfl, ?_⟩
  simp

theorem exactRange_append_adjacent {left right : List Nat}
    {start leftCount rightCount : Nat}
    (leftExact : ExactRange left start leftCount)
    (rightExact : ExactRange right (start + leftCount) rightCount) :
    ExactRange (left ++ right) start (leftCount + rightCount) := by
  have permutation :=
    (exactRange_perm_canonical leftExact).append
      (exactRange_perm_canonical rightExact)
  rw [canonicalRange_append_adjacent] at permutation
  exact exactRange_of_perm permutation.symm
    (canonicalRange_exact start (leftCount + rightCount))

/-! ## Total lookup through the two list operations used by assembly -/

theorem natAt_append_left {left right : List Nat} {index : Nat}
    (bounded : index < left.length) :
    natAt (left ++ right) index = natAt left index := by
  induction left generalizing index with
  | nil => simp at bounded
  | cons head tail inductionHypothesis =>
      cases index with
      | zero => rfl
      | succ index =>
          simp only [List.length_cons, Nat.succ_lt_succ_iff] at bounded
          simpa [natAt] using inductionHypothesis bounded

theorem natAt_append_right (left right : List Nat) (index : Nat) :
    natAt (left ++ right) (left.length + index) = natAt right index := by
  induction left with
  | nil => simp
  | cons head tail inductionHypothesis =>
      simpa [natAt, Nat.succ_add] using inductionHypothesis

theorem natAt_map {values : List Nat} {index : Nat} (function : Nat → Nat)
    (bounded : index < values.length) :
    natAt (values.map function) index = function (natAt values index) := by
  induction values generalizing index with
  | nil => simp at bounded
  | cons head tail inductionHypothesis =>
      cases index with
      | zero => rfl
      | succ index =>
          simp only [List.length_cons, Nat.succ_lt_succ_iff] at bounded
          simpa [natAt] using inductionHypothesis bounded

theorem natAt_mem {values : List Nat} {index : Nat}
    (bounded : index < values.length) : natAt values index ∈ values := by
  induction values generalizing index with
  | nil => simp at bounded
  | cons head tail inductionHypothesis =>
      cases index with
      | zero => exact List.mem_cons_self
      | succ index =>
          simp only [List.length_cons, Nat.succ_lt_succ_iff] at bounded
          exact List.mem_cons_of_mem head (inductionHypothesis bounded)

theorem natAt_zero_of_head?_eq_some {values : List Nat} {value : Nat}
    (head : values.head? = some value) : natAt values 0 = value := by
  cases values with
  | nil => simp at head
  | cons first rest =>
      simp only [List.head?_cons, Option.some.injEq] at head
      simpa [natAt] using head

/-! ## Endpoint bounds for the frozen residual graph -/

theorem armEdges_endpoint_bounds {start length : Nat} {edge : Nat × Nat}
    (member : edge ∈ armEdges start length) :
    edge.1 < start + length ∧ edge.2 < start + length := by
  cases length with
  | zero => simp [armEdges] at member
  | succ tailLength =>
      simp only [armEdges, List.mem_cons, List.mem_map, List.mem_range] at member
      rcases member with rfl | ⟨offset, offsetLt, rfl⟩
      · simp
        omega
      · simp
        omega

theorem fiveArmEdges_endpoint_bounds (spider : FiveArmSpider)
    {edge : Nat × Nat} (member : edge ∈ spider.edges) :
    edge.1 < spider.vertexCount ∧ edge.2 < spider.vertexCount := by
  simp only [FiveArmSpider.edges, List.mem_append] at member
  rcases member with member | member
  · rcases member with member | member
    · rcases member with member | member
      · rcases member with member | member
        · have bounds := armEdges_endpoint_bounds member
          simp [FiveArmSpider.vertexCount, FiveArmSpider.edgeCount,
            FiveArmSpider.armLengths]
          omega
        · have bounds := armEdges_endpoint_bounds member
          simp [FiveArmSpider.vertexCount, FiveArmSpider.edgeCount,
            FiveArmSpider.armLengths]
          omega
      · have bounds := armEdges_endpoint_bounds member
        simp [FiveArmSpider.vertexCount, FiveArmSpider.edgeCount,
          FiveArmSpider.armLengths]
        omega
    · have bounds := armEdges_endpoint_bounds member
      simp [FiveArmSpider.vertexCount, FiveArmSpider.edgeCount,
        FiveArmSpider.armLengths]
      omega
  · have bounds := armEdges_endpoint_bounds member
    simp [FiveArmSpider.vertexCount, FiveArmSpider.edgeCount,
      FiveArmSpider.armLengths]
    omega

/-! ## Candidate validity and representation transport -/

def canonicalResidualLabels (spider : SixArmSpider)
    (candidate : SafeZoneCandidate spider) : List Nat :=
  (canonicalRange 0 (residualFive spider).vertexCount).map
    (transportResidualLabel candidate.side candidate.hubLabel)

def canonicalAssemblyLabels (spider : SixArmSpider)
    (candidate : SafeZoneCandidate spider) : List Nat :=
  canonicalResidualLabels spider candidate ++ candidate.primaryArmLabels

def canonicalPrimaryDifferences (spider : SixArmSpider)
    (candidate : SafeZoneCandidate spider) : List Nat :=
  (armEdges (residualFive spider).vertexCount spider.l5).map
    (edgeDifference (canonicalAssemblyLabels spider candidate))

/--
The arithmetic contract for a concrete Safe-Zone candidate.  All lists in
the two exact-range fields are canonical and computable from the candidate;
there is no quantification over residual certificates hidden in this type.
-/
structure IsValidSafeZoneCandidate (spider : SixArmSpider)
    (candidate : SafeZoneCandidate spider) : Prop where
  primaryLength : candidate.primaryArmLabels.length = spider.l5
  transportPreservesDifference :
    ∀ left right : Nat,
      left ≤ (residualFive spider).edgeCount →
      right ≤ (residualFive spider).edgeCount →
      absDiff
          (transportResidualLabel candidate.side candidate.hubLabel left)
          (transportResidualLabel candidate.side candidate.hubLabel right) =
        absDiff left right
  assembledCanonicalLabels :
    ExactRange (canonicalAssemblyLabels spider candidate)
      0 spider.vertexCount
  primaryDifferences :
    ExactRange (canonicalPrimaryDifferences spider candidate)
      ((residualFive spider).edgeCount + 1) spider.l5

theorem residualEdgeDifferences_transport
    (spider : FiveArmSpider) (labels suffix : List Nat)
    (function : Nat → Nat)
    (labelsExact : ExactRange labels 0 spider.vertexCount)
    (preservesDifference :
      ∀ left right : Nat, left ≤ spider.edgeCount → right ≤ spider.edgeCount →
        absDiff (function left) (function right) = absDiff left right) :
    spider.edges.map (edgeDifference (labels.map function ++ suffix)) =
      spider.edges.map (edgeDifference labels) := by
  apply List.map_congr_left
  intro edge edgeMember
  have bounds := fiveArmEdges_endpoint_bounds spider edgeMember
  have labelsLength : labels.length = spider.vertexCount := labelsExact.1
  have leftMember : natAt labels edge.1 ∈ labels :=
    natAt_mem (labelsLength ▸ bounds.1)
  have rightMember : natAt labels edge.2 ∈ labels :=
    natAt_mem (labelsLength ▸ bounds.2)
  have leftLe : natAt labels edge.1 ≤ spider.edgeCount := by
    have := exactRange_zero_value_le labelsExact leftMember
    simp [FiveArmSpider.vertexCount] at this
    exact Nat.lt_succ_iff.mp this
  have rightLe : natAt labels edge.2 ≤ spider.edgeCount := by
    have := exactRange_zero_value_le labelsExact rightMember
    simp [FiveArmSpider.vertexCount] at this
    exact Nat.lt_succ_iff.mp this
  unfold edgeDifference
  rw [natAt_append_left, natAt_append_left]
  · rw [natAt_map function (labelsLength ▸ bounds.1),
      natAt_map function (labelsLength ▸ bounds.2)]
    exact preservesDifference _ _ leftLe rightLe
  · simpa [labelsLength] using bounds.2
  · simpa [labelsLength] using bounds.1

theorem primaryDifferences_prefix_independent
    {leftPrefix rightPrefix suffix : List Nat} {start length : Nat}
    (startPositive : 0 < start)
    (leftLength : leftPrefix.length = start)
    (rightLength : rightPrefix.length = start)
    (sameHub : natAt leftPrefix 0 = natAt rightPrefix 0) :
    (armEdges start length).map
        (edgeDifference (leftPrefix ++ suffix)) =
      (armEdges start length).map
        (edgeDifference (rightPrefix ++ suffix)) := by
  apply List.map_congr_left
  intro edge edgeMember
  cases length with
  | zero => simp [armEdges] at edgeMember
  | succ tailLength =>
      simp only [armEdges, List.mem_cons, List.mem_map, List.mem_range]
        at edgeMember
      rcases edgeMember with rfl | ⟨offset, offsetLt, rfl⟩
      · unfold edgeDifference
        have leftZero : natAt (leftPrefix ++ suffix) 0 =
            natAt leftPrefix 0 :=
          natAt_append_left (by simpa [leftLength] using startPositive)
        have rightZero : natAt (rightPrefix ++ suffix) 0 =
            natAt rightPrefix 0 :=
          natAt_append_left (by simpa [rightLength] using startPositive)
        have leftStart : natAt (leftPrefix ++ suffix) start =
            natAt suffix 0 := by
          simpa [leftLength] using natAt_append_right leftPrefix suffix 0
        have rightStart : natAt (rightPrefix ++ suffix) start =
            natAt suffix 0 := by
          simpa [rightLength] using natAt_append_right rightPrefix suffix 0
        rw [leftZero, rightZero, leftStart, rightStart, sameHub]
      · unfold edgeDifference
        have leftAt : natAt (leftPrefix ++ suffix) (start + offset) =
            natAt suffix offset := by
          simpa [leftLength] using natAt_append_right leftPrefix suffix offset
        have leftNext :
            natAt (leftPrefix ++ suffix) (start + offset + 1) =
              natAt suffix (offset + 1) := by
          simpa [leftLength, Nat.add_assoc] using
            natAt_append_right leftPrefix suffix (offset + 1)
        have rightAt : natAt (rightPrefix ++ suffix) (start + offset) =
            natAt suffix offset := by
          simpa [rightLength] using natAt_append_right rightPrefix suffix offset
        have rightNext :
            natAt (rightPrefix ++ suffix) (start + offset + 1) =
              natAt suffix (offset + 1) := by
          simpa [rightLength, Nat.add_assoc] using
            natAt_append_right rightPrefix suffix (offset + 1)
        rw [leftAt, leftNext, rightAt, rightNext]

theorem canonicalResidualLabels_length (spider : SixArmSpider)
    (candidate : SafeZoneCandidate spider) :
    (canonicalResidualLabels spider candidate).length =
      (residualFive spider).vertexCount := by
  simp [canonicalResidualLabels, canonicalRange_length]

theorem natAt_canonicalRange_zero {count : Nat} (positive : 0 < count) :
    natAt (canonicalRange 0 count) 0 = 0 := by
  unfold canonicalRange
  rw [← List.range'_eq_map_range]
  cases count with
  | zero => omega
  | succ count => simp [List.range'_succ, natAt]

theorem canonicalResidualLabels_hub (spider : SixArmSpider)
    (candidate : SafeZoneCandidate spider) :
    natAt (canonicalResidualLabels spider candidate) 0 = candidate.hubLabel := by
  have positive : 0 < (residualFive spider).vertexCount := by
    simp [FiveArmSpider.vertexCount]
  unfold canonicalResidualLabels
  rw [natAt_map _]
  · rw [natAt_canonicalRange_zero positive]
    exact transport_zero _ _
  · simpa [canonicalRange_length] using positive

theorem mappedResidualLabels_hub {spider : SixArmSpider}
    (candidate : SafeZoneCandidate spider)
    (residual : GracefulCertificate)
    (hubZero : residual.labels.head? = some 0) :
    natAt
        (residual.labels.map
          (transportResidualLabel candidate.side candidate.hubLabel)) 0 =
      candidate.hubLabel := by
  have nonempty : 0 < residual.labels.length := by
    cases labelsEquation : residual.labels with
    | nil =>
        rw [labelsEquation] at hubZero
        change (none : Option Nat) = some 0 at hubZero
        cases hubZero
    | cons head tail =>
        exact Nat.zero_lt_succ _
  rw [natAt_map _ nonempty, natAt_zero_of_head?_eq_some hubZero]
  exact transport_zero _ _

/-!
Every valid canonical candidate assembles every valid hub-zero residual
witness.  This theorem closes the graph/list representation layer without
assuming that a parity candidate exists for every spider.
-/
theorem validSafeZoneCandidate_assembles {spider : SixArmSpider}
    {candidate : SafeZoneCandidate spider}
    (valid : IsValidSafeZoneCandidate spider candidate) :
    ∀ residual : GracefulCertificate,
      IsHubZeroGraceful (residualFive spider) residual →
      IsGraceful spider (assembleCandidate candidate residual) := by
  intro residual residualGraceful
  rcases residualGraceful with
    ⟨hubZero, residualLabelsExact, residualDifferencesExact⟩
  constructor
  · have residualPermutation :=
      exactRange_perm_canonical residualLabelsExact
    have mappedPermutation := residualPermutation.map
      (transportResidualLabel candidate.side candidate.hubLabel)
    have assemblyPermutation := mappedPermutation.append
      (List.Perm.refl candidate.primaryArmLabels)
    exact exactRange_of_perm assemblyPermutation.symm
      valid.assembledCanonicalLabels
  · have residualTransport := residualEdgeDifferences_transport
      (residualFive spider) residual.labels candidate.primaryArmLabels
      (transportResidualLabel candidate.side candidate.hubLabel)
      residualLabelsExact valid.transportPreservesDifference
    have residualLength : residual.labels.length =
        (residualFive spider).vertexCount := residualLabelsExact.1
    have mappedLength :
        (residual.labels.map
          (transportResidualLabel candidate.side candidate.hubLabel)).length =
          (residualFive spider).vertexCount := by
      simpa using residualLength
    have primaryIndependent := primaryDifferences_prefix_independent
      (leftPrefix := residual.labels.map
        (transportResidualLabel candidate.side candidate.hubLabel))
      (rightPrefix := canonicalResidualLabels spider candidate)
      (suffix := candidate.primaryArmLabels)
      (start := (residualFive spider).vertexCount)
      (length := spider.l5)
      (by simp [FiveArmSpider.vertexCount])
      mappedLength
      (canonicalResidualLabels_length spider candidate)
      ((mappedResidualLabels_hub candidate residual hubZero).trans
        (canonicalResidualLabels_hub spider candidate).symm)
    have primaryExact : ExactRange
        (canonicalPrimaryDifferences spider candidate)
        (1 + (residualFive spider).edgeCount) spider.l5 := by
      simpa [Nat.add_comm] using valid.primaryDifferences
    have appendedExact := exactRange_append_adjacent
      residualDifferencesExact primaryExact
    change ExactRange
      (spider.edges.map
        (edgeDifference
          (residual.labels.map
              (transportResidualLabel candidate.side candidate.hubLabel) ++
            candidate.primaryArmLabels))) 1 spider.edgeCount
    rw [sixEdges_eq_residualEdges_append_primary, List.map_append,
      residualTransport, primaryIndependent]
    rw [residualFive_edgeCount_plus_longest] at appendedExact
    exact appendedExact

/--
The remaining universal task after the generic representation theorem: it is
enough to construct one valid canonical candidate for each scoped spider.
-/
theorem safeZoneAssembly_of_validCandidates
    (allValid : ∀ spider : SixArmSpider,
      ∃ candidate : SafeZoneCandidate spider,
        IsValidSafeZoneCandidate spider candidate) :
    SafeZoneAssemblyObligation := by
  intro spider
  obtain ⟨candidate, valid⟩ := allValid spider
  exact ⟨candidate, validSafeZoneCandidate_assembles valid⟩

end ProofGraphSpiderUniversal
