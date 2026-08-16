import ProofGraphSpiderSAT.Encoding

namespace ProofGraphSpiderSAT

open ProofGraphSpiders

theorem selected_label_bound (spider : SixArmSpider)
    (certificate : GracefulCertificate)
    (graceful : IsGraceful spider certificate) {vertex : Nat}
    (vertexBound : vertex < spider.vertexCount) :
    natAt certificate.labels vertex < spider.vertexCount := by
  have indexBound : vertex < certificate.labels.length := graceful.1.1 ▸ vertexBound
  have occurrence := natAt_occurs indexBound
  have bounds := exactRange_value_bounds graceful.1
    ((member_iff_occurs _ _).mpr occurrence)
  simpa using bounds.2

theorem selectedVertexLabel_member (spider : SixArmSpider)
    (certificate : GracefulCertificate)
    (graceful : IsGraceful spider certificate) {vertex : Nat}
    (vertexMem : Member vertex (ascending 0 spider.vertexCount)) :
    Member (Atom.vertexLabel vertex (natAt certificate.labels vertex))
      (vertexLabelAtoms vertex spider.vertexCount) := by
  apply (member_map _ (Atom.vertexLabel vertex)
    (ascending 0 spider.vertexCount)).mpr
  refine ⟨natAt certificate.labels vertex, ?_, rfl⟩
  simpa using ascending_contains (start := 0)
    (offset := natAt certificate.labels vertex)
    (selected_label_bound spider certificate graceful
      (by simpa using (ascending_member_bounds vertexMem).2))

theorem vertexValuation_unique (spider : SixArmSpider)
    (certificate : GracefulCertificate) (vertex : Nat) :
    ∀ left, Member left (vertexLabelAtoms vertex spider.vertexCount) →
    ∀ right, Member right (vertexLabelAtoms vertex spider.vertexCount) →
      certificateValuation spider certificate left = true →
      certificateValuation spider certificate right = true → left = right := by
  intro left leftMem right rightMem leftTrue rightTrue
  rcases (member_map left (Atom.vertexLabel vertex)
    (ascending 0 spider.vertexCount)).mp leftMem with
    ⟨leftLabel, _, rfl⟩
  rcases (member_map right (Atom.vertexLabel vertex)
    (ascending 0 spider.vertexCount)).mp rightMem with
    ⟨rightLabel, _, rfl⟩
  have leftTrue' := natEqual_sound leftTrue
  have rightTrue' := natEqual_sound rightTrue
  exact congrArg (Atom.vertexLabel vertex) (leftTrue'.symm.trans rightTrue')

theorem selectedVertexLabel_true (spider : SixArmSpider)
    (certificate : GracefulCertificate) (vertex : Nat) :
    certificateValuation spider certificate
      (.vertexLabel vertex (natAt certificate.labels vertex)) = true := by
  exact natEqual_complete rfl

theorem vertexExactlyOne_satisfied (spider : SixArmSpider)
    (certificate : GracefulCertificate)
    (graceful : IsGraceful spider certificate) {vertex : Nat}
    (vertexMem : Member vertex (ascending 0 spider.vertexCount)) :
    Satisfies (exactlyOne (vertexLabelAtoms vertex spider.vertexCount))
      (certificateValuation spider certificate) := by
  let chosen := Atom.vertexLabel vertex (natAt certificate.labels vertex)
  refine exactlyOne_satisfied ?_ chosen ?_ ?_ ?_
  · exact vertexLabelAtoms_nodup vertex spider.vertexCount
  · exact selectedVertexLabel_member spider certificate graceful vertexMem
  · exact selectedVertexLabel_true spider certificate vertex
  · exact vertexValuation_unique spider certificate vertex

theorem vertexLabelClauses_satisfied (spider : SixArmSpider)
    (certificate : GracefulCertificate)
    (graceful : IsGraceful spider certificate) :
    Satisfies (vertexLabelClauses spider)
      (certificateValuation spider certificate) := by
  apply satisfies_flatMap
  intro vertex vertexMem
  exact vertexExactlyOne_satisfied spider certificate graceful vertexMem

theorem labelVertexClauses_satisfied (spider : SixArmSpider)
    (certificate : GracefulCertificate)
    (graceful : IsGraceful spider certificate) :
    Satisfies (labelVertexClauses spider)
      (certificateValuation spider certificate) := by
  apply satisfies_flatMap
  intro label labelMem
  have labelBound : label < spider.vertexCount :=
    by simpa using (ascending_member_bounds labelMem).2
  have labelOccurs : Occurs label certificate.labels := by
    simpa using graceful.1.2.2 ⟨label, labelBound⟩
  rcases exists_natAt_eq_of_occurs labelOccurs with
    ⟨chosenVertex, chosenBound, chosenEqual⟩
  let chosen := Atom.vertexLabel chosenVertex label
  refine exactlyOne_satisfied ?_ chosen ?_ ?_ ?_
  · exact labelVertexAtoms_nodup label spider.vertexCount
  · apply (member_map chosen (fun vertex => Atom.vertexLabel vertex label)
      (ascending 0 spider.vertexCount)).mpr
    refine ⟨chosenVertex, ?_, rfl⟩
    simpa using ascending_contains (start := 0)
      (offset := chosenVertex) (graceful.1.1 ▸ chosenBound)
  · exact natEqual_complete chosenEqual
  · intro left leftMem right rightMem leftTrue rightTrue
    rcases (member_map left (fun vertex => Atom.vertexLabel vertex label)
      (ascending 0 spider.vertexCount)).mp leftMem with
      ⟨leftVertex, leftVertexMem, rfl⟩
    rcases (member_map right (fun vertex => Atom.vertexLabel vertex label)
      (ascending 0 spider.vertexCount)).mp rightMem with
      ⟨rightVertex, rightVertexMem, rfl⟩
    have leftTrue' := natEqual_sound leftTrue
    have rightTrue' := natEqual_sound rightTrue
    have leftBound : leftVertex < certificate.labels.length := by
      rw [graceful.1.1]
      simpa using (ascending_member_bounds leftVertexMem).2
    have rightBound : rightVertex < certificate.labels.length := by
      rw [graceful.1.1]
      simpa using (ascending_member_bounds rightVertexMem).2
    have vertexEqual := natAt_injective_of_distinct graceful.1.2.1
      leftBound rightBound (leftTrue'.trans rightTrue'.symm)
    subst rightVertex
    rfl

theorem edgeDifferenceClauses_satisfied (spider : SixArmSpider)
    (certificate : GracefulCertificate)
    (graceful : IsGraceful spider certificate) :
    Satisfies (edgeDifferenceClauses spider)
      (certificateValuation spider certificate) := by
  have exact := sortedEdgeDifferences_exact spider certificate graceful
  apply satisfies_flatMap
  intro edge edgeMem
  have edgeBound : edge < spider.edgeCount := by
    simpa using (ascending_member_bounds edgeMem).2
  have indexBound : edge < (sortedEdgeDifferences spider certificate).length :=
    exact.1 ▸ edgeBound
  have selectedOccurs := natAt_occurs indexBound
  have selectedBounds := exactRange_value_bounds exact
    ((member_iff_occurs _ _).mpr selectedOccurs)
  let chosen := Atom.edgeDifference edge
    (natAt (sortedEdgeDifferences spider certificate) edge)
  refine exactlyOne_satisfied ?_ chosen ?_ ?_ ?_
  · exact edgeDifferenceAtoms_nodup edge spider.edgeCount
  · apply (member_map chosen (Atom.edgeDifference edge)
      (ascending 1 spider.edgeCount)).mpr
    exact ⟨natAt (sortedEdgeDifferences spider certificate) edge,
      by
        have offsetBound : natAt (sortedEdgeDifferences spider certificate) edge - 1 <
            spider.edgeCount := by
          apply Nat.lt_of_add_lt_add_left (n := 1)
          calc
            1 + (natAt (sortedEdgeDifferences spider certificate) edge - 1) =
                natAt (sortedEdgeDifferences spider certificate) edge := by
              rw [Nat.add_comm, Nat.sub_add_cancel selectedBounds.1]
            _ < 1 + spider.edgeCount := selectedBounds.2
        have included := ascending_contains (start := 1)
          (offset := natAt (sortedEdgeDifferences spider certificate) edge - 1)
          offsetBound
        simpa [Nat.add_sub_of_le selectedBounds.1] using included,
      rfl⟩
  · exact natEqual_complete rfl
  · intro left leftMem right rightMem leftTrue rightTrue
    rcases (member_map left (Atom.edgeDifference edge)
      (ascending 1 spider.edgeCount)).mp leftMem with
      ⟨leftDifference, _, rfl⟩
    rcases (member_map right (Atom.edgeDifference edge)
      (ascending 1 spider.edgeCount)).mp rightMem with
      ⟨rightDifference, _, rfl⟩
    have leftTrue' := natEqual_sound leftTrue
    have rightTrue' := natEqual_sound rightTrue
    exact congrArg (Atom.edgeDifference edge) (leftTrue'.symm.trans rightTrue')

theorem differenceEdgeClauses_satisfied (spider : SixArmSpider)
    (certificate : GracefulCertificate)
    (graceful : IsGraceful spider certificate) :
    Satisfies (differenceEdgeClauses spider)
      (certificateValuation spider certificate) := by
  have exact := sortedEdgeDifferences_exact spider certificate graceful
  apply satisfies_flatMap
  intro difference differenceMem
  have differenceBounds := ascending_member_bounds differenceMem
  have differenceOccurs : Occurs difference
      (sortedEdgeDifferences spider certificate) := by
    have offsetBound : difference - 1 < spider.edgeCount := by
      apply Nat.lt_of_add_lt_add_left (n := 1)
      calc
        1 + (difference - 1) = difference := by
          rw [Nat.add_comm, Nat.sub_add_cancel differenceBounds.1]
        _ < 1 + spider.edgeCount := differenceBounds.2
    have covered := exact.2.2 ⟨difference - 1, offsetBound⟩
    simpa [Nat.add_sub_of_le differenceBounds.1] using covered
  rcases exists_natAt_eq_of_occurs differenceOccurs with
    ⟨chosenEdge, chosenBound, chosenEqual⟩
  let chosen := Atom.edgeDifference chosenEdge difference
  refine exactlyOne_satisfied ?_ chosen ?_ ?_ ?_
  · exact differenceEdgeAtoms_nodup difference spider.edgeCount
  · apply (member_map chosen (fun edge => Atom.edgeDifference edge difference)
      (ascending 0 spider.edgeCount)).mpr
    refine ⟨chosenEdge, ?_, rfl⟩
    simpa using ascending_contains (start := 0)
      (offset := chosenEdge) (exact.1 ▸ chosenBound)
  · exact natEqual_complete chosenEqual
  · intro left leftMem right rightMem leftTrue rightTrue
    rcases (member_map left (fun edge => Atom.edgeDifference edge difference)
      (ascending 0 spider.edgeCount)).mp leftMem with
      ⟨leftEdge, leftEdgeMem, rfl⟩
    rcases (member_map right (fun edge => Atom.edgeDifference edge difference)
      (ascending 0 spider.edgeCount)).mp rightMem with
      ⟨rightEdge, rightEdgeMem, rfl⟩
    have leftTrue' := natEqual_sound leftTrue
    have rightTrue' := natEqual_sound rightTrue
    have leftBound : leftEdge < (sortedEdgeDifferences spider certificate).length :=
      exact.1 ▸ (by simpa using (ascending_member_bounds leftEdgeMem).2)
    have rightBound : rightEdge < (sortedEdgeDifferences spider certificate).length :=
      exact.1 ▸ (by simpa using (ascending_member_bounds rightEdgeMem).2)
    have edgeEqual := natAt_injective_of_distinct exact.2.1
      leftBound rightBound (leftTrue'.trans rightTrue'.symm)
    subst rightEdge
    rfl

theorem linkClauses_satisfied (spider : SixArmSpider)
    (certificate : GracefulCertificate)
    (graceful : IsGraceful spider certificate) :
    Satisfies (linkClauses spider)
      (certificateValuation spider certificate) := by
  have differences := sortedEdgeDifferences_exact spider certificate graceful
  apply satisfies_flatMap
  intro edgeIndex edgeIndexMem
  apply satisfies_flatMap
  intro leftLabel leftLabelMem
  intro clause clauseMem
  rcases (member_map clause
    (fun rightLabel => linkClause spider edgeIndex
      (edgeAt (sortedEdges spider) edgeIndex) leftLabel rightLabel)
    (ascending 0 spider.vertexCount)).mp clauseMem with
    ⟨rightLabel, rightLabelMem, rfl⟩
  let edge := edgeAt (sortedEdges spider) edgeIndex
  let selectedLeft := natAt certificate.labels edge.1
  let selectedRight := natAt certificate.labels edge.2
  by_cases leftEqual : selectedLeft = leftLabel
  · by_cases rightEqual : selectedRight = rightLabel
    · have differenceEqual : absDiff leftLabel rightLabel =
          natAt (sortedEdgeDifferences spider certificate) edgeIndex := by
        unfold sortedEdgeDifferences
        rw [← edgeDifference_edgeAt certificate.labels (sortedEdges spider) edgeIndex]
        change absDiff leftLabel rightLabel = absDiff selectedLeft selectedRight
        rw [leftEqual, rightEqual]
      have edgeBound : edgeIndex < spider.edgeCount :=
        by simpa using (ascending_member_bounds edgeIndexMem).2
      have indexBound : edgeIndex <
          (sortedEdgeDifferences spider certificate).length :=
        differences.1 ▸ edgeBound
      have selectedOccurs := natAt_occurs indexBound
      have positiveDifference :=
        (exactRange_value_bounds differences
          ((member_iff_occurs _ _).mpr selectedOccurs)).1
      have differencePositive : 0 < absDiff leftLabel rightLabel := by
        have selectedPositive : 0 <
            natAt (sortedEdgeDifferences spider certificate) edgeIndex :=
          Nat.lt_of_succ_le positiveDifference
        exact differenceEqual ▸ selectedPositive
      have nonzero : absDiff leftLabel rightLabel ≠ 0 :=
        Nat.ne_of_gt differencePositive
      simp only [linkClause, nonzero, ↓reduceIte]
      exact ⟨positive (Atom.edgeDifference edgeIndex (absDiff leftLabel rightLabel)),
        Or.inr (Or.inr (Or.inl rfl)),
        natEqual_complete differenceEqual.symm⟩
    · have negativeTrue :
          (negative (Atom.vertexLabel edge.2 rightLabel)).Holds
            (certificateValuation spider certificate) := by
        simp only [negative_holds, certificateValuation]
        cases checked : natEqual (natAt certificate.labels edge.2) rightLabel with
        | false => rfl
        | true => exact False.elim (rightEqual (natEqual_sound checked))
      exact ⟨negative (Atom.vertexLabel edge.2 rightLabel), by
        dsimp [linkClause, edge]
        split
        · exact Or.inr (Or.inl rfl)
        · exact Or.inr (Or.inl rfl), negativeTrue⟩
  · have negativeTrue :
        (negative (Atom.vertexLabel edge.1 leftLabel)).Holds
          (certificateValuation spider certificate) := by
      simp only [negative_holds, certificateValuation]
      cases checked : natEqual (natAt certificate.labels edge.1) leftLabel with
      | false => rfl
      | true => exact False.elim (leftEqual (natEqual_sound checked))
    exact ⟨negative (Atom.vertexLabel edge.1 leftLabel), by
      dsimp [linkClause, edge]
      split
      · exact Or.inl rfl
      · exact Or.inl rfl, negativeTrue⟩

/-- A graceful certificate's characteristic X/D valuation satisfies every exact clause. -/
theorem certificateValuation_satisfies (spider : SixArmSpider)
    (certificate : GracefulCertificate)
    (graceful : IsGraceful spider certificate) :
    Satisfies (encode spider) (certificateValuation spider certificate) := by
  have result := satisfies_append
    (vertexLabelClauses_satisfied spider certificate graceful)
    (satisfies_append
      (labelVertexClauses_satisfied spider certificate graceful)
      (satisfies_append
        (edgeDifferenceClauses_satisfied spider certificate graceful)
        (satisfies_append
          (differenceEdgeClauses_satisfied spider certificate graceful)
          (linkClauses_satisfied spider certificate graceful))))
  simpa only [encode, List.append_assoc] using result

/-- Generic negative-direction bridge: every graceful spider encoding is satisfiable. -/
theorem graceful_has_sat_model (spider : SixArmSpider)
    (certificate : GracefulCertificate)
    (graceful : IsGraceful spider certificate) :
    ∃ valuation, valuation = certificateValuation spider certificate ∧
      Satisfies (encode spider) valuation := by
  exact ⟨certificateValuation spider certificate, rfl,
    certificateValuation_satisfies spider certificate graceful⟩

/-- Campaign-facing contrapositive: exact encoding UNSAT rules out graceful certificates. -/
theorem encoding_unsat_implies_not_graceful (spider : SixArmSpider) :
    Unsatisfiable (encode spider) →
      ¬ ∃ certificate, IsGraceful spider certificate := by
  intro unsatisfiable gracefulCertificate
  rcases gracefulCertificate with ⟨certificate, graceful⟩
  exact unsatisfiable (certificateValuation spider certificate)
    (certificateValuation_satisfies spider certificate graceful)

end ProofGraphSpiderSAT
