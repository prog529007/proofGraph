import ProofGraphSpiderSAT.ExactRange

namespace ProofGraphSpiderSAT

open ProofGraphSpiders

def edgeLE (left right : Nat × Nat) : Bool :=
  left.1 < right.1 || (left.1 == right.1 && left.2 ≤ right.2)

/-- Total structural lookup for edge pairs, with the harmless loop `(0,0)` fallback. -/
def edgeAt : List (Nat × Nat) → Nat → Nat × Nat
  | [], _ => (0, 0)
  | head :: _, 0 => head
  | _ :: tail, Nat.succ index => edgeAt tail index

/-- Constructive insertion sort with the same lexicographic comparison as Python tuples. -/
def insertEdge (edge : Nat × Nat) : List (Nat × Nat) → List (Nat × Nat)
  | [] => [edge]
  | head :: tail =>
      if edgeLE edge head then edge :: head :: tail
      else head :: insertEdge edge tail

def sortEdgeList : List (Nat × Nat) → List (Nat × Nat)
  | [] => []
  | head :: tail => insertEdge head (sortEdgeList tail)

/-- Python's graph realization sorts its oriented edges lexicographically. -/
def sortedEdges (spider : SixArmSpider) : List (Nat × Nat) :=
  sortEdgeList spider.edges

theorem insertEdge_reorder (edge : Nat × Nat) : ∀ edges,
    Reorder (insertEdge edge edges) (edge :: edges)
  | [] => Reorder.cons edge Reorder.nil
  | head :: tail => by
      simp only [insertEdge]
      split
      · exact Reorder.refl (edge :: head :: tail)
      · exact Reorder.trans (Reorder.cons head (insertEdge_reorder edge tail))
          (Reorder.swap edge head tail)

theorem sortEdgeList_reorder : ∀ edges,
    Reorder (sortEdgeList edges) edges
  | [] => Reorder.nil
  | head :: tail => Reorder.trans
      (insertEdge_reorder head (sortEdgeList tail))
      (Reorder.cons head (sortEdgeList_reorder tail))

theorem armEdges_length (start length : Nat) :
    (armEdges start length).length = length := by
  cases length <;> simp [armEdges]

theorem edges_length (spider : SixArmSpider) :
    spider.edges.length = spider.edgeCount := by
  simp [SixArmSpider.edges, SixArmSpider.edgeCount, SixArmSpider.armLengths,
    armEdges_length]

theorem sortedEdges_length (spider : SixArmSpider) :
    (sortedEdges spider).length = spider.edgeCount :=
  (sortEdgeList_reorder spider.edges).length_eq.trans (edges_length spider)

def sortedEdgeDifferences (spider : SixArmSpider)
    (certificate : GracefulCertificate) : List Nat :=
  (sortedEdges spider).map (edgeDifference certificate.labels)

theorem edgeDifference_edgeAt : ∀ (labels : List Nat)
    (edges : List (Nat × Nat)) (index : Nat),
    edgeDifference labels (edgeAt edges index) =
      natAt (edges.map (edgeDifference labels)) index
  | _, [], _ => by simp [edgeAt, edgeDifference, absDiff, natAt]
  | _, _ :: _, 0 => rfl
  | labels, _ :: tail, Nat.succ index =>
      edgeDifference_edgeAt labels tail index

def vertexLabelAtoms (vertex count : Nat) : List Atom :=
  (ascending 0 count).map (Atom.vertexLabel vertex)

def labelVertexAtoms (label count : Nat) : List Atom :=
  (ascending 0 count).map (fun vertex => Atom.vertexLabel vertex label)

def edgeDifferenceAtoms (edge count : Nat) : List Atom :=
  (ascending 1 count).map (Atom.edgeDifference edge)

def differenceEdgeAtoms (difference count : Nat) : List Atom :=
  (ascending 0 count).map (fun edge => Atom.edgeDifference edge difference)

/-- Pairwise negative clauses in the same order as `itertools.combinations(xs, 2)`. -/
def atMostOne : List Atom → CNF
  | [] => []
  | atom :: rest =>
      rest.map (fun other => [negative atom, negative other]) ++ atMostOne rest

/-- One positive clause followed by all pairwise negative clauses. -/
def exactlyOne (atoms : List Atom) : CNF :=
  [atoms.map positive] ++ atMostOne atoms

def vertexLabelClauses (spider : SixArmSpider) : CNF :=
  (ascending 0 spider.vertexCount).flatMap fun vertex =>
    exactlyOne (vertexLabelAtoms vertex spider.vertexCount)

def labelVertexClauses (spider : SixArmSpider) : CNF :=
  (ascending 0 spider.vertexCount).flatMap fun label =>
    exactlyOne (labelVertexAtoms label spider.vertexCount)

def edgeDifferenceClauses (spider : SixArmSpider) : CNF :=
  (ascending 0 spider.edgeCount).flatMap fun edge =>
    exactlyOne (edgeDifferenceAtoms edge spider.edgeCount)

def differenceEdgeClauses (spider : SixArmSpider) : CNF :=
  (ascending 1 spider.edgeCount).flatMap fun difference =>
    exactlyOne (differenceEdgeAtoms difference spider.edgeCount)

def linkClause (_spider : SixArmSpider) (edgeIndex : Nat)
    (edge : Nat × Nat) (leftLabel rightLabel : Nat) : Clause :=
  let base := [negative (Atom.vertexLabel edge.1 leftLabel),
    negative (Atom.vertexLabel edge.2 rightLabel)]
  let difference := absDiff leftLabel rightLabel
  if difference = 0 then base
  else base ++ [positive (Atom.edgeDifference edgeIndex difference)]

def linkClauses (spider : SixArmSpider) : CNF :=
  (ascending 0 spider.edgeCount).flatMap fun edgeIndex =>
    let edge := edgeAt (sortedEdges spider) edgeIndex
    (ascending 0 spider.vertexCount).flatMap fun leftLabel =>
      (ascending 0 spider.vertexCount).map fun rightLabel =>
        linkClause spider edgeIndex edge leftLabel rightLabel

/-- Exact clause-family order used by the Python primary encoder. -/
def encode (spider : SixArmSpider) : CNF :=
  vertexLabelClauses spider ++
  labelVertexClauses spider ++
  edgeDifferenceClauses spider ++
  differenceEdgeClauses spider ++
  linkClauses spider

def certificateValuation (spider : SixArmSpider)
    (certificate : GracefulCertificate) : Valuation
  | .vertexLabel vertex label => natEqual (natAt certificate.labels vertex) label
  | .edgeDifference edge difference =>
      natEqual (natAt (sortedEdgeDifferences spider certificate) edge) difference

private theorem pair_negative_satisfied {valuation : Valuation} {left right : Atom}
    (notBoth : ¬ (valuation left = true ∧ valuation right = true)) :
    ClauseSatisfied [negative left, negative right] valuation := by
  cases leftValue : valuation left with
  | false => exact ⟨negative left, Or.inl rfl, by simpa⟩
  | true =>
      cases rightValue : valuation right with
      | false => exact ⟨negative right, Or.inr (Or.inl rfl), by simpa⟩
      | true => exact False.elim (notBoth ⟨leftValue, rightValue⟩)

private theorem atMostOne_satisfied {atoms : List Atom} {valuation : Valuation}
    (nodup : NoDuplicates atoms)
    (unique : ∀ left, Member left atoms → ∀ right, Member right atoms →
      valuation left = true → valuation right = true → left = right) :
    Satisfies (atMostOne atoms) valuation := by
  induction atoms with
  | nil => intro clause impossible; exact False.elim impossible
  | cons atom rest inductionHypothesis =>
      simp only [NoDuplicates] at nodup
      apply satisfies_append
      · intro clause membership
        rcases (member_map clause
          (fun other => [negative atom, negative other]) rest).mp membership with
          ⟨other, otherMem, rfl⟩
        apply pair_negative_satisfied
        intro both
        have equal := unique atom (Or.inl rfl) other (Or.inr otherMem)
          both.1 both.2
        exact nodup.1 (equal ▸ otherMem)
      · exact inductionHypothesis nodup.2
          (fun left leftMem right rightMem =>
            unique left (Or.inr leftMem) right (Or.inr rightMem))

theorem exactlyOne_satisfied {atoms : List Atom} {valuation : Valuation}
    (nodup : NoDuplicates atoms) (chosen : Atom) (chosenMem : Member chosen atoms)
    (chosenTrue : valuation chosen = true)
    (unique : ∀ left, Member left atoms → ∀ right, Member right atoms →
      valuation left = true → valuation right = true → left = right) :
    Satisfies (exactlyOne atoms) valuation := by
  apply satisfies_append
  · intro clause membership
    rcases membership with equal | impossible
    · subst clause
      exact ⟨positive chosen,
        (member_map (positive chosen) positive atoms).mpr
          ⟨chosen, chosenMem, rfl⟩, by simpa⟩
    · exact False.elim impossible
  · exact atMostOne_satisfied nodup unique

theorem vertexLabelAtoms_nodup (vertex count : Nat) :
    NoDuplicates (vertexLabelAtoms vertex count) := by
  apply noDuplicates_map (Atom.vertexLabel vertex)
  · intro left right equal
    cases equal
    rfl
  · exact ascending_noDuplicates 0 count

theorem labelVertexAtoms_nodup (label count : Nat) :
    NoDuplicates (labelVertexAtoms label count) := by
  apply noDuplicates_map (fun vertex => Atom.vertexLabel vertex label)
  · intro left right equal
    cases equal
    rfl
  · exact ascending_noDuplicates 0 count

theorem edgeDifferenceAtoms_nodup (edge count : Nat) :
    NoDuplicates (edgeDifferenceAtoms edge count) := by
  apply noDuplicates_map (Atom.edgeDifference edge)
  · intro left right equal
    cases equal
    rfl
  · exact ascending_noDuplicates 1 count

theorem differenceEdgeAtoms_nodup (difference count : Nat) :
    NoDuplicates (differenceEdgeAtoms difference count) := by
  apply noDuplicates_map (fun edge => Atom.edgeDifference edge difference)
  · intro left right equal
    cases equal
    rfl
  · exact ascending_noDuplicates 0 count

theorem sortedEdgeDifferences_reorder (spider : SixArmSpider)
    (certificate : GracefulCertificate) :
    Reorder (sortedEdgeDifferences spider certificate)
      (spider.edgeDifferences certificate) :=
  (sortEdgeList_reorder spider.edges).map (edgeDifference certificate.labels)

theorem sortedEdgeDifferences_exact (spider : SixArmSpider)
    (certificate : GracefulCertificate)
    (graceful : IsGraceful spider certificate) :
    ExactRange (sortedEdgeDifferences spider certificate) 1 spider.edgeCount := by
  have reorder := sortedEdgeDifferences_reorder spider certificate
  exact ⟨reorder.length_eq.trans graceful.2.1,
    (noDuplicates_iff_distinct _).mp
      (reorder.noDuplicates_iff.mpr
        ((noDuplicates_iff_distinct _).mpr graceful.2.2.1)),
    fun offset => (member_iff_occurs _ _).mp
      ((reorder.member_iff _).mpr
        ((member_iff_occurs _ _).mpr (graceful.2.2.2 offset)))⟩

end ProofGraphSpiderSAT
