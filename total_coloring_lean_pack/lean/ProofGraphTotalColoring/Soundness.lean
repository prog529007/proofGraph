import ProofGraphGraphs.FiniteSimpleGraph

namespace ProofGraphTotalColoring

open ProofGraphGraphs

/--
A direct positive total-coloring certificate.  An undirected edge is presented
in either orientation, so validity explicitly requires its two table entries
to agree.  Entries for nonedges are ignored.
-/
structure TotalColoringCertificate (G : FiniteSimpleGraph) (colorCount : Nat) where
  vertexColor : Fin G.vertexCount → Fin colorCount
  edgeColor : Fin G.vertexCount → Fin G.vertexCount → Fin colorCount

/-- The mathematical total-coloring predicate on a finite simple graph. -/
def IsTotalColoring (G : FiniteSimpleGraph) {colorCount : Nat}
    (certificate : TotalColoringCertificate G colorCount) : Prop :=
  (∀ u v, Edge G u v →
    certificate.edgeColor u v = certificate.edgeColor v u) ∧
  (∀ u v, Edge G u v →
    certificate.vertexColor u ≠ certificate.vertexColor v) ∧
  (∀ u v, Edge G u v →
    certificate.vertexColor u ≠ certificate.edgeColor u v) ∧
  (∀ u v, Edge G u v →
    certificate.vertexColor v ≠ certificate.edgeColor u v) ∧
  (∀ u v w, Edge G u v → Edge G u w → v ≠ w →
    certificate.edgeColor u v ≠ certificate.edgeColor u w)

private theorem andTrueLeft (a b : Bool) (accepted : (a && b) = true) :
    a = true := by
  cases a <;> cases b <;> cases accepted <;> rfl

private theorem andTrueRight (a b : Bool) (accepted : (a && b) = true) :
    b = true := by
  cases a <;> cases b <;> cases accepted <;> rfl

def checkEdgeSymmetry (G : FiniteSimpleGraph) {colorCount : Nat}
    (certificate : TotalColoringCertificate G colorCount) : Bool :=
  allFin G.vertexCount fun u =>
    allFin G.vertexCount fun v =>
      if G.adjacent u v then
        decide (certificate.edgeColor u v = certificate.edgeColor v u)
      else true

def checkAdjacentVertices (G : FiniteSimpleGraph) {colorCount : Nat}
    (certificate : TotalColoringCertificate G colorCount) : Bool :=
  allFin G.vertexCount fun u =>
    allFin G.vertexCount fun v =>
      if G.adjacent u v then
        decide (certificate.vertexColor u ≠ certificate.vertexColor v)
      else true

def checkIncidentVertexLeft (G : FiniteSimpleGraph) {colorCount : Nat}
    (certificate : TotalColoringCertificate G colorCount) : Bool :=
  allFin G.vertexCount fun u =>
    allFin G.vertexCount fun v =>
      if G.adjacent u v then
        decide (certificate.vertexColor u ≠ certificate.edgeColor u v)
      else true

def checkIncidentVertexRight (G : FiniteSimpleGraph) {colorCount : Nat}
    (certificate : TotalColoringCertificate G colorCount) : Bool :=
  allFin G.vertexCount fun u =>
    allFin G.vertexCount fun v =>
      if G.adjacent u v then
        decide (certificate.vertexColor v ≠ certificate.edgeColor u v)
      else true

def checkIncidentEdges (G : FiniteSimpleGraph) {colorCount : Nat}
    (certificate : TotalColoringCertificate G colorCount) : Bool :=
  allFin G.vertexCount fun u =>
    allFin G.vertexCount fun v =>
      allFin G.vertexCount fun w =>
        if G.adjacent u v && G.adjacent u w && decide (v ≠ w) then
          decide (certificate.edgeColor u v ≠ certificate.edgeColor u w)
        else true

/--
Executable Boolean validation.  Every finite quantifier is traversed by the
recursive `allFin`; no native-code or external checker is in the trust path.
-/
def checkTotalColoring (G : FiniteSimpleGraph) {colorCount : Nat}
    (certificate : TotalColoringCertificate G colorCount) : Bool :=
  checkEdgeSymmetry G certificate &&
    (checkAdjacentVertices G certificate &&
      (checkIncidentVertexLeft G certificate &&
        (checkIncidentVertexRight G certificate &&
          checkIncidentEdges G certificate)))

/-- Kernel proof that an accepted direct certificate has total-coloring semantics. -/
theorem checkTotalColoring_sound (G : FiniteSimpleGraph) {colorCount : Nat}
    (certificate : TotalColoringCertificate G colorCount)
    (accepted : checkTotalColoring G certificate = true) :
    IsTotalColoring G certificate := by
  have symmetryChecked := andTrueLeft _ _ accepted
  have restOne := andTrueRight _ _ accepted
  have adjacentVerticesChecked := andTrueLeft _ _ restOne
  have restTwo := andTrueRight _ _ restOne
  have incidentLeftChecked := andTrueLeft _ _ restTwo
  have restThree := andTrueRight _ _ restTwo
  have incidentRightChecked := andTrueLeft _ _ restThree
  have incidentEdgesChecked := andTrueRight _ _ restThree
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro u v edge
    have atU := allFin_sound symmetryChecked u
    have atV := allFin_sound atU v
    change G.adjacent u v = true at edge
    simp [edge] at atV
    exact atV
  · intro u v edge
    have atU := allFin_sound adjacentVerticesChecked u
    have atV := allFin_sound atU v
    change G.adjacent u v = true at edge
    simp [edge] at atV
    exact atV
  · intro u v edge
    have atU := allFin_sound incidentLeftChecked u
    have atV := allFin_sound atU v
    change G.adjacent u v = true at edge
    simp [edge] at atV
    exact atV
  · intro u v edge
    have atU := allFin_sound incidentRightChecked u
    have atV := allFin_sound atU v
    change G.adjacent u v = true at edge
    simp [edge] at atV
    exact atV
  · intro u v w edgeUV edgeUW distinct
    have atU := allFin_sound incidentEdgesChecked u
    have atV := allFin_sound atU v
    have atW := allFin_sound atV w
    change G.adjacent u v = true at edgeUV
    change G.adjacent u w = true at edgeUW
    have distinctChecked : decide (v ≠ w) = true := decide_eq_true distinct
    simp [edgeUV, edgeUW, distinctChecked] at atW
    exact atW

end ProofGraphTotalColoring
