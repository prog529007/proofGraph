import Std

namespace ProofGraphGraphs

/-- A finite simple undirected graph with vertices `0, ..., vertexCount - 1`. -/
structure FiniteSimpleGraph where
  vertexCount : Nat
  adjacent : Fin vertexCount → Fin vertexCount → Bool
  symmetric : ∀ u v, adjacent u v = adjacent v u
  loopless : ∀ v, adjacent v v = false

def Edge (G : FiniteSimpleGraph) (u v : Fin G.vertexCount) : Prop :=
  G.adjacent u v = true

def TriangleFree (G : FiniteSimpleGraph) : Prop :=
  ∀ u v w, Edge G u v → Edge G v w → Edge G w u → False

def Bipartite (G : FiniteSimpleGraph) : Prop :=
  ∃ color : Fin G.vertexCount → Bool,
    ∀ u v, Edge G u v → color u ≠ color v

/-- The fixed-size formal counterpart of the strict five-cycle witness. -/
structure FiveCycleCertificate (G : FiniteSimpleGraph) where
  v0 : Fin G.vertexCount
  v1 : Fin G.vertexCount
  v2 : Fin G.vertexCount
  v3 : Fin G.vertexCount
  v4 : Fin G.vertexCount

abbrev FiveCycleEdges (G : FiniteSimpleGraph)
    (certificate : FiveCycleCertificate G) : Prop :=
  Edge G certificate.v0 certificate.v1 ∧
  Edge G certificate.v1 certificate.v2 ∧
  Edge G certificate.v2 certificate.v3 ∧
  Edge G certificate.v3 certificate.v4 ∧
  Edge G certificate.v4 certificate.v0

abbrev FiveCycleSemantics (G : FiniteSimpleGraph)
    (certificate : FiveCycleCertificate G) : Prop :=
  FiveCycleEdges G certificate

abbrev CounterexampleSemantics (G : FiniteSimpleGraph) : Prop :=
  G.vertexCount = 5 ∧ TriangleFree G ∧ ¬ Bipartite G

private theorem andTrueLeft (a b : Bool) (h : (a && b) = true) : a = true := by
  cases a <;> cases b <;> cases h <;> rfl

private theorem andTrueRight (a b : Bool) (h : (a && b) = true) : b = true := by
  cases a <;> cases b <;> cases h <;> rfl

def allFin : (n : Nat) → (Fin n → Bool) → Bool
  | 0, _ => true
  | n + 1, predicate =>
      predicate ⟨0, Nat.zero_lt_succ n⟩ &&
        allFin n (fun vertex => predicate vertex.succ)

theorem allFin_sound {n : Nat} {predicate : Fin n → Bool}
    (accepted : allFin n predicate = true) :
    ∀ vertex, predicate vertex = true := by
  induction n with
  | zero =>
      intro vertex
      exact Fin.elim0 vertex
  | succ n inductionHypothesis =>
      intro ⟨value, bounded⟩
      change
        (predicate ⟨0, Nat.zero_lt_succ n⟩ &&
          allFin n (fun smaller => predicate smaller.succ)) = true
        at accepted
      cases value with
      | zero =>
          exact andTrueLeft _ _ accepted
      | succ smaller =>
          exact inductionHypothesis (andTrueRight _ _ accepted)
            ⟨smaller, Nat.lt_of_succ_lt_succ bounded⟩

def checkTriangleFree (G : FiniteSimpleGraph) : Bool :=
  allFin G.vertexCount fun u =>
    allFin G.vertexCount fun v =>
      allFin G.vertexCount fun w =>
        !(G.adjacent u v && G.adjacent v w && G.adjacent w u)

theorem checkTriangleFree_sound (G : FiniteSimpleGraph)
    (accepted : checkTriangleFree G = true) : TriangleFree G := by
  intro u v w huv hvw hwu
  have checkedU := allFin_sound accepted u
  have checkedV := allFin_sound checkedU v
  have checkedW := allFin_sound checkedV w
  change G.adjacent u v = true at huv
  change G.adjacent v w = true at hvw
  change G.adjacent w u = true at hwu
  rw [huv, hvw, hwu] at checkedW
  exact Bool.noConfusion checkedW

def checkFiveCycle (G : FiniteSimpleGraph)
    (certificate : FiveCycleCertificate G) : Bool :=
  G.adjacent certificate.v0 certificate.v1 &&
  (G.adjacent certificate.v1 certificate.v2 &&
  (G.adjacent certificate.v2 certificate.v3 &&
  (G.adjacent certificate.v3 certificate.v4 &&
   G.adjacent certificate.v4 certificate.v0)))

theorem checkFiveCycle_sound (G : FiniteSimpleGraph)
    (certificate : FiveCycleCertificate G)
    (accepted : checkFiveCycle G certificate = true) :
    FiveCycleSemantics G certificate := by
  unfold checkFiveCycle at accepted
  have edge01 := andTrueLeft _ _ accepted
  have remaining12 := andTrueRight _ _ accepted
  have edge12 := andTrueLeft _ _ remaining12
  have remaining23 := andTrueRight _ _ remaining12
  have edge23 := andTrueLeft _ _ remaining23
  have remaining34 := andTrueRight _ _ remaining23
  have edge34 := andTrueLeft _ _ remaining34
  have edge40 := andTrueRight _ _ remaining34
  exact ⟨edge01, edge12, edge23, edge34, edge40⟩

def checkCounterexample (G : FiniteSimpleGraph)
    (certificate : FiveCycleCertificate G) : Bool :=
  decide (G.vertexCount = 5) &&
  (checkTriangleFree G && checkFiveCycle G certificate)

private theorem boolFiveCycleImpossible (a b c d e : Bool)
    (hab : a ≠ b) (hbc : b ≠ c) (hcd : c ≠ d) (hde : d ≠ e)
    (hea : e ≠ a) : False := by
  cases a <;> cases b <;> cases c <;> cases d <;> cases e <;> contradiction

theorem fiveCycleSemantics_not_bipartite (G : FiniteSimpleGraph)
    (certificate : FiveCycleCertificate G)
    (valid : FiveCycleSemantics G certificate) : ¬ Bipartite G := by
  intro bipartite
  rcases bipartite with ⟨color, proper⟩
  exact boolFiveCycleImpossible
    (color certificate.v0)
    (color certificate.v1)
    (color certificate.v2)
    (color certificate.v3)
    (color certificate.v4)
    (proper certificate.v0 certificate.v1 valid.1)
    (proper certificate.v1 certificate.v2 valid.2.1)
    (proper certificate.v2 certificate.v3 valid.2.2.1)
    (proper certificate.v3 certificate.v4 valid.2.2.2.1)
    (proper certificate.v4 certificate.v0 valid.2.2.2.2)

theorem checkCounterexample_sound (G : FiniteSimpleGraph)
    (certificate : FiveCycleCertificate G)
    (accepted : checkCounterexample G certificate = true) :
    CounterexampleSemantics G := by
  unfold checkCounterexample at accepted
  have checkedOrder := andTrueLeft _ _ accepted
  have checkedRest := andTrueRight _ _ accepted
  have checkedTriangleFree := andTrueLeft _ _ checkedRest
  have checkedCycle := andTrueRight _ _ checkedRest
  exact ⟨
    of_decide_eq_true checkedOrder,
    checkTriangleFree_sound G checkedTriangleFree,
    fiveCycleSemantics_not_bipartite G certificate
      (checkFiveCycle_sound G certificate checkedCycle)
  ⟩

theorem counterexampleSemantics_refutes_target (G : FiniteSimpleGraph)
    (valid : CounterexampleSemantics G) :
    ¬ (∀ H : FiniteSimpleGraph, TriangleFree H → Bipartite H) := by
  intro claimed
  exact valid.2.2 (claimed G valid.2.1)

end ProofGraphGraphs


namespace ProofGraphGraphs

def c5Adjacent (u v : Fin 5) : Bool :=
  match u.val, v.val with
  | 0, 1 => true
  | 1, 0 => true
  | 1, 2 => true
  | 2, 1 => true
  | 2, 3 => true
  | 3, 2 => true
  | 3, 4 => true
  | 4, 3 => true
  | 4, 0 => true
  | 0, 4 => true
  | _, _ => false

def c5Graph : FiniteSimpleGraph where
  vertexCount := 5
  adjacent := c5Adjacent
  symmetric := by decide
  loopless := by decide

def c5Certificate : FiveCycleCertificate c5Graph where
  v0 := ⟨0, by decide⟩
  v1 := ⟨1, by decide⟩
  v2 := ⟨2, by decide⟩
  v3 := ⟨3, by decide⟩
  v4 := ⟨4, by decide⟩

theorem c5Counterexample_checked :
    checkCounterexample c5Graph c5Certificate = true := by
  decide

theorem c5Counterexample : CounterexampleSemantics c5Graph :=
  checkCounterexample_sound c5Graph c5Certificate c5Counterexample_checked

theorem not_every_finite_simple_triangle_free_graph_is_bipartite :
    ¬ (∀ G : FiniteSimpleGraph, TriangleFree G → Bipartite G) :=
  counterexampleSemantics_refutes_target c5Graph c5Counterexample

end ProofGraphGraphs


namespace ProofGraphC5Calibration

/-- The package target, with the same finite-simple-graph conventions as the
committed graph pack. -/
def Target : Prop :=
  ∀ G : ProofGraphGraphs.FiniteSimpleGraph,
    ProofGraphGraphs.TriangleFree G → ProofGraphGraphs.Bipartite G

/-- Adjacency of the canonical Python wire graph with exact sorted edges
`03, 04, 12, 14, 23`. -/
def canonicalC5Adjacent (u v : Fin 5) : Bool :=
  match u.val, v.val with
  | 0, 3 => true
  | 3, 0 => true
  | 0, 4 => true
  | 4, 0 => true
  | 1, 2 => true
  | 2, 1 => true
  | 1, 4 => true
  | 4, 1 => true
  | 2, 3 => true
  | 3, 2 => true
  | _, _ => false

def canonicalC5Graph : ProofGraphGraphs.FiniteSimpleGraph where
  vertexCount := 5
  adjacent := canonicalC5Adjacent
  symmetric := by decide
  loopless := by decide

/-- The exact canonical odd-cycle wire sequence `0,3,2,1,4`. -/
def canonicalC5Certificate :
    ProofGraphGraphs.FiveCycleCertificate canonicalC5Graph where
  v0 := ⟨0, by decide⟩
  v1 := ⟨3, by decide⟩
  v2 := ⟨2, by decide⟩
  v3 := ⟨1, by decide⟩
  v4 := ⟨4, by decide⟩

theorem canonicalC5Counterexample_checked :
    ProofGraphGraphs.checkCounterexample
      canonicalC5Graph canonicalC5Certificate = true := by
  decide

theorem canonicalC5Counterexample :
    ProofGraphGraphs.CounterexampleSemantics canonicalC5Graph :=
  ProofGraphGraphs.checkCounterexample_sound
    canonicalC5Graph canonicalC5Certificate canonicalC5Counterexample_checked

/-- Independent signature bridge to the committed graph-pack root theorem. -/
theorem graph_pack_root_not_target : ¬ Target :=
  ProofGraphGraphs.not_every_finite_simple_triangle_free_graph_is_bipartite

/-- The locked calibration conclusion, derived through the exact canonical
candidate rather than merely borrowing a differently labeled C5. -/
theorem not_target : ¬ Target :=
  ProofGraphGraphs.counterexampleSemantics_refutes_target
    canonicalC5Graph canonicalC5Counterexample

end ProofGraphC5Calibration
