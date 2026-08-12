import ProofGraphC5Calibration.Spec

namespace ProofGraphC5Calibration

def c4Adjacent (u v : Fin 4) : Bool :=
  match u.val, v.val with
  | 0, 1 => true
  | 1, 0 => true
  | 1, 2 => true
  | 2, 1 => true
  | 2, 3 => true
  | 3, 2 => true
  | 3, 0 => true
  | 0, 3 => true
  | _, _ => false

def c4Graph : ProofGraphGraphs.FiniteSimpleGraph where
  vertexCount := 4
  adjacent := c4Adjacent
  symmetric := by decide
  loopless := by decide

def c4Color (vertex : Fin 4) : Bool :=
  match vertex.val with
  | 0 => false
  | 1 => true
  | 2 => false
  | _ => true

theorem c4_triangle_free : ProofGraphGraphs.TriangleFree c4Graph :=
  ProofGraphGraphs.checkTriangleFree_sound c4Graph (by decide)

theorem c4_bipartite : ProofGraphGraphs.Bipartite c4Graph := by
  refine ⟨c4Color, ?_⟩
  intro u v adjacent
  have checkedU := ProofGraphGraphs.allFin_sound
    (n := 4)
    (predicate := fun u : Fin 4 =>
      ProofGraphGraphs.allFin 4 fun v =>
        !c4Graph.adjacent u v || decide (c4Color u ≠ c4Color v))
    (by decide)
    u
  have checkedV := ProofGraphGraphs.allFin_sound checkedU v
  change c4Graph.adjacent u v = true at adjacent
  change
    (!c4Graph.adjacent u v || decide (c4Color u ≠ c4Color v)) = true
    at checkedV
  rw [adjacent] at checkedV
  exact of_decide_eq_true checkedV

def k3Adjacent (u v : Fin 3) : Bool := u != v

def k3Graph : ProofGraphGraphs.FiniteSimpleGraph where
  vertexCount := 3
  adjacent := k3Adjacent
  symmetric := by decide
  loopless := by decide

theorem k3_not_triangle_free : ¬ ProofGraphGraphs.TriangleFree k3Graph := by
  intro claimed
  exact claimed
    ⟨0, by decide⟩ ⟨1, by decide⟩ ⟨2, by decide⟩
    (by rfl) (by rfl) (by rfl)

theorem c5_is_counterexample :
    ProofGraphGraphs.CounterexampleSemantics canonicalC5Graph :=
  canonicalC5Counterexample

end ProofGraphC5Calibration
