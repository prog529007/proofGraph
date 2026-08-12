import ProofGraphGraphs.FiniteSimpleGraph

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
