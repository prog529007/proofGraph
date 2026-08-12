import ProofGraphGraphs.C5Calibration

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
