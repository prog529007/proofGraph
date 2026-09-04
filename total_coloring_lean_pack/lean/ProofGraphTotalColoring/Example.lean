import ProofGraphTotalColoring.Soundness

namespace ProofGraphTotalColoring

open ProofGraphGraphs

/-- The exact `K₁,₆` positive control used by the Python target pilot. -/
def starSixAdjacent (u v : Fin 7) : Bool :=
  match u.val, v.val with
  | 0, 1 => true
  | 1, 0 => true
  | 0, 2 => true
  | 2, 0 => true
  | 0, 3 => true
  | 3, 0 => true
  | 0, 4 => true
  | 4, 0 => true
  | 0, 5 => true
  | 5, 0 => true
  | 0, 6 => true
  | 6, 0 => true
  | _, _ => false

def starSix : FiniteSimpleGraph where
  vertexCount := 7
  adjacent := starSixAdjacent
  symmetric := by decide
  loopless := by decide

def starSixVertexColor (vertex : Fin 7) : Fin 8 :=
  match vertex.val with
  | 0 => ⟨0, by decide⟩
  | _ => ⟨7, by decide⟩

def starSixEdgeColor (u v : Fin 7) : Fin 8 :=
  match u.val, v.val with
  | 0, 1 => ⟨1, by decide⟩
  | 1, 0 => ⟨1, by decide⟩
  | 0, 2 => ⟨2, by decide⟩
  | 2, 0 => ⟨2, by decide⟩
  | 0, 3 => ⟨3, by decide⟩
  | 3, 0 => ⟨3, by decide⟩
  | 0, 4 => ⟨4, by decide⟩
  | 4, 0 => ⟨4, by decide⟩
  | 0, 5 => ⟨5, by decide⟩
  | 5, 0 => ⟨5, by decide⟩
  | 0, 6 => ⟨6, by decide⟩
  | 6, 0 => ⟨6, by decide⟩
  | _, _ => ⟨0, by decide⟩

def starSixCertificate : TotalColoringCertificate starSix 8 where
  vertexColor := starSixVertexColor
  edgeColor := starSixEdgeColor

/-- Kernel evaluation accepts the exact direct certificate. -/
theorem starSixChecked :
    checkTotalColoring starSix starSixCertificate = true := by
  decide

/-- The generic soundness theorem gives the mathematical positive fact. -/
theorem starSixValid : IsTotalColoring starSix starSixCertificate :=
  checkTotalColoring_sound starSix starSixCertificate starSixChecked

end ProofGraphTotalColoring
