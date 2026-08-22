import Std

namespace ProofGraphCubic3DC

/-- One canonical undirected edge. Exact instances use `lo < hi`. -/
structure Edge where
  lo : Nat
  hi : Nat
deriving DecidableEq, Repr

/-- A finite labeled graph whose vertices are `0, ..., vertexCount - 1`. -/
structure ExactGraph where
  vertexCount : Nat
  edges : List Edge
deriving DecidableEq, Repr

inductive EdgeColor where
  | green
  | red
  | blue
deriving BEq, DecidableEq, Repr

/--
The edge partition together with a small, independently checkable witness that
the green part is connected. `parents[v]` is joined to `v` by a green edge and
has lower rank for every non-root vertex. Together with exactly `n - 1` green
edges this is a spanning-tree certificate.
-/
structure ThreeDecompositionCertificate where
  colors : List EdgeColor
  parents : List Nat
  ranks : List Nat
deriving DecidableEq, Repr

/-- Finite universal quantification over the members of one exact list. -/
def Every {alpha : Type} (values : List alpha) (predicate : alpha → Prop) : Prop :=
  ¬ ∃ value ∈ values, ¬ predicate value

instance everyDecidable {alpha : Type} [DecidableEq alpha]
    (values : List alpha) (predicate : alpha → Prop) [DecidablePred predicate] :
    Decidable (Every values predicate) := by
  unfold Every
  infer_instance

def natAt (values : List Nat) (index : Nat) : Nat :=
  (values[index]?).getD 0

def Incident (edge : Edge) (vertex : Nat) : Prop :=
  edge.lo = vertex ∨ edge.hi = vertex

instance incidentDecidable (edge : Edge) (vertex : Nat) :
    Decidable (Incident edge vertex) := by
  unfold Incident
  infer_instance

def incident (edge : Edge) (vertex : Nat) : Bool :=
  decide (Incident edge vertex)

def Joins (edge : Edge) (first second : Nat) : Prop :=
  (edge.lo = first ∧ edge.hi = second) ∨
    (edge.lo = second ∧ edge.hi = first)

instance joinsDecidable (edge : Edge) (first second : Nat) :
    Decidable (Joins edge first second) := by
  unfold Joins
  infer_instance

def joins (edge : Edge) (first second : Nat) : Bool :=
  decide (Joins edge first second)

def WellFormedEdge (graph : ExactGraph) (edge : Edge) : Prop :=
  edge.lo < edge.hi ∧ edge.hi < graph.vertexCount

instance wellFormedEdgeDecidable (graph : ExactGraph) (edge : Edge) :
    Decidable (WellFormedEdge graph edge) := by
  unfold WellFormedEdge
  infer_instance

def edgeWellFormed (graph : ExactGraph) (edge : Edge) : Bool :=
  decide (WellFormedEdge graph edge)

def degree (edges : List Edge) (vertex : Nat) : Nat :=
  edges.foldl (fun total edge => total + if incident edge vertex then 1 else 0) 0

def coloredDegree : List Edge → List EdgeColor → Nat → EdgeColor → Nat
  | edge :: edges, color :: colors, vertex, wanted =>
      (if incident edge vertex && color == wanted then 1 else 0) +
        coloredDegree edges colors vertex wanted
  | _, _, _, _ => 0

def coloredEdgeCount (colors : List EdgeColor) (wanted : EdgeColor) : Nat :=
  colors.foldl (fun total color => total + if color == wanted then 1 else 0) 0

def hasColoredEdge :
    List Edge → List EdgeColor → Nat → Nat → EdgeColor → Bool
  | edge :: edges, color :: colors, first, second, wanted =>
      (joins edge first second && color == wanted) ||
        hasColoredEdge edges colors first second wanted
  | _, _, _, _, _ => false

/-- Declarative counterpart of `hasColoredEdge`, over the exact edge/color zip. -/
def HasColoredEdge
    (edges : List Edge) (colors : List EdgeColor)
    (first second : Nat) (wanted : EdgeColor) : Prop :=
  ∃ paired ∈ List.zip edges colors,
    Joins paired.1 first second ∧ paired.2 = wanted

instance hasColoredEdgeDecidable
    (edges : List Edge) (colors : List EdgeColor)
    (first second : Nat) (wanted : EdgeColor) :
    Decidable (HasColoredEdge edges colors first second wanted) := by
  unfold HasColoredEdge Joins
  infer_instance

end ProofGraphCubic3DC
