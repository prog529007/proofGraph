import ProofGraphCubic3DC.Definitions

namespace ProofGraphCubic3DC

/-- Declarative finite semantics for a nonempty exact simple cubic graph. -/
def ExactSimpleCubic (graph : ExactGraph) : Prop :=
  0 < graph.vertexCount ∧
  Every graph.edges (WellFormedEdge graph) ∧
  graph.edges.Nodup ∧
  Every (List.range graph.vertexCount) fun vertex =>
    degree graph.edges vertex = 3

instance exactSimpleCubicDecidable (graph : ExactGraph) :
    Decidable (ExactSimpleCubic graph) := by
  unfold ExactSimpleCubic WellFormedEdge
  infer_instance

/-- One total edge color for each edge in the exact stored order. -/
def ExactColorCoverage
    (graph : ExactGraph) (certificate : ThreeDecompositionCertificate) : Prop :=
  certificate.colors.length = graph.edges.length

instance exactColorCoverageDecidable
    (graph : ExactGraph) (certificate : ThreeDecompositionCertificate) :
    Decidable (ExactColorCoverage graph certificate) := by
  unfold ExactColorCoverage
  infer_instance

/--
A ranked parent witness rooted at zero, plus exactly `n - 1` green edges.
Every non-root vertex has a green edge to a strictly lower-ranked vertex, so
the green subgraph is connected; the exact edge count makes it a spanning tree.
-/
def RankedGreenSpanningTreeCertificate
    (graph : ExactGraph) (certificate : ThreeDecompositionCertificate) : Prop :=
  certificate.parents.length = graph.vertexCount ∧
  certificate.ranks.length = graph.vertexCount ∧
  natAt certificate.ranks 0 = 0 ∧
  coloredEdgeCount certificate.colors EdgeColor.green = graph.vertexCount - 1 ∧
  Every (List.range graph.vertexCount) fun vertex =>
    vertex = 0 ∨
      let parent := natAt certificate.parents vertex
      parent < graph.vertexCount ∧
      natAt certificate.ranks parent < natAt certificate.ranks vertex ∧
      HasColoredEdge
        graph.edges certificate.colors vertex parent EdgeColor.green

instance rankedGreenSpanningTreeCertificateDecidable
    (graph : ExactGraph) (certificate : ThreeDecompositionCertificate) :
    Decidable (RankedGreenSpanningTreeCertificate graph certificate) := by
  unfold RankedGreenSpanningTreeCertificate
  infer_instance

/-- Every vertex has red degree zero or two. -/
def RedTwoRegular
    (graph : ExactGraph) (certificate : ThreeDecompositionCertificate) : Prop :=
  Every (List.range graph.vertexCount) fun vertex =>
    let redDegree := coloredDegree graph.edges certificate.colors vertex EdgeColor.red
    redDegree = 0 ∨ redDegree = 2

instance redTwoRegularDecidable
    (graph : ExactGraph) (certificate : ThreeDecompositionCertificate) :
    Decidable (RedTwoRegular graph certificate) := by
  unfold RedTwoRegular
  infer_instance

/-- Every vertex has blue degree at most one. -/
def BlueMatching
    (graph : ExactGraph) (certificate : ThreeDecompositionCertificate) : Prop :=
  Every (List.range graph.vertexCount) fun vertex =>
    coloredDegree graph.edges certificate.colors vertex EdgeColor.blue ≤ 1

instance blueMatchingDecidable
    (graph : ExactGraph) (certificate : ThreeDecompositionCertificate) :
    Decidable (BlueMatching graph certificate) := by
  unfold BlueMatching
  infer_instance

/-- Independent finite `Prop` surface for one exact 3-decomposition. -/
def ThreeDecompositionSemantics
    (graph : ExactGraph) (certificate : ThreeDecompositionCertificate) : Prop :=
  ExactSimpleCubic graph ∧
  ExactColorCoverage graph certificate ∧
  RankedGreenSpanningTreeCertificate graph certificate ∧
  RedTwoRegular graph certificate ∧
  BlueMatching graph certificate

def HasThreeDecomposition (graph : ExactGraph) : Prop :=
  ∃ certificate, ThreeDecompositionSemantics graph certificate

instance threeDecompositionSemanticsDecidable
    (graph : ExactGraph) (certificate : ThreeDecompositionCertificate) :
    Decidable (ThreeDecompositionSemantics graph certificate) := by
  unfold ThreeDecompositionSemantics
  infer_instance

/-- Executable decision procedure for the exact simple-cubic input semantics. -/
def checkCubicSimple (graph : ExactGraph) : Bool :=
  decide (ExactSimpleCubic graph)

/-- Executable decision procedure for the ranked green tree certificate. -/
def checkRootedGreen
    (graph : ExactGraph) (certificate : ThreeDecompositionCertificate) : Bool :=
  decide (RankedGreenSpanningTreeCertificate graph certificate)

def checkRedTwoRegular
    (graph : ExactGraph) (certificate : ThreeDecompositionCertificate) : Bool :=
  decide (RedTwoRegular graph certificate)

def checkBlueMatching
    (graph : ExactGraph) (certificate : ThreeDecompositionCertificate) : Bool :=
  decide (BlueMatching graph certificate)

def checkThreeDecomposition
    (graph : ExactGraph) (certificate : ThreeDecompositionCertificate) : Bool :=
  decide (ThreeDecompositionSemantics graph certificate)

theorem checkThreeDecomposition_sound
    (graph : ExactGraph) (certificate : ThreeDecompositionCertificate)
    (accepted : checkThreeDecomposition graph certificate = true) :
    ThreeDecompositionSemantics graph certificate := by
  exact of_decide_eq_true accepted

theorem checked_hasThreeDecomposition
    (graph : ExactGraph) (certificate : ThreeDecompositionCertificate)
    (accepted : checkThreeDecomposition graph certificate = true) :
    HasThreeDecomposition graph := by
  exact ⟨certificate, checkThreeDecomposition_sound graph certificate accepted⟩

end ProofGraphCubic3DC
