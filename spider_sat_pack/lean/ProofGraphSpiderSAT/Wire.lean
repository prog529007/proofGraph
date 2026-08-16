import ProofGraphSpiderSAT.Encoding

namespace ProofGraphSpiderSAT

open ProofGraphSpiders

/-- Dense variable count: `(M+1)^2 + M^2`. -/
def variableCount (spider : SixArmSpider) : Nat :=
  spider.vertexCount * spider.vertexCount + spider.edgeCount * spider.edgeCount

/-- Exact one-based Python variable map for both atom families. -/
def atomVariable (spider : SixArmSpider) : Atom → Nat
  | .vertexLabel vertex label =>
      1 + vertex * spider.vertexCount + label
  | .edgeDifference edge difference =>
      1 + spider.vertexCount * spider.vertexCount +
        edge * spider.edgeCount + (difference - 1)

theorem vertexCount_pos (spider : SixArmSpider) : 0 < spider.vertexCount := by
  simp [SixArmSpider.vertexCount]

theorem edgeCount_pos (spider : SixArmSpider) : 0 < spider.edgeCount := by
  have firstArmPositive : 0 < spider.l0 :=
    Nat.lt_of_lt_of_le (by decide) spider.l0_nontrivial
  unfold SixArmSpider.edgeCount SixArmSpider.armLengths
  simp only [List.sum_cons, List.sum_nil]
  omega

theorem vertexLabelVariable_injective (spider : SixArmSpider)
    {leftVertex leftLabel rightVertex rightLabel : Nat}
    (_leftVertexBound : leftVertex < spider.vertexCount)
    (leftLabelBound : leftLabel < spider.vertexCount)
    (_rightVertexBound : rightVertex < spider.vertexCount)
    (rightLabelBound : rightLabel < spider.vertexCount)
    (equal : atomVariable spider (.vertexLabel leftVertex leftLabel) =
      atomVariable spider (.vertexLabel rightVertex rightLabel)) :
    leftVertex = rightVertex ∧ leftLabel = rightLabel := by
  simp only [atomVariable] at equal
  have blockEqual : leftVertex * spider.vertexCount + leftLabel =
      rightVertex * spider.vertexCount + rightLabel := by omega
  rw [Nat.mul_comm leftVertex spider.vertexCount,
    Nat.mul_comm rightVertex spider.vertexCount] at blockEqual
  have remainderEqual := congrArg (fun value => value % spider.vertexCount) blockEqual
  simp only [Nat.mul_add_mod, Nat.mod_eq_of_lt leftLabelBound,
    Nat.mod_eq_of_lt rightLabelBound] at remainderEqual
  have labelEqual : leftLabel = rightLabel := remainderEqual
  subst rightLabel
  have productEqual : leftVertex * spider.vertexCount =
      rightVertex * spider.vertexCount := by omega
  exact ⟨Nat.mul_right_cancel (vertexCount_pos spider) productEqual, rfl⟩

theorem edgeDifferenceVariable_injective (spider : SixArmSpider)
    {leftEdge leftDifference rightEdge rightDifference : Nat}
    (_leftEdgeBound : leftEdge < spider.edgeCount)
    (leftDifferenceLower : 1 ≤ leftDifference)
    (leftDifferenceUpper : leftDifference ≤ spider.edgeCount)
    (_rightEdgeBound : rightEdge < spider.edgeCount)
    (rightDifferenceLower : 1 ≤ rightDifference)
    (rightDifferenceUpper : rightDifference ≤ spider.edgeCount)
    (equal : atomVariable spider (.edgeDifference leftEdge leftDifference) =
      atomVariable spider (.edgeDifference rightEdge rightDifference)) :
    leftEdge = rightEdge ∧ leftDifference = rightDifference := by
  simp only [atomVariable] at equal
  have blockEqual : leftEdge * spider.edgeCount + (leftDifference - 1) =
      rightEdge * spider.edgeCount + (rightDifference - 1) := by omega
  rw [Nat.mul_comm leftEdge spider.edgeCount,
    Nat.mul_comm rightEdge spider.edgeCount] at blockEqual
  have leftOffsetBound : leftDifference - 1 < spider.edgeCount := by omega
  have rightOffsetBound : rightDifference - 1 < spider.edgeCount := by omega
  have remainderEqual := congrArg (fun value => value % spider.edgeCount) blockEqual
  simp only [Nat.mul_add_mod, Nat.mod_eq_of_lt leftOffsetBound,
    Nat.mod_eq_of_lt rightOffsetBound] at remainderEqual
  have differenceEqual : leftDifference = rightDifference := by omega
  subst rightDifference
  have productEqual : leftEdge * spider.edgeCount =
      rightEdge * spider.edgeCount := by omega
  exact ⟨Nat.mul_right_cancel (edgeCount_pos spider) productEqual, rfl⟩

theorem vertexLabelVariable_ne_edgeDifferenceVariable (spider : SixArmSpider)
    {vertex label edge difference : Nat}
    (vertexBound : vertex < spider.vertexCount)
    (labelBound : label < spider.vertexCount) :
    atomVariable spider (.vertexLabel vertex label) ≠
      atomVariable spider (.edgeDifference edge difference) := by
  have withinBlock : vertex * spider.vertexCount + label <
      (vertex + 1) * spider.vertexCount := by
    rw [Nat.add_mul]
    omega
  have blockBound : (vertex + 1) * spider.vertexCount ≤
      spider.vertexCount * spider.vertexCount := by
    exact Nat.mul_le_mul_right spider.vertexCount (Nat.succ_le_iff.mpr vertexBound)
  simp only [atomVariable]
  omega

def signedVariable (spider : SixArmSpider) (literal : Literal) : Int :=
  if literal.positive then Int.ofNat (atomVariable spider literal.atom)
  else -Int.ofNat (atomVariable spider literal.atom)

def renderClause (spider : SixArmSpider) (clause : Clause) : String :=
  String.intercalate " " ((clause.map fun literal =>
    toString (signedVariable spider literal)) ++ ["0"])

/-- Canonical `strict-dimacs-cnf-v1` bytes, including the final LF. -/
def renderDimacs (spider : SixArmSpider) : String :=
  let formula := encode spider
  let header := s!"p cnf {variableCount spider} {formula.length}"
  String.intercalate "\n" (header :: formula.map (renderClause spider)) ++ "\n"

def literalCount (formula : CNF) : Nat :=
  formula.foldl (fun count clause => count + clause.length) 0

end ProofGraphSpiderSAT
