import ProofGraphSpiderSAT.Soundness
import ProofGraphSpiderSAT.Wire
import ProofGraphSpiders.UniformTwo

namespace ProofGraphSpiderSAT

open ProofGraphSpiders

theorem s222222_variableCount : variableCount s222222 = 313 := by decide

set_option maxRecDepth 100000 in
theorem s222222_clauseCount : (encode s222222).length = 5690 := by decide

set_option maxRecDepth 100000 in
theorem s222222_literalCount : literalCount (encode s222222) = 13778 := by decide

theorem s222222_encoding_satisfiable :
    ∃ valuation, Satisfies (encode s222222) valuation := by
  rcases graceful_has_sat_model s222222 s222222Certificate
    s222222_isGraceful with ⟨valuation, _, accepted⟩
  exact ⟨valuation, accepted⟩

end ProofGraphSpiderSAT
