import ProofGraphSynthetic.False.Witness

namespace ProofGraphSynthetic.False

example : checkCounterexample 8 = true := by decide
example : checkCounterexample 7 = false := by decide
example : checkCounterexample 9 = false := by decide

end ProofGraphSynthetic.False

