import ProofGraphSpiderUniversal.HubZeroReduction

/-!
# Frozen target for the end-to-end FourTwos research campaign

This module fixes the proposition that generated candidates must prove.  It is
kept separate from candidate source so a model cannot weaken the audited
theorem by redefining its statement.  Importing this authority-inert target
does not assert that the proposition is inhabited.
-/

namespace ProofGraphSpiderUniversal.EndToEndFourTwosGoal

open ProofGraphSpiders

/-- The sorted five-arm spider `S(2,2,2,2,L)` in the campaign semantics. -/
def spider (L : Nat) (lower : 2 ≤ L) : FiveArmSpider where
  l0 := 2
  l1 := 2
  l2 := 2
  l3 := 2
  l4 := L
  l0_nontrivial := by decide
  l1_nontrivial := by decide
  l2_nontrivial := by decide
  l3_nontrivial := by decide
  l4_nontrivial := lower
  ordered01 := by decide
  ordered12 := by decide
  ordered23 := by decide
  ordered34 := lower

/-- Exact quantified target selected by the ProofGraph architecture. -/
def Statement : Prop :=
  ∀ (L : Nat) (lower : 2 ≤ L),
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (spider L lower) certificate

end ProofGraphSpiderUniversal.EndToEndFourTwosGoal
