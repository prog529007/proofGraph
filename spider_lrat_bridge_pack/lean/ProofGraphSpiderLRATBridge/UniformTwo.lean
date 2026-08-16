import ProofGraphSpiderLRATBridge.Composition

namespace ProofGraphSpiderLRATBridge

open ProofGraphSpiders

/-- The finite variable-range audit passes for the known SAT control S(2^6). -/
theorem s222222_wireBoundsCheck : wireBoundsCheck s222222 = true := by
  set_option maxRecDepth 1000000 in
    decide +kernel

/--
Regression guard: because S(2^6) is known graceful, no bytes can both parse as
its exact canonical formula and pass the strict-plus-kernel LRAT checker.
This is not an UNSAT fixture and makes no negative claim about S(2^6).
-/
theorem s222222_rejects_exact_unsat_claim :
    ¬ ∃ proofBytes,
      CanonicalParseIdentity s222222 ∧
      ProofGraphSatLRAT.check (canonicalDimacsBytes s222222) proofBytes = true := by
  rintro ⟨proofBytes, identity, accepted⟩
  have notGraceful := not_graceful_of_exact_lrat s222222 proofBytes
    s222222_wireBoundsCheck identity accepted
  exact notGraceful ⟨s222222Certificate, s222222_isGraceful⟩

end ProofGraphSpiderLRATBridge
