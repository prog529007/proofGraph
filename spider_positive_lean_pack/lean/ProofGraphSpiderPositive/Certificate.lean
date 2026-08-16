import ProofGraphSpiderSAT.Soundness
import ProofGraphSpiders.UniformTwo

namespace ProofGraphSpiderPositive

open ProofGraphSpiders
open ProofGraphSpiderSAT

/--
The labeling decoded from the pinned CaDiCaL positive-control result for the
exact instance `S(2,2,2,2,2,2)`.  This is intentionally a new certificate,
not the older hand-authored `ProofGraphSpiders.s222222Certificate` fixture.
-/
def cadicalDecodedS222222Certificate : GracefulCertificate where
  labels := [0, 1, 4, 11, 3, 9, 5, 7, 2, 10, 8, 12, 6]

/-- The decoded certificate retains its exact thirteen-label identity. -/
theorem cadicalDecodedS222222_labels :
    cadicalDecodedS222222Certificate.labels =
      [0, 1, 4, 11, 3, 9, 5, 7, 2, 10, 8, 12, 6] := by
  rfl

/-- Kernel evaluation of the exact positive certificate. -/
theorem cadicalDecodedS222222_checked :
    checkGraceful s222222 cadicalDecodedS222222Certificate = true := by
  rfl

/-- The exact CaDiCaL-decoded labeling is graceful on the exact `S(2^6)` instance. -/
theorem cadicalDecodedS222222_isGraceful :
    IsGraceful s222222 cadicalDecodedS222222Certificate :=
  checkGraceful_sound s222222 cadicalDecodedS222222Certificate
    cadicalDecodedS222222_checked

/--
The decoded labeling is not interchangeable with the existing UniformTwo
fixture, even though both certify the same exact spider instance.
-/
theorem cadicalDecodedS222222_ne_uniformTwo :
    cadicalDecodedS222222Certificate.labels ≠ s222222Certificate.labels := by
  decide

/--
The certificate-derived valuation satisfies the existing exact spider CNF.
This theorem checks the decoded witness; it does not trust or authorize the
solver process that proposed it.
-/
theorem cadicalDecodedS222222_satisfiesEncoding :
    Satisfies (encode s222222)
      (certificateValuation s222222 cadicalDecodedS222222Certificate) :=
  certificateValuation_satisfies s222222 cadicalDecodedS222222Certificate
    cadicalDecodedS222222_isGraceful

/--
One theorem surface binds the exact labels, exact spider, graceful semantics,
and the corresponding valuation of the existing exact encoding.
-/
theorem cadicalDecodedS222222_exactPositive :
    cadicalDecodedS222222Certificate.labels =
        [0, 1, 4, 11, 3, 9, 5, 7, 2, 10, 8, 12, 6] ∧
      IsGraceful s222222 cadicalDecodedS222222Certificate ∧
      Satisfies (encode s222222)
        (certificateValuation s222222 cadicalDecodedS222222Certificate) := by
  exact ⟨cadicalDecodedS222222_labels,
    cadicalDecodedS222222_isGraceful,
    cadicalDecodedS222222_satisfiesEncoding⟩

end ProofGraphSpiderPositive
