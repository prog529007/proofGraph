import ProofGraphSpiderUniversal.SafeZoneAssembly
import ProofGraphSpiderUniversal.UniformTwoRoute

/-!
# Ground conformance for the generic Safe-Zone assembly theorem

The existing `S(2,2,2,2,2,2)` candidate satisfies the new canonical validity
contract.  Consequently it assembles every hub-zero certificate for its
five-arm residual, not merely the one concrete certificate checked in
`UniformTwoRoute`.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

theorem s222222SafeZoneCandidate_valid :
    IsValidSafeZoneCandidate s222222 s222222SafeZoneCandidate := by
  refine ⟨rfl, ?_, ?_, ?_⟩
  · intro left right leftLe rightLe
    exact transport_hubBelow_preserves_absDiff 1 left right
  · exact checkExactRange_sound _ _ _ rfl
  · exact checkExactRange_sound _ _ _ rfl

/-- The ground candidate is representation-correct for every residual witness. -/
theorem s222222_assembles_every_hubZero_residual
    (residual : GracefulCertificate)
    (hubZero : IsHubZeroGraceful s22222 residual) :
    IsGraceful s222222
      (assembleCandidate s222222SafeZoneCandidate residual) :=
  validSafeZoneCandidate_assembles s222222SafeZoneCandidate_valid
    residual hubZero

end ProofGraphSpiderUniversal
