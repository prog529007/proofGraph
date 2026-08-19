import ProofGraphSpiderUniversal.HubZeroReduction

/-!
# Ground alignment check for the safe-zone route

This is a singleton conformance theorem, not evidence for either universal
premise.  It checks that the frozen residual convention and prescribed
safe-zone assembly agree with the existing `S(2,2,2,2,2,2)` semantics.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-- The five-arm residual `S(2,2,2,2,2)`. -/
def s22222 : FiveArmSpider where
  l0 := 2
  l1 := 2
  l2 := 2
  l3 := 2
  l4 := 2
  l0_nontrivial := by decide
  l1_nontrivial := by decide
  l2_nontrivial := by decide
  l3_nontrivial := by decide
  l4_nontrivial := by decide
  ordered01 := by decide
  ordered12 := by decide
  ordered23 := by decide
  ordered34 := by decide

theorem s222222_residual_is_s22222 :
    residualFive s222222 = s22222 := by
  rfl

/-- A checked hub-zero graceful labeling of the exact five-arm residual. -/
def s22222HubZeroCertificate : GracefulCertificate where
  labels := [0, 10, 5, 9, 6, 8, 4, 7, 1, 2, 3]

theorem s22222_hubZero_isGraceful :
    IsHubZeroGraceful s22222 s22222HubZeroCertificate := by
  refine ⟨rfl, ?_, ?_⟩
  · exact checkExactRange_sound _ _ _ rfl
  · exact checkExactRange_sound _ _ _ rfl

/--
For longest-arm length two, Safe Zone Lemma 3.1 puts the hub at `1`,
translates residual labels upward, and labels the final arm `12,0`.
-/
def s222222SafeZoneCandidate : SafeZoneCandidate s222222 where
  side := .hubBelow
  hubLabel := 1
  primaryArmLabels := [12, 0]

theorem s222222_assembled_labels :
    (assembleCandidate s222222SafeZoneCandidate
      s22222HubZeroCertificate).labels =
      [1, 11, 6, 10, 7, 9, 5, 8, 2, 3, 4, 12, 0] := by
  rfl

theorem s222222_safeZone_checked :
    checkGraceful s222222
      (assembleCandidate s222222SafeZoneCandidate
        s22222HubZeroCertificate) = true := by
  rfl

/-- The one exact assembled candidate reaches the established semantics. -/
theorem s222222_assembled_from_hubZero :
    IsGraceful s222222
      (assembleCandidate s222222SafeZoneCandidate
        s22222HubZeroCertificate) :=
  checkGraceful_sound _ _ s222222_safeZone_checked

end ProofGraphSpiderUniversal
