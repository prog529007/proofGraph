import ProofGraphSpiders.Spider

namespace ProofGraphSpiders

/-- The canonical six-arm profile `S(2,2,2,2,2,2)`. -/
def s222222 : SixArmSpider where
  l0 := 2
  l1 := 2
  l2 := 2
  l3 := 2
  l4 := 2
  l5 := 2
  l0_nontrivial := by decide
  l1_nontrivial := by decide
  l2_nontrivial := by decide
  l3_nontrivial := by decide
  l4_nontrivial := by decide
  l5_nontrivial := by decide
  ordered01 := by decide
  ordered12 := by decide
  ordered23 := by decide
  ordered34 := by decide
  ordered45 := by decide

/--
Labels are indexed by the deterministic numeric representation: hub first,
then the two vertices of each arm from the hub outward.
-/
def s222222Certificate : GracefulCertificate where
  labels := [0, 12, 1, 10, 2, 9, 7, 4, 11, 6, 5, 3, 8]

theorem s222222_checked :
    checkGraceful s222222 s222222Certificate = true := by
  rfl

/-- The checked fixture really is a graceful labeling of `S(2^6)`. -/
theorem s222222_isGraceful :
    IsGraceful s222222 s222222Certificate :=
  checkGraceful_sound s222222 s222222Certificate s222222_checked

end ProofGraphSpiders
