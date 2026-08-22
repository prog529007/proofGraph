import ProofGraphSpiderUniversal.FourTwosFamily
import ProofGraphSpiderUniversal.FourTwosGoal

/-!
# Frozen leaf targets for the decomposed FourTwos v5 campaign

The four propositions below are runner-owned interfaces.  Generated modules
prove one interface each; they cannot weaken the target by restating it.  The
split starts at `L = 6`, because the four smaller lengths are already checked
in `FourTwosFamily` and every short-arm subtraction has its stable direction
from this point onward.
-/

namespace ProofGraphSpiderUniversal.FourTwosV5Goals

open ProofGraphSpiders
open ProofGraphSpiderUniversal

/-- The vertex-label permutation obligation at one exact long-arm length. -/
def LabelsStatement (L : Nat) (lower : 2 ≤ L) : Prop :=
  [fourTwosBlock0 L, fourTwosBlock1 L, fourTwosBlock2 L,
      fourTwosBlock3 L, fourTwosBlock4 L].flatten.Perm
    (canonicalRange 1 (fourTwosSpider L lower).edgeCount)

/-- The edge-difference permutation obligation at one exact long-arm length. -/
def DifferencesStatement (L : Nat) (lower : 2 ≤ L) : Prop :=
  [pathDifferences 0 (fourTwosBlock0 L),
      pathDifferences 0 (fourTwosBlock1 L),
      pathDifferences 0 (fourTwosBlock2 L),
      pathDifferences 0 (fourTwosBlock3 L),
      pathDifferences 0 (fourTwosBlock4 L)].flatten.Perm
    (canonicalRange 1 (fourTwosSpider L lower).edgeCount)

/-- The already kernel-checked exceptional branch retained as one campaign
handoff proposition. -/
def FiniteStatement : Prop :=
  IsHubZeroGraceful (fourTwosSpider 2 (by decide)) (fourTwosCertificate 2) ∧
  IsHubZeroGraceful (fourTwosSpider 3 (by decide)) (fourTwosCertificate 3) ∧
  IsHubZeroGraceful (fourTwosSpider 4 (by decide)) (fourTwosCertificate 4) ∧
  IsHubZeroGraceful (fourTwosSpider 5 (by decide)) (fourTwosCertificate 5)

/-- Stable even-length vertex-label leaf, with `L = 2k ≥ 6`. -/
def EvenLabelsStatement : Prop :=
  ∀ (k : Nat) (stable : 3 ≤ k),
    LabelsStatement (2 * k) (by omega)

/-- Stable odd-length vertex-label leaf, with `L = 2k+1 ≥ 7`. -/
def OddLabelsStatement : Prop :=
  ∀ (k : Nat) (stable : 3 ≤ k),
    LabelsStatement (2 * k + 1) (by omega)

/-- Stable even-length edge-difference leaf, with `L = 2k ≥ 6`. -/
def EvenDifferencesStatement : Prop :=
  ∀ (k : Nat) (stable : 3 ≤ k),
    DifferencesStatement (2 * k) (by omega)

/-- Stable odd-length edge-difference leaf, with `L = 2k+1 ≥ 7`. -/
def OddDifferencesStatement : Prop :=
  ∀ (k : Nat) (stable : 3 ≤ k),
    DifferencesStatement (2 * k + 1) (by omega)

/-- Runner-owned assembly bridge.  It contains no leaf proof: it only combines
the checked exceptional handoff, the four parity leaves, and the existing
`fourTwos_hubZero_of_permutations` transport theorem. -/
theorem statement_of_checked_leaves
    (finite : FiniteStatement)
    (evenLabels : EvenLabelsStatement)
    (oddLabels : OddLabelsStatement)
    (evenDifferences : EvenDifferencesStatement)
    (oddDifferences : OddDifferencesStatement) :
    EndToEndFourTwosGoal.Statement := by
  intro L lower
  refine ⟨fourTwosCertificate L, ?_⟩
  rcases finite with ⟨finite2, finite3, finite4, finite5⟩
  by_cases small : L ≤ 5
  · have cases : L = 2 ∨ L = 3 ∨ L = 4 ∨ L = 5 := by omega
    rcases cases with rfl | rfl | rfl | rfl <;>
      simpa [EndToEndFourTwosGoal.spider, fourTwosSpider]
  · have stableLength : 6 ≤ L := by omega
    have modulusBound : L % 2 < 2 := Nat.mod_lt L (by decide)
    by_cases even : L % 2 = 0
    · have representation : 2 * (L / 2) = L := by omega
      have stable : 3 ≤ L / 2 := by omega
      apply fourTwos_hubZero_of_permutations L lower
      · simpa [LabelsStatement, representation] using
          evenLabels (L / 2) stable
      · simpa [DifferencesStatement, representation] using
          evenDifferences (L / 2) stable
    · have odd : L % 2 = 1 := by omega
      have representation : 2 * (L / 2) + 1 = L := by omega
      have stable : 3 ≤ L / 2 := by omega
      apply fourTwos_hubZero_of_permutations L lower
      · simpa [LabelsStatement, representation] using
          oddLabels (L / 2) stable
      · simpa [DifferencesStatement, representation] using
          oddDifferences (L / 2) stable

end ProofGraphSpiderUniversal.FourTwosV5Goals
