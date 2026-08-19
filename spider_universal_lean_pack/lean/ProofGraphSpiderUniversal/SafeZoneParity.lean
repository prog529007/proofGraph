import ProofGraphSpiderUniversal.SafeZoneAssembly

/-!
# Explicit parity candidates for the Safe-Zone construction

These definitions encode the even and odd alternating-extremes formulas from
the retained research node.  This module proves their list lengths and affine
difference-preservation fields.  The complementary-label permutation and the
primary difference block remain explicit `ExactRange` hypotheses in the two
`*_valid_of_exactRanges` theorems.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-- Emit `count` consecutive pairs, starting the formula index at `offset`. -/
def pairSequence (first second : Nat → Nat) : Nat → Nat → List Nat
  | _, 0 => []
  | offset, count + 1 =>
      first offset :: second offset ::
        pairSequence first second (offset + 1) count

theorem pairSequence_length (first second : Nat → Nat)
    (offset count : Nat) :
    (pairSequence first second offset count).length = 2 * count := by
  induction count generalizing offset with
  | zero => rfl
  | succ count inductionHypothesis =>
      simp only [pairSequence, List.length_cons, inductionHypothesis]
      omega

/-- Labels `[s+m+1,m-1,s+m+2,m-2,...,s+2m,0]`. -/
def evenPrimaryLabels (residualEdges half : Nat) : List Nat :=
  pairSequence
    (fun offset => residualEdges + half + 1 + offset)
    (fun offset => half - offset - 1)
    0 half

/-- Labels `[m,s+m+2,m-1,s+m+3,...,1,s+2m+1,0]`. -/
def oddPrimaryLabels (residualEdges half : Nat) : List Nat :=
  pairSequence
      (fun offset => half - offset)
      (fun offset => residualEdges + half + 2 + offset)
      0 half ++
    [0]

def evenSafeZoneCandidate (spider : SixArmSpider) (half : Nat) :
    SafeZoneCandidate spider where
  side := .hubBelow
  hubLabel := half
  primaryArmLabels := evenPrimaryLabels (residualFive spider).edgeCount half

def oddSafeZoneCandidate (spider : SixArmSpider) (half : Nat) :
    SafeZoneCandidate spider where
  side := .hubAbove
  hubLabel := (residualFive spider).edgeCount + half + 1
  primaryArmLabels := oddPrimaryLabels (residualFive spider).edgeCount half

theorem evenPrimaryLabels_length (residualEdges half : Nat) :
    (evenPrimaryLabels residualEdges half).length = 2 * half := by
  exact pairSequence_length _ _ 0 half

theorem oddPrimaryLabels_length (residualEdges half : Nat) :
    (oddPrimaryLabels residualEdges half).length = 2 * half + 1 := by
  simp [oddPrimaryLabels, pairSequence_length]

theorem evenSafeZoneCandidate_primaryLength (spider : SixArmSpider)
    (half : Nat) (longest : spider.l5 = 2 * half) :
    (evenSafeZoneCandidate spider half).primaryArmLabels.length = spider.l5 := by
  simpa [evenSafeZoneCandidate, evenPrimaryLabels_length] using longest.symm

theorem oddSafeZoneCandidate_primaryLength (spider : SixArmSpider)
    (half : Nat) (longest : spider.l5 = 2 * half + 1) :
    (oddSafeZoneCandidate spider half).primaryArmLabels.length = spider.l5 := by
  simpa [oddSafeZoneCandidate, oddPrimaryLabels_length] using longest.symm

theorem evenSafeZoneCandidate_transportPreservesDifference
    (spider : SixArmSpider) (half left right : Nat)
    (_leftLe : left ≤ (residualFive spider).edgeCount)
    (_rightLe : right ≤ (residualFive spider).edgeCount) :
    absDiff
        (transportResidualLabel (evenSafeZoneCandidate spider half).side
          (evenSafeZoneCandidate spider half).hubLabel left)
        (transportResidualLabel (evenSafeZoneCandidate spider half).side
          (evenSafeZoneCandidate spider half).hubLabel right) =
      absDiff left right := by
  exact transport_hubBelow_preserves_absDiff half left right

theorem oddSafeZoneCandidate_transportPreservesDifference
    (spider : SixArmSpider) (half left right : Nat)
    (leftLe : left ≤ (residualFive spider).edgeCount)
    (rightLe : right ≤ (residualFive spider).edgeCount) :
    absDiff
        (transportResidualLabel (oddSafeZoneCandidate spider half).side
          (oddSafeZoneCandidate spider half).hubLabel left)
        (transportResidualLabel (oddSafeZoneCandidate spider half).side
          (oddSafeZoneCandidate spider half).hubLabel right) =
      absDiff left right := by
  apply transport_hubAbove_preserves_absDiff <;>
    simp only [oddSafeZoneCandidate] <;> omega

/-- Only the two combinatorial exact-range facts remain in the even branch. -/
theorem evenSafeZoneCandidate_valid_of_exactRanges
    (spider : SixArmSpider) (half : Nat)
    (longest : spider.l5 = 2 * half)
    (labelsExact :
      ExactRange
        (canonicalAssemblyLabels spider (evenSafeZoneCandidate spider half))
        0 spider.vertexCount)
    (differencesExact :
      ExactRange
        (canonicalPrimaryDifferences spider (evenSafeZoneCandidate spider half))
        ((residualFive spider).edgeCount + 1) spider.l5) :
    IsValidSafeZoneCandidate spider (evenSafeZoneCandidate spider half) := by
  refine ⟨evenSafeZoneCandidate_primaryLength spider half longest, ?_,
    labelsExact, differencesExact⟩
  intro left right leftLe rightLe
  exact evenSafeZoneCandidate_transportPreservesDifference
    spider half left right leftLe rightLe

/-- Only the two combinatorial exact-range facts remain in the odd branch. -/
theorem oddSafeZoneCandidate_valid_of_exactRanges
    (spider : SixArmSpider) (half : Nat)
    (longest : spider.l5 = 2 * half + 1)
    (labelsExact :
      ExactRange
        (canonicalAssemblyLabels spider (oddSafeZoneCandidate spider half))
        0 spider.vertexCount)
    (differencesExact :
      ExactRange
        (canonicalPrimaryDifferences spider (oddSafeZoneCandidate spider half))
        ((residualFive spider).edgeCount + 1) spider.l5) :
    IsValidSafeZoneCandidate spider (oddSafeZoneCandidate spider half) := by
  refine ⟨oddSafeZoneCandidate_primaryLength spider half longest, ?_,
    labelsExact, differencesExact⟩
  intro left right leftLe rightLe
  exact oddSafeZoneCandidate_transportPreservesDifference
    spider half left right leftLe rightLe

end ProofGraphSpiderUniversal
