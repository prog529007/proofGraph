import ProofGraphSpiderUniversal.ShiftedTwoTwoThreeFiveCompletion

/-!
# Audit surface for `S(2,2,3,5,e)`

This file probes the interleaved bridge, the literal `(3,5)` carrier, both
sides of the shifted finite/tail boundary, the exact first tail certificate,
the large symbolic theorem, and independent label, difference, alpha,
endpoint, and seam mutations.  It creates no ProofGraph authority.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

#check alphaGapInterleavedFiveArmSpider
#check alphaGapInterleavedCertificate
#check rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm_interleaved
#check threeFiveAlphaCore
#check shiftedTwoTwoStartFourFiniteBlock
#check shiftedTwoTwoStartFourHighAlphaBase
#check shiftedTwoTwo_startFour_all
#check twoTwoThreeFiveSpider
#check twoTwoThreeFiveSpider_armLengths
#check twoTwoThreeFiveSpider_edgeCount
#check twoTwoThreeFive_hubZero_all

/-! ## Literal carrier, interleaving, and finite boundaries -/

example : threeFiveAlphaCore.arm0 = [6,2,7] := rfl
example : threeFiveAlphaCore.arm1 = [8,1,4,3,5] := rfl
example : oddDepthLabels threeFiveAlphaCore.arm0 = [6,7] := rfl
example : evenDepthLabels threeFiveAlphaCore.arm0 = [2] := rfl
example : oddDepthLabels threeFiveAlphaCore.arm1 = [8,4,5] := rfl
example : evenDepthLabels threeFiveAlphaCore.arm1 = [1,3] := rfl

example :
    (alphaGapInterleavedCertificate threeFiveAlphaCore
      (shiftedTwoTwoStartFourFiniteBlock 5 (by decide) (by decide))).labels =
      [0,8,12,7,5,15,2,16,17,1,13,3,14,9,6,11,10,4] := rfl

example : Nonempty (ShiftedThreeArmBlock 2 2 5 3) :=
  shiftedTwoTwo_startFour_all 5 (by decide)

example : Nonempty (ShiftedThreeArmBlock 2 2 33 3) :=
  shiftedTwoTwo_startFour_all 33 (by decide)

example :
    (shiftedTwoTwoStartFourFiniteBlock 5 (by decide) (by decide)).arm0 =
      [8,12] := rfl

example :
    (shiftedTwoTwoStartFourFiniteBlock 33 (by decide) (by decide)).arm2 =
      [36,5,33,15,25,22,17,26,39,6,32,11,28,40,8,30,16,23,19,27,12,
        31,7,34,4,38,9,29,13,24,18,20,21] := rfl

/-! ## The first alpha-tail value -/

def shiftedTwoTwoThreeFiveAuditEndpointTwelveThirteen : List Nat :=
  endpointTwelveBaseCertificate 13

theorem shiftedTwoTwoThreeFiveAuditEndpointTwelveThirteen_isGraceful :
    IsEndpointTwelveGracefulPermutation 13
      shiftedTwoTwoThreeFiveAuditEndpointTwelveThirteen :=
  endpointTwelveBaseCertificate_isGraceful 13 (by decide) (by decide)

theorem shiftedTwoTwoThreeFiveAuditEndpointTwelveThirteen_isInterior :
    IsInteriorEndpointGracefulPermutation 13 12
      shiftedTwoTwoThreeFiveAuditEndpointTwelveThirteen := by
  simpa [IsEndpointTwelveGracefulPermutation,
    IsInteriorEndpointGracefulPermutation] using
      shiftedTwoTwoThreeFiveAuditEndpointTwelveThirteen_isGraceful

def shiftedTwoTwoThreeFiveAuditThirtyFour : ShiftedThreeArmBlock 2 2 34 3 :=
  shiftedTwoTwoStartFourHighAlphaBase.extendArm2High
    (seam := 13) (extension := 13) (by decide) (by decide)
    shiftedTwoTwoThreeFiveAuditEndpointTwelveThirteen
    shiftedTwoTwoThreeFiveAuditEndpointTwelveThirteen_isInterior (by rfl)

example : shiftedTwoTwoThreeFiveAuditEndpointTwelveThirteen =
    [12,0,11,1,10,2,9,3,8,4,7,5,6] := rfl

example : shiftedTwoTwoThreeFiveAuditThirtyFour.arm0 = [36,4] := rfl

example : shiftedTwoTwoThreeFiveAuditThirtyFour.arm1 = [38,5] := rfl

example : shiftedTwoTwoThreeFiveAuditThirtyFour.arm2 =
    [37,12,34,13,29,15,30,11,31,14,32,9,33,7,35,8,39,10,40,6,41,
      28,16,27,17,26,18,25,19,24,20,23,21,22] := rfl

example :
    ExactRange
      ([shiftedTwoTwoThreeFiveAuditThirtyFour.arm0,
        shiftedTwoTwoThreeFiveAuditThirtyFour.arm1,
        shiftedTwoTwoThreeFiveAuditThirtyFour.arm2].flatten) 4 38 :=
  shiftedTwoTwoThreeFiveAuditThirtyFour.labelsExact

example :
    ExactRange
      ([pathDifferences 0 shiftedTwoTwoThreeFiveAuditThirtyFour.arm0,
        pathDifferences 0 shiftedTwoTwoThreeFiveAuditThirtyFour.arm1,
        pathDifferences 0 shiftedTwoTwoThreeFiveAuditThirtyFour.arm2].flatten)
        1 38 :=
  shiftedTwoTwoThreeFiveAuditThirtyFour.differencesExact

/-! ## Full five-arm boundaries and a large symbolic probe -/

example :
    (twoTwoThreeFiveSpider 5 (by decide)).armLengths = [2,2,3,5,5] := rfl

example :
    (twoTwoThreeFiveSpider 1000 (by decide)).armLengths =
      [2,2,3,5,1000] := rfl

example : (twoTwoThreeFiveSpider 5 (by decide)).edgeCount = 17 := by
  exact twoTwoThreeFiveSpider_edgeCount 5 (by decide)

example : (twoTwoThreeFiveSpider 1000 (by decide)).edgeCount = 1012 := by
  exact twoTwoThreeFiveSpider_edgeCount 1000 (by decide)

example :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (twoTwoThreeFiveSpider 5 (by decide)) certificate :=
  twoTwoThreeFive_hubZero_all 5 (by decide)

example :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (twoTwoThreeFiveSpider 34 (by decide)) certificate :=
  twoTwoThreeFive_hubZero_all 34 (by decide)

example :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful
        (twoTwoThreeFiveSpider 1000 (by decide)) certificate :=
  twoTwoThreeFive_hubZero_all 1000 (by decide)

/-! ## Independent mutation probes -/

/- Duplicating ten and deleting four breaks the finite `e=5` label
interval. -/
example :
    checkExactRange ([[8,12], [7,5], [9,6,11,10,10]].flatten) 4 9 = false :=
  rfl

/- Swapping the two first-arm labels preserves the `e=5` label set but
breaks its complete difference interval. -/
example :
    checkExactRange
      ([pathDifferences 0 [12,8], pathDifferences 0 [7,5],
        pathDifferences 0 [9,6,11,10,4]].flatten) 1 9 = false := rfl

/- Two consecutive labels above cut fifteen destroy alpha crossing. -/
example : ¬ AlphaAcrossCut 15 (0 :: [23,25]) := by
  simp [AlphaAcrossCut, CrossesAlphaCut]

/- Translating endpoint eleven instead of twelve gives seam fourteen, not
thirteen, from the raised high leaf. -/
example :
    absDiff (shiftedAlphaRaiseValue 15 13 28) (15 + 1 + 11) ≠ 13 := by
  decide

/- Swapping the first two endpoint-path values preserves its label set but
breaks the complete difference interval. -/
example :
    checkExactRange
      (consecutiveAbsDifferences [0,12,11,1,10,2,9,3,8,4,7,5,6])
        1 12 = false := rfl

#print axioms alphaGapInterleavedCertificate
#print axioms rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm_interleaved
#print axioms threeFiveAlphaCore
#print axioms shiftedTwoTwoStartFourFiniteBlock
#print axioms shiftedTwoTwoStartFourHighAlphaBase
#print axioms shiftedTwoTwo_startFour_all
#print axioms twoTwoThreeFiveSpider_edgeCount
#print axioms twoTwoThreeFive_hubZero_all
#print axioms shiftedTwoTwoThreeFiveAuditThirtyFour

end ProofGraphSpiderUniversal
