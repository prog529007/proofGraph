import ProofGraphSpiderUniversal.TerminalBoundaryLongTail

/-!
# Direct audit for the `(2,2,3,3,n)` terminal long-tail family
-/

open ProofGraphSpiderUniversal
open ProofGraphSpiders

#check terminalBoundaryLongTailSpider
#check terminalBoundaryLongTail_small_hubZero
#check terminalBoundaryLongTail_fixedLabels_perm
#check terminalBoundaryLongTail_fixedDifferences_perm
#check terminalBoundaryLongTail_pathDifferences
#check terminalBoundaryLongTail_of_endpointSeven
#check terminalBoundaryLongTail_large_hubZero
#check terminalBoundaryLongTail_nineteen_hubZero
#check terminalBoundaryLongTail_hubZero

/-! The two endpoints of the fifteen-certificate finite interval. -/

example :
    IsHubZeroGraceful (terminalBoundaryLongTailSpider 4 (by decide))
      (terminalBoundaryLongTailSmallCertificate 4) := by
  exact terminalBoundaryLongTail_small_hubZero 4 (by decide) (by decide)

example :
    IsHubZeroGraceful (terminalBoundaryLongTailSpider 18 (by decide))
      (terminalBoundaryLongTailSmallCertificate 18) := by
  exact terminalBoundaryLongTail_small_hubZero 18 (by decide) (by decide)

/-! The endpoint-family seams `q=8` and `q=9`. -/

example : ∃ values : List Nat,
    IsEndpointSevenGracefulPermutation 8 values :=
  endpointSevenGracefulFamily_closed 8 (by decide)

example : ∃ values : List Nat,
    IsEndpointSevenGracefulPermutation 9 values :=
  endpointSevenGracefulFamily_closed 9 (by decide)

example : IsHubZeroGraceful
    (terminalBoundaryLongTailSpider 19 (by decide))
    (terminalBoundaryLongTailLargeCertificate 8
      (endpointSevenBaseCertificate 8)) := by
  exact terminalBoundaryLongTail_of_endpointSeven 8 (by decide)
    (endpointSevenBaseCertificate_isGraceful 8 (by decide) (by decide))

example : IsHubZeroGraceful
    (terminalBoundaryLongTailSpider 20 (by decide))
    (terminalBoundaryLongTailLargeCertificate 9
      (endpointSevenBaseCertificate 9)) := by
  exact terminalBoundaryLongTail_of_endpointSeven 9 (by decide)
    (endpointSevenBaseCertificate_isGraceful 9 (by decide) (by decide))

example :
    terminalBoundaryLongTailLargeCertificate 8
      (endpointSevenBaseCertificate 8) =
    ⟨[0, 29, 1, 23, 3, 24, 5, 26, 27, 2, 28,
      22, 4, 21, 6, 20, 7, 19, 8, 18, 9, 25,
      17, 10, 16, 11, 15, 12, 14, 13]⟩ := by
  rfl

/-! The first symbolic crack and a large, non-enumerated theorem probe. -/

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful (terminalBoundaryLongTailSpider 19 (by decide))
      certificate :=
  terminalBoundaryLongTail_nineteen_hubZero

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful (terminalBoundaryLongTailSpider 1000 (by decide))
      certificate :=
  terminalBoundaryLongTail_hubZero 1000 (by decide)

/-! A label-preserving low-seam swap destroys the n=19 difference range. -/

def terminalBoundaryLongTailNineteenMutation : GracefulCertificate :=
  ⟨[0, 29, 1, 23, 3, 24, 5, 26, 27, 2, 28,
    22, 4, 21, 6, 20, 7, 19, 9, 18, 8, 25,
    17, 10, 16, 11, 15, 12, 14, 13]⟩

example : ¬ IsHubZeroGraceful
    (terminalBoundaryLongTailSpider 19 (by decide))
    terminalBoundaryLongTailNineteenMutation := by
  intro graceful
  have missingEleven := graceful.2.2.2.2 (⟨10, by decide⟩ : Fin 29)
  change Occurs 11
    [29, 28, 23, 20, 24, 19, 21, 27, 25, 26, 22,
      18, 17, 15, 14, 13, 12, 10, 9, 10, 17, 8, 7,
      6, 5, 4, 3, 2, 1] at missingEleven
  simp [Occurs] at missingEleven

def terminalBoundaryLongTailNineteenLabelMutation : GracefulCertificate :=
  ⟨[0, 28, 1, 23, 3, 24, 5, 26, 27, 2, 28,
    22, 4, 21, 6, 20, 7, 19, 8, 18, 9, 25,
    17, 10, 16, 11, 15, 12, 14, 13]⟩

example : ¬ IsHubZeroGraceful
    (terminalBoundaryLongTailSpider 19 (by decide))
    terminalBoundaryLongTailNineteenLabelMutation := by
  intro graceful
  have missingTwentyNine := graceful.2.1.2.2 (⟨29, by decide⟩ : Fin 30)
  change Occurs 29
    [0, 28, 1, 23, 3, 24, 5, 26, 27, 2, 28,
      22, 4, 21, 6, 20, 7, 19, 8, 18, 9, 25,
      17, 10, 16, 11, 15, 12, 14, 13] at missingTwentyNine
  simp [Occurs] at missingTwentyNine

#print axioms terminalBoundaryLongTail_small_hubZero
#print axioms terminalBoundaryLongTail_fixedLabels_perm
#print axioms terminalBoundaryLongTail_fixedDifferences_perm
#print axioms terminalBoundaryLongTail_pathDifferences
#print axioms terminalBoundaryLongTail_of_endpointSeven
#print axioms terminalBoundaryLongTail_large_hubZero
#print axioms terminalBoundaryLongTail_nineteen_hubZero
#print axioms terminalBoundaryLongTail_hubZero
