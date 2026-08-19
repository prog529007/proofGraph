import ProofGraphSpiderUniversal.TerminalURay

/-!
# Direct audit for the `U_n=(2,2,3,4,n)` terminal ray
-/

open ProofGraphSpiderUniversal
open ProofGraphSpiders

#check terminalURaySpider
#check terminalURay_small_hubZero
#check terminalURay_fixedLabels_perm
#check terminalURay_fixedDifferences_perm
#check terminalURay_pathDifferences
#check terminalURay_of_endpointSeven
#check terminalURay_large_hubZero
#check terminalURay_nineteen_hubZero
#check terminalURay_hubZero

/-! The two endpoints of the fifteen-certificate finite interval. -/

example :
    IsHubZeroGraceful (terminalURaySpider 4 (by decide))
      (terminalURaySmallCertificate 4) := by
  exact terminalURay_small_hubZero 4 (by decide) (by decide)

example :
    IsHubZeroGraceful (terminalURaySpider 18 (by decide))
      (terminalURaySmallCertificate 18) := by
  exact terminalURay_small_hubZero 18 (by decide) (by decide)

/-! The endpoint-family seams `q=8` and `q=9`. -/

example : ∃ values : List Nat,
    IsEndpointSevenGracefulPermutation 8 values :=
  endpointSevenGracefulFamily_closed 8 (by decide)

example : ∃ values : List Nat,
    IsEndpointSevenGracefulPermutation 9 values :=
  endpointSevenGracefulFamily_closed 9 (by decide)

example : IsHubZeroGraceful
    (terminalURaySpider 19 (by decide))
    (terminalURayLargeCertificate 8
      (endpointSevenBaseCertificate 8)) := by
  exact terminalURay_of_endpointSeven 8 (by decide)
    (endpointSevenBaseCertificate_isGraceful 8 (by decide) (by decide))

example : IsHubZeroGraceful
    (terminalURaySpider 20 (by decide))
    (terminalURayLargeCertificate 9
      (endpointSevenBaseCertificate 9)) := by
  exact terminalURay_of_endpointSeven 9 (by decide)
    (endpointSevenBaseCertificate_isGraceful 9 (by decide) (by decide))

example :
    terminalURayLargeCertificate 8
      (endpointSevenBaseCertificate 8) =
    ⟨[0, 30, 1, 28, 2, 27, 4, 29, 24, 8, 21, 3,
      22, 7, 19, 10, 20, 9, 23, 6, 25, 5, 26,
      18, 11, 17, 12, 16, 13, 15, 14]⟩ := by
  rfl

/-! The first symbolic crack and a large, non-enumerated theorem probe. -/

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful (terminalURaySpider 19 (by decide)) certificate :=
  terminalURay_nineteen_hubZero

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful (terminalURaySpider 1000 (by decide)) certificate :=
  terminalURay_hubZero 1000 (by decide)

/-! A label-preserving low-leaf swap destroys the `n=19` difference range. -/

def terminalURayNineteenMutation : GracefulCertificate :=
  ⟨[0, 30, 2, 28, 1, 27, 4, 29, 24, 8, 21, 3,
    22, 7, 19, 10, 20, 9, 23, 6, 25, 5, 26,
    18, 11, 17, 12, 16, 13, 15, 14]⟩

example : ¬ IsHubZeroGraceful
    (terminalURaySpider 19 (by decide))
    terminalURayNineteenMutation := by
  intro graceful
  have missingTwentyNine := graceful.2.2.2.2 (⟨28, by decide⟩ : Fin 30)
  change Occurs 29
    [30, 28, 28, 27, 27, 23, 25, 24, 16, 13, 18,
      22, 15, 12, 9, 10, 11, 14, 17, 19, 20, 21, 8, 7,
      6, 5, 4, 3, 2, 1] at missingTwentyNine
  simp [Occurs] at missingTwentyNine

def terminalURayNineteenLabelMutation : GracefulCertificate :=
  ⟨[0, 29, 1, 28, 2, 27, 4, 29, 24, 8, 21, 3,
    22, 7, 19, 10, 20, 9, 23, 6, 25, 5, 26,
    18, 11, 17, 12, 16, 13, 15, 14]⟩

example : ¬ IsHubZeroGraceful
    (terminalURaySpider 19 (by decide))
    terminalURayNineteenLabelMutation := by
  intro graceful
  have missingThirty := graceful.2.1.2.2 (⟨30, by decide⟩ : Fin 31)
  change Occurs 30
    [0, 29, 1, 28, 2, 27, 4, 29, 24, 8, 21, 3,
      22, 7, 19, 10, 20, 9, 23, 6, 25, 5, 26,
      18, 11, 17, 12, 16, 13, 15, 14] at missingThirty
  simp [Occurs] at missingThirty

#print axioms terminalURay_small_hubZero
#print axioms terminalURay_fixedLabels_perm
#print axioms terminalURay_fixedDifferences_perm
#print axioms terminalURay_pathDifferences
#print axioms terminalURay_of_endpointSeven
#print axioms terminalURay_large_hubZero
#print axioms terminalURay_nineteen_hubZero
#print axioms terminalURay_hubZero
