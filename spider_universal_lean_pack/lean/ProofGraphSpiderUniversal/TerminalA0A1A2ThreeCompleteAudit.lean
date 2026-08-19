import ProofGraphSpiderUniversal.TerminalA0A1A2ThreeComplete

/-!
# Audit surface for the reviewed `(3,3,3,d,n)` face

The aggregate theorem checked here is explicitly conditional on
`InteriorEndpointGracefulPathFamily`.  The `d=3,4,5,6` surface, all 71 finite
rows, the ten seam-five cores, their recurrence, the local endpoint-witness
bridge, and the threshold-equality Walecki tails are constructive.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

set_option maxRecDepth 10000

#check terminalA0A1A2ThreeSpider
#check TerminalA0A1A2ThreeFiniteKey
#check terminalA0A1A2ThreeFiniteCertificate
#check terminalA0A1A2Three_finite_hubZero
#check endpointSixGracefulFamily_closed
#check endpointSixReflectedGracefulFamily_closed
#check terminalA0A1A2Three_d3_large_hubZero
#check terminalA0A1A2Three_d4_large_hubZero
#check terminalA0A1A2Three_d5_large_hubZero
#check terminalA0A1A2Three_d6_large_hubZero
#check TerminalThreeAlphaCore
#check terminalThreeAlphaBaseData
#check terminalThreeAlphaCore_step
#check terminalThreeAlphaCore_allData
#check terminalThreeAlphaCore_to_hubZero
#check terminalA0A1A2Three_dGe7_of_endpointWitness
#check terminalA0A1A2Three_dGe7_large_of_interiorEndpointFamily
#check terminalA0A1A2Three_d3_to_d6_hubZero
#check terminalA0A1A2Three_hubZero_of_interiorEndpointFamily

/-! ## Exact 71-row table and every interval boundary -/

private def terminalThreeAuditFinitePairs : List (Nat × Nat) :=
  (List.range' 3 14).map (fun n => (3, n)) ++
  (List.range' 4 13).map (fun n => (4, n)) ++
  (List.range' 5 10).map (fun n => (5, n)) ++
  (List.range' 6 9).map (fun n => (6, n)) ++
  (List.range' 7 5).map (fun n => (7, n)) ++
  (List.range' 8 4).map (fun n => (8, n)) ++
  (List.range' 9 4).map (fun n => (9, n)) ++
  (List.range' 10 3).map (fun n => (10, n)) ++
  (List.range' 11 3).map (fun n => (11, n)) ++
  (List.range' 12 2).map (fun n => (12, n)) ++
  (List.range' 13 2).map (fun n => (13, n)) ++
  [(14, 14), (15, 15)]

example : terminalThreeAuditFinitePairs.length = 71 := by decide

example (n : Nat) (lower : 3 ≤ n) (upper : n ≤ 16) :
    TerminalA0A1A2ThreeFiniteKey 3 n := by
  simp [TerminalA0A1A2ThreeFiniteKey, lower, upper]
example (n : Nat) (lower : 4 ≤ n) (upper : n ≤ 16) :
    TerminalA0A1A2ThreeFiniteKey 4 n := by
  simp [TerminalA0A1A2ThreeFiniteKey, lower, upper]
example (n : Nat) (lower : 5 ≤ n) (upper : n ≤ 14) :
    TerminalA0A1A2ThreeFiniteKey 5 n := by
  simp [TerminalA0A1A2ThreeFiniteKey, lower, upper]
example (n : Nat) (lower : 6 ≤ n) (upper : n ≤ 14) :
    TerminalA0A1A2ThreeFiniteKey 6 n := by
  simp [TerminalA0A1A2ThreeFiniteKey, lower, upper]
example (n : Nat) (lower : 7 ≤ n) (upper : n ≤ 11) :
    TerminalA0A1A2ThreeFiniteKey 7 n := by
  simp [TerminalA0A1A2ThreeFiniteKey, lower, upper]
example (n : Nat) (lower : 8 ≤ n) (upper : n ≤ 11) :
    TerminalA0A1A2ThreeFiniteKey 8 n := by
  simp [TerminalA0A1A2ThreeFiniteKey, lower, upper]
example (n : Nat) (lower : 9 ≤ n) (upper : n ≤ 12) :
    TerminalA0A1A2ThreeFiniteKey 9 n := by
  simp [TerminalA0A1A2ThreeFiniteKey, lower, upper]
example (n : Nat) (lower : 10 ≤ n) (upper : n ≤ 12) :
    TerminalA0A1A2ThreeFiniteKey 10 n := by
  simp [TerminalA0A1A2ThreeFiniteKey, lower, upper]
example (n : Nat) (lower : 11 ≤ n) (upper : n ≤ 13) :
    TerminalA0A1A2ThreeFiniteKey 11 n := by
  simp [TerminalA0A1A2ThreeFiniteKey, lower, upper]
example (n : Nat) (lower : 12 ≤ n) (upper : n ≤ 13) :
    TerminalA0A1A2ThreeFiniteKey 12 n := by
  simp [TerminalA0A1A2ThreeFiniteKey, lower, upper]
example (n : Nat) (lower : 13 ≤ n) (upper : n ≤ 14) :
    TerminalA0A1A2ThreeFiniteKey 13 n := by
  simp [TerminalA0A1A2ThreeFiniteKey, lower, upper]
example : TerminalA0A1A2ThreeFiniteKey 14 14 := by
  simp [TerminalA0A1A2ThreeFiniteKey]
example : TerminalA0A1A2ThreeFiniteKey 15 15 := by
  simp [TerminalA0A1A2ThreeFiniteKey]

example :
    TerminalA0A1A2ThreeFiniteKey 3 3 ∧
    TerminalA0A1A2ThreeFiniteKey 3 16 ∧
    ¬ TerminalA0A1A2ThreeFiniteKey 3 2 ∧
    ¬ TerminalA0A1A2ThreeFiniteKey 3 17 := by
  simp [TerminalA0A1A2ThreeFiniteKey]

example :
    TerminalA0A1A2ThreeFiniteKey 4 4 ∧
    TerminalA0A1A2ThreeFiniteKey 4 16 ∧
    ¬ TerminalA0A1A2ThreeFiniteKey 4 3 ∧
    ¬ TerminalA0A1A2ThreeFiniteKey 4 17 := by
  simp [TerminalA0A1A2ThreeFiniteKey]

example :
    TerminalA0A1A2ThreeFiniteKey 5 5 ∧
    TerminalA0A1A2ThreeFiniteKey 5 14 ∧
    ¬ TerminalA0A1A2ThreeFiniteKey 5 4 ∧
    ¬ TerminalA0A1A2ThreeFiniteKey 5 15 := by
  simp [TerminalA0A1A2ThreeFiniteKey]

example :
    TerminalA0A1A2ThreeFiniteKey 6 6 ∧
    TerminalA0A1A2ThreeFiniteKey 6 14 ∧
    ¬ TerminalA0A1A2ThreeFiniteKey 6 5 ∧
    ¬ TerminalA0A1A2ThreeFiniteKey 6 15 := by
  simp [TerminalA0A1A2ThreeFiniteKey]

example :
    TerminalA0A1A2ThreeFiniteKey 7 7 ∧
    TerminalA0A1A2ThreeFiniteKey 7 11 ∧
    ¬ TerminalA0A1A2ThreeFiniteKey 7 6 ∧
    ¬ TerminalA0A1A2ThreeFiniteKey 7 12 := by
  simp [TerminalA0A1A2ThreeFiniteKey]

example :
    TerminalA0A1A2ThreeFiniteKey 8 8 ∧
    TerminalA0A1A2ThreeFiniteKey 8 11 ∧
    ¬ TerminalA0A1A2ThreeFiniteKey 8 7 ∧
    ¬ TerminalA0A1A2ThreeFiniteKey 8 12 := by
  simp [TerminalA0A1A2ThreeFiniteKey]

example :
    TerminalA0A1A2ThreeFiniteKey 9 9 ∧
    TerminalA0A1A2ThreeFiniteKey 9 12 ∧
    ¬ TerminalA0A1A2ThreeFiniteKey 9 8 ∧
    ¬ TerminalA0A1A2ThreeFiniteKey 9 13 := by
  simp [TerminalA0A1A2ThreeFiniteKey]

example :
    TerminalA0A1A2ThreeFiniteKey 10 10 ∧
    TerminalA0A1A2ThreeFiniteKey 10 12 ∧
    ¬ TerminalA0A1A2ThreeFiniteKey 10 9 ∧
    ¬ TerminalA0A1A2ThreeFiniteKey 10 13 := by
  simp [TerminalA0A1A2ThreeFiniteKey]

example :
    TerminalA0A1A2ThreeFiniteKey 11 11 ∧
    TerminalA0A1A2ThreeFiniteKey 11 13 ∧
    ¬ TerminalA0A1A2ThreeFiniteKey 11 10 ∧
    ¬ TerminalA0A1A2ThreeFiniteKey 11 14 := by
  simp [TerminalA0A1A2ThreeFiniteKey]

example :
    TerminalA0A1A2ThreeFiniteKey 12 12 ∧
    TerminalA0A1A2ThreeFiniteKey 12 13 ∧
    ¬ TerminalA0A1A2ThreeFiniteKey 12 11 ∧
    ¬ TerminalA0A1A2ThreeFiniteKey 12 14 := by
  simp [TerminalA0A1A2ThreeFiniteKey]

example :
    TerminalA0A1A2ThreeFiniteKey 13 13 ∧
    TerminalA0A1A2ThreeFiniteKey 13 14 ∧
    ¬ TerminalA0A1A2ThreeFiniteKey 13 12 ∧
    ¬ TerminalA0A1A2ThreeFiniteKey 13 15 := by
  simp [TerminalA0A1A2ThreeFiniteKey]

example :
    TerminalA0A1A2ThreeFiniteKey 14 14 ∧
    ¬ TerminalA0A1A2ThreeFiniteKey 14 13 ∧
    ¬ TerminalA0A1A2ThreeFiniteKey 14 15 := by
  simp [TerminalA0A1A2ThreeFiniteKey]

example :
    TerminalA0A1A2ThreeFiniteKey 15 15 ∧
    ¬ TerminalA0A1A2ThreeFiniteKey 15 14 ∧
    ¬ TerminalA0A1A2ThreeFiniteKey 15 16 := by
  simp [TerminalA0A1A2ThreeFiniteKey]

/-! ## Four fixed-crack seams and their endpoint tails -/

example : ∃ values : List Nat,
    IsInteriorEndpointGracefulPermutation 7 6 values :=
  endpointSixGracefulFamily_closed 7 (by decide)

example : ∃ values : List Nat,
    IsInteriorEndpointGracefulPermutation 8 6 values :=
  endpointSixGracefulFamily_closed 8 (by decide)

example : ∃ values : List Nat,
    IsInteriorEndpointGracefulPermutation 8 7 values := by
  obtain ⟨values, graceful⟩ := endpointSevenGracefulFamily_closed 8 (by decide)
  exact ⟨values, by
    simpa [IsInteriorEndpointGracefulPermutation,
      IsEndpointSevenGracefulPermutation] using graceful⟩

example : ∃ values : List Nat,
    IsInteriorEndpointGracefulPermutation 9 7 values := by
  obtain ⟨values, graceful⟩ := endpointSevenGracefulFamily_closed 9 (by decide)
  exact ⟨values, by
    simpa [IsInteriorEndpointGracefulPermutation,
      IsEndpointSevenGracefulPermutation] using graceful⟩

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 3 17 (by decide) (by decide)) certificate :=
  terminalA0A1A2Three_d3_large_hubZero 17 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 4 17 (by decide) (by decide)) certificate :=
  terminalA0A1A2Three_d4_large_hubZero 17 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 5 15 (by decide) (by decide)) certificate :=
  terminalA0A1A2Three_d5_large_hubZero 15 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 6 15 (by decide) (by decide)) certificate :=
  terminalA0A1A2Three_d6_large_hubZero 15 (by decide)

/-! ## Ten cores, seam-five recurrence, and transition probes -/

example : TerminalThreeAlphaCore 7 6 := by
  simpa using terminalThreeAlphaBaseData 7 (by decide) (by decide)
example : TerminalThreeAlphaCore 8 7 := by
  simpa using terminalThreeAlphaBaseData 8 (by decide) (by decide)
example : TerminalThreeAlphaCore 9 7 := by
  simpa using terminalThreeAlphaBaseData 9 (by decide) (by decide)
example : TerminalThreeAlphaCore 10 8 := by
  simpa using terminalThreeAlphaBaseData 10 (by decide) (by decide)
example : TerminalThreeAlphaCore 11 8 := by
  simpa using terminalThreeAlphaBaseData 11 (by decide) (by decide)
example : TerminalThreeAlphaCore 12 9 := by
  simpa using terminalThreeAlphaBaseData 12 (by decide) (by decide)
example : TerminalThreeAlphaCore 13 9 := by
  simpa using terminalThreeAlphaBaseData 13 (by decide) (by decide)
example : TerminalThreeAlphaCore 14 10 := by
  simpa using terminalThreeAlphaBaseData 14 (by decide) (by decide)
example : TerminalThreeAlphaCore 15 10 := by
  simpa using terminalThreeAlphaBaseData 15 (by decide) (by decide)
example : TerminalThreeAlphaCore 16 11 := by
  simpa using terminalThreeAlphaBaseData 16 (by decide) (by decide)

example : TerminalThreeAlphaCore 17 11 := by
  simpa using terminalThreeAlphaCore_step
    (terminalThreeAlphaBaseData 7 (by decide) (by decide))

example : TerminalThreeAlphaCore 25 15 := by
  simpa using terminalThreeAlphaCore_step
    (terminalThreeAlphaBaseData 15 (by decide) (by decide))

example : TerminalThreeAlphaCore 26 16 := by
  simpa using terminalThreeAlphaCore_step
    (terminalThreeAlphaBaseData 16 (by decide) (by decide))

example : TerminalThreeAlphaCore 7 6 :=
  terminalThreeAlphaCore_allData 7 (by decide)
example : TerminalThreeAlphaCore 15 10 :=
  terminalThreeAlphaCore_allData 15 (by decide)
example : TerminalThreeAlphaCore 16 11 :=
  terminalThreeAlphaCore_allData 16 (by decide)
example : TerminalThreeAlphaCore 17 11 :=
  terminalThreeAlphaCore_allData 17 (by decide)
example : TerminalThreeAlphaCore 10007 5006 :=
  terminalThreeAlphaCore_allData 10007 (by decide)

/-! ## Equality cases, conditional large probes, and exact boundary -/

example : terminalThreeAlphaThreshold 7 = 12 ∧
    terminalThreeAlphaThreshold 15 = 16 ∧
    terminalThreeAlphaThreshold 16 = 16 := by decide

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 7 12 (by decide) (by decide)) certificate := by
  obtain ⟨values, tail⟩ := terminalThreeMaximumEndpointGraceful 11 (by decide)
  exact terminalA0A1A2Three_dGe7_of_endpointWitness 7 12
    (by decide) (by decide) (by simpa [terminalThreeAlphaEndpoint] using tail)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 15 16 (by decide) (by decide)) certificate := by
  obtain ⟨values, tail⟩ := terminalThreeMaximumEndpointGraceful 15 (by decide)
  exact terminalA0A1A2Three_dGe7_of_endpointWitness 15 16
    (by decide) (by decide) (by simpa [terminalThreeAlphaEndpoint] using tail)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 16 16 (by decide) (by decide)) certificate := by
  obtain ⟨values, tail⟩ := terminalThreeMaximumEndpointGraceful 15 (by decide)
  exact terminalA0A1A2Three_dGe7_of_endpointWitness 16 16
    (by decide) (by decide) (by simpa [terminalThreeAlphaEndpoint] using tail)

example (family : InteriorEndpointGracefulPathFamily) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful
        (terminalA0A1A2ThreeSpider 17 17 (by decide) (by decide)) certificate :=
  terminalA0A1A2Three_hubZero_of_interiorEndpointFamily family
    17 17 (by decide) (by decide)

example (family : InteriorEndpointGracefulPathFamily) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful
        (terminalA0A1A2ThreeSpider 1000 1000 (by decide) (by decide))
        certificate :=
  terminalA0A1A2Three_hubZero_of_interiorEndpointFamily family
    1000 1000 (by decide) (by decide)

/-! ## Rejected label and difference mutations -/

private def terminalThreeAuditLabelMutation : GracefulCertificate :=
  ⟨[0, 14, 9, 7, 14, 10, 2, 13, 6, 5, 12, 3, 8, 11, 1, 4]⟩

example : ¬ IsHubZeroGraceful
    (terminalA0A1A2ThreeSpider 3 3 (by decide) (by decide))
    terminalThreeAuditLabelMutation := by
  intro graceful
  have missingFifteen := graceful.2.1.2.2 (⟨15, by decide⟩ : Fin 16)
  change Occurs 15
    [0, 14, 9, 7, 14, 10, 2, 13, 6, 5, 12, 3, 8, 11, 1, 4]
      at missingFifteen
  simp [Occurs] at missingFifteen

private def terminalThreeAuditDifferenceMutation : GracefulCertificate :=
  ⟨[0, 15, 7, 9, 14, 10, 2, 13, 6, 5, 12, 3, 8, 11, 1, 4]⟩

example : ¬ IsHubZeroGraceful
    (terminalA0A1A2ThreeSpider 3 3 (by decide) (by decide))
    terminalThreeAuditDifferenceMutation := by
  intro graceful
  have missingSix := graceful.2.2.2.2 (⟨5, by decide⟩ : Fin 15)
  change Occurs 6
    [15, 8, 2, 14, 4, 8, 13, 7, 1, 12, 9, 5, 11, 10, 3]
      at missingSix
  simp [Occurs] at missingSix

#print axioms terminalA0A1A2Three_finite_hubZero
#print axioms endpointSixGracefulFamily_closed
#print axioms endpointSixReflectedGracefulFamily_closed
#print axioms terminalA0A1A2Three_d3_large_hubZero
#print axioms terminalA0A1A2Three_d4_large_hubZero
#print axioms terminalA0A1A2Three_d5_large_hubZero
#print axioms terminalA0A1A2Three_d6_large_hubZero
#print axioms terminalThreeAlphaCore_step
#print axioms terminalThreeAlphaCore_allData
#print axioms terminalThreeWaleckiPath_isGraceful
#print axioms terminalThreeAlphaCore_to_hubZero
#print axioms terminalA0A1A2Three_dGe7_of_endpointWitness
#print axioms terminalA0A1A2Three_dGe7_large_of_interiorEndpointFamily
#print axioms terminalA0A1A2Three_d3_to_d6_hubZero
#print axioms terminalA0A1A2Three_hubZero_of_interiorEndpointFamily

end ProofGraphSpiderUniversal
