import ProofGraphSpiderUniversal.InteriorEndpointFamily

/-!
Audit surface for the variable-width prescribed-endpoint reduction.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

#check interiorEndpointReflect_isGraceful
#check interiorEndpointPrefix_differences
#check interiorEndpointPrefix_labels
#check interiorEndpointAssemble_isGraceful
#check interiorEndpointGraceful_step
#check NormalizedCentralEndpointGracefulPathFamily
#check interiorEndpointFamily_implies_normalizedCentralEndpointFamily
#check normalizedCentralEndpointFamily_implies_interiorEndpointFamily
#check interiorEndpointFamily_iff_normalizedCentralEndpointFamily
#check endpointOneGraceful_all
#check residualCPQ_of_reflected_cutEndpoint
#check residualCPQ_fourteen_or_fifteen
#check residualCPQ_eighteen_or_nineteen
#check residualCPQ_fixedEndpoint_largeRays
#check fixedEndpoint_largeRays_s222pq_hubZero

theorem interiorEndpointAudit_endpointOneHundred :
    ∃ values : List Nat,
      IsInteriorEndpointGracefulPermutation 100 1 values :=
  endpointOneGraceful_all 100 (by decide)

theorem interiorEndpointAudit_p14q14 : ResidualCPQ 14 14 :=
  residualCPQ_fourteen_or_fifteen 14 14 (Or.inl rfl) (by decide)

theorem interiorEndpointAudit_p19q23 : ResidualCPQ 19 23 :=
  residualCPQ_eighteen_or_nineteen 19 23 (Or.inr rfl) (by decide)

#print axioms interiorEndpointReflect_isGraceful
#print axioms interiorEndpointPrefix_differences
#print axioms interiorEndpointPrefix_labels
#print axioms interiorEndpointAssemble_isGraceful
#print axioms interiorEndpointGraceful_step
#print axioms normalizedCentralEndpointFamily_implies_interiorEndpointFamily
#print axioms interiorEndpointFamily_iff_normalizedCentralEndpointFamily
#print axioms endpointOneGraceful_all
#print axioms residualCPQ_of_reflected_cutEndpoint
#print axioms residualCPQ_fourteen_or_fifteen
#print axioms residualCPQ_eighteen_or_nineteen
#print axioms residualCPQ_fixedEndpoint_largeRays
#print axioms fixedEndpoint_largeRays_s222pq_hubZero
#print axioms interiorEndpointAudit_endpointOneHundred
#print axioms interiorEndpointAudit_p14q14
#print axioms interiorEndpointAudit_p19q23

end ProofGraphSpiderUniversal
