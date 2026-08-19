import ProofGraphSpiderUniversal.EndpointTwelveFamily

/-!
# Direct audit for the constructive endpoint-twelve family

This standalone audit checks the two finite tables, the symbolic block
assembly, the closed endpoint family, and its unconditional `p = 4`
corollaries.  The named seam checks keep `q = 29` (the last direct residual
base) separate from `q = 30` (the first endpoint-12 symbolic-tail case).
-/

open ProofGraphSpiderUniversal

theorem endpointTwelveAudit_q29_directBase : ResidualCPQ 4 29 :=
  residualCPQ_four_through_twentyNine 29 (by decide) (by decide)

theorem endpointTwelveAudit_q30_symbolicTail : ResidualCPQ 4 30 :=
  residualCPQ_four_of_endpointTwelve 30 (by decide)
    (suffix := endpointTwelveBaseCertificate 13)
    (endpointTwelveBaseCertificate_isGraceful 13 (by decide) (by decide))

#check IsEndpointTwelveResidualPermutation
#check endpointTwelveBaseCertificate_isGraceful
#check endpointTwelveResidualCertificate_isGraceful
#check endpointTwelveEvenBlock_differences
#check endpointTwelvePairBlock_differences
#check endpointTwelvePairPrefix_differences
#check endpointTwelvePrefix_labels
#check endpointTwelvePrefix_differences
#check endpointTwelveAssemble_isGraceful
#check endpointTwelveLength_decomposition
#check endpointTwelveResidualLength_bounds
#check endpointTwelveGracefulFamily_closed
#check endpointTwelve_residualCPQ_four_all
#check endpointTwelve_all_s2224q_hubZero

#print axioms endpointTwelveBaseCertificate_isGraceful
#print axioms endpointTwelveResidualCertificate_isGraceful
#print axioms endpointTwelvePairBlock_differences
#print axioms endpointTwelvePairPrefix_differences
#print axioms endpointTwelvePrefix_labels
#print axioms endpointTwelvePrefix_differences
#print axioms endpointTwelveAssemble_isGraceful
#print axioms endpointTwelveLength_decomposition
#print axioms endpointTwelveResidualLength_bounds
#print axioms endpointTwelveGracefulFamily_closed
#print axioms endpointTwelveAudit_q29_directBase
#print axioms endpointTwelveAudit_q30_symbolicTail
#print axioms endpointTwelve_residualCPQ_four_all
#print axioms endpointTwelve_all_s2224q_hubZero
