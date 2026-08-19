import ProofGraphSpiderUniversal.EndpointSixteenFamily

/-!
# Direct audit for the constructive endpoint-sixteen family
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

#check IsEndpointSixteenGracefulPermutation
#check EndpointSixteenGracefulFamily
#check endpointSixteenPrefix_differences
#check endpointSixteenPrefix_labels
#check endpointSixteenBaseCertificate_isGraceful
#check endpointSixteenReflect_isResidual
#check endpointSixteenAssemble_isGraceful
#check endpointSixteenGracefulFamily_closed
#check endpointSixteenReflectedGracefulFamily_closed

/-! Every one of the thirty-three finite bases is covered exactly. -/

example (n : Nat) (lower : 17 ≤ n) (upper : n ≤ 49) :
    IsEndpointSixteenGracefulPermutation n
      (endpointSixteenBaseCertificate n) :=
  endpointSixteenBaseCertificate_isGraceful n lower upper

/-! The first recursive witness, including the boundary residual `17`. -/

def endpointSixteenAuditFifty : List Nat :=
  endpointSixteenAssemble 50
    (endpointSixteenReflect 17 (endpointSixteenBaseCertificate 17))

theorem endpointSixteenAuditFifty_eq :
    endpointSixteenAuditFifty =
      [16,34,15,35,14,36,13,37,12,38,11,39,10,40,9,41,8,42,7,43,
       6,44,5,45,4,46,3,47,2,48,1,49,0,
       17,33,18,32,19,31,20,30,21,29,22,28,23,27,24,26,25] := by
  rfl

theorem endpointSixteenAuditFifty_isGraceful :
    IsEndpointSixteenGracefulPermutation 50 endpointSixteenAuditFifty := by
  have base := endpointSixteenBaseCertificate_isGraceful 17
    (by decide) (by decide)
  have residual := endpointSixteenReflect_isResidual 17 (by decide) base
  exact endpointSixteenAssemble_isGraceful 50 17 (by decide) (by decide)
    residual

/-! Large fixed and reflected endpoint probes. -/

example :
    ∃ values : List Nat,
      IsEndpointSixteenGracefulPermutation 1000 values :=
  endpointSixteenGracefulFamily_closed 1000 (by decide)

example :
    ∃ values : List Nat,
      IsInteriorEndpointGracefulPermutation 1000 983 values := by
  simpa using endpointSixteenReflectedGracefulFamily_closed 1000 (by decide)

/-! Independent predicate mutations: one label and one difference failure. -/

example :
    checkExactRange
      [16,0,15,1,14,2,13,3,12,4,11,5,10,6,9,7,7]
      0 17 = false := by
  rfl

example :
    checkExactRange
      (consecutiveAbsDifferences
        [0,16,15,1,14,2,13,3,12,4,11,5,10,6,9,7,8])
      1 16 = false := by
  rfl

#print axioms endpointSixteenPrefix_differences
#print axioms endpointSixteenPrefix_labels
#print axioms endpointSixteenBaseCertificate_isGraceful
#print axioms endpointSixteenReflect_isResidual
#print axioms endpointSixteenAssemble_isGraceful
#print axioms endpointSixteenGracefulFamily_closed
#print axioms endpointSixteenReflectedGracefulFamily_closed
#print axioms endpointSixteenAuditFifty_isGraceful

end ProofGraphSpiderUniversal
