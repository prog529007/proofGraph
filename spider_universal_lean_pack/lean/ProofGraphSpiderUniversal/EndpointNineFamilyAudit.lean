import ProofGraphSpiderUniversal.EndpointNineFamily

/-!
# Direct audit for the constructive endpoint-nine family
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

#check EndpointNineGracefulPathFamily
#check endpointNinePrefix_differences
#check endpointNinePrefix_labels
#check endpointNineBaseCertificate_isGraceful
#check endpointNineReflect_isResidual
#check endpointNineAssemble_isGraceful
#check endpointNineGracefulPathFamily_closed
#check endpointNine_shiftedTwoTwo_startThree_all

/-! Every one of the nineteen finite bases is covered by this exact theorem. -/

example (n : Nat) (lower : 10 ≤ n) (upper : n ≤ 28) :
    IsInteriorEndpointGracefulPermutation n 9
      (endpointNineBaseCertificate n) :=
  endpointNineBaseCertificate_isGraceful n lower upper

/-! The first two genuinely recursive witnesses, reconstructed exactly. -/

def endpointNineAuditTwentyNine : List Nat :=
  endpointNineAssemble 29
    (endpointNineReflect 10 (endpointNineBaseCertificate 10))

theorem endpointNineAuditTwentyNine_eq :
    endpointNineAuditTwentyNine =
      [9,20,8,21,7,22,6,23,5,24,4,25,3,26,2,27,1,28,0,
       10,19,11,18,12,17,13,16,14,15] := by
  rfl

theorem endpointNineAuditTwentyNine_isGraceful :
    IsInteriorEndpointGracefulPermutation 29 9
      endpointNineAuditTwentyNine := by
  have base := endpointNineBaseCertificate_isGraceful 10
    (by decide) (by decide)
  have residual := endpointNineReflect_isResidual 10 (by decide) base
  exact endpointNineAssemble_isGraceful 29 10 (by decide) (by decide)
    residual

def endpointNineAuditThirty : List Nat :=
  endpointNineAssemble 30
    (endpointNineReflect 11 (endpointNineBaseCertificate 11))

theorem endpointNineAuditThirty_eq :
    endpointNineAuditThirty =
      [9,21,8,22,7,23,6,24,5,25,4,26,3,27,2,28,1,29,0,
       11,20,10,18,12,19,14,17,13,15,16] := by
  rfl

theorem endpointNineAuditThirty_isGraceful :
    IsInteriorEndpointGracefulPermutation 30 9
      endpointNineAuditThirty := by
  have base := endpointNineBaseCertificate_isGraceful 11
    (by decide) (by decide)
  have residual := endpointNineReflect_isResidual 11 (by decide) base
  exact endpointNineAssemble_isGraceful 30 11 (by decide) (by decide)
    residual

/-! Large recurrence and the now-unconditional shifted-block consumer. -/

example :
    ∃ values : List Nat,
      IsInteriorEndpointGracefulPermutation 1000 9 values :=
  endpointNineGracefulPathFamily_closed 1000 (by decide)

example : Nonempty (ShiftedThreeArmBlock 2 2 1000 2) :=
  endpointNine_shiftedTwoTwo_startThree_all 1000 (by decide)

/-! Independent predicate mutations: one label failure and one difference failure. -/

example :
    checkExactRange [9,0,8,1,7,2,6,3,5,3] 0 10 = false := by
  rfl

example :
    checkExactRange
      (consecutiveAbsDifferences [9,0,8,1,7,2,6,3,4,5])
      1 9 = false := by
  rfl

#print axioms endpointNinePrefix_differences
#print axioms endpointNinePrefix_labels
#print axioms endpointNineBaseCertificate_isGraceful
#print axioms endpointNineReflect_isResidual
#print axioms endpointNineAssemble_isGraceful
#print axioms endpointNineGracefulPathFamily_closed
#print axioms endpointNine_shiftedTwoTwo_startThree_all
#print axioms endpointNineAuditTwentyNine_isGraceful
#print axioms endpointNineAuditThirty_isGraceful

end ProofGraphSpiderUniversal
