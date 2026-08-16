import ProofGraphSatLRAT.Checker

namespace ProofGraphSatLRAT.Fixtures

/-!
Exact immutable byte fixtures.  They are written as constructor data rather
than strings so the declarations expose the exact bytes to the kernel.
-/

def initialEmptyCnf : ByteArray :=
  [112, 32, 99, 110, 102, 32, 49, 32, 49, 10, 48, 10].toByteArray
def initialEmptyProof : ByteArray :=
  [50, 32, 48, 32, 49, 32, 48, 10].toByteArray

def phpCnf : ByteArray :=
  [112, 32, 99, 110, 102, 32, 50, 32, 51, 10, 49, 32, 48, 10, 50, 32,
   48, 10, 45, 49, 32, 45, 50, 32, 48, 10].toByteArray
def phpProof : ByteArray :=
  [52, 32, 45, 50, 32, 48, 32, 49, 32, 51, 32, 48, 10, 53, 32, 48, 32,
   50, 32, 52, 32, 48, 10].toByteArray

def ratDeleteCnf : ByteArray :=
  [112, 32, 99, 110, 102, 32, 52, 32, 53, 10, 49, 32, 50, 32, 48, 10,
   49, 32, 45, 50, 32, 48, 10, 45, 49, 32, 50, 32, 48, 10, 45, 49, 32,
   45, 50, 32, 48, 10, 45, 51, 32, 45, 52, 32, 48, 10].toByteArray
def ratDeleteProof : ByteArray :=
  [54, 32, 51, 32, 52, 32, 48, 32, 45, 53, 32, 48, 10, 49, 32, 100, 32,
   53, 32, 54, 32, 48, 10, 55, 32, 49, 32, 48, 32, 49, 32, 50, 32, 48,
   10, 56, 32, 48, 32, 55, 32, 51, 32, 52, 32, 48, 10].toByteArray

def twoGroupCnf : ByteArray :=
  [112, 32, 99, 110, 102, 32, 52, 32, 54, 10, 49, 32, 51, 32, 48, 10,
   49, 32, 45, 51, 32, 48, 10, 50, 32, 52, 32, 48, 10, 50, 32, 45, 52,
   32, 48, 10, 45, 49, 32, 45, 50, 32, 48, 10, 45, 49, 32, 45, 50, 32,
   48, 10].toByteArray
def twoGroupProof : ByteArray :=
  [55, 32, 49, 32, 48, 32, 45, 53, 32, 49, 32, 50, 32, 45, 54, 32, 49,
   32, 50, 32, 48, 10, 56, 32, 50, 32, 48, 32, 51, 32, 52, 32, 48, 10,
   57, 32, 48, 32, 55, 32, 56, 32, 53, 32, 48, 10].toByteArray

def twoGroupUnitMismatchCnf : ByteArray :=
  [112, 32, 99, 110, 102, 32, 50, 32, 52, 10, 49, 32, 48, 10, 50, 32,
   48, 10, 45, 49, 32, 45, 50, 32, 48, 10, 45, 49, 32, 45, 50, 32, 48,
   10].toByteArray
def twoGroupUnitMismatchProof : ByteArray :=
  [53, 32, 49, 32, 48, 32, 45, 51, 32, 49, 32, 45, 52, 32, 49, 32, 48,
   10, 49, 32, 100, 32, 53, 32, 48, 10, 54, 32, 48, 32, 49, 32, 50, 32,
   51, 32, 48, 10].toByteArray

def allProfileChecks : Bool :=
  ProofGraphSatLRAT.profileCheck initialEmptyCnf initialEmptyProof &&
  ProofGraphSatLRAT.profileCheck phpCnf phpProof &&
  ProofGraphSatLRAT.profileCheck ratDeleteCnf ratDeleteProof &&
  ProofGraphSatLRAT.profileCheck twoGroupCnf twoGroupProof

def allCombinedChecks : Bool :=
  ProofGraphSatLRAT.check initialEmptyCnf initialEmptyProof &&
  ProofGraphSatLRAT.check phpCnf phpProof &&
  ProofGraphSatLRAT.check ratDeleteCnf ratDeleteProof &&
  ProofGraphSatLRAT.check twoGroupCnf twoGroupProof

/-! A characterized Lean Std 4.32.2 preloaded-unit/guided-hint mismatch. -/
def unitFixtureIntersectionMismatch : Bool :=
  ProofGraphSatLRAT.profileCheck twoGroupUnitMismatchCnf twoGroupUnitMismatchProof &&
  !ProofGraphSatLRAT.check twoGroupUnitMismatchCnf twoGroupUnitMismatchProof

set_option maxRecDepth 1000000 in
set_option maxHeartbeats 0 in
theorem allProfileChecks_true : allProfileChecks = true := by decide +kernel

set_option maxRecDepth 1000000 in
set_option maxHeartbeats 0 in
theorem allCombinedChecks_true : allCombinedChecks = true := by decide +kernel

private theorem exactBytesAcceptedUnsat (formulaBytes proofBytes : ByteArray)
    (accepted : ProofGraphSatLRAT.check formulaBytes proofBytes = true) :
    ∃ cnf, ProofGraphSatLRAT.acceptedCnf formulaBytes proofBytes = some cnf ∧ cnf.Unsat := by
  unfold ProofGraphSatLRAT.check at accepted
  cases haccepted : ProofGraphSatLRAT.acceptedCnf formulaBytes proofBytes with
  | none => simp [haccepted] at accepted
  | some cnf =>
      exact ⟨cnf, rfl,
        ProofGraphSatLRAT.acceptedCnf_sound formulaBytes proofBytes cnf haccepted⟩

set_option maxRecDepth 1000000 in
set_option maxHeartbeats 0 in
theorem initialEmptyExactBytesUnsat :
    ∃ cnf, ProofGraphSatLRAT.acceptedCnf initialEmptyCnf initialEmptyProof = some cnf ∧
      cnf.Unsat := by
  apply exactBytesAcceptedUnsat
  decide +kernel

set_option maxRecDepth 1000000 in
set_option maxHeartbeats 0 in
theorem phpExactBytesUnsat :
    ∃ cnf, ProofGraphSatLRAT.acceptedCnf phpCnf phpProof = some cnf ∧ cnf.Unsat := by
  apply exactBytesAcceptedUnsat
  decide +kernel

set_option maxRecDepth 1000000 in
set_option maxHeartbeats 0 in
theorem ratDeleteExactBytesUnsat :
    ∃ cnf, ProofGraphSatLRAT.acceptedCnf ratDeleteCnf ratDeleteProof = some cnf ∧ cnf.Unsat := by
  apply exactBytesAcceptedUnsat
  decide +kernel

set_option maxRecDepth 1000000 in
set_option maxHeartbeats 0 in
theorem twoGroupExactBytesUnsat :
    ∃ cnf, ProofGraphSatLRAT.acceptedCnf twoGroupCnf twoGroupProof = some cnf ∧ cnf.Unsat := by
  apply exactBytesAcceptedUnsat
  decide +kernel

set_option maxRecDepth 1000000 in
set_option maxHeartbeats 0 in
theorem unitFixtureIntersectionMismatch_true : unitFixtureIntersectionMismatch = true := by
  decide +kernel

def ratDeleteFacts : ReplayFacts := {
  actionCount := 4, additionCount := 3, deletionCount := 1,
  finalEmptyClauseId := 8, replayLiteralVisits := 43, stdClauseSlotVisits := 6
}

def twoGroupFacts : ReplayFacts := {
  actionCount := 3, additionCount := 3, deletionCount := 0,
  finalEmptyClauseId := 9, replayLiteralVisits := 50, stdClauseSlotVisits := 7
}

set_option maxRecDepth 1000000 in
set_option maxHeartbeats 0 in
theorem ratDeleteFacts_locked :
    ProofGraphSatLRAT.profileResult ratDeleteCnf ratDeleteProof = some ratDeleteFacts := by
  decide +kernel

set_option maxRecDepth 1000000 in
set_option maxHeartbeats 0 in
theorem twoGroupFacts_locked :
    ProofGraphSatLRAT.profileResult twoGroupCnf twoGroupProof = some twoGroupFacts := by
  decide +kernel

end ProofGraphSatLRAT.Fixtures
