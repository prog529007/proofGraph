import ProofGraphSatLRAT.Replay
import LRATCatcher.Kernel

/-!
The strict byte/profile decision and the mathematical LRAT decision are
separate, then conjoined by `acceptedCnf`.  `acceptedCnf_sound` is generic:
if exact bytes survive the strict parser/replayer and the pinned verified
kernel checker, the returned CNF is UNSAT.
-/

open Std.Sat
open Std.Tactic.BVDecide.LRAT

namespace ProofGraphSatLRAT

def dimacsLiteral (lit : Int) : Literal Nat :=
  (lit.natAbs - 1, decide (lit > 0))

def Formula.toCNF (formula : Formula) : CNF Nat :=
  { clauses := formula.clauses.map fun clause => clause.toList.map dimacsLiteral }

def StrictAction.toStd : StrictAction → IntAction
  | .del _ ids => .del ids
  | .add id clause rup groups =>
      if clause.size == 0 then .addEmpty id rup
      else if groups.size == 0 then .addRup id clause rup
      else
        let pivot := clause[0]!
        let pivot : Literal Nat := (pivot.natAbs, decide (pivot > 0))
        .addRat id clause pivot rup (groups.map fun group => (group.clauseId, group.hints))

def Parsed.toStdActions (parsed : Parsed) : List IntAction :=
  parsed.actions.toList.map StrictAction.toStd

def profileResult (formulaBytes proofBytes : ByteArray) : Option ReplayFacts := do
  let parsed ← parse formulaBytes proofBytes
  replay parsed

def profileCheck (formulaBytes proofBytes : ByteArray) : Bool :=
  (profileResult formulaBytes proofBytes).isSome

def kernelCheck (parsed : Parsed) : Bool :=
  LRATCatcher.checkKernel parsed.formula.toCNF parsed.toStdActions

/--
The only public path from bytes to a mathematical CNF.  It retains the exact
strict parse/replay requirement rather than trusting Lean Std's text parser.
-/
def acceptedCnf (formulaBytes proofBytes : ByteArray) : Option (CNF Nat) := do
  let parsed ← parse formulaBytes proofBytes
  let _ ← replay parsed
  if kernelCheck parsed then return parsed.formula.toCNF else none

def check (formulaBytes proofBytes : ByteArray) : Bool :=
  (acceptedCnf formulaBytes proofBytes).isSome

theorem acceptedCnf_sound (formulaBytes proofBytes : ByteArray) (cnf : CNF Nat)
    (accepted : acceptedCnf formulaBytes proofBytes = some cnf) : cnf.Unsat := by
  unfold acceptedCnf at accepted
  cases hparse : parse formulaBytes proofBytes with
  | none => simp [hparse] at accepted
  | some parsed =>
      cases hreplay : replay parsed with
      | none => simp [hparse, hreplay] at accepted
      | some facts =>
          by_cases hcheck : kernelCheck parsed = true
          · have heq : parsed.formula.toCNF = cnf := by
              simpa [hparse, hreplay, hcheck] using accepted
            rw [← heq]
            exact LRATCatcher.checkKernel_sound _ _ hcheck
          · simp [hparse, hreplay, hcheck] at accepted

end ProofGraphSatLRAT
