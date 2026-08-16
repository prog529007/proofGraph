import ProofGraphSatLRAT.Wire

/-!
Independent semantic replay for the strict v1 profile.  Successful replay is
an executable conformance fact only; the mathematical UNSAT theorem is kept
in `Checker`, where it is supplied by the pinned verified LRAT checker.
-/

namespace ProofGraphSatLRAT

structure ReplayFacts where
  actionCount : Nat
  additionCount : Nat
  deletionCount : Nat
  finalEmptyClauseId : Nat
  replayLiteralVisits : Nat
  stdClauseSlotVisits : Nat
deriving DecidableEq, BEq, Repr

abbrev Assignment := Std.TreeMap Nat Bool
abbrev Active := Array (Option (Array Int))

def reserve (used amount cap : Nat) : Option Nat :=
  if amount ≤ cap - used then some (used + amount) else none

def litValue (assignment : Assignment) (lit : Int) : Option Bool := do
  let value ← assignment.get? lit.natAbs
  return if lit > 0 then value else !value

def assignLiteral (assignment : Assignment) (lit : Int) : Option Assignment := do
  let variableIndex := lit.natAbs
  let required := lit > 0
  match assignment.get? variableIndex with
  | .none => return assignment.insert variableIndex required
  | .some old => if old == required then return assignment else none

def assumeFalse (assignment : Assignment) (clause : Array Int)
    (visits : Nat) : Option (Assignment × Bool × Nat) := do
  let visits ← reserve visits clause.size Limits.maxReplayLiteralVisits
  let step := fun (a, conflict) lit => do
    if conflict then return (a, true)
    let variableIndex := lit.natAbs
    let required := lit < 0
    match a.get? variableIndex with
    | .none => return (a.insert variableIndex required, false)
    | .some old => return (a, old != required)
  let (a, conflict) ← clause.toList.foldlM step (assignment, false)
  return (a, conflict, visits)

def activeClause (active : Active) (id : Nat) : Option (Array Int) := do
  let c ← active[id]?
  c

def applyHint (active : Active) (assignment : Assignment) (id visits : Nat) :
    Option (Assignment × Bool × Nat) := do
  let clause ← activeClause active id
  let visits ← reserve visits clause.size Limits.maxReplayLiteralVisits
  let step := fun (unit : Option Int) lit => do
    match litValue assignment lit with
    | .some true => failure
    | .some false => return unit
    | .none =>
      if unit.isSome then failure
      else return some lit
  let unit ← clause.toList.foldlM step none
  match unit with
  | .none => return (assignment, true, visits)
  | .some lit => return (← assignLiteral assignment lit, false, visits)

def guidedConflict (active : Active) (assignment : Assignment)
    (hints : Array Nat) (visits : Nat) : Option Nat :=
  let rec go (assignment : Assignment) (visits : Nat) : List Nat → Option Nat
    | [] => none
    | [id] => do
        let (_, conflict, visits) ← applyHint active assignment id visits
        if conflict then some visits else none
    | id :: rest => do
        let (assignment, conflict, visits) ← applyHint active assignment id visits
        if conflict then none else go assignment visits rest
  go assignment visits hints.toList

def guidedNonConflict (active : Active) (assignment : Assignment)
    (hints : Array Nat) (visits : Nat) : Option (Assignment × Nat) := do
  let step := fun (a, v) id => do
    let (a', conflict, v') ← applyHint active a id v
    if conflict then failure
    return (a', v')
  hints.toList.foldlM step (assignment, visits)

def assignedCount (assignment : Assignment) : Nat :=
  assignment.size

def contains (clause : Array Int) (lit : Int) : Bool :=
  clause.contains lit

def pivotPartners (active : Active) (pivot : Int) (visits : Nat) :
    Option (Array Nat × Nat) := do
  let step := fun (ids, visits) (entry, id) => do
    match entry with
    | .some clause =>
        let visits ← reserve visits clause.size Limits.maxReplayLiteralVisits
        return (if contains clause (-pivot) then ids.push id else ids, visits)
    | .none => return (ids, visits)
  active.toList.zipIdx.foldlM step (#[], visits)

def assumePartnerRemainderFalse (assignment : Assignment)
    (partner : Array Int) (pivot : Int) (visits : Nat) : Option (Assignment × Bool × Nat) := do
  let visits ← reserve visits partner.size Limits.maxReplayLiteralVisits
  let step := fun (a, skipped, conflict) lit => do
    if lit == -pivot then
      if skipped then failure
      else return (a, true, conflict)
    else if conflict then return (a, skipped, true)
    else
      let variableIndex := lit.natAbs
      let required := lit < 0
      match a.get? variableIndex with
      | .none => return (a.insert variableIndex required, skipped, false)
      | .some old => return (a, skipped, old != required)
  let (a, skipped, conflict) ← partner.toList.foldlM step (assignment, false, false)
  if !skipped then none else return (a, conflict, visits)

def checkAddition (active : Active) (clause : Array Int)
    (hints : Array Nat) (groups : Array RatGroup)
    (visits stdSlots : Nat) : Option (Nat × Nat) := do
  let (base, contradictory, visits) ←
    assumeFalse (∅ : Assignment) clause visits
  if contradictory then none else pure ()
  if groups.size == 0 then
    return (← guidedConflict active base hints visits, stdSlots)
  else
    if clause.size == 0 then none else pure ()
    let stdSlots ← reserve stdSlots active.size Limits.maxReplayLiteralVisits
    let pivot := clause[0]!
    let (expected, visits) ← pivotPartners active pivot visits
    let actual := groups.map (·.clauseId)
    if actual != expected then none else pure ()
    let (base, visits) ← guidedNonConflict active base hints visits
    let step := fun visits group => do
      let visits' ← reserve visits (assignedCount base) Limits.maxReplayLiteralVisits
      let partner ← activeClause active group.clauseId
      let (a, immediate, visits') ← assumePartnerRemainderFalse base partner pivot visits'
      if immediate then
        if group.hints.size != 0 then failure
        else return visits'
      else
        guidedConflict active a group.hints visits'
    let visits ← groups.toList.foldlM step visits
    return (visits, stdSlots)

structure ReplayState where
  active : Active
  visits : Nat
  nextId : Nat
  additions : Nat
  deletions : Nat
  live : Nat
  stdSlots : Nat
  finalEmpty : Option Nat

def applyDeletion (state : ReplayState) (ids : Array Nat) : Option ReplayState := do
  let visits ← ids.toList.foldlM (fun visits id => do
    let clause ← activeClause state.active id
    reserve visits clause.size Limits.maxReplayLiteralVisits) state.visits
  let (active, live) := ids.toList.foldl
    (fun (active, live) id => (active.set! id none, live - 1))
    (state.active, state.live)
  return { state with active, live, visits, deletions := state.deletions + 1 }

def applyAction (total index : Nat) (state : ReplayState)
    (action : StrictAction) : Option ReplayState := do
  match action with
  | .del marker ids =>
      if marker != 1 then none else applyDeletion state ids
  | .add id clause rup groups =>
      if id != state.nextId || id > Limits.maxClauseId ||
          state.live ≥ Limits.maxLiveClauses then none else pure ()
      let (visits, stdSlots) ←
        checkAddition state.active clause rup groups state.visits state.stdSlots
      let visits ← reserve visits clause.size Limits.maxReplayLiteralVisits
      if state.active.size != id then none else pure ()
      if clause.size == 0 && index + 1 != total then none else pure ()
      return {
        active := state.active.push (some clause)
        visits
        nextId := state.nextId + 1
        additions := state.additions + 1
        deletions := state.deletions
        live := state.live + 1
        stdSlots
        finalEmpty := if clause.size == 0 then some id else state.finalEmpty
      }

def replay (parsed : Parsed) : Option ReplayFacts := do
  let initialCount := parsed.formula.clauses.size
  let (active, visits) ← parsed.formula.clauses.toList.foldlM (fun (active, visits) clause => do
    let visits ← reserve visits clause.size Limits.maxReplayLiteralVisits
    return (active.push (some clause), visits)) (#[none], 0)
  let initial : ReplayState := {
    active
    visits
    nextId := initialCount + 1
    additions := 0
    deletions := 0
    live := initialCount
    stdSlots := 0
    finalEmpty := none
  }
  let indexed := parsed.actions.toList.zipIdx
  let state ← indexed.foldlM
    (fun state (action, index) => applyAction parsed.actions.size index state action)
    initial
  let finalId ← state.finalEmpty
  return {
    actionCount := parsed.actions.size
    additionCount := state.additions
    deletionCount := state.deletions
    finalEmptyClauseId := finalId
    replayLiteralVisits := state.visits
    stdClauseSlotVisits := state.stdSlots
  }

end ProofGraphSatLRAT
