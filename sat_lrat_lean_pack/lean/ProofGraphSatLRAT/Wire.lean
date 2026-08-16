import Init.Data.ByteArray
import Std.Data.TreeMap
import Std.Sat.CNF
import Std.Tactic.BVDecide.LRAT.Actions

/-!
`dense-full-lrat-text-v1`, parsed directly from bytes.

This module deliberately does not use Lean's LRAT text parser.  It retains
addition identifiers and the deletion prefix, and it rejects every byte not
in the frozen canonical grammar.
-/

namespace ProofGraphSatLRAT

def profileName : String := "dense-full-lrat-text-v1"

namespace Limits

def maxFormulaBytes : Nat := 16 * 1024 * 1024
def maxFormulaLineBytes : Nat := 1024 * 1024
def maxVariables : Nat := 1000000
def maxInitialClauses : Nat := 1000000
def maxInitialLiterals : Nat := 4000000
def maxInitialClauseWidth : Nat := 100000
def maxProofBytes : Nat := 16 * 1024 * 1024
def maxProofLineBytes : Nat := 2 * 1024 * 1024
def maxActions : Nat := 1000000
def maxAdditions : Nat := 1000000
def maxDeletions : Nat := 1000000
def maxTokens : Nat := 16000000
def maxClauseId : Nat := 2000000
def maxLiveClauses : Nat := 2000000
def maxLearnedLiterals : Nat := 4000000
def maxHints : Nat := 16000000
def maxDeletionIds : Nat := 8000000
def maxReplayLiteralVisits : Nat := 67108864

end Limits

structure Formula where
  variableCount : Nat
  largestInitialVariable : Nat
  clauses : Array (Array Int)
deriving BEq, Repr

structure RatGroup where
  clauseId : Nat
  hints : Array Nat
deriving BEq, Repr

inductive StrictAction where
  | add (id : Nat) (clause : Array Int) (rupHints : Array Nat)
      (ratGroups : Array RatGroup)
  | del (marker : Nat) (ids : Array Nat)
deriving Inhabited, BEq, Repr

structure Parsed where
  formula : Formula
  actions : Array StrictAction
deriving BEq, Repr

def bytes (s : String) : ByteArray := s.toUTF8

def isDigit (b : UInt8) : Bool := 48 ≤ b && b ≤ 57

def asciiPayload (payload : ByteArray) (byteCap lineCap lineCountCap : Nat) : Bool :=
  if payload.size == 0 || payload.size > byteCap then false
  else if payload.get! (payload.size - 1) != 10 then false
  else
    let (_, width, lines, valid) := payload.foldl (fun (i, width, lines, valid) b =>
      if !valid then (i + 1, width, lines, false)
      else if b == 10 then (i + 1, 0, lines + 1, width > 0)
      else
        (i + 1, width + 1, lines,
          b < 128 && b != 0 && b != 9 && b != 13 && width < lineCap))
      (0, 0, 0, true)
    valid && width == 0 && lines ≤ lineCountCap

def splitLines (payload : ByteArray) : Array ByteArray := Id.run do
  let mut out := #[]
  let mut start := 0
  for i in [:payload.size] do
    if payload.get! i == 10 then
      out := out.push (payload.extract start i)
      start := i + 1
  return out

def splitSpaces (line : ByteArray) : Option (Array ByteArray) := do
  if line.size == 0 then none else pure ()
  if line.get! 0 == 32 || line.get! (line.size - 1) == 32 then none else pure ()
  let mut out := #[]
  let mut start := 0
  for i in [:line.size] do
    if line.get! i == 32 then
      if start == i then failure
      out := out.push (line.extract start i)
      start := i + 1
  if start == line.size then none
  else return out.push (line.extract start line.size)

def parseNat (token : ByteArray) (cap : Nat) (allowZero := false) : Option Nat := do
  if token.size == 0 then none else pure ()
  if token.size > 1 && token.get! 0 == 48 then none else pure ()
  let mut value := 0
  for b in token do
    if !isDigit b then failure
    let digit := b.toNat - 48
    if digit > cap || value > (cap - digit) / 10 then failure
    value := value * 10 + digit
  if !allowZero && value == 0 then none else return value

def parseSigned (token : ByteArray) (cap : Nat) : Option Int := do
  if token.size == 0 then none else pure ()
  if token.get! 0 == 45 then
    if token.size == 1 then none else pure ()
    let n ← parseNat (token.extract 1 token.size) cap
    return -(Int.ofNat n)
  else
    return Int.ofNat (← parseNat token cap)

def distinctNonTautological (clause : Array Int) : Bool :=
  Id.run do
    let mut seen : Std.TreeMap Int Unit := ∅
    for lit in clause do
      if seen.contains lit || seen.contains (-lit) then return false
      seen := seen.insert lit ()
    return true

def parseHeader (line : ByteArray) : Option (Nat × Nat) := do
  let ts ← splitSpaces line
  if ts.size != 4 || ts[0]! != bytes "p" || ts[1]! != bytes "cnf" then none
  else
    let vars ← parseNat ts[2]! Limits.maxVariables true
    let clauses ← parseNat ts[3]! Limits.maxInitialClauses true
    if clauses > Limits.maxClauseId || clauses > Limits.maxLiveClauses then none
    else return (vars, clauses)

def parseInitialClause (line : ByteArray) (vars : Nat) : Option (Array Int) := do
  let ts ← splitSpaces line
  if ts.size == 0 || ts.size - 1 > Limits.maxInitialClauseWidth then none else pure ()
  if ts[ts.size - 1]! != bytes "0" then none else pure ()
  let clauseList ← ts.toList.dropLast.mapM fun t => do
    if t == bytes "0" then failure
    parseSigned t vars
  let clause := clauseList.toArray
  if !distinctNonTautological clause then none else return clause

def parseFormula (payload : ByteArray) : Option Formula := do
  if !asciiPayload payload Limits.maxFormulaBytes Limits.maxFormulaLineBytes
      (Limits.maxInitialClauses + 1) then none else pure ()
  let lines := splitLines payload
  if lines.size == 0 then none else pure ()
  let (vars, count) ← parseHeader lines[0]!
  if lines.size != count + 1 then none else pure ()
  let step := fun (clauses, total, largest) line => do
    let clause ← parseInitialClause line vars
    if total + clause.size > Limits.maxInitialLiterals then none else pure ()
    let largest := clause.toList.foldl (fun n l => max n l.natAbs) largest
    return (clauses.push clause, total + clause.size, largest)
  let (clauses, _, largest) ← lines.toList.drop 1 |>.foldlM step (#[], 0, 0)
  return { variableCount := vars, largestInitialVariable := largest, clauses }

def parseId (token : ByteArray) : Option Nat :=
  parseNat token Limits.maxClauseId

def pushRatToken (state : List Nat × List RatGroup × Option RatGroup)
    (token : ByteArray) : Option (List Nat × List RatGroup × Option RatGroup) := do
  let (prefixRev, groupsRev, current) := state
  if token.size > 1 && token.get! 0 == 45 then
    let groupsRev := match current with | none => groupsRev | some g => g :: groupsRev
    let groupId ← parseId (token.extract 1 token.size)
    return (prefixRev, groupsRev, some { clauseId := groupId, hints := #[] })
  else
    let hint ← parseId token
    match current with
    | none => return (hint :: prefixRev, groupsRev, none)
    | some g => return (prefixRev, groupsRev, some { g with hints := g.hints.push hint })

def parseAction (line : ByteArray) (largest : Nat) : Option StrictAction := do
  let ts ← splitSpaces line
  if ts.size < 3 || ts.size > Limits.maxTokens then none else pure ()
  if ts.size ≥ 2 && ts[1]! == bytes "d" then
    if ts[0]! != bytes "1" || ts.size < 4 || ts[ts.size - 1]! != bytes "0" then none
    else
      let ids ← ts.toList.drop 2 |>.dropLast.mapM parseId
      if ids.isEmpty || !(ids.zip ids.tail).all (fun (a, b) => a < b) then none
      else return .del 1 ids.toArray
  else
    let id ← parseId ts[0]!
    let (literalTokens, tail) := ts.toList.drop 1 |>.span (· != bytes "0")
    let hintTokens ← match tail with | _zero :: rest => some rest | [] => none
    if hintTokens.isEmpty || hintTokens.getLast! != bytes "0" then none else pure ()
    let clause := (← literalTokens.mapM (parseSigned · largest)).toArray
    if !distinctNonTautological clause then none else pure ()
    let (prefixRev, groupsRev, current) ←
      hintTokens.dropLast.foldlM pushRatToken ([], [], none)
    let groupsRev := match current with | none => groupsRev | some g => g :: groupsRev
    let rupPrefix := prefixRev.reverse.toArray
    let groups := groupsRev.reverse.toArray
    if clause.size == 0 && groups.size != 0 then none
    else return .add id clause rupPrefix groups

def parseProof (payload : ByteArray) (largest : Nat) : Option (Array StrictAction) := do
  if !asciiPayload payload Limits.maxProofBytes Limits.maxProofLineBytes Limits.maxActions then
    none
  else pure ()
  let lines := splitLines payload
  let mut actions := #[]
  let mut additions := 0
  let mut deletions := 0
  let mut tokens := 0
  let mut literals := 0
  let mut hints := 0
  let mut deletionIds := 0
  for line in lines do
    let ts ← splitSpaces line
    tokens := tokens + ts.size
    if tokens > Limits.maxTokens then failure
    let action ← parseAction line largest
    match action with
    | .del _ ids =>
        deletions := deletions + 1
        deletionIds := deletionIds + ids.size
    | .add _ clause rup rat =>
        additions := additions + 1
        literals := literals + clause.size
        hints := hints + rup.size + rat.foldl (fun n g => n + 1 + g.hints.size) 0
    if additions > Limits.maxAdditions || deletions > Limits.maxDeletions ||
        literals > Limits.maxLearnedLiterals || hints > Limits.maxHints ||
        deletionIds > Limits.maxDeletionIds then failure
    actions := actions.push action
  return actions

def parse (formulaBytes proofBytes : ByteArray) : Option Parsed := do
  let formula ← parseFormula formulaBytes
  let actions ← parseProof proofBytes formula.largestInitialVariable
  return { formula, actions }

end ProofGraphSatLRAT
