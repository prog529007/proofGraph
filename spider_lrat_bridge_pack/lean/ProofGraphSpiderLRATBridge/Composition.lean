import ProofGraphSpiderSAT
import ProofGraphSatLRAT
import Std.Sat.CNF.Relabel

/-!
# Exact spider-DIMACS-LRAT composition

This module is deliberately only a theorem bridge.  It neither invokes a solver
nor trusts a runtime Boolean.  A concrete campaign instance must discharge both
the exact canonical-DIMACS parser identity and the strict-plus-kernel LRAT check.
-/

namespace ProofGraphSpiderLRATBridge

open Std.Sat

/-- The custom spider formula, represented as a standard CNF over spider atoms. -/
def atomCnf (formula : ProofGraphSpiderSAT.CNF) : CNF ProofGraphSpiderSAT.Atom :=
  { clauses := (formula.map fun clause =>
      clause.map fun literal => (literal.atom, literal.positive)).toArray }

/-- DIMACS uses zero-based `Nat` atoms internally after parsing one-based literals. -/
def zeroBasedVariable (spider : ProofGraphSpiders.SixArmSpider)
    (atom : ProofGraphSpiderSAT.Atom) : Nat :=
  ProofGraphSpiderSAT.atomVariable spider atom - 1

/-- The standard CNF whose literals must be exactly those parsed from canonical bytes. -/
def wireCnf (spider : ProofGraphSpiders.SixArmSpider) : CNF Nat :=
  (atomCnf (ProofGraphSpiderSAT.encode spider)).relabel (zeroBasedVariable spider)

/-- The exact bytes produced by the canonical spider renderer. -/
def canonicalDimacsBytes (spider : ProofGraphSpiders.SixArmSpider) : ByteArray :=
  (ProofGraphSpiderSAT.renderDimacs spider).toUTF8

/-- Structural strict-parser image expected from the canonical renderer. -/
def canonicalStrictFormula (spider : ProofGraphSpiders.SixArmSpider) :
    ProofGraphSatLRAT.Formula :=
  { variableCount := ProofGraphSpiderSAT.variableCount spider
    largestInitialVariable := ProofGraphSpiderSAT.variableCount spider
    clauses := (ProofGraphSpiderSAT.encode spider).map (fun clause =>
      (clause.map (ProofGraphSpiderSAT.signedVariable spider)).toArray) |>.toArray }

/-- Exact strict-parser equality required of canonical DIMACS bytes. -/
def CanonicalParseIdentity (spider : ProofGraphSpiders.SixArmSpider) : Prop :=
  ProofGraphSatLRAT.parseFormula (canonicalDimacsBytes spider) =
    some (canonicalStrictFormula spider)

/-- Compiler-executed conformance diagnostic; never consumed by a theorem. -/
def canonicalParseCheck (spider : ProofGraphSpiders.SixArmSpider) : Bool :=
  match ProofGraphSatLRAT.parseFormula (canonicalDimacsBytes spider) with
  | none => false
  | some parsed => parsed == canonicalStrictFormula spider

private theorem dimacsLiteral_signedVariable
    (spider : ProofGraphSpiders.SixArmSpider)
    (literal : ProofGraphSpiderSAT.Literal) :
    ProofGraphSatLRAT.dimacsLiteral
        (ProofGraphSpiderSAT.signedVariable spider literal) =
      (zeroBasedVariable spider literal.atom, literal.positive) := by
  cases literal with
  | mk atom positive =>
      have variablePositive : 0 < ProofGraphSpiderSAT.atomVariable spider atom := by
        cases atom <;> simp [ProofGraphSpiderSAT.atomVariable] <;> omega
      cases positive <;>
        simp [ProofGraphSpiderSAT.signedVariable, ProofGraphSatLRAT.dimacsLiteral,
          zeroBasedVariable, variablePositive]

/-- The declared parser image has exactly the standard semantics of `encode`. -/
theorem canonicalStrictFormula_toCNF
    (spider : ProofGraphSpiders.SixArmSpider) :
    (canonicalStrictFormula spider).toCNF = wireCnf spider := by
  simp [canonicalStrictFormula, ProofGraphSatLRAT.Formula.toCNF, wireCnf,
    atomCnf, CNF.relabel, CNF.Clause.relabel, dimacsLiteral_signedVariable]

/-- Bounds under which the published dense X/D variable map is injective. -/
def validAtom (spider : ProofGraphSpiders.SixArmSpider) :
    ProofGraphSpiderSAT.Atom → Bool
  | .vertexLabel vertex label =>
      decide (vertex < spider.vertexCount) && decide (label < spider.vertexCount)
  | .edgeDifference edge difference =>
      decide (edge < spider.edgeCount) && decide (1 ≤ difference) &&
        decide (difference ≤ spider.edgeCount)

/-- Finite executable audit that every literal emitted by `encode` is in range. -/
def wireBoundsCheck (spider : ProofGraphSpiders.SixArmSpider) : Bool :=
  (ProofGraphSpiderSAT.encode spider).all fun clause =>
    clause.all fun literal => validAtom spider literal.atom

theorem member_iff_list_mem {alpha : Type} (value : alpha) : ∀ values : List alpha,
    ProofGraphSpiderSAT.Member value values ↔ value ∈ values
  | [] => by simp [ProofGraphSpiderSAT.Member]
  | head :: tail => by
      simp only [ProofGraphSpiderSAT.Member, List.mem_cons]
      exact or_congr Iff.rfl (member_iff_list_mem value tail)

theorem literalHolds_iff_beq_true (literal : ProofGraphSpiderSAT.Literal)
    (valuation : ProofGraphSpiderSAT.Valuation) :
    literal.Holds valuation ↔
      (valuation literal.atom == literal.positive) = true := by
  cases literal with
  | mk atom positive => cases positive <;> simp [ProofGraphSpiderSAT.Literal.Holds]

theorem clauseSatisfied_iff_eval_true (clause : ProofGraphSpiderSAT.Clause)
    (valuation : ProofGraphSpiderSAT.Valuation) :
    ProofGraphSpiderSAT.ClauseSatisfied clause valuation ↔
      CNF.Clause.eval valuation
        (clause.map fun literal => (literal.atom, literal.positive)) = true := by
  unfold ProofGraphSpiderSAT.ClauseSatisfied CNF.Clause.eval
  simp only [List.any_map, List.any_eq_true, Function.comp_apply]
  constructor
  · rintro ⟨literal, member, holds⟩
    exact ⟨literal, (member_iff_list_mem literal clause).mp member,
      (literalHolds_iff_beq_true literal valuation).mp holds⟩
  · rintro ⟨literal, member, holds⟩
    exact ⟨literal, (member_iff_list_mem literal clause).mpr member,
      (literalHolds_iff_beq_true literal valuation).mpr holds⟩

theorem satisfies_iff_eval_true (formula : ProofGraphSpiderSAT.CNF)
    (valuation : ProofGraphSpiderSAT.Valuation) :
    ProofGraphSpiderSAT.Satisfies formula valuation ↔
      CNF.eval valuation (atomCnf formula) = true := by
  unfold ProofGraphSpiderSAT.Satisfies atomCnf CNF.eval
  rw [List.all_toArray, List.all_map, List.all_eq_true]
  constructor
  · intro satisfies clause member
    exact (clauseSatisfied_iff_eval_true clause valuation).mp
      (satisfies clause ((member_iff_list_mem clause formula).mpr member))
  · intro evaluates clause member
    exact (clauseSatisfied_iff_eval_true clause valuation).mpr
      (evaluates clause ((member_iff_list_mem clause formula).mp member))

/-- Standard-CNF UNSAT over atoms implies the custom spider UNSAT proposition. -/
theorem custom_unsat_of_atomCnf_unsat (formula : ProofGraphSpiderSAT.CNF)
    (unsat : (atomCnf formula).Unsat) : ProofGraphSpiderSAT.Unsatisfiable formula := by
  intro valuation satisfies
  have evaluates := (satisfies_iff_eval_true formula valuation).mp satisfies
  have rejects := unsat valuation
  simp [evaluates] at rejects

/--
The precise injectivity obligation needed to transport UNSAT backwards through
DIMACS variable numbering.  It is intentionally explicit at this boundary.
-/
def WireInjective (spider : ProofGraphSpiders.SixArmSpider) : Prop :=
  ∀ {left right : ProofGraphSpiderSAT.Atom},
    CNF.VarMem left (atomCnf (ProofGraphSpiderSAT.encode spider)) →
    CNF.VarMem right (atomCnf (ProofGraphSpiderSAT.encode spider)) →
    zeroBasedVariable spider left = zeroBasedVariable spider right →
    left = right

private theorem varMem_atomCnf_has_literal {formula : ProofGraphSpiderSAT.CNF}
    {atom : ProofGraphSpiderSAT.Atom}
    (member : CNF.VarMem atom (atomCnf formula)) :
    ∃ clause, clause ∈ formula ∧
      ∃ literal, literal ∈ clause ∧ literal.atom = atom := by
  rcases member with ⟨mappedClause, mappedClauseMem, atomMem⟩
  simp only [atomCnf, List.mem_toArray, List.mem_map] at mappedClauseMem
  rcases mappedClauseMem with ⟨clause, clauseMem, rfl⟩
  rcases atomMem with negativeMem | positiveMem
  · simp only [List.mem_map] at negativeMem
    rcases negativeMem with ⟨literal, literalMem, equal⟩
    exact ⟨clause, clauseMem, literal, literalMem,
      congrArg Prod.fst equal⟩
  · simp only [List.mem_map] at positiveMem
    rcases positiveMem with ⟨literal, literalMem, equal⟩
    exact ⟨clause, clauseMem, literal, literalMem,
      congrArg Prod.fst equal⟩

private theorem validAtom_of_varMem (spider : ProofGraphSpiders.SixArmSpider)
    (bounds : wireBoundsCheck spider = true)
    {atom : ProofGraphSpiderSAT.Atom}
    (member : CNF.VarMem atom (atomCnf (ProofGraphSpiderSAT.encode spider))) :
    validAtom spider atom = true := by
  rcases varMem_atomCnf_has_literal member with
    ⟨clause, clauseMem, literal, literalMem, rfl⟩
  exact (List.all_eq_true.mp
    (List.all_eq_true.mp bounds clause clauseMem) literal literalMem)

theorem wireInjective_of_boundsCheck (spider : ProofGraphSpiders.SixArmSpider)
    (bounds : wireBoundsCheck spider = true) : WireInjective spider := by
  intro left right leftMem rightMem zeroBasedEqual
  have leftValid := validAtom_of_varMem spider bounds leftMem
  have rightValid := validAtom_of_varMem spider bounds rightMem
  have variableEqual : ProofGraphSpiderSAT.atomVariable spider left =
      ProofGraphSpiderSAT.atomVariable spider right := by
    cases left <;> cases right <;>
      simp only [validAtom, Bool.and_eq_true, decide_eq_true_eq] at leftValid rightValid <;>
      simp only [zeroBasedVariable, ProofGraphSpiderSAT.atomVariable] at zeroBasedEqual ⊢ <;>
      omega
  cases left with
  | vertexLabel leftVertex leftLabel =>
      cases right with
      | vertexLabel rightVertex rightLabel =>
          simp only [validAtom, Bool.and_eq_true, decide_eq_true_eq] at leftValid rightValid
          have equal := ProofGraphSpiderSAT.vertexLabelVariable_injective spider
            leftValid.1 leftValid.2 rightValid.1 rightValid.2 variableEqual
          rcases equal with ⟨rfl, rfl⟩
          exact rfl
      | edgeDifference rightEdge rightDifference =>
          simp only [validAtom, Bool.and_eq_true, decide_eq_true_eq] at leftValid
          exact False.elim ((ProofGraphSpiderSAT.vertexLabelVariable_ne_edgeDifferenceVariable
            spider leftValid.1 leftValid.2) variableEqual)
  | edgeDifference leftEdge leftDifference =>
      cases right with
      | vertexLabel rightVertex rightLabel =>
          simp only [validAtom, Bool.and_eq_true, decide_eq_true_eq] at rightValid
          exact False.elim ((ProofGraphSpiderSAT.vertexLabelVariable_ne_edgeDifferenceVariable
            spider rightValid.1 rightValid.2) variableEqual.symm)
      | edgeDifference rightEdge rightDifference =>
          simp only [validAtom, Bool.and_eq_true, decide_eq_true_eq,
            and_assoc] at leftValid rightValid
          have equal := ProofGraphSpiderSAT.edgeDifferenceVariable_injective spider
            leftValid.1 leftValid.2.1 leftValid.2.2
            rightValid.1 rightValid.2.1 rightValid.2.2 variableEqual
          rcases equal with ⟨rfl, rfl⟩
          exact rfl

theorem atomCnf_unsat_of_wireCnf_unsat
    (spider : ProofGraphSpiders.SixArmSpider)
    (injective : WireInjective spider)
    (unsat : (wireCnf spider).Unsat) :
    (atomCnf (ProofGraphSpiderSAT.encode spider)).Unsat := by
  exact ((CNF.unsat_relabel_iff injective).mp unsat)

private theorem acceptedCnf_matches_parsedFormula
    (formulaBytes proofBytes : ByteArray) (parsedFormula : ProofGraphSatLRAT.Formula)
    (cnf : CNF Nat)
    (parsed : ProofGraphSatLRAT.parseFormula formulaBytes = some parsedFormula)
    (accepted : ProofGraphSatLRAT.acceptedCnf formulaBytes proofBytes = some cnf) :
    cnf = parsedFormula.toCNF := by
  unfold ProofGraphSatLRAT.acceptedCnf at accepted
  simp only [ProofGraphSatLRAT.parse, parsed] at accepted
  cases proofParsed : ProofGraphSatLRAT.parseProof proofBytes parsedFormula.largestInitialVariable with
  | none => simp [proofParsed] at accepted
  | some actions =>
      simp [proofParsed] at accepted
      cases replayed : ProofGraphSatLRAT.replay { formula := parsedFormula, actions := actions } with
      | none => simp [replayed] at accepted
      | some facts =>
          simp [replayed] at accepted
          by_cases checked : ProofGraphSatLRAT.kernelCheck
              { formula := parsedFormula, actions := actions } = true
          · have formulaEq : parsedFormula.toCNF = cnf := by
              simpa [checked] using accepted
            exact formulaEq.symm
          · simp [checked] at accepted

/--
Exact composition theorem.  The two evidence premises have distinct roles:

* `identity` binds the canonical renderer bytes to the declared strict formula;
  `canonicalStrictFormula_toCNF` proves that formula has the mathematical spider
  encoding's exact standard-CNF semantics;
* `accepted` says the strict replay and pinned verified kernel checker accept the
  LRAT bytes for those exact formula bytes.

No runtime check, solver result, or digest alone can inhabit either premise.
-/
theorem encoding_unsat_of_exact_lrat
    (spider : ProofGraphSpiders.SixArmSpider) (proofBytes : ByteArray)
    (bounds : wireBoundsCheck spider = true)
    (identity : CanonicalParseIdentity spider)
    (accepted : ProofGraphSatLRAT.check (canonicalDimacsBytes spider) proofBytes = true) :
    ProofGraphSpiderSAT.Unsatisfiable (ProofGraphSpiderSAT.encode spider) := by
  unfold ProofGraphSatLRAT.check at accepted
  cases acceptedEq : ProofGraphSatLRAT.acceptedCnf
      (canonicalDimacsBytes spider) proofBytes with
  | none => simp [acceptedEq] at accepted
  | some acceptedCnf =>
      have acceptedUnsat : acceptedCnf.Unsat :=
        ProofGraphSatLRAT.acceptedCnf_sound _ _ _ acceptedEq
      have acceptedMatches : acceptedCnf = wireCnf spider :=
        (acceptedCnf_matches_parsedFormula _ _ _ _ identity acceptedEq).trans
          (canonicalStrictFormula_toCNF spider)
      have wireUnsat : (wireCnf spider).Unsat := acceptedMatches ▸ acceptedUnsat
      exact custom_unsat_of_atomCnf_unsat _
        (atomCnf_unsat_of_wireCnf_unsat spider
          (wireInjective_of_boundsCheck spider bounds) wireUnsat)

/-- Campaign-facing conclusion: exact accepted LRAT evidence rules out gracefulness. -/
theorem not_graceful_of_exact_lrat
    (spider : ProofGraphSpiders.SixArmSpider) (proofBytes : ByteArray)
    (bounds : wireBoundsCheck spider = true)
    (identity : CanonicalParseIdentity spider)
    (accepted : ProofGraphSatLRAT.check (canonicalDimacsBytes spider) proofBytes = true) :
    ¬ ∃ certificate, ProofGraphSpiders.IsGraceful spider certificate :=
  ProofGraphSpiderSAT.encoding_unsat_implies_not_graceful spider
    (encoding_unsat_of_exact_lrat spider proofBytes bounds identity accepted)

/-- The exact universal mathematical target represented by the provisional root scope. -/
def UniversalSixArmGraceful : Prop :=
  ∀ spider : ProofGraphSpiders.SixArmSpider,
    ∃ certificate, ProofGraphSpiders.IsGraceful spider certificate

/--
One exact counterexample refutes the universal target.  This theorem performs
only the quantifier transport; its evidence premises are exactly those of the
instance-level composition theorem above.
-/
theorem not_universal_of_exact_lrat
    (spider : ProofGraphSpiders.SixArmSpider) (proofBytes : ByteArray)
    (bounds : wireBoundsCheck spider = true)
    (identity : CanonicalParseIdentity spider)
    (accepted : ProofGraphSatLRAT.check (canonicalDimacsBytes spider) proofBytes = true) :
    ¬ UniversalSixArmGraceful := by
  intro universal
  exact not_graceful_of_exact_lrat spider proofBytes bounds identity accepted
    (universal spider)

end ProofGraphSpiderLRATBridge
