import ProofGraphSpiders.Spider

namespace ProofGraphSpiderSAT

open ProofGraphSpiders

/-- Propositional atoms of the graceful-spider encoding. -/
inductive Atom where
  | vertexLabel (vertex label : Nat)
  | edgeDifference (edge difference : Nat)
deriving DecidableEq, Repr

/-- A signed propositional literal. -/
structure Literal where
  atom : Atom
  positive : Bool
deriving DecidableEq, Repr

abbrev Clause := List Literal
abbrev CNF := List Clause
abbrev Valuation := Atom → Bool

/-- Constructive membership used by the trusted theorem boundary. -/
def Member {α : Type} (value : α) : List α → Prop
  | [] => False
  | head :: tail => value = head ∨ Member value tail

/-- Constructive duplicate freedom, independent of quotient-based list APIs. -/
def NoDuplicates {α : Type} : List α → Prop
  | [] => True
  | head :: tail => (¬ Member head tail) ∧ NoDuplicates tail

def memberDecidable {α : Type} [DecidableEq α] (value : α) :
    (values : List α) → Decidable (Member value values)
  | [] => isFalse (fun impossible => impossible)
  | head :: tail =>
      @instDecidableOr (value = head) (Member value tail)
        (inferInstanceAs (Decidable (value = head))) (memberDecidable value tail)

instance {α : Type} [DecidableEq α] (value : α) (values : List α) :
    Decidable (Member value values) := memberDecidable value values

def noDuplicatesDecidable {α : Type} [DecidableEq α] :
    (values : List α) → Decidable (NoDuplicates values)
  | [] => isTrue True.intro
  | head :: tail =>
      @instDecidableAnd (¬ Member head tail) (NoDuplicates tail)
        (@instDecidableNot (Member head tail) (memberDecidable head tail))
        (noDuplicatesDecidable tail)

instance {α : Type} [DecidableEq α] (values : List α) :
    Decidable (NoDuplicates values) := noDuplicatesDecidable values

theorem member_append {α : Type} (value : α) : ∀ (left right : List α),
    Member value (left ++ right) ↔ Member value left ∨ Member value right
  | [], _ => Iff.intro Or.inr (fun membership =>
      match membership with
      | Or.inl impossible => False.elim impossible
      | Or.inr inRight => inRight)
  | head :: tail, right => by
      change (value = head ∨ Member value (tail ++ right)) ↔
        (value = head ∨ Member value tail) ∨ Member value right
      constructor
      · intro membership
        rcases membership with equal | inAppend
        · exact Or.inl (Or.inl equal)
        · rcases (member_append value tail right).mp inAppend with inTail | inRight
          · exact Or.inl (Or.inr inTail)
          · exact Or.inr inRight
      · intro membership
        rcases membership with equalOrTail | inRight
        · rcases equalOrTail with equal | inTail
          · exact Or.inl equal
          · exact Or.inr ((member_append value tail right).mpr (Or.inl inTail))
        · exact Or.inr ((member_append value tail right).mpr (Or.inr inRight))

theorem member_map {α β : Type} (value : β) (function : α → β) :
    ∀ (values : List α),
      Member value (values.map function) ↔
        ∃ source, Member source values ∧ function source = value
  | [] => Iff.intro (fun impossible => False.elim impossible)
      (fun existence =>
        match existence with
        | ⟨_, impossible, _⟩ => False.elim impossible)
  | head :: tail => by
      change (value = function head ∨ Member value (tail.map function)) ↔
        ∃ source, (source = head ∨ Member source tail) ∧ function source = value
      constructor
      · intro membership
        rcases membership with equal | inTail
        · exact ⟨head, Or.inl rfl, equal.symm⟩
        · rcases (member_map value function tail).mp inTail with
            ⟨source, sourceMem, sourceEqual⟩
          exact ⟨source, Or.inr sourceMem, sourceEqual⟩
      · intro existence
        rcases existence with ⟨source, sourceMem, sourceEqual⟩
        rcases sourceMem with equal | inTail
        · subst source
          exact Or.inl sourceEqual.symm
        · exact Or.inr ((member_map value function tail).mpr
            ⟨source, inTail, sourceEqual⟩)

theorem member_flatMap {α β : Type} (value : β) (part : α → List β) :
    ∀ (items : List α),
      Member value (items.flatMap part) ↔
        ∃ item, Member item items ∧ Member value (part item)
  | [] => Iff.intro (fun impossible => False.elim impossible)
      (fun existence =>
        match existence with
        | ⟨_, impossible, _⟩ => False.elim impossible)
  | head :: tail => by
      change Member value (part head ++ tail.flatMap part) ↔
        ∃ item, (item = head ∨ Member item tail) ∧ Member value (part item)
      constructor
      · intro membership
        rcases (member_append value (part head) (tail.flatMap part)).mp membership with
          inHead | inTail
        · exact ⟨head, Or.inl rfl, inHead⟩
        · rcases (member_flatMap value part tail).mp inTail with
            ⟨item, itemMem, inPart⟩
          exact ⟨item, Or.inr itemMem, inPart⟩
      · intro existence
        rcases existence with ⟨item, itemMem, inPart⟩
        rcases itemMem with equal | inTail
        · subst item
          exact (member_append value (part head) (tail.flatMap part)).mpr
            (Or.inl inPart)
        · exact (member_append value (part head) (tail.flatMap part)).mpr
            (Or.inr ((member_flatMap value part tail).mpr
              ⟨item, inTail, inPart⟩))

theorem noDuplicates_map {α β : Type} (function : α → β)
    (injective : Function.Injective function) : ∀ {values : List α},
    NoDuplicates values → NoDuplicates (values.map function)
  | [], _ => True.intro
  | head :: tail, distinct => by
      change (¬ Member head tail) ∧ NoDuplicates tail at distinct
      change (¬ Member (function head) (tail.map function)) ∧
        NoDuplicates (tail.map function)
      exact ⟨by
        intro membership
        rcases (member_map (function head) function tail).mp membership with
          ⟨source, sourceMem, equal⟩
        exact distinct.1 (injective equal ▸ sourceMem),
        noDuplicates_map function injective distinct.2⟩

/-- Constructive list reordering, used instead of quotient-backed library permutations. -/
inductive Reorder {α : Type} : List α → List α → Prop where
  | nil : Reorder [] []
  | cons (head : α) : Reorder left right → Reorder (head :: left) (head :: right)
  | swap (left right : α) (tail : List α) :
      Reorder (right :: left :: tail) (left :: right :: tail)
  | trans : Reorder left middle → Reorder middle right → Reorder left right

theorem Reorder.refl {α : Type} : ∀ (values : List α), Reorder values values
  | [] => Reorder.nil
  | head :: tail => Reorder.cons head (Reorder.refl tail)

theorem Reorder.member_iff {α : Type} {left right : List α}
    (reorder : Reorder left right) (value : α) :
    Member value left ↔ Member value right := by
  induction reorder with
  | nil => rfl
  | cons head _ inductionHypothesis =>
      change (value = head ∨ Member value _) ↔
        (value = head ∨ Member value _)
      constructor
      · intro membership
        rcases membership with equal | inLeft
        · exact Or.inl equal
        · exact Or.inr (inductionHypothesis.mp inLeft)
      · intro membership
        rcases membership with equal | inRight
        · exact Or.inl equal
        · exact Or.inr (inductionHypothesis.mpr inRight)
  | swap first second tail =>
      change (value = second ∨ value = first ∨ Member value tail) ↔
        (value = first ∨ value = second ∨ Member value tail)
      constructor <;> intro membership
      · rcases membership with equalSecond | equalFirst | inTail
        · exact Or.inr (Or.inl equalSecond)
        · exact Or.inl equalFirst
        · exact Or.inr (Or.inr inTail)
      · rcases membership with equalFirst | equalSecond | inTail
        · exact Or.inr (Or.inl equalFirst)
        · exact Or.inl equalSecond
        · exact Or.inr (Or.inr inTail)
  | trans _ _ firstHypothesis secondHypothesis =>
      exact firstHypothesis.trans secondHypothesis

theorem Reorder.noDuplicates_iff {α : Type} {left right : List α}
    (reorder : Reorder left right) :
    NoDuplicates left ↔ NoDuplicates right := by
  induction reorder with
  | nil => rfl
  | cons head relation inductionHypothesis =>
      change ((¬ Member head _) ∧ NoDuplicates _) ↔
        ((¬ Member head _) ∧ NoDuplicates _)
      constructor
      · intro distinct
        exact ⟨fun inRight => distinct.1 ((relation.member_iff head).mpr inRight),
          inductionHypothesis.mp distinct.2⟩
      · intro distinct
        exact ⟨fun inLeft => distinct.1 ((relation.member_iff head).mp inLeft),
          inductionHypothesis.mpr distinct.2⟩
  | swap first second tail =>
      change
        ((¬ (second = first ∨ Member second tail)) ∧
          (¬ Member first tail) ∧ NoDuplicates tail) ↔
        ((¬ (first = second ∨ Member first tail)) ∧
          (¬ Member second tail) ∧ NoDuplicates tail)
      constructor
      · rintro ⟨secondNeFirstOrTail, firstNeTail, tailDistinct⟩
        exact ⟨by
          intro secondOrTail
          rcases secondOrTail with equal | inTail
          · exact secondNeFirstOrTail (Or.inl equal.symm)
          · exact firstNeTail inTail,
          ⟨by
            intro inTail
            exact secondNeFirstOrTail (Or.inr inTail), tailDistinct⟩⟩
      · rintro ⟨firstNeSecondOrTail, secondNeTail, tailDistinct⟩
        exact ⟨by
          intro firstOrTail
          rcases firstOrTail with equal | inTail
          · exact firstNeSecondOrTail (Or.inl equal.symm)
          · exact secondNeTail inTail,
          ⟨by
            intro inTail
            exact firstNeSecondOrTail (Or.inr inTail), tailDistinct⟩⟩
  | trans _ _ firstHypothesis secondHypothesis =>
      exact firstHypothesis.trans secondHypothesis

theorem Reorder.map {α β : Type} (function : α → β)
    {left right : List α} (reorder : Reorder left right) :
    Reorder (left.map function) (right.map function) := by
  induction reorder with
  | nil => exact Reorder.nil
  | cons head _ inductionHypothesis => exact Reorder.cons (function head) inductionHypothesis
  | swap first second tail => exact Reorder.swap (function first) (function second) _
  | trans _ _ firstHypothesis secondHypothesis =>
      exact Reorder.trans firstHypothesis secondHypothesis

theorem Reorder.length_eq {α : Type} {left right : List α}
    (reorder : Reorder left right) : left.length = right.length := by
  induction reorder with
  | nil => rfl
  | cons _ _ inductionHypothesis => exact congrArg Nat.succ inductionHypothesis
  | swap => rfl
  | trans _ _ firstHypothesis secondHypothesis =>
      exact firstHypothesis.trans secondHypothesis

def Literal.Holds (valuation : Valuation) (literal : Literal) : Prop :=
  if literal.positive then valuation literal.atom = true
  else valuation literal.atom = false

def ClauseSatisfied (clause : Clause) (valuation : Valuation) : Prop :=
  ∃ literal, Member literal clause ∧ literal.Holds valuation

def Satisfies (formula : CNF) (valuation : Valuation) : Prop :=
  ∀ clause, Member clause formula → ClauseSatisfied clause valuation

/-- Semantic UNSAT: no Boolean valuation satisfies the formula. -/
def Unsatisfiable (formula : CNF) : Prop :=
  ∀ valuation, ¬ Satisfies formula valuation

def positive (atom : Atom) : Literal := ⟨atom, true⟩
def negative (atom : Atom) : Literal := ⟨atom, false⟩

@[simp] theorem positive_holds (valuation : Valuation) (atom : Atom) :
    (positive atom).Holds valuation ↔ valuation atom = true := by
  rfl

@[simp] theorem negative_holds (valuation : Valuation) (atom : Atom) :
    (negative atom).Holds valuation ↔ valuation atom = false := by
  rfl

theorem satisfies_append {left right : CNF} {valuation : Valuation}
    (hleft : Satisfies left valuation) (hright : Satisfies right valuation) :
    Satisfies (left ++ right) valuation := by
  intro clause membership
  rcases (member_append clause left right).mp membership with inLeft | inRight
  · exact hleft clause inLeft
  · exact hright clause inRight

theorem satisfies_flatMap {α : Type} (items : List α) (part : α → CNF)
    (valuation : Valuation)
    (accepted : ∀ item, Member item items → Satisfies (part item) valuation) :
    Satisfies (items.flatMap part) valuation := by
  intro clause membership
  rcases (member_flatMap clause part items).mp membership with
    ⟨item, itemMem, clauseMem⟩
  exact accepted item itemMem clause clauseMem

end ProofGraphSpiderSAT
