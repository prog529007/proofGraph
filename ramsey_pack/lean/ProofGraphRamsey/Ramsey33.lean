import Std

namespace ProofGraphRamsey

/--
An undirected two-coloring of the complete graph on `n` vertices.

Only entries with `i.val < j.val` represent edges.  Reverse and diagonal
entries are deliberately outside the semantics.  This upper-triangle
representation avoids adding irrelevant symmetry proof fields to executable
certificates.
-/
abbrev EdgeColoring (n : Nat) := Fin n → Fin n → Bool

/-- Constructive strict order on naturals, independent of library reduction. -/
def NatBelow : Nat → Nat → Prop
  | 0, 0 => False
  | 0, Nat.succ _ => True
  | Nat.succ _, 0 => False
  | Nat.succ left, Nat.succ right => NatBelow left right

def natBelowDecidable : (left right : Nat) → Decidable (NatBelow left right)
  | 0, 0 => isFalse fun impossible => impossible
  | 0, Nat.succ _ => isTrue True.intro
  | Nat.succ _, 0 => isFalse fun impossible => impossible
  | Nat.succ left, Nat.succ right => natBelowDecidable left right

instance (left right : Nat) : Decidable (NatBelow left right) :=
  natBelowDecidable left right

theorem natBelow_trans : ∀ {a b c : Nat},
    NatBelow a b → NatBelow b c → NatBelow a c
  | 0, 0, _, impossible, _ => False.elim impossible
  | 0, Nat.succ _, 0, _, impossible => False.elim impossible
  | 0, Nat.succ _, Nat.succ _, _, _ => True.intro
  | Nat.succ _, 0, _, impossible, _ => False.elim impossible
  | Nat.succ _, Nat.succ _, 0, _, impossible => False.elim impossible
  | Nat.succ a, Nat.succ b, Nat.succ c, belowAB, belowBC =>
      natBelow_trans (a := a) (b := b) (c := c) belowAB belowBC

theorem natBelow_to_lt : ∀ {left right : Nat},
    NatBelow left right → left < right
  | 0, 0, impossible => False.elim impossible
  | 0, Nat.succ right, _ => Nat.zero_lt_succ right
  | Nat.succ _, 0, impossible => False.elim impossible
  | Nat.succ left, Nat.succ right, below =>
      Nat.succ_lt_succ (natBelow_to_lt (left := left) (right := right) below)

theorem lt_to_natBelow : ∀ {left right : Nat},
    left < right → NatBelow left right
  | 0, 0, impossible => False.elim (Nat.not_lt_zero 0 impossible)
  | 0, Nat.succ _, _ => True.intro
  | Nat.succ left, 0, impossible =>
      False.elim (Nat.not_lt_zero (Nat.succ left) impossible)
  | Nat.succ left, Nat.succ right, below =>
      lt_to_natBelow (left := left) (right := right)
        (Nat.lt_of_succ_lt_succ below)

/-- Exact bridge from the constructive checker order to standard natural `<`. -/
theorem natBelow_iff_lt (left right : Nat) :
    NatBelow left right ↔ left < right :=
  ⟨natBelow_to_lt, lt_to_natBelow⟩

/-- Three increasing vertices whose three edge colors agree. -/
def MonochromaticAt {n : Nat} (coloring : EdgeColoring n)
    (i j k : Fin n) : Prop :=
  NatBelow i.val j.val ∧
  NatBelow j.val k.val ∧
  coloring i j = coloring i k ∧
  coloring i k = coloring j k

instance {n : Nat} (coloring : EdgeColoring n) (i j k : Fin n) :
    Decidable (MonochromaticAt coloring i j k) := by
  unfold MonochromaticAt
  infer_instance

/-- A complete-graph coloring contains a monochromatic triangle. -/
def MonochromaticTriangle {n : Nat} (coloring : EdgeColoring n) : Prop :=
  ∃ i j k, MonochromaticAt coloring i j k

def NoMonochromaticTriangle {n : Nat} (coloring : EdgeColoring n) : Prop :=
  ¬ MonochromaticTriangle coloring

/-- Standard-facing triangle semantics using Lean's natural-number `<`. -/
def StandardMonochromaticAt {n : Nat} (coloring : EdgeColoring n)
    (i j k : Fin n) : Prop :=
  i.val < j.val ∧
  j.val < k.val ∧
  coloring i j = coloring i k ∧
  coloring i k = coloring j k

def StandardMonochromaticTriangle {n : Nat}
    (coloring : EdgeColoring n) : Prop :=
  ∃ i j k, StandardMonochromaticAt coloring i j k

def StandardNoMonochromaticTriangle {n : Nat}
    (coloring : EdgeColoring n) : Prop :=
  ¬ StandardMonochromaticTriangle coloring

theorem monochromaticAt_iff_standard {n : Nat}
    (coloring : EdgeColoring n) (i j k : Fin n) :
    MonochromaticAt coloring i j k ↔
      StandardMonochromaticAt coloring i j k := by
  constructor
  · intro internal
    exact ⟨natBelow_to_lt internal.1, natBelow_to_lt internal.2.1,
      internal.2.2⟩
  · intro standard
    exact ⟨lt_to_natBelow standard.1, lt_to_natBelow standard.2.1,
      standard.2.2⟩

theorem monochromaticTriangle_to_standard {n : Nat}
    {coloring : EdgeColoring n}
    (triangle : MonochromaticTriangle coloring) :
    StandardMonochromaticTriangle coloring := by
  rcases triangle with ⟨i, j, k, internal⟩
  exact ⟨i, j, k, (monochromaticAt_iff_standard coloring i j k).mp internal⟩

theorem standardTriangle_to_internal {n : Nat}
    {coloring : EdgeColoring n}
    (triangle : StandardMonochromaticTriangle coloring) :
    MonochromaticTriangle coloring := by
  rcases triangle with ⟨i, j, k, standard⟩
  exact ⟨i, j, k, (monochromaticAt_iff_standard coloring i j k).mpr standard⟩

theorem noTriangle_to_standard {n : Nat} {coloring : EdgeColoring n}
    (avoids : NoMonochromaticTriangle coloring) :
    StandardNoMonochromaticTriangle coloring := by
  intro standard
  exact avoids (standardTriangle_to_internal standard)

theorem natBelow01 : NatBelow 0 1 :=
  True.intro

theorem natBelow12 : NatBelow 1 2 :=
  True.intro

theorem natBelow23 : NatBelow 2 3 :=
  True.intro

theorem natBelow34 : NatBelow 3 4 :=
  True.intro

theorem natBelow45 : NatBelow 4 5 :=
  True.intro

/-- Explicit `Fin 6` vertices avoid importing axioms through numeral coercions. -/
def k6v0 : Fin 6 := ⟨0, Nat.zero_lt_succ 5⟩
def k6v1 : Fin 6 := ⟨1, Nat.succ_lt_succ (Nat.zero_lt_succ 4)⟩
def k6v2 : Fin 6 :=
  ⟨2, Nat.succ_lt_succ (Nat.succ_lt_succ (Nat.zero_lt_succ 3))⟩
def k6v3 : Fin 6 :=
  ⟨3, Nat.succ_lt_succ (Nat.succ_lt_succ
    (Nat.succ_lt_succ (Nat.zero_lt_succ 2)))⟩
def k6v4 : Fin 6 :=
  ⟨4, Nat.succ_lt_succ (Nat.succ_lt_succ (Nat.succ_lt_succ
    (Nat.succ_lt_succ (Nat.zero_lt_succ 1))))⟩
def k6v5 : Fin 6 :=
  ⟨5, Nat.succ_lt_succ (Nat.succ_lt_succ (Nat.succ_lt_succ
    (Nat.succ_lt_succ (Nat.succ_lt_succ (Nat.zero_lt_succ 0)))))⟩

/-- Kernel-executable checker for one ordered triangle. -/
def checkMonochromaticAt {n : Nat} (coloring : EdgeColoring n)
    (i j k : Fin n) : Bool :=
  decide (MonochromaticAt coloring i j k)

theorem checkMonochromaticAt_sound {n : Nat} (coloring : EdgeColoring n)
    (i j k : Fin n) (accepted : checkMonochromaticAt coloring i j k = true) :
    MonochromaticAt coloring i j k :=
  of_decide_eq_true accepted

theorem checkMonochromaticAt_complete {n : Nat} (coloring : EdgeColoring n)
    (i j k : Fin n) (holds : MonochromaticAt coloring i j k) :
    checkMonochromaticAt coloring i j k = true :=
  decide_eq_true holds

private theorem orTrue (a b : Bool) (accepted : (a || b) = true) :
    a = true ∨ b = true := by
  cases a <;> cases b
  · exact Bool.noConfusion accepted
  · exact Or.inr rfl
  · exact Or.inl rfl
  · exact Or.inl rfl

private theorem andTrueLeft (a b : Bool) (accepted : (a && b) = true) :
    a = true := by
  cases a <;> cases b <;> cases accepted <;> rfl

private theorem andTrueRight (a b : Bool) (accepted : (a && b) = true) :
    b = true := by
  cases a <;> cases b <;> cases accepted <;> rfl

private theorem notTrueMeansFalse (value : Bool)
    (accepted : (!value) = true) : value = false := by
  cases value <;> cases accepted <;> rfl

/-- Existentially quantify a Boolean predicate over `Fin count`. -/
def anyFin : (count : Nat) → (Fin count → Bool) → Bool
  | 0, _ => false
  | count + 1, predicate =>
      predicate ⟨0, Nat.zero_lt_succ count⟩ ||
        anyFin count (fun index => predicate index.succ)

theorem anyFin_sound {count : Nat} {predicate : Fin count → Bool}
    (accepted : anyFin count predicate = true) :
    ∃ index, predicate index = true := by
  induction count with
  | zero =>
      exact Bool.noConfusion accepted
  | succ count inductionHypothesis =>
      change
        (predicate ⟨0, Nat.zero_lt_succ count⟩ ||
          anyFin count (fun index => predicate index.succ)) = true
        at accepted
      rcases orTrue _ _ accepted with acceptedHead | acceptedTail
      · exact ⟨⟨0, Nat.zero_lt_succ count⟩, acceptedHead⟩
      · rcases inductionHypothesis acceptedTail with ⟨index, acceptedIndex⟩
        exact ⟨index.succ, acceptedIndex⟩

/-- Universally quantify a Boolean predicate over `Fin count`. -/
def allFin : (count : Nat) → (Fin count → Bool) → Bool
  | 0, _ => true
  | count + 1, predicate =>
      predicate ⟨0, Nat.zero_lt_succ count⟩ &&
        allFin count (fun index => predicate index.succ)

theorem allFin_sound {count : Nat} {predicate : Fin count → Bool}
    (accepted : allFin count predicate = true) :
    ∀ index, predicate index = true := by
  induction count with
  | zero =>
      intro index
      exact Fin.elim0 index
  | succ count inductionHypothesis =>
      intro ⟨value, bounded⟩
      change
        (predicate ⟨0, Nat.zero_lt_succ count⟩ &&
          allFin count (fun index => predicate index.succ)) = true
        at accepted
      cases value with
      | zero => exact andTrueLeft _ _ accepted
      | succ smaller =>
          exact inductionHypothesis (andTrueRight _ _ accepted)
            ⟨smaller, Nat.lt_of_succ_lt_succ bounded⟩

/-- Search all increasing triples for a monochromatic triangle. -/
def checkHasMonochromaticTriangle {n : Nat}
    (coloring : EdgeColoring n) : Bool :=
  anyFin n fun i =>
    anyFin n fun j =>
      anyFin n fun k => checkMonochromaticAt coloring i j k

theorem checkHasMonochromaticTriangle_sound {n : Nat}
    (coloring : EdgeColoring n)
    (accepted : checkHasMonochromaticTriangle coloring = true) :
    MonochromaticTriangle coloring := by
  rcases anyFin_sound accepted with ⟨i, acceptedI⟩
  rcases anyFin_sound acceptedI with ⟨j, acceptedJ⟩
  rcases anyFin_sound acceptedJ with ⟨k, acceptedK⟩
  exact ⟨i, j, k, checkMonochromaticAt_sound coloring i j k acceptedK⟩

/-- Check that no increasing triple is monochromatic. -/
def checkNoMonochromaticTriangle {n : Nat}
    (coloring : EdgeColoring n) : Bool :=
  allFin n fun i =>
    allFin n fun j =>
      allFin n fun k => !checkMonochromaticAt coloring i j k

theorem checkNoMonochromaticTriangle_sound {n : Nat}
    (coloring : EdgeColoring n)
    (accepted : checkNoMonochromaticTriangle coloring = true) :
    NoMonochromaticTriangle coloring := by
  intro triangle
  rcases triangle with ⟨i, j, k, monochromatic⟩
  have acceptedI := allFin_sound accepted i
  have acceptedJ := allFin_sound acceptedI j
  have acceptedK := allFin_sound acceptedJ k
  have rejected : checkMonochromaticAt coloring i j k = false :=
    notTrueMeansFalse _ acceptedK
  have checked : checkMonochromaticAt coloring i j k = true :=
    checkMonochromaticAt_complete coloring i j k monochromatic
  rw [checked] at rejected
  exact Bool.noConfusion rejected

/--
The standard five-cycle coloring of `K₅`: cycle edges have color `false`
and the five diagonals have color `true`.  This is an independent
mathematical fixture; it does not claim byte-level transport from an external
color table or certificate format.
-/
def k5CycleColoring : EdgeColoring 5 := fun i j =>
  match i.val, j.val with
  | 0, 1 => false
  | 0, 4 => false
  | 1, 2 => false
  | 2, 3 => false
  | 3, 4 => false
  | _, _ => true

theorem k5CycleColoring_checked :
    checkNoMonochromaticTriangle k5CycleColoring = true := by
  decide

theorem k5CycleColoring_noTriangle :
    NoMonochromaticTriangle k5CycleColoring :=
  checkNoMonochromaticTriangle_sound
    k5CycleColoring k5CycleColoring_checked

/-- Among five Boolean values, some three have the same value. -/
theorem fiveBooleansHaveThreeEqual (a b c d e : Bool) :
    (a = b ∧ b = c) ∨
    (a = b ∧ b = d) ∨
    (a = b ∧ b = e) ∨
    (a = c ∧ c = d) ∨
    (a = c ∧ c = e) ∨
    (a = d ∧ d = e) ∨
    (b = c ∧ c = d) ∨
    (b = c ∧ c = e) ∨
    (b = d ∧ d = e) ∨
    (c = d ∧ d = e) := by
  cases a <;> cases b <;> cases c <;> cases d <;> cases e <;> decide

/--
If three edges from one lower-numbered hub have one color, either one edge
among their endpoints has that color, or all three endpoint edges have the
other color.
-/
private theorem booleanHubTriangle (hub ab ad bd : Bool) :
    ab = hub ∨ ad = hub ∨ bd = hub ∨ (ab = ad ∧ ad = bd) := by
  cases hub <;> cases ab <;> cases ad <;> cases bd <;> decide

theorem threeSpokesForceTriangle {n : Nat} (coloring : EdgeColoring n)
    (hub a b d : Fin n)
    (hubBeforeA : NatBelow hub.val a.val)
    (aBeforeB : NatBelow a.val b.val)
    (bBeforeD : NatBelow b.val d.val)
    (sameAB : coloring hub a = coloring hub b)
    (sameBD : coloring hub b = coloring hub d) :
    MonochromaticTriangle coloring := by
  rcases booleanHubTriangle
      (coloring hub a) (coloring a b) (coloring a d) (coloring b d) with
    pairAB | pairAD | pairBD | armTriangle
  · refine ⟨hub, a, b, hubBeforeA, aBeforeB, sameAB, ?_⟩
    exact sameAB.symm.trans pairAB.symm
  · have sameAD : coloring hub a = coloring hub d := sameAB.trans sameBD
    refine ⟨hub, a, d, hubBeforeA, natBelow_trans aBeforeB bBeforeD,
      sameAD, ?_⟩
    exact sameAD.symm.trans pairAD.symm
  · refine ⟨hub, b, d, natBelow_trans hubBeforeA aBeforeB, bBeforeD,
      sameBD, ?_⟩
    exact sameBD.symm.trans (sameAB.symm.trans pairBD.symm)
  · exact ⟨a, b, d, aBeforeB, bBeforeD, armTriangle.1,
      armTriangle.2⟩

theorem majoritySpokesForceK6Triangle (coloring : EdgeColoring 6)
    (a b c d e : Bool)
    (edgeA : coloring k6v0 k6v1 = a)
    (edgeB : coloring k6v0 k6v2 = b)
    (edgeC : coloring k6v0 k6v3 = c)
    (edgeD : coloring k6v0 k6v4 = d)
    (edgeE : coloring k6v0 k6v5 = e)
    (majority :
      (a = b ∧ b = c) ∨
      (a = b ∧ b = d) ∨
      (a = b ∧ b = e) ∨
      (a = c ∧ c = d) ∨
      (a = c ∧ c = e) ∨
      (a = d ∧ d = e) ∨
      (b = c ∧ c = d) ∨
      (b = c ∧ c = e) ∨
      (b = d ∧ d = e) ∨
      (c = d ∧ d = e)) :
    MonochromaticTriangle coloring := by
  subst a
  subst b
  subst c
  subst d
  subst e
  rcases majority with
    h123 | h124 | h125 | h134 | h135 | h145 | h234 | h235 | h245 | h345
  · exact threeSpokesForceTriangle coloring k6v0 k6v1 k6v2 k6v3
      natBelow01 natBelow12 natBelow23 h123.1 h123.2
  · exact threeSpokesForceTriangle coloring k6v0 k6v1 k6v2 k6v4
      natBelow01 natBelow12 (natBelow_trans natBelow23 natBelow34)
      h124.1 h124.2
  · exact threeSpokesForceTriangle coloring k6v0 k6v1 k6v2 k6v5
      natBelow01 natBelow12
      (natBelow_trans natBelow23 (natBelow_trans natBelow34 natBelow45))
      h125.1 h125.2
  · exact threeSpokesForceTriangle coloring k6v0 k6v1 k6v3 k6v4
      natBelow01 (natBelow_trans natBelow12 natBelow23) natBelow34
      h134.1 h134.2
  · exact threeSpokesForceTriangle coloring k6v0 k6v1 k6v3 k6v5
      natBelow01 (natBelow_trans natBelow12 natBelow23)
      (natBelow_trans natBelow34 natBelow45) h135.1 h135.2
  · exact threeSpokesForceTriangle coloring k6v0 k6v1 k6v4 k6v5
      natBelow01
      (natBelow_trans natBelow12 (natBelow_trans natBelow23 natBelow34))
      natBelow45 h145.1 h145.2
  · exact threeSpokesForceTriangle coloring k6v0 k6v2 k6v3 k6v4
      (natBelow_trans natBelow01 natBelow12) natBelow23 natBelow34
      h234.1 h234.2
  · exact threeSpokesForceTriangle coloring k6v0 k6v2 k6v3 k6v5
      (natBelow_trans natBelow01 natBelow12) natBelow23
      (natBelow_trans natBelow34 natBelow45) h235.1 h235.2
  · exact threeSpokesForceTriangle coloring k6v0 k6v2 k6v4 k6v5
      (natBelow_trans natBelow01 natBelow12)
      (natBelow_trans natBelow23 natBelow34) natBelow45 h245.1 h245.2
  · exact threeSpokesForceTriangle coloring k6v0 k6v3 k6v4 k6v5
      (natBelow_trans natBelow01 (natBelow_trans natBelow12 natBelow23))
      natBelow34 natBelow45 h345.1 h345.2

/-- The structural upper-bound proof: every two-coloring of `K₆` works. -/
theorem everyK6ColoringHasMonochromaticTriangle
    (coloring : EdgeColoring 6) :
    MonochromaticTriangle coloring := by
  have majority := fiveBooleansHaveThreeEqual
    (coloring k6v0 k6v1) (coloring k6v0 k6v2) (coloring k6v0 k6v3)
    (coloring k6v0 k6v4) (coloring k6v0 k6v5)
  exact majoritySpokesForceK6Triangle coloring
    (coloring k6v0 k6v1) (coloring k6v0 k6v2) (coloring k6v0 k6v3)
    (coloring k6v0 k6v4) (coloring k6v0 k6v5)
    rfl rfl rfl rfl rfl majority

/-- The universal Ramsey property at a fixed complete-graph order. -/
def Ramsey33At (n : Nat) : Prop :=
  ∀ coloring : EdgeColoring n, MonochromaticTriangle coloring

/-- `n` is the least order at which the Ramsey `(3,3)` property holds. -/
def IsLeastRamsey33Order (n : Nat) : Prop :=
  Ramsey33At n ∧ ∀ m, m < n → ¬ Ramsey33At m

/-- The operational lower-and-upper boundary produced by the calibration. -/
def Ramsey33OperationalBoundary : Prop :=
  (∃ coloring : EdgeColoring 5, NoMonochromaticTriangle coloring) ∧
  Ramsey33At 6

def includeFin {m n : Nat} (bounded : m ≤ n) (vertex : Fin m) : Fin n :=
  ⟨vertex.val, Nat.lt_of_lt_of_le vertex.isLt bounded⟩

/-- Restrict an upper-triangle coloring along the initial-segment inclusion. -/
def restrictColoring {m n : Nat} (coloring : EdgeColoring n)
    (bounded : m ≤ n) : EdgeColoring m :=
  fun i j => coloring (includeFin bounded i) (includeFin bounded j)

theorem restrictColoring_preservesNoTriangle {m n : Nat}
    (coloring : EdgeColoring n) (bounded : m ≤ n)
    (avoids : NoMonochromaticTriangle coloring) :
    NoMonochromaticTriangle (restrictColoring coloring bounded) := by
  intro restrictedTriangle
  apply avoids
  rcases restrictedTriangle with ⟨i, j, k, beforeIJ, beforeJK,
    sameIJIK, sameIKJK⟩
  exact ⟨includeFin bounded i, includeFin bounded j, includeFin bounded k,
    beforeIJ, beforeJK, sameIJIK, sameIKJK⟩

/--
Transport the operational `K₅` witness plus universal `K₆` result to the
mathematical least-order statement.  Keeping this theorem explicit prevents
the boundary conjunction itself from being mislabeled as an equality claim.
-/
theorem operationalBoundary_to_leastRamsey33
    (boundary : Ramsey33OperationalBoundary) :
    IsLeastRamsey33Order 6 := by
  constructor
  · exact boundary.2
  · intro m belowSix ramseyAtM
    rcases boundary.1 with ⟨k5Coloring, k5Avoids⟩
    have bounded : m ≤ 5 := by
      change m < Nat.succ 5 at belowSix
      exact Nat.le_of_lt_succ belowSix
    have restrictedAvoids :=
      restrictColoring_preservesNoTriangle k5Coloring bounded k5Avoids
    exact restrictedAvoids (ramseyAtM (restrictColoring k5Coloring bounded))

theorem ramsey33_operationalBoundary : Ramsey33OperationalBoundary :=
  ⟨⟨k5CycleColoring, k5CycleColoring_noTriangle⟩,
    everyK6ColoringHasMonochromaticTriangle⟩

theorem ramsey33_leastOrderSix : IsLeastRamsey33Order 6 :=
  operationalBoundary_to_leastRamsey33 ramsey33_operationalBoundary

/-- Conventional Ramsey property, stated with standard natural-number `<`. -/
def StandardRamsey33At (n : Nat) : Prop :=
  ∀ coloring : EdgeColoring n, StandardMonochromaticTriangle coloring

def IsLeastStandardRamsey33Order (n : Nat) : Prop :=
  StandardRamsey33At n ∧
  ∀ m, m < n → ¬ StandardRamsey33At m

theorem internalRamsey33At_to_standard {n : Nat}
    (internal : Ramsey33At n) : StandardRamsey33At n := by
  intro coloring
  exact monochromaticTriangle_to_standard (internal coloring)

theorem standardRamsey33At_to_internal {n : Nat}
    (standard : StandardRamsey33At n) : Ramsey33At n := by
  intro coloring
  exact standardTriangle_to_internal (standard coloring)

/--
Explicit semantic transport from the operational least-order result to the
conventional Ramsey `(3,3)` least-order definition.
-/
theorem leastRamsey33_to_standard {n : Nat}
    (internal : IsLeastRamsey33Order n) :
    IsLeastStandardRamsey33Order n := by
  constructor
  · exact internalRamsey33At_to_standard internal.1
  · intro m below standardAtM
    exact internal.2 m below (standardRamsey33At_to_internal standardAtM)

theorem ramsey33_standardLeastOrderSix :
    IsLeastStandardRamsey33Order 6 :=
  leastRamsey33_to_standard ramsey33_leastOrderSix

end ProofGraphRamsey
