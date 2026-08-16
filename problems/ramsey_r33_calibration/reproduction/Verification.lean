import Std

namespace ProofGraphRamseyR33Calibration

/-- A red/blue coloring of the upper triangle of `K_n`. -/
abbrev EdgeColoring (n : Nat) := Fin n → Fin n → Bool

/-- Three increasing vertices whose three connecting colors agree. -/
def MonochromaticAt {n : Nat} (coloring : EdgeColoring n)
    (i j k : Fin n) : Prop :=
  i.val < j.val ∧ j.val < k.val ∧
  coloring i j = coloring i k ∧ coloring i k = coloring j k

instance {n : Nat} (coloring : EdgeColoring n) (i j k : Fin n) :
    Decidable (MonochromaticAt coloring i j k) := by
  unfold MonochromaticAt
  infer_instance

def MonochromaticTriangle {n : Nat} (coloring : EdgeColoring n) : Prop :=
  ∃ i j k, MonochromaticAt coloring i j k

def NoMonochromaticTriangle {n : Nat} (coloring : EdgeColoring n) : Prop :=
  ¬ MonochromaticTriangle coloring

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

def anyFin : (count : Nat) → (Fin count → Bool) → Bool
  | 0, _ => false
  | count + 1, predicate =>
      predicate ⟨0, Nat.zero_lt_succ count⟩ ||
        anyFin count (fun index => predicate index.succ)

theorem anyFin_sound {count : Nat} {predicate : Fin count → Bool}
    (accepted : anyFin count predicate = true) :
    ∃ index, predicate index = true := by
  induction count with
  | zero => exact Bool.noConfusion accepted
  | succ count inductionHypothesis =>
      change
        (predicate ⟨0, Nat.zero_lt_succ count⟩ ||
          anyFin count (fun index => predicate index.succ)) = true
        at accepted
      rcases orTrue _ _ accepted with acceptedHead | acceptedTail
      · exact ⟨⟨0, Nat.zero_lt_succ count⟩, acceptedHead⟩
      · rcases inductionHypothesis acceptedTail with ⟨index, acceptedIndex⟩
        exact ⟨index.succ, acceptedIndex⟩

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

/-- The zero-based lexicographic upper-triangle index for `K5`. -/
def lexEdgeIndex5 (left right : Nat) : Nat :=
  match left, right with
  | 0, 1 => 0
  | 0, 2 => 1
  | 0, 3 => 2
  | 0, 4 => 3
  | 1, 2 => 4
  | 1, 3 => 5
  | 1, 4 => 6
  | 2, 3 => 7
  | 2, 4 => 8
  | 3, 4 => 9
  | _, _ => 0

/-- LSB-first bit decoding used by the Python assignment certificate. -/
def assignmentBit (code index : Nat) : Bool :=
  decide ((code / (2 ^ index)) % 2 = 1)

def coloringFromAssignmentCode5 (code : Nat) : EdgeColoring 5 :=
  fun left right => assignmentBit code (lexEdgeIndex5 left.val right.val)

def assignmentBits5 (code : Nat) : List Bool :=
  List.ofFn (fun index : Fin 10 => assignmentBit code index.val)

/-- Exact mechanical bridge from decimal code 220 to Python's ten LSB bits. -/
theorem assignment220_bits :
    assignmentBits5 220 =
      [false, false, true, true, true, false, true, true, false, false] := by
  decide

theorem assignment220_checked :
    checkNoMonochromaticTriangle (coloringFromAssignmentCode5 220) = true := by
  decide

theorem assignment220_noMonochromaticTriangle :
    NoMonochromaticTriangle (coloringFromAssignmentCode5 220) :=
  checkNoMonochromaticTriangle_sound
    (coloringFromAssignmentCode5 220) assignment220_checked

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

private theorem booleanHubTriangle (hub ab ad bd : Bool) :
    ab = hub ∨ ad = hub ∨ bd = hub ∨ (ab = ad ∧ ad = bd) := by
  cases hub <;> cases ab <;> cases ad <;> cases bd <;> decide

theorem threeSpokesForceTriangle {n : Nat} (coloring : EdgeColoring n)
    (hub a b d : Fin n)
    (hubBeforeA : hub.val < a.val)
    (aBeforeB : a.val < b.val)
    (bBeforeD : b.val < d.val)
    (sameAB : coloring hub a = coloring hub b)
    (sameBD : coloring hub b = coloring hub d) :
    MonochromaticTriangle coloring := by
  rcases booleanHubTriangle
      (coloring hub a) (coloring a b) (coloring a d) (coloring b d) with
    pairAB | pairAD | pairBD | armTriangle
  · refine ⟨hub, a, b, hubBeforeA, aBeforeB, sameAB, ?_⟩
    exact sameAB.symm.trans pairAB.symm
  · have sameAD : coloring hub a = coloring hub d := sameAB.trans sameBD
    refine ⟨hub, a, d, hubBeforeA, Nat.lt_trans aBeforeB bBeforeD,
      sameAD, ?_⟩
    exact sameAD.symm.trans pairAD.symm
  · refine ⟨hub, b, d, Nat.lt_trans hubBeforeA aBeforeB, bBeforeD,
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
      (by decide) (by decide) (by decide) h123.1 h123.2
  · exact threeSpokesForceTriangle coloring k6v0 k6v1 k6v2 k6v4
      (by decide) (by decide) (by decide) h124.1 h124.2
  · exact threeSpokesForceTriangle coloring k6v0 k6v1 k6v2 k6v5
      (by decide) (by decide) (by decide) h125.1 h125.2
  · exact threeSpokesForceTriangle coloring k6v0 k6v1 k6v3 k6v4
      (by decide) (by decide) (by decide) h134.1 h134.2
  · exact threeSpokesForceTriangle coloring k6v0 k6v1 k6v3 k6v5
      (by decide) (by decide) (by decide) h135.1 h135.2
  · exact threeSpokesForceTriangle coloring k6v0 k6v1 k6v4 k6v5
      (by decide) (by decide) (by decide) h145.1 h145.2
  · exact threeSpokesForceTriangle coloring k6v0 k6v2 k6v3 k6v4
      (by decide) (by decide) (by decide) h234.1 h234.2
  · exact threeSpokesForceTriangle coloring k6v0 k6v2 k6v3 k6v5
      (by decide) (by decide) (by decide) h235.1 h235.2
  · exact threeSpokesForceTriangle coloring k6v0 k6v2 k6v4 k6v5
      (by decide) (by decide) (by decide) h245.1 h245.2
  · exact threeSpokesForceTriangle coloring k6v0 k6v3 k6v4 k6v5
      (by decide) (by decide) (by decide) h345.1 h345.2

/--
Independent structural pigeonhole proof of the K6 upper claim. This theorem
does not parse or replay the Python branching-tree certificate.
-/
theorem everyK6ColoringHasMonochromaticTriangle_structural
    (coloring : EdgeColoring 6) :
    MonochromaticTriangle coloring := by
  have majority := fiveBooleansHaveThreeEqual
    (coloring k6v0 k6v1) (coloring k6v0 k6v2) (coloring k6v0 k6v3)
    (coloring k6v0 k6v4) (coloring k6v0 k6v5)
  exact majoritySpokesForceK6Triangle coloring
    (coloring k6v0 k6v1) (coloring k6v0 k6v2) (coloring k6v0 k6v3)
    (coloring k6v0 k6v4) (coloring k6v0 k6v5)
    rfl rfl rfl rfl rfl majority

def Ramsey33At (n : Nat) : Prop :=
  ∀ coloring : EdgeColoring n, MonochromaticTriangle coloring

/-- Conventional least-order statement using natural-number `<`. -/
def IsLeastRamsey33Order (n : Nat) : Prop :=
  Ramsey33At n ∧ ∀ m, m < n → ¬ Ramsey33At m

def Ramsey33OperationalBoundary : Prop :=
  (∃ coloring : EdgeColoring 5, NoMonochromaticTriangle coloring) ∧
  Ramsey33At 6

def includeFin {m n : Nat} (bounded : m ≤ n) (vertex : Fin m) : Fin n :=
  ⟨vertex.val, Nat.lt_of_lt_of_le vertex.isLt bounded⟩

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

theorem operationalBoundary_to_leastOrder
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

theorem operationalBoundary : Ramsey33OperationalBoundary :=
  ⟨⟨coloringFromAssignmentCode5 220,
      assignment220_noMonochromaticTriangle⟩,
    everyK6ColoringHasMonochromaticTriangle_structural⟩

/-- Exact package root: six is the least order with the Ramsey `(3,3)` property. -/
theorem target : IsLeastRamsey33Order 6 :=
  operationalBoundary_to_leastOrder operationalBoundary

/-- Direct formal negation of the exact package target. -/
def ExactNegation : Prop := ¬ IsLeastRamsey33Order 6

theorem not_exactNegation : ¬ ExactNegation := by
  intro negation
  exact negation target

end ProofGraphRamseyR33Calibration
