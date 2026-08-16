import Std

namespace ProofGraphSpiders

/-- Structural list lookup with a zero fallback, avoiding partial indexing. -/
def natAt : List Nat → Nat → Nat
  | [], _ => 0
  | head :: _, 0 => head
  | _ :: tail, Nat.succ index => natAt tail index

/--
An exact six-arm spider profile.  Arm lengths are named rather than stored in
an open list so that it is impossible to construct an instance with any arm
count other than six.  The proof fields freeze the campaign convention that
all six arms are nontrivial and are presented in nondecreasing order.
-/
structure SixArmSpider where
  l0 : Nat
  l1 : Nat
  l2 : Nat
  l3 : Nat
  l4 : Nat
  l5 : Nat
  l0_nontrivial : 2 ≤ l0
  l1_nontrivial : 2 ≤ l1
  l2_nontrivial : 2 ≤ l2
  l3_nontrivial : 2 ≤ l3
  l4_nontrivial : 2 ≤ l4
  l5_nontrivial : 2 ≤ l5
  ordered01 : l0 ≤ l1
  ordered12 : l1 ≤ l2
  ordered23 : l2 ≤ l3
  ordered34 : l3 ≤ l4
  ordered45 : l4 ≤ l5

def SixArmSpider.armLengths (spider : SixArmSpider) : List Nat :=
  [spider.l0, spider.l1, spider.l2, spider.l3, spider.l4, spider.l5]

/-- The number of edges in the spider. -/
def SixArmSpider.edgeCount (spider : SixArmSpider) : Nat :=
  spider.armLengths.sum

/-- The number of vertices in the spider: one hub plus all arm vertices. -/
def SixArmSpider.vertexCount (spider : SixArmSpider) : Nat :=
  spider.edgeCount + 1

/--
The length of arm `arm`.  The `Fin 6` index makes the six-arm boundary
explicit in every arm-indexed operation.
-/
def SixArmSpider.armLength (spider : SixArmSpider) (arm : Fin 6) : Nat :=
  natAt spider.armLengths arm.val

/--
A semantic vertex address: either the hub, or a zero-based position on one of
the six arms.  Position zero is the vertex adjacent to the hub.
-/
inductive SpiderVertex (spider : SixArmSpider) where
  | hub
  | onArm (arm : Fin 6) (position : Fin (spider.armLength arm))

/-- First numeric vertex identifier allocated to `arm`. -/
def SixArmSpider.armStart (spider : SixArmSpider) (arm : Fin 6) : Nat :=
  1 + (spider.armLengths.take arm.val).sum

/--
Deterministic numeric representation used by certificates: the hub is `0`;
then arm vertices are contiguous in arm order and outward position order.
-/
def SpiderVertex.id {spider : SixArmSpider} : SpiderVertex spider → Nat
  | .hub => 0
  | .onArm arm position => spider.armStart arm + position.val

/-- The undirected edges of one arm, each emitted exactly once. -/
def armEdges (start length : Nat) : List (Nat × Nat) :=
  match length with
  | 0 => []
  | tailLength + 1 =>
      (0, start) ::
        (List.range tailLength).map fun offset =>
          (start + offset, start + offset + 1)

/--
All spider edges in deterministic arm order.  Numeric vertex `0` is the hub;
arm 0 starts at `1`, and each subsequent arm starts after the preceding arm.
-/
def SixArmSpider.edges (spider : SixArmSpider) : List (Nat × Nat) :=
  armEdges 1 spider.l0 ++
  armEdges (1 + spider.l0) spider.l1 ++
  armEdges (1 + spider.l0 + spider.l1) spider.l2 ++
  armEdges (1 + spider.l0 + spider.l1 + spider.l2) spider.l3 ++
  armEdges (1 + spider.l0 + spider.l1 + spider.l2 + spider.l3) spider.l4 ++
  armEdges
    (1 + spider.l0 + spider.l1 + spider.l2 + spider.l3 + spider.l4)
    spider.l5

/-- Absolute difference on natural-number labels. -/
def absDiff (a b : Nat) : Nat :=
  (a - b) + (b - a)

/-- A certificate assigns a natural-number label to each numeric vertex ID. -/
structure GracefulCertificate where
  labels : List Nat

def edgeDifference (labels : List Nat) (edge : Nat × Nat) : Nat :=
  absDiff (natAt labels edge.1) (natAt labels edge.2)

def SixArmSpider.edgeDifferences (spider : SixArmSpider)
    (certificate : GracefulCertificate) : List Nat :=
  spider.edges.map (edgeDifference certificate.labels)

/-- The exact permitted vertex-label multiset, namely `0, ..., M`. -/
def SixArmSpider.targetLabels (spider : SixArmSpider) : List Nat :=
  List.range spider.vertexCount

/-- The exact required edge-difference multiset, namely `1, ..., M`. -/
def SixArmSpider.targetDifferences (spider : SixArmSpider) : List Nat :=
  (List.range spider.edgeCount).map Nat.succ

private theorem andTrueLeft (a b : Bool) (accepted : (a && b) = true) :
    a = true := by
  cases a <;> cases b <;> cases accepted <;> rfl

private theorem andTrueRight (a b : Bool) (accepted : (a && b) = true) :
    b = true := by
  cases a <;> cases b <;> cases accepted <;> rfl

/-- Execute a Boolean predicate on every member of a finite initial segment. -/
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
      | zero =>
          exact andTrueLeft _ _ accepted
      | succ smaller =>
          exact inductionHypothesis (andTrueRight _ _ accepted)
            ⟨smaller, Nat.lt_of_succ_lt_succ bounded⟩

/-- A structurally recursive, kernel-computing equality test for naturals. -/
def natEqual : Nat → Nat → Bool
  | 0, 0 => true
  | 0, Nat.succ _ => false
  | Nat.succ _, 0 => false
  | Nat.succ left, Nat.succ right => natEqual left right

theorem natEqual_sound : ∀ {left right : Nat},
    natEqual left right = true → left = right
  | 0, 0, _ => rfl
  | 0, Nat.succ _, impossible => Bool.noConfusion impossible
  | Nat.succ _, 0, impossible => Bool.noConfusion impossible
  | Nat.succ _left, Nat.succ _right, accepted =>
      congrArg Nat.succ (natEqual_sound accepted)

theorem natEqual_complete {left right : Nat} (equal : left = right) :
    natEqual left right = true := by
  subst right
  induction left with
  | zero => rfl
  | succ left inductionHypothesis => exact inductionHypothesis

/-- Constructive occurrence, independent of library permutation quotients. -/
def Occurs (value : Nat) : List Nat → Prop
  | [] => False
  | head :: tail => value = head ∨ Occurs value tail

def contains (value : Nat) : List Nat → Bool
  | [] => false
  | head :: tail => natEqual value head || contains value tail

private theorem orTrue (a b : Bool) (accepted : (a || b) = true) :
    a = true ∨ b = true := by
  cases a <;> cases b
  · exact Bool.noConfusion accepted
  · exact Or.inr rfl
  · exact Or.inl rfl
  · exact Or.inl rfl

private theorem orFalseLeft (a b : Bool) (accepted : (a || b) = false) :
    a = false := by
  cases a <;> cases b <;> cases accepted <;> rfl

private theorem orFalseRight (a b : Bool) (accepted : (a || b) = false) :
    b = false := by
  cases a <;> cases b <;> cases accepted <;> rfl

theorem contains_sound (value : Nat) : ∀ (values : List Nat),
    contains value values = true → Occurs value values
  | [], impossible => Bool.noConfusion impossible
  | head :: tail, accepted => by
      rcases orTrue _ _ accepted with equalHead | occursTail
      · exact Or.inl (natEqual_sound equalHead)
      · exact Or.inr (contains_sound value tail occursTail)

theorem contains_false_sound (value : Nat) : ∀ (values : List Nat),
    contains value values = false → ¬ Occurs value values
  | [], _, occurrence => occurrence
  | head :: tail, accepted, occurrence => by
      rcases occurrence with equalHead | occursTail
      · have computedTrue := natEqual_complete equalHead
        have computedFalse := orFalseLeft _ _ accepted
        rw [computedTrue] at computedFalse
        exact Bool.noConfusion computedFalse
      · exact contains_false_sound value tail
          (orFalseRight _ _ accepted) occursTail

/-- Constructive pairwise distinctness. -/
def Distinct : List Nat → Prop
  | [] => True
  | head :: tail => (¬ Occurs head tail) ∧ Distinct tail

def checkDistinct : List Nat → Bool
  | [] => true
  | head :: tail => !contains head tail && checkDistinct tail

private theorem notTrueMeansFalse (value : Bool) (accepted : (! value) = true) :
    value = false := by
  cases value <;> cases accepted <;> rfl

theorem checkDistinct_sound : ∀ (values : List Nat),
    checkDistinct values = true → Distinct values
  | [], _ => True.intro
  | head :: tail, accepted => by
      have checkedHead := andTrueLeft _ _ accepted
      have checkedTail := andTrueRight _ _ accepted
      exact ⟨
        contains_false_sound head tail (notTrueMeansFalse _ checkedHead),
        checkDistinct_sound tail checkedTail
      ⟩

/--
`ExactRange values start count` states that `values` contains exactly once
each of `start, ..., start + count - 1`.  Coverage states that every required
value occurs, `Distinct` states that it occurs at most once, and the fixed length
rules out any additional entries.
-/
def ExactRange (values : List Nat) (start count : Nat) : Prop :=
  values.length = count ∧
  Distinct values ∧
  ∀ offset : Fin count, Occurs (start + offset.val) values

def checkExactRange (values : List Nat) (start count : Nat) : Bool :=
  natEqual values.length count &&
  (checkDistinct values &&
    allFin count fun offset => contains (start + offset.val) values)

theorem checkExactRange_sound (values : List Nat) (start count : Nat)
    (accepted : checkExactRange values start count = true) :
    ExactRange values start count := by
  unfold checkExactRange at accepted
  have checkedLength := andTrueLeft _ _ accepted
  have checkedRest := andTrueRight _ _ accepted
  have checkedNodup := andTrueLeft _ _ checkedRest
  have checkedCoverage := andTrueRight _ _ checkedRest
  exact ⟨
    natEqual_sound checkedLength,
    checkDistinct_sound values checkedNodup,
    fun offset => contains_sound _ _ (allFin_sound checkedCoverage offset)
  ⟩

/--
Certificate-level graceful-labeling semantics: vertex labels are exactly
`0, ..., M`, and the differences on the deterministically enumerated edges
are exactly `1, ..., M`.
-/
def IsGraceful (spider : SixArmSpider)
    (certificate : GracefulCertificate) : Prop :=
  ExactRange certificate.labels 0 spider.vertexCount ∧
  ExactRange (spider.edgeDifferences certificate) 1 spider.edgeCount

/-- Executable Boolean checker for the exact graceful-labeling semantics. -/
def checkGraceful (spider : SixArmSpider)
    (certificate : GracefulCertificate) : Bool :=
  checkExactRange certificate.labels 0 spider.vertexCount &&
  checkExactRange (spider.edgeDifferences certificate) 1 spider.edgeCount

/-- A successful executable check entails the named mathematical semantics. -/
theorem checkGraceful_sound (spider : SixArmSpider)
    (certificate : GracefulCertificate)
    (accepted : checkGraceful spider certificate = true) :
    IsGraceful spider certificate := by
  unfold checkGraceful at accepted
  exact ⟨
    checkExactRange_sound _ _ _ (andTrueLeft _ _ accepted),
    checkExactRange_sound _ _ _ (andTrueRight _ _ accepted)
  ⟩

end ProofGraphSpiders
