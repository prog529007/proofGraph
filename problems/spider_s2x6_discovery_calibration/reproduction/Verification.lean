import Std

namespace ProofGraphSpiderS2X6DiscoveryCalibration

def natAt : List Nat → Nat → Nat
  | [], _ => 0
  | head :: _, 0 => head
  | _ :: tail, Nat.succ index => natAt tail index

def absDiff (a b : Nat) : Nat := (a - b) + (b - a)

def edges : List (Nat × Nat) :=
  [(0,1),(0,3),(0,5),(0,7),(0,9),(0,11),
   (1,2),(3,4),(5,6),(7,8),(9,10),(11,12)]

def edgeDifferences (labels : List Nat) : List Nat :=
  edges.map fun edge => absDiff (natAt labels edge.1) (natAt labels edge.2)

def natEqual : Nat → Nat → Bool
  | 0, 0 => true
  | 0, Nat.succ _ => false
  | Nat.succ _, 0 => false
  | Nat.succ left, Nat.succ right => natEqual left right

def contains (value : Nat) : List Nat → Bool
  | [] => false
  | head :: tail => natEqual value head || contains value tail

def checkDistinct : List Nat → Bool
  | [] => true
  | head :: tail => !contains head tail && checkDistinct tail

def allRange (values : List Nat) (start count : Nat) : Bool :=
  (List.range count).all fun offset => contains (start + offset) values

def checkExactRange (values : List Nat) (start count : Nat) : Bool :=
  natEqual values.length count && checkDistinct values && allRange values start count

def checkGraceful (labels : List Nat) : Bool :=
  checkExactRange labels 0 13 && checkExactRange (edgeDifferences labels) 1 12

def IsGraceful (labels : List Nat) : Prop := checkGraceful labels = true

def Target : Prop := ∃ labels : List Nat, IsGraceful labels

/-- SHA-256 of the exact canonical candidate bytes: sha256:59f6b7dff26aa6a4e046bb4f2f1b0434dd192bd548e321c24cf5ed0bdd360ac7. -/
def candidateLabels : List Nat := [0, 12, 5, 11, 6, 10, 7, 9, 3, 8, 4, 2, 1]

theorem candidate_checked : checkGraceful candidateLabels = true := by
  rfl

theorem candidate_isGraceful : IsGraceful candidateLabels := candidate_checked

theorem target : Target := ⟨candidateLabels, candidate_isGraceful⟩

end ProofGraphSpiderS2X6DiscoveryCalibration
