namespace ProofGraphSynthetic.False

/-- The locked synthetic target, restated for the offline build capsule. -/
def Target : Prop := ∀ n : Nat, n ≤ 8 → n * n < 64

abbrev CounterexampleSemantics (n : Nat) : Prop :=
  n ≤ 8 ∧ ¬n * n < 64

def discoveredCounterexample : Nat := 8

def checkCounterexample (n : Nat) : Bool :=
  decide (CounterexampleSemantics n)

theorem checkCounterexample_sound
    (n : Nat)
    (accepted : checkCounterexample n = true) :
    CounterexampleSemantics n := by
  exact of_decide_eq_true accepted

theorem discoveredCounterexample_checked :
    checkCounterexample discoveredCounterexample = true := by
  decide

theorem not_target : ¬Target := by
  intro claimed
  have valid := checkCounterexample_sound discoveredCounterexample
    discoveredCounterexample_checked
  exact valid.2 (claimed discoveredCounterexample valid.1)

end ProofGraphSynthetic.False
