import ProofGraphSpiderUniversal.InteriorEndpointFamily
import ProofGraphSpiderUniversal.TerminalBoundaryLongTail
import ProofGraphSpiderUniversal.TopFiveZipper

/-!
# The complete `(3,3,3,d,n)` face, with one explicit literature boundary

This module kernel-checks all seventy-one finite certificates from the
round-thirteen report and proves the four bottom rays `d = 3,4,5,6`
unconditionally.  It also packages the ten seam-five alpha cores and their
recurrence.  The resulting `d >= 7` bridge consumes one exact prescribed-
endpoint graceful path; its convenient aggregate wrapper retains the ordinary
`InteriorEndpointGracefulPathFamily` parameter already present in the project.

No declaration here asserts that literature premise, closes the whole
`a0=a1=3` stratum, closes `FiveArmHubZeroPremise`, or changes ProofGraph
authority.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Exact sorted face and the seventy-one finite certificates -/

/-- The sorted five-arm spider `(3,3,3,d,n)`. -/
def terminalA0A1A2ThreeSpider (d n : Nat)
    (lower : 3 ≤ d) (ordered : d ≤ n) : FiveArmSpider where
  l0 := 3
  l1 := 3
  l2 := 3
  l3 := d
  l4 := n
  l0_nontrivial := by decide
  l1_nontrivial := by decide
  l2_nontrivial := by decide
  l3_nontrivial := by omega
  l4_nontrivial := by omega
  ordered01 := by decide
  ordered12 := by decide
  ordered23 := by omega
  ordered34 := ordered

@[simp] theorem terminalA0A1A2ThreeSpider_armLengths
    (d n : Nat) (lower : 3 ≤ d) (ordered : d ≤ n) :
    (terminalA0A1A2ThreeSpider d n lower ordered).armLengths =
      [3, 3, 3, d, n] := rfl

@[simp] theorem terminalA0A1A2ThreeSpider_edgeCount
    (d n : Nat) (lower : 3 ≤ d) (ordered : d ≤ n) :
    (terminalA0A1A2ThreeSpider d n lower ordered).edgeCount =
      d + n + 9 := by
  simp [terminalA0A1A2ThreeSpider, FiveArmSpider.edgeCount,
    FiveArmSpider.armLengths]
  omega

/-- The exact key set of the 71 finite rows in the reviewed report. -/
def TerminalA0A1A2ThreeFiniteKey (d n : Nat) : Prop :=
  (d = 3 ∧ 3 ≤ n ∧ n ≤ 16) ∨
  (d = 4 ∧ 4 ≤ n ∧ n ≤ 16) ∨
  (d = 5 ∧ 5 ≤ n ∧ n ≤ 14) ∨
  (d = 6 ∧ 6 ≤ n ∧ n ≤ 14) ∨
  (d = 7 ∧ 7 ≤ n ∧ n ≤ 11) ∨
  (d = 8 ∧ 8 ≤ n ∧ n ≤ 11) ∨
  (d = 9 ∧ 9 ≤ n ∧ n ≤ 12) ∨
  (d = 10 ∧ 10 ≤ n ∧ n ≤ 12) ∨
  (d = 11 ∧ 11 ≤ n ∧ n ≤ 13) ∨
  (d = 12 ∧ 12 ≤ n ∧ n ≤ 13) ∨
  (d = 13 ∧ 13 ≤ n ∧ n ≤ 14) ∨
  (d = 14 ∧ n = 14) ∨
  (d = 15 ∧ n = 15)

/-- All 71 hub-first certificate rows, with no solver result in the proof. -/
def terminalA0A1A2ThreeFiniteCertificate : Nat → Nat → GracefulCertificate
  | 3, 3 => ⟨[0, 15, 9, 7, 14, 10, 2, 13, 6, 5, 12, 3, 8, 11, 1, 4]⟩
  | 3, 4 => ⟨[0, 16, 10, 2, 15, 8, 7, 14, 9, 5, 12, 1, 11, 13, 4, 6, 3]⟩
  | 3, 5 => ⟨[0, 17, 11, 6, 16, 9, 10, 15, 7, 3, 14, 5, 8, 13, 1, 12, 2, 4]⟩
  | 3, 6 => ⟨[0, 18, 12, 3, 17, 10, 11, 16, 8, 6, 15, 5, 9, 14, 1, 13, 2, 7, 4]⟩
  | 3, 7 => ⟨[0, 19, 12, 8, 18, 10, 9, 17, 11, 6, 16, 7, 4, 15, 1, 14, 2, 13, 3, 5]⟩
  | 3, 8 => ⟨[0, 20, 12, 11, 19, 13, 6, 18, 9, 5, 17, 7, 4, 16, 1, 15, 2, 14, 3, 8, 10]⟩
  | 3, 9 => ⟨[0, 21, 14, 4, 20, 12, 13, 19, 10, 6, 18, 7, 9, 17, 1, 16, 2, 15, 3, 8, 5, 11]⟩
  | 3, 10 => ⟨[0, 22, 14, 11, 21, 12, 7, 20, 10, 8, 19, 13, 6, 18, 1, 17, 2, 16, 3, 15, 4, 5, 9]⟩
  | 3, 11 => ⟨[0, 23, 15, 5, 22, 13, 7, 21, 14, 12, 20, 9, 10, 19, 1, 18, 2, 17, 3, 16, 4, 8, 11, 6]⟩
  | 3, 12 => ⟨[0, 24, 15, 12, 23, 13, 6, 22, 14, 8, 21, 10, 9, 20, 1, 19, 2, 18, 3, 17, 4, 16, 11, 7, 5]⟩
  | 3, 13 => ⟨[0, 25, 16, 13, 24, 14, 7, 23, 15, 10, 22, 11, 9, 21, 1, 20, 2, 19, 3, 18, 4, 17, 5, 6, 12, 8]⟩
  | 3, 14 => ⟨[0, 26, 17, 6, 25, 15, 10, 24, 16, 13, 23, 11, 12, 22, 1, 21, 2, 20, 3, 19, 4, 18, 5, 9, 7, 14, 8]⟩
  | 3, 15 => ⟨[0, 27, 17, 11, 26, 15, 7, 25, 16, 14, 24, 12, 8, 23, 1, 22, 2, 21, 3, 20, 4, 19, 5, 18, 13, 6, 9, 10]⟩
  | 3, 16 => ⟨[0, 28, 18, 14, 27, 16, 10, 26, 17, 12, 25, 13, 11, 24, 1, 23, 2, 22, 3, 21, 4, 20, 5, 19, 6, 9, 8, 15, 7]⟩
  | 4, 4 => ⟨[0, 17, 11, 3, 16, 9, 8, 15, 10, 6, 14, 5, 7, 4, 13, 1, 12, 2]⟩
  | 4, 5 => ⟨[0, 18, 11, 7, 16, 10, 8, 15, 6, 3, 17, 9, 4, 5, 14, 1, 13, 2, 12]⟩
  | 4, 6 => ⟨[0, 19, 12, 8, 17, 11, 9, 16, 7, 4, 18, 10, 5, 6, 15, 1, 14, 2, 13, 3]⟩
  | 4, 7 => ⟨[0, 20, 13, 4, 18, 12, 9, 17, 7, 5, 19, 11, 10, 6, 16, 1, 15, 2, 14, 3, 8]⟩
  | 4, 8 => ⟨[0, 21, 14, 4, 20, 12, 9, 19, 10, 6, 18, 7, 8, 13, 17, 1, 16, 2, 15, 3, 5, 11]⟩
  | 4, 9 => ⟨[0, 21, 12, 6, 20, 13, 11, 19, 9, 8, 22, 14, 10, 5, 18, 1, 17, 2, 16, 3, 15, 4, 7]⟩
  | 4, 10 => ⟨[0, 23, 15, 5, 21, 14, 10, 20, 9, 12, 22, 13, 7, 8, 19, 1, 18, 2, 17, 3, 16, 4, 6, 11]⟩
  | 4, 11 => ⟨[0, 24, 15, 9, 22, 14, 11, 21, 10, 8, 23, 13, 6, 5, 20, 1, 19, 2, 18, 3, 17, 4, 16, 12, 7]⟩
  | 4, 12 => ⟨[0, 25, 16, 12, 24, 14, 8, 22, 11, 9, 23, 15, 10, 7, 21, 1, 20, 2, 19, 3, 18, 4, 17, 5, 6, 13]⟩
  | 4, 13 => ⟨[0, 26, 17, 6, 25, 15, 10, 23, 11, 12, 24, 16, 13, 9, 22, 1, 21, 2, 20, 3, 19, 4, 18, 5, 7, 14, 8]⟩
  | 4, 14 => ⟨[0, 26, 15, 8, 25, 16, 10, 24, 12, 11, 27, 17, 14, 6, 23, 1, 22, 2, 21, 3, 20, 4, 19, 5, 18, 13, 9, 7]⟩
  | 4, 15 => ⟨[0, 28, 18, 14, 27, 16, 10, 25, 13, 11, 26, 17, 12, 9, 24, 1, 23, 2, 22, 3, 21, 4, 20, 5, 19, 6, 7, 15, 8]⟩
  | 4, 16 => ⟨[0, 28, 17, 12, 27, 18, 15, 26, 13, 9, 29, 19, 7, 14, 25, 1, 24, 2, 23, 3, 22, 4, 21, 5, 20, 6, 8, 16, 10, 11]⟩
  | 5, 5 => ⟨[0, 19, 12, 3, 18, 10, 7, 16, 6, 5, 17, 11, 9, 4, 8, 15, 1, 14, 2, 13]⟩
  | 5, 6 => ⟨[0, 20, 13, 4, 19, 11, 8, 17, 7, 6, 18, 12, 10, 5, 9, 16, 1, 15, 2, 14, 3]⟩
  | 5, 7 => ⟨[0, 21, 13, 9, 19, 12, 7, 18, 8, 5, 20, 11, 10, 4, 6, 17, 1, 16, 2, 15, 3, 14]⟩
  | 5, 8 => ⟨[0, 22, 14, 10, 20, 13, 8, 19, 9, 6, 21, 12, 11, 5, 7, 18, 1, 17, 2, 16, 3, 15, 4]⟩
  | 5, 9 => ⟨[0, 23, 15, 5, 21, 14, 10, 20, 9, 8, 22, 13, 11, 6, 12, 19, 1, 18, 2, 17, 3, 16, 4, 7]⟩
  | 5, 10 => ⟨[0, 24, 15, 12, 23, 13, 6, 22, 14, 8, 21, 10, 9, 5, 7, 20, 1, 19, 2, 18, 3, 17, 4, 16, 11]⟩
  | 5, 11 => ⟨[0, 25, 16, 13, 24, 14, 8, 22, 11, 9, 23, 15, 10, 6, 7, 21, 1, 20, 2, 19, 3, 18, 4, 17, 5, 12]⟩
  | 5, 12 => ⟨[0, 26, 17, 6, 24, 16, 12, 23, 11, 8, 25, 15, 13, 7, 14, 22, 1, 21, 2, 20, 3, 19, 4, 18, 5, 10, 9]⟩
  | 5, 13 => ⟨[0, 27, 17, 11, 26, 15, 8, 25, 16, 13, 24, 12, 7, 9, 10, 23, 1, 22, 2, 21, 3, 20, 4, 19, 5, 18, 14, 6]⟩
  | 5, 14 => ⟨[0, 27, 16, 10, 26, 17, 12, 25, 13, 11, 28, 18, 14, 7, 15, 24, 1, 23, 2, 22, 3, 21, 4, 20, 5, 19, 6, 9, 8]⟩
  | 6, 6 => ⟨[0, 21, 14, 4, 20, 12, 9, 19, 10, 6, 18, 7, 8, 13, 11, 5, 17, 1, 16, 2, 15, 3]⟩
  | 6, 7 => ⟨[0, 22, 14, 4, 21, 12, 9, 19, 8, 7, 20, 13, 11, 5, 10, 6, 18, 1, 17, 2, 16, 3, 15]⟩
  | 6, 8 => ⟨[0, 23, 15, 5, 22, 13, 10, 20, 9, 8, 21, 14, 12, 6, 11, 7, 19, 1, 18, 2, 17, 3, 16, 4]⟩
  | 6, 9 => ⟨[0, 24, 15, 11, 23, 13, 7, 21, 10, 8, 22, 14, 9, 6, 5, 12, 20, 1, 19, 2, 18, 3, 17, 4, 16]⟩
  | 6, 10 => ⟨[0, 25, 16, 12, 24, 14, 8, 22, 11, 9, 23, 15, 10, 7, 6, 13, 21, 1, 20, 2, 19, 3, 18, 4, 17, 5]⟩
  | 6, 11 => ⟨[0, 26, 17, 6, 25, 15, 12, 23, 11, 10, 24, 16, 14, 7, 13, 8, 22, 1, 21, 2, 20, 3, 19, 4, 18, 5, 9]⟩
  | 6, 12 => ⟨[0, 26, 15, 7, 25, 16, 9, 24, 12, 11, 27, 17, 14, 8, 6, 10, 23, 1, 22, 2, 21, 3, 20, 4, 19, 5, 18, 13]⟩
  | 6, 13 => ⟨[0, 27, 16, 9, 26, 17, 12, 25, 13, 11, 28, 18, 15, 7, 8, 14, 24, 1, 23, 2, 22, 3, 21, 4, 20, 5, 19, 6, 10]⟩
  | 6, 14 => ⟨[0, 28, 17, 12, 27, 18, 15, 26, 13, 11, 29, 19, 7, 14, 8, 16, 25, 1, 24, 2, 23, 3, 22, 4, 21, 5, 20, 6, 10, 9]⟩
  | 7, 7 => ⟨[0, 23, 15, 4, 21, 11, 7, 20, 8, 10, 22, 13, 14, 9, 6, 12, 5, 19, 1, 18, 2, 17, 3, 16]⟩
  | 7, 8 => ⟨[0, 24, 16, 5, 22, 12, 8, 21, 9, 11, 23, 14, 15, 10, 7, 13, 6, 20, 1, 19, 2, 18, 3, 17, 4]⟩
  | 7, 9 => ⟨[0, 25, 16, 5, 24, 14, 8, 22, 10, 11, 23, 15, 12, 7, 9, 13, 6, 21, 1, 20, 2, 19, 3, 18, 4, 17]⟩
  | 7, 10 => ⟨[0, 25, 15, 10, 24, 16, 13, 23, 11, 9, 26, 17, 6, 12, 8, 7, 14, 22, 1, 21, 2, 20, 3, 19, 4, 18, 5]⟩
  | 7, 11 => ⟨[0, 27, 17, 13, 26, 15, 9, 24, 12, 10, 25, 16, 11, 8, 7, 14, 6, 23, 1, 22, 2, 21, 3, 20, 4, 19, 5, 18]⟩
  | 8, 8 => ⟨[0, 24, 15, 11, 23, 13, 10, 22, 9, 8, 25, 17, 5, 16, 14, 7, 12, 6, 21, 1, 20, 2, 19, 3, 18, 4]⟩
  | 8, 9 => ⟨[0, 25, 15, 8, 24, 13, 16, 23, 10, 9, 26, 17, 5, 11, 7, 12, 14, 6, 22, 1, 21, 2, 20, 3, 19, 4, 18]⟩
  | 8, 10 => ⟨[0, 27, 18, 6, 25, 14, 9, 24, 11, 8, 26, 16, 15, 7, 13, 17, 10, 12, 23, 1, 22, 2, 21, 3, 20, 4, 19, 5]⟩
  | 8, 11 => ⟨[0, 27, 16, 11, 26, 17, 14, 25, 12, 10, 28, 18, 6, 13, 9, 15, 7, 8, 24, 1, 23, 2, 22, 3, 21, 4, 20, 5, 19]⟩
  | 9, 9 => ⟨[0, 26, 16, 13, 25, 14, 6, 24, 10, 11, 27, 18, 5, 17, 12, 8, 15, 9, 7, 23, 1, 22, 2, 21, 3, 20, 4, 19]⟩
  | 9, 10 => ⟨[0, 27, 17, 14, 26, 15, 7, 25, 11, 12, 28, 19, 6, 18, 13, 9, 16, 10, 8, 24, 1, 23, 2, 22, 3, 21, 4, 20, 5]⟩
  | 9, 11 => ⟨[0, 29, 19, 6, 27, 15, 11, 26, 12, 9, 28, 17, 16, 7, 14, 8, 10, 18, 13, 25, 1, 24, 2, 23, 3, 22, 4, 21, 5, 20]⟩
  | 9, 12 => ⟨[0, 30, 20, 7, 28, 16, 12, 27, 13, 10, 29, 18, 17, 8, 15, 9, 11, 19, 14, 26, 1, 25, 2, 24, 3, 23, 4, 22, 5, 21, 6]⟩
  | 10, 10 => ⟨[0, 28, 18, 13, 27, 16, 12, 26, 11, 10, 29, 20, 6, 19, 7, 9, 17, 14, 8, 15, 25, 1, 24, 2, 23, 3, 22, 4, 21, 5]⟩
  | 10, 11 => ⟨[0, 29, 18, 13, 28, 16, 9, 27, 12, 11, 30, 20, 6, 19, 17, 8, 14, 10, 7, 15, 26, 1, 25, 2, 24, 3, 23, 4, 22, 5, 21]⟩
  | 10, 12 => ⟨[0, 30, 19, 16, 29, 17, 11, 28, 13, 14, 31, 21, 7, 20, 15, 8, 12, 10, 18, 9, 27, 1, 26, 2, 25, 3, 24, 4, 23, 5, 22, 6]⟩
  | 11, 11 => ⟨[0, 30, 19, 14, 29, 17, 13, 28, 12, 11, 31, 21, 6, 20, 7, 9, 18, 15, 8, 16, 10, 27, 1, 26, 2, 25, 3, 24, 4, 23, 5, 22]⟩
  | 11, 12 => ⟨[0, 31, 20, 15, 30, 18, 14, 29, 13, 12, 32, 22, 7, 21, 8, 10, 19, 16, 9, 17, 11, 28, 1, 27, 2, 26, 3, 25, 4, 24, 5, 23, 6]⟩
  | 11, 13 => ⟨[0, 32, 20, 15, 31, 18, 11, 30, 14, 13, 33, 22, 7, 21, 17, 8, 16, 10, 12, 9, 19, 29, 1, 28, 2, 27, 3, 26, 4, 25, 5, 24, 6, 23]⟩
  | 12, 12 => ⟨[0, 32, 21, 9, 31, 18, 14, 30, 13, 16, 33, 23, 7, 22, 8, 15, 10, 19, 17, 11, 12, 20, 29, 1, 28, 2, 27, 3, 26, 4, 25, 5, 24, 6]⟩
  | 12, 13 => ⟨[0, 33, 21, 17, 32, 19, 13, 31, 14, 15, 34, 23, 7, 22, 8, 16, 11, 18, 9, 12, 10, 20, 30, 1, 29, 2, 28, 3, 27, 4, 26, 5, 25, 6, 24]⟩
  | 13, 13 => ⟨[0, 34, 22, 9, 33, 19, 15, 32, 14, 13, 35, 24, 7, 23, 8, 16, 21, 12, 10, 20, 17, 11, 18, 31, 1, 30, 2, 29, 3, 28, 4, 27, 5, 26, 6, 25]⟩
  | 13, 14 => ⟨[0, 35, 23, 10, 34, 20, 14, 33, 15, 18, 36, 25, 8, 24, 9, 17, 19, 12, 16, 11, 21, 22, 13, 32, 1, 31, 2, 30, 3, 29, 4, 28, 5, 27, 6, 26, 7]⟩
  | 14, 14 => ⟨[0, 36, 23, 18, 35, 21, 14, 34, 15, 12, 37, 26, 8, 25, 9, 24, 22, 10, 20, 11, 19, 13, 17, 16, 33, 1, 32, 2, 31, 3, 30, 4, 29, 5, 28, 6, 27, 7]⟩
  | 15, 15 => ⟨[0, 38, 24, 18, 37, 22, 17, 36, 16, 13, 39, 27, 8, 26, 9, 25, 23, 10, 21, 11, 20, 12, 19, 15, 14, 35, 1, 34, 2, 33, 3, 32, 4, 31, 5, 30, 6, 29, 7, 28]⟩
  | _, _ => ⟨[]⟩

private theorem terminalThreeFiniteChecked_3_3 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 3 3 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 3 3) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_3_4 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 3 4 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 3 4) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_3_5 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 3 5 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 3 5) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_3_6 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 3 6 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 3 6) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_3_7 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 3 7 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 3 7) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_3_8 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 3 8 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 3 8) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_3_9 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 3 9 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 3 9) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_3_10 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 3 10 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 3 10) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_3_11 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 3 11 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 3 11) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_3_12 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 3 12 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 3 12) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_3_13 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 3 13 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 3 13) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_3_14 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 3 14 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 3 14) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_3_15 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 3 15 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 3 15) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_3_16 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 3 16 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 3 16) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_4_4 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 4 4 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 4 4) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_4_5 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 4 5 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 4 5) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_4_6 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 4 6 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 4 6) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_4_7 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 4 7 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 4 7) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_4_8 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 4 8 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 4 8) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_4_9 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 4 9 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 4 9) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_4_10 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 4 10 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 4 10) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_4_11 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 4 11 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 4 11) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_4_12 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 4 12 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 4 12) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_4_13 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 4 13 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 4 13) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_4_14 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 4 14 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 4 14) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_4_15 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 4 15 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 4 15) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_4_16 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 4 16 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 4 16) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_5_5 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 5 5 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 5 5) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_5_6 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 5 6 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 5 6) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_5_7 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 5 7 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 5 7) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_5_8 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 5 8 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 5 8) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_5_9 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 5 9 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 5 9) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_5_10 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 5 10 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 5 10) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_5_11 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 5 11 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 5 11) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_5_12 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 5 12 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 5 12) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_5_13 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 5 13 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 5 13) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_5_14 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 5 14 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 5 14) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_6_6 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 6 6 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 6 6) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_6_7 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 6 7 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 6 7) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_6_8 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 6 8 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 6 8) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_6_9 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 6 9 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 6 9) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_6_10 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 6 10 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 6 10) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_6_11 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 6 11 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 6 11) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_6_12 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 6 12 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 6 12) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_6_13 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 6 13 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 6 13) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_6_14 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 6 14 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 6 14) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_7_7 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 7 7 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 7 7) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_7_8 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 7 8 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 7 8) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_7_9 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 7 9 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 7 9) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_7_10 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 7 10 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 7 10) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_7_11 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 7 11 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 7 11) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_8_8 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 8 8 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 8 8) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_8_9 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 8 9 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 8 9) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_8_10 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 8 10 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 8 10) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_8_11 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 8 11 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 8 11) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_9_9 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 9 9 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 9 9) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_9_10 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 9 10 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 9 10) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_9_11 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 9 11 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 9 11) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_9_12 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 9 12 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 9 12) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_10_10 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 10 10 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 10 10) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_10_11 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 10 11 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 10 11) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_10_12 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 10 12 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 10 12) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_11_11 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 11 11 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 11 11) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_11_12 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 11 12 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 11 12) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_11_13 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 11 13 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 11 13) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_12_12 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 12 12 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 12 12) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_12_13 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 12 13 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 12 13) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_13_13 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 13 13 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 13 13) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_13_14 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 13 14 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 13 14) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_14_14 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 14 14 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 14 14) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalThreeFiniteChecked_15_15 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 15 15 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 15 15) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

set_option maxHeartbeats 1500000

private theorem terminalThreeFinite3 (n : Nat)
    (lowerN : 3 ≤ n) (upperN : n ≤ 16) :
    IsHubZeroGraceful (terminalA0A1A2ThreeSpider 3 n (by decide) lowerN)
      (terminalA0A1A2ThreeFiniteCertificate 3 n) := by
  have cases : n = 3 ∨ n = 4 ∨ n = 5 ∨ n = 6 ∨ n = 7 ∨
      n = 8 ∨ n = 9 ∨ n = 10 ∨ n = 11 ∨ n = 12 ∨
      n = 13 ∨ n = 14 ∨ n = 15 ∨ n = 16 := by omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl
  all_goals first
    | exact terminalThreeFiniteChecked_3_3
    | exact terminalThreeFiniteChecked_3_4
    | exact terminalThreeFiniteChecked_3_5
    | exact terminalThreeFiniteChecked_3_6
    | exact terminalThreeFiniteChecked_3_7
    | exact terminalThreeFiniteChecked_3_8
    | exact terminalThreeFiniteChecked_3_9
    | exact terminalThreeFiniteChecked_3_10
    | exact terminalThreeFiniteChecked_3_11
    | exact terminalThreeFiniteChecked_3_12
    | exact terminalThreeFiniteChecked_3_13
    | exact terminalThreeFiniteChecked_3_14
    | exact terminalThreeFiniteChecked_3_15
    | exact terminalThreeFiniteChecked_3_16

private theorem terminalThreeFinite4 (n : Nat)
    (lowerN : 4 ≤ n) (upperN : n ≤ 16) :
    IsHubZeroGraceful (terminalA0A1A2ThreeSpider 4 n (by decide) lowerN)
      (terminalA0A1A2ThreeFiniteCertificate 4 n) := by
  have cases : n = 4 ∨ n = 5 ∨ n = 6 ∨ n = 7 ∨ n = 8 ∨
      n = 9 ∨ n = 10 ∨ n = 11 ∨ n = 12 ∨ n = 13 ∨
      n = 14 ∨ n = 15 ∨ n = 16 := by omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl
  all_goals first
    | exact terminalThreeFiniteChecked_4_4
    | exact terminalThreeFiniteChecked_4_5
    | exact terminalThreeFiniteChecked_4_6
    | exact terminalThreeFiniteChecked_4_7
    | exact terminalThreeFiniteChecked_4_8
    | exact terminalThreeFiniteChecked_4_9
    | exact terminalThreeFiniteChecked_4_10
    | exact terminalThreeFiniteChecked_4_11
    | exact terminalThreeFiniteChecked_4_12
    | exact terminalThreeFiniteChecked_4_13
    | exact terminalThreeFiniteChecked_4_14
    | exact terminalThreeFiniteChecked_4_15
    | exact terminalThreeFiniteChecked_4_16

private theorem terminalThreeFinite5 (n : Nat)
    (lowerN : 5 ≤ n) (upperN : n ≤ 14) :
    IsHubZeroGraceful (terminalA0A1A2ThreeSpider 5 n (by decide) lowerN)
      (terminalA0A1A2ThreeFiniteCertificate 5 n) := by
  have cases : n = 5 ∨ n = 6 ∨ n = 7 ∨ n = 8 ∨ n = 9 ∨
      n = 10 ∨ n = 11 ∨ n = 12 ∨ n = 13 ∨ n = 14 := by omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl
  all_goals first
    | exact terminalThreeFiniteChecked_5_5
    | exact terminalThreeFiniteChecked_5_6
    | exact terminalThreeFiniteChecked_5_7
    | exact terminalThreeFiniteChecked_5_8
    | exact terminalThreeFiniteChecked_5_9
    | exact terminalThreeFiniteChecked_5_10
    | exact terminalThreeFiniteChecked_5_11
    | exact terminalThreeFiniteChecked_5_12
    | exact terminalThreeFiniteChecked_5_13
    | exact terminalThreeFiniteChecked_5_14

private theorem terminalThreeFinite6 (n : Nat)
    (lowerN : 6 ≤ n) (upperN : n ≤ 14) :
    IsHubZeroGraceful (terminalA0A1A2ThreeSpider 6 n (by decide) lowerN)
      (terminalA0A1A2ThreeFiniteCertificate 6 n) := by
  have cases : n = 6 ∨ n = 7 ∨ n = 8 ∨ n = 9 ∨ n = 10 ∨
      n = 11 ∨ n = 12 ∨ n = 13 ∨ n = 14 := by omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl
  all_goals first
    | exact terminalThreeFiniteChecked_6_6
    | exact terminalThreeFiniteChecked_6_7
    | exact terminalThreeFiniteChecked_6_8
    | exact terminalThreeFiniteChecked_6_9
    | exact terminalThreeFiniteChecked_6_10
    | exact terminalThreeFiniteChecked_6_11
    | exact terminalThreeFiniteChecked_6_12
    | exact terminalThreeFiniteChecked_6_13
    | exact terminalThreeFiniteChecked_6_14

private theorem terminalThreeFinite7 (n : Nat)
    (lowerN : 7 ≤ n) (upperN : n ≤ 11) :
    IsHubZeroGraceful (terminalA0A1A2ThreeSpider 7 n (by decide) lowerN)
      (terminalA0A1A2ThreeFiniteCertificate 7 n) := by
  have cases : n = 7 ∨ n = 8 ∨ n = 9 ∨ n = 10 ∨ n = 11 := by omega
  rcases cases with rfl | rfl | rfl | rfl | rfl
  all_goals first
    | exact terminalThreeFiniteChecked_7_7
    | exact terminalThreeFiniteChecked_7_8
    | exact terminalThreeFiniteChecked_7_9
    | exact terminalThreeFiniteChecked_7_10
    | exact terminalThreeFiniteChecked_7_11

private theorem terminalThreeFinite8 (n : Nat)
    (lowerN : 8 ≤ n) (upperN : n ≤ 11) :
    IsHubZeroGraceful (terminalA0A1A2ThreeSpider 8 n (by decide) lowerN)
      (terminalA0A1A2ThreeFiniteCertificate 8 n) := by
  have cases : n = 8 ∨ n = 9 ∨ n = 10 ∨ n = 11 := by omega
  rcases cases with rfl | rfl | rfl | rfl
  all_goals first
    | exact terminalThreeFiniteChecked_8_8
    | exact terminalThreeFiniteChecked_8_9
    | exact terminalThreeFiniteChecked_8_10
    | exact terminalThreeFiniteChecked_8_11

private theorem terminalThreeFinite9 (n : Nat)
    (lowerN : 9 ≤ n) (upperN : n ≤ 12) :
    IsHubZeroGraceful (terminalA0A1A2ThreeSpider 9 n (by decide) lowerN)
      (terminalA0A1A2ThreeFiniteCertificate 9 n) := by
  have cases : n = 9 ∨ n = 10 ∨ n = 11 ∨ n = 12 := by omega
  rcases cases with rfl | rfl | rfl | rfl
  all_goals first
    | exact terminalThreeFiniteChecked_9_9
    | exact terminalThreeFiniteChecked_9_10
    | exact terminalThreeFiniteChecked_9_11
    | exact terminalThreeFiniteChecked_9_12

private theorem terminalThreeFinite10 (n : Nat)
    (lowerN : 10 ≤ n) (upperN : n ≤ 12) :
    IsHubZeroGraceful (terminalA0A1A2ThreeSpider 10 n (by decide) lowerN)
      (terminalA0A1A2ThreeFiniteCertificate 10 n) := by
  have cases : n = 10 ∨ n = 11 ∨ n = 12 := by omega
  rcases cases with rfl | rfl | rfl
  all_goals first
    | exact terminalThreeFiniteChecked_10_10
    | exact terminalThreeFiniteChecked_10_11
    | exact terminalThreeFiniteChecked_10_12

private theorem terminalThreeFinite11 (n : Nat)
    (lowerN : 11 ≤ n) (upperN : n ≤ 13) :
    IsHubZeroGraceful (terminalA0A1A2ThreeSpider 11 n (by decide) lowerN)
      (terminalA0A1A2ThreeFiniteCertificate 11 n) := by
  have cases : n = 11 ∨ n = 12 ∨ n = 13 := by omega
  rcases cases with rfl | rfl | rfl
  all_goals first
    | exact terminalThreeFiniteChecked_11_11
    | exact terminalThreeFiniteChecked_11_12
    | exact terminalThreeFiniteChecked_11_13

private theorem terminalThreeFinite12 (n : Nat)
    (lowerN : 12 ≤ n) (upperN : n ≤ 13) :
    IsHubZeroGraceful (terminalA0A1A2ThreeSpider 12 n (by decide) lowerN)
      (terminalA0A1A2ThreeFiniteCertificate 12 n) := by
  have cases : n = 12 ∨ n = 13 := by omega
  rcases cases with rfl | rfl
  all_goals first
    | exact terminalThreeFiniteChecked_12_12
    | exact terminalThreeFiniteChecked_12_13

private theorem terminalThreeFinite13 (n : Nat)
    (lowerN : 13 ≤ n) (upperN : n ≤ 14) :
    IsHubZeroGraceful (terminalA0A1A2ThreeSpider 13 n (by decide) lowerN)
      (terminalA0A1A2ThreeFiniteCertificate 13 n) := by
  have cases : n = 13 ∨ n = 14 := by omega
  rcases cases with rfl | rfl
  all_goals first
    | exact terminalThreeFiniteChecked_13_13
    | exact terminalThreeFiniteChecked_13_14

private theorem terminalThreeFinite14 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 14 14 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 14 14) := by
  exact terminalThreeFiniteChecked_14_14

private theorem terminalThreeFinite15 :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider 15 15 (by decide) (by decide))
      (terminalA0A1A2ThreeFiniteCertificate 15 15) := by
  exact terminalThreeFiniteChecked_15_15

private theorem terminalA0A1A2ThreeFinite_checked
    (d n : Nat) (lower : 3 ≤ d) (ordered : d ≤ n)
    (key : TerminalA0A1A2ThreeFiniteKey d n) :
    IsHubZeroGraceful (terminalA0A1A2ThreeSpider d n lower ordered)
      (terminalA0A1A2ThreeFiniteCertificate d n) := by
  unfold TerminalA0A1A2ThreeFiniteKey at key
  rcases key with key | key | key | key | key | key | key | key | key |
      key | key | key | key
  · rcases key with ⟨rfl, low, high⟩
    simpa using terminalThreeFinite3 n low high
  · rcases key with ⟨rfl, low, high⟩
    simpa using terminalThreeFinite4 n low high
  · rcases key with ⟨rfl, low, high⟩
    simpa using terminalThreeFinite5 n low high
  · rcases key with ⟨rfl, low, high⟩
    simpa using terminalThreeFinite6 n low high
  · rcases key with ⟨rfl, low, high⟩
    simpa using terminalThreeFinite7 n low high
  · rcases key with ⟨rfl, low, high⟩
    simpa using terminalThreeFinite8 n low high
  · rcases key with ⟨rfl, low, high⟩
    simpa using terminalThreeFinite9 n low high
  · rcases key with ⟨rfl, low, high⟩
    simpa using terminalThreeFinite10 n low high
  · rcases key with ⟨rfl, low, high⟩
    simpa using terminalThreeFinite11 n low high
  · rcases key with ⟨rfl, low, high⟩
    simpa using terminalThreeFinite12 n low high
  · rcases key with ⟨rfl, low, high⟩
    simpa using terminalThreeFinite13 n low high
  · rcases key with ⟨rfl, rfl⟩
    simpa using terminalThreeFinite14
  · rcases key with ⟨rfl, rfl⟩
    simpa using terminalThreeFinite15

/-- Public finite theorem over exactly the 71-key set. -/
theorem terminalA0A1A2Three_finite_hubZero
    (d n : Nat) (lower : 3 ≤ d) (ordered : d ≤ n)
    (key : TerminalA0A1A2ThreeFiniteKey d n) :
    IsHubZeroGraceful (terminalA0A1A2ThreeSpider d n lower ordered)
      (terminalA0A1A2ThreeFiniteCertificate d n) :=
  terminalA0A1A2ThreeFinite_checked d n lower ordered key

/-! ## A constructive fixed-endpoint-six family -/

/-- Kernel-checked endpoint-six bases for the complete recurrence window. -/
def endpointSixBaseCertificate : Nat → List Nat
  | 7 => [6, 0, 5, 1, 4, 2, 3]
  | 8 => [6, 0, 7, 2, 5, 1, 3, 4]
  | 9 => [6, 0, 8, 1, 5, 3, 4, 7, 2]
  | 10 => [6, 0, 9, 1, 8, 4, 7, 2, 3, 5]
  | 11 => [6, 0, 10, 1, 9, 2, 7, 5, 8, 4, 3]
  | 12 => [6, 0, 11, 1, 10, 2, 9, 4, 3, 7, 5, 8]
  | 13 => [6, 12, 0, 11, 1, 10, 2, 9, 4, 3, 7, 5, 8]
  | 14 => [6, 13, 0, 12, 1, 11, 2, 10, 4, 9, 8, 5, 7, 3]
  | 15 => [6, 14, 0, 13, 1, 12, 2, 11, 4, 10, 5, 8, 9, 7, 3]
  | 16 => [6, 15, 0, 14, 1, 13, 2, 12, 4, 11, 5, 8, 3, 7, 9, 10]
  | 17 => [6, 16, 0, 15, 1, 14, 2, 13, 4, 12, 5, 11, 8, 3, 7, 9, 10]
  | 18 => [6, 17, 0, 16, 1, 15, 2, 14, 4, 13, 5, 12, 7, 11, 8, 10, 9, 3]
  | 19 => [6, 18, 0, 17, 1, 16, 2, 15, 4, 14, 5, 13, 7, 12, 8, 11, 9, 10, 3]
  | 20 => [6, 19, 0, 18, 1, 17, 2, 16, 4, 15, 5, 14, 7, 13, 9, 12, 10, 11, 3, 8]
  | _ => []

theorem endpointSixBaseCertificate_isGraceful (n : Nat)
    (lower : 7 ≤ n) (upper : n ≤ 20) :
    IsInteriorEndpointGracefulPermutation n 6
      (endpointSixBaseCertificate n) := by
  have cases : n = 7 ∨ n = 8 ∨ n = 9 ∨ n = 10 ∨ n = 11 ∨
      n = 12 ∨ n = 13 ∨ n = 14 ∨ n = 15 ∨ n = 16 ∨
      n = 17 ∨ n = 18 ∨ n = 19 ∨ n = 20 := by omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl <;>
    exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
      checkExactRange_sound _ _ _ rfl⟩

/-- Every length at least seven has a graceful permutation beginning at six. -/
theorem endpointSixGracefulFamily_closed (n : Nat) (lower : 7 ≤ n) :
    ∃ values : List Nat,
      IsInteriorEndpointGracefulPermutation n 6 values := by
  induction n using Nat.strongRecOn with
  | ind n inductionHypothesis =>
      by_cases base : n ≤ 20
      · exact ⟨endpointSixBaseCertificate n,
          endpointSixBaseCertificate_isGraceful n lower base⟩
      · let residualLength := n - 13
        have residualLower : 7 ≤ residualLength := by
          simp [residualLength]
          omega
        have residualInterior : 6 + 1 < residualLength := by
          simp [residualLength]
          omega
        have residualLt : residualLength < n := by
          simp [residualLength]
          omega
        obtain ⟨values, graceful⟩ :=
          inductionHypothesis residualLength residualLt residualLower
        have stepped := interiorEndpointGraceful_step residualLength 6
          (by decide) residualInterior ⟨values, graceful⟩
        have reconstruct : residualLength + 2 * 6 + 1 = n := by
          simp [residualLength]
          omega
        rw [reconstruct] at stepped
        exact stepped

/-- Reflection gives the exact `q-7` endpoint used by the even cracks. -/
theorem endpointSixReflectedGracefulFamily_closed
    (q : Nat) (lower : 7 ≤ q) :
    ∃ values : List Nat,
      IsInteriorEndpointGracefulPermutation q (q - 7) values := by
  obtain ⟨values, graceful⟩ := endpointSixGracefulFamily_closed q lower
  refine ⟨interiorEndpointReflect q values, ?_⟩
  have reflected := interiorEndpointReflect_isGraceful graceful
  simpa [show q - 1 - 6 = q - 7 by omega] using reflected

/-! ## The four fixed cracks -/

def terminalThreeCrackPrefixLength : Nat → Nat
  | 3 => 10
  | 4 => 9
  | 5 => 8
  | 6 => 7
  | _ => 0

def terminalThreeCrackTailEndpoint (d q : Nat) : Nat :=
  match d with
  | 3 => q - 7
  | 4 => 7
  | 5 => q - 7
  | 6 => 7
  | _ => 0

def terminalThreeCrackBlock0 (d q : Nat) : List Nat :=
  match d with
  | 3 => [q + 15, 4, q + 17]
  | 4 => [q + 15, 4, q + 18]
  | 5 => [q + 15, 4, q + 17]
  | 6 => [q + 15, 4, q + 18]
  | _ => []

def terminalThreeCrackBlock1 (d q : Nat) : List Nat :=
  match d with
  | 3 => [q + 16, 6, q + 18]
  | 4 => [q + 19, 2, q + 20]
  | 5 => [q + 19, 2, q + 20]
  | 6 => [q + 19, 2, q + 20]
  | _ => []

def terminalThreeCrackBlock2 (d q : Nat) : List Nat :=
  match d with
  | 3 => [q + 19, 2, q + 20]
  | 4 => [q + 22, 1, q + 21]
  | 5 => [q + 22, 1, q + 21]
  | 6 => [q + 22, 1, q + 21]
  | _ => []

def terminalThreeCrackBlock3 (d q : Nat) : List Nat :=
  match d with
  | 3 => [q + 22, 1, q + 21]
  | 4 => [q + 13, 8, q + 12, 3]
  | 5 => [q + 16, 7, q + 11, 6, q + 18]
  | 6 => [q + 16, 6, q + 14, 7, q + 12, 3]
  | _ => []

def terminalThreeCrackPrefix (d q : Nat) : List Nat :=
  match d with
  | 3 => [q + 14, 7, q + 13, 5, q + 10, 9,
      q + 11, 8, q + 12, 3]
  | 4 => [q + 16, 6, q + 14, 7, q + 10, 9,
      q + 11, 5, q + 17]
  | 5 => [q + 14, 8, q + 10, 9, q + 12, 5, q + 13, 3]
  | 6 => [q + 13, 9, q + 10, 8, q + 11, 5, q + 17]
  | _ => []

def terminalThreeCrackTranslate (values : List Nat) : List Nat :=
  values.map (fun value => value + 10)

def terminalThreeCrackBlock4 (d q : Nat) (values : List Nat) : List Nat :=
  terminalThreeCrackPrefix d q ++ terminalThreeCrackTranslate values

def terminalThreeCrackCertificate (d q : Nat)
    (values : List Nat) : GracefulCertificate :=
  fiveBlockCertificate
    (terminalThreeCrackBlock0 d q)
    (terminalThreeCrackBlock1 d q)
    (terminalThreeCrackBlock2 d q)
    (terminalThreeCrackBlock3 d q)
    (terminalThreeCrackBlock4 d q values)

theorem terminalThreeCrackTranslate_labels
    {q : Nat} {values : List Nat}
    (labelsExact : ExactRange values 0 q) :
    ExactRange (terminalThreeCrackTranslate values) 10 q := by
  have mapped := (exactRange_perm_canonical labelsExact).map
    (fun value => value + 10)
  rw [canonicalRange_map_add] at mapped
  apply exactRange_iff_perm_canonical.mpr
  simpa [terminalThreeCrackTranslate, Nat.add_comm] using mapped

theorem terminalThreeCrackTranslate_differences (values : List Nat) :
    consecutiveAbsDifferences (terminalThreeCrackTranslate values) =
      consecutiveAbsDifferences values := by
  exact consecutiveAbsDifferences_map_add 10 values

theorem terminalThreeCrackTranslate_head
    {d q : Nat} {values : List Nat}
    (head : values.head? = some (terminalThreeCrackTailEndpoint d q)) :
    (terminalThreeCrackTranslate values).head? =
      some (terminalThreeCrackTailEndpoint d q + 10) := by
  cases values with
  | nil => simp at head
  | cons first rest =>
      simp only [List.head?_cons, Option.some.injEq] at head
      subst first
      simp [terminalThreeCrackTranslate]

private theorem terminalThreePathDifferences_append
    {previous : Nat} {left right : List Nat} {last first : Nat}
    (leftLast : left.getLast? = some last)
    (rightHead : right.head? = some first) :
    pathDifferences previous (left ++ right) =
      pathDifferences previous left ++ [absDiff last first] ++
        consecutiveAbsDifferences right := by
  rw [pathDifferences_eq_consecutiveAbsDifferencesFrom]
  rw [endpointTenDifferencesFrom_append]
  rw [← pathDifferences_eq_consecutiveAbsDifferencesFrom]
  cases left with
  | nil => simp at leftLast
  | cons leftHead leftTail =>
      cases right with
      | nil => simp at rightHead
      | cons rightHeadValue rightTail =>
          simp only [List.head?_cons, Option.some.injEq] at rightHead
          subst rightHeadValue
          simp only [List.getLast?_cons] at leftLast
          have endpointIdentity :
              leftTail.getLast?.getD leftHead = last :=
            Option.some.inj leftLast
          rw [List.getLast?_cons, endpointIdentity]
          simp [consecutiveAbsDifferencesFrom,
            consecutiveAbsDifferences, List.append_assoc]

private def terminalThreeCrackFixedTokens : Nat → List (Sum Nat Nat)
  | 3 => [.inr 15, .inl 4, .inr 17,
      .inr 16, .inl 6, .inr 18,
      .inr 19, .inl 2, .inr 20,
      .inr 22, .inl 1, .inr 21,
      .inr 14, .inl 7, .inr 13, .inl 5, .inr 10, .inl 9,
      .inr 11, .inl 8, .inr 12, .inl 3]
  | 4 => [.inr 15, .inl 4, .inr 18,
      .inr 19, .inl 2, .inr 20,
      .inr 22, .inl 1, .inr 21,
      .inr 13, .inl 8, .inr 12, .inl 3,
      .inr 16, .inl 6, .inr 14, .inl 7, .inr 10, .inl 9,
      .inr 11, .inl 5, .inr 17]
  | 5 => [.inr 15, .inl 4, .inr 17,
      .inr 19, .inl 2, .inr 20,
      .inr 22, .inl 1, .inr 21,
      .inr 16, .inl 7, .inr 11, .inl 6, .inr 18,
      .inr 14, .inl 8, .inr 10, .inl 9,
      .inr 12, .inl 5, .inr 13, .inl 3]
  | 6 => [.inr 15, .inl 4, .inr 18,
      .inr 19, .inl 2, .inr 20,
      .inr 22, .inl 1, .inr 21,
      .inr 16, .inl 6, .inr 14, .inl 7, .inr 12, .inl 3,
      .inr 13, .inl 9, .inr 10, .inl 8,
      .inr 11, .inl 5, .inr 17]
  | _ => []

private def terminalThreeCrackCanonicalTokens : List (Sum Nat Nat) :=
  [.inl 1, .inl 2, .inl 3, .inl 4, .inl 5,
    .inl 6, .inl 7, .inl 8, .inl 9,
    .inr 10, .inr 11, .inr 12, .inr 13, .inr 14,
    .inr 15, .inr 16, .inr 17, .inr 18, .inr 19,
    .inr 20, .inr 21, .inr 22]

private def terminalThreeCrackDecode (q : Nat) : Sum Nat Nat → Nat
  | .inl low => low
  | .inr offset => q + offset

private theorem terminalThreeCrackFixedTokens_perm
    (d : Nat) (dCases : d = 3 ∨ d = 4 ∨ d = 5 ∨ d = 6) :
    (terminalThreeCrackFixedTokens d).Perm
      terminalThreeCrackCanonicalTokens := by
  rcases dCases with rfl | rfl | rfl | rfl <;> decide

private theorem terminalThreeCrackFixedLabels_shape
    (d q : Nat) (dCases : d = 3 ∨ d = 4 ∨ d = 5 ∨ d = 6) :
    terminalThreeCrackBlock0 d q ++
      terminalThreeCrackBlock1 d q ++
      terminalThreeCrackBlock2 d q ++
      terminalThreeCrackBlock3 d q ++
      terminalThreeCrackPrefix d q =
        (terminalThreeCrackFixedTokens d).map
          (terminalThreeCrackDecode q) := by
  rcases dCases with rfl | rfl | rfl | rfl <;>
    rfl

theorem terminalThreeCrack_fixedLabels_perm
    (d q : Nat) (dCases : d = 3 ∨ d = 4 ∨ d = 5 ∨ d = 6) :
    (terminalThreeCrackBlock0 d q ++
      terminalThreeCrackBlock1 d q ++
      terminalThreeCrackBlock2 d q ++
      terminalThreeCrackBlock3 d q ++
      terminalThreeCrackPrefix d q).Perm
        (canonicalRange 1 9 ++ canonicalRange (q + 10) 13) := by
  rw [terminalThreeCrackFixedLabels_shape d q dCases]
  have mapped := (terminalThreeCrackFixedTokens_perm d dCases).map
    (terminalThreeCrackDecode q)
  change
    ((terminalThreeCrackFixedTokens d).map
      (terminalThreeCrackDecode q)).Perm
      [1, 2, 3, 4, 5, 6, 7, 8, 9,
        q + 10, q + 11, q + 12, q + 13, q + 14, q + 15,
        q + 16, q + 17, q + 18, q + 19, q + 20, q + 21, q + 22]
  simpa [terminalThreeCrackCanonicalTokens,
    terminalThreeCrackDecode] using mapped

private def terminalThreeCrackPrefixLast (d q : Nat) : Nat :=
  match d with
  | 3 => 3
  | 4 => q + 17
  | 5 => 3
  | 6 => q + 17
  | _ => 0

private theorem terminalThreeCrackPrefix_last
    (d q : Nat) (dCases : d = 3 ∨ d = 4 ∨ d = 5 ∨ d = 6) :
    (terminalThreeCrackPrefix d q).getLast? =
      some (terminalThreeCrackPrefixLast d q) := by
  rcases dCases with rfl | rfl | rfl | rfl <;> rfl

private theorem terminalThreeCrack_seam
    (d q : Nat) (qLower : 7 ≤ q)
    (dCases : d = 3 ∨ d = 4 ∨ d = 5 ∨ d = 6) :
    absDiff (terminalThreeCrackPrefixLast d q)
      (terminalThreeCrackTailEndpoint d q + 10) = q := by
  rcases dCases with rfl | rfl | rfl | rfl <;>
    simp [terminalThreeCrackPrefixLast, terminalThreeCrackTailEndpoint,
      absDiff] <;> omega

private def terminalThreeCrackFixedDifferenceOffsets : Nat → List Nat
  | 3 => [15, 11, 13, 16, 10, 12, 19, 17, 18, 22, 21, 20,
      14, 7, 6, 8, 5, 1, 2, 3, 4, 9, 0]
  | 4 => [15, 11, 14, 19, 17, 18, 22, 21, 20, 13, 5, 4, 9,
      16, 10, 8, 7, 3, 1, 2, 6, 12, 0]
  | 5 => [15, 11, 13, 19, 17, 18, 22, 21, 20, 16, 9, 4, 5, 12,
      14, 6, 2, 1, 3, 7, 8, 10, 0]
  | 6 => [15, 11, 14, 19, 17, 18, 22, 21, 20, 16, 10, 8, 7, 5, 9,
      13, 4, 1, 2, 3, 6, 12, 0]
  | _ => []

private theorem terminalThreeCrackFixedDifferenceOffsets_perm
    (d : Nat) (dCases : d = 3 ∨ d = 4 ∨ d = 5 ∨ d = 6) :
    (terminalThreeCrackFixedDifferenceOffsets d).Perm
      (canonicalRange 0 23) := by
  rcases dCases with rfl | rfl | rfl | rfl <;> decide

theorem terminalThreeCrack_pathDifferences_shape
    (d q : Nat) (qLower : 7 ≤ q)
    (dCases : d = 3 ∨ d = 4 ∨ d = 5 ∨ d = 6)
    {values : List Nat}
    (head : values.head? = some (terminalThreeCrackTailEndpoint d q)) :
    [pathDifferences 0 (terminalThreeCrackBlock0 d q),
      pathDifferences 0 (terminalThreeCrackBlock1 d q),
      pathDifferences 0 (terminalThreeCrackBlock2 d q),
      pathDifferences 0 (terminalThreeCrackBlock3 d q),
      pathDifferences 0 (terminalThreeCrackBlock4 d q values)].flatten =
        (terminalThreeCrackFixedDifferenceOffsets d).map
            (fun offset => q + offset) ++
          consecutiveAbsDifferences values := by
  have translatedHead := terminalThreeCrackTranslate_head head
  have prefixLast := terminalThreeCrackPrefix_last d q dCases
  have appended := terminalThreePathDifferences_append
    (previous := 0) prefixLast translatedHead
  rw [terminalThreeCrack_seam d q qLower dCases] at appended
  rw [terminalThreeCrackTranslate_differences] at appended
  simp only [terminalThreeCrackBlock4]
  rw [appended]
  rcases dCases with rfl | rfl | rfl | rfl <;>
    simp [terminalThreeCrackBlock0, terminalThreeCrackBlock1,
      terminalThreeCrackBlock2, terminalThreeCrackBlock3,
      terminalThreeCrackPrefix, terminalThreeCrackFixedDifferenceOffsets,
      pathDifferences, absDiff] <;> omega

theorem terminalThreeCrack_pathDifferences_perm
    (d q : Nat) (qLower : 7 ≤ q)
    (dCases : d = 3 ∨ d = 4 ∨ d = 5 ∨ d = 6)
    {values : List Nat}
    (head : values.head? = some (terminalThreeCrackTailEndpoint d q)) :
    [pathDifferences 0 (terminalThreeCrackBlock0 d q),
      pathDifferences 0 (terminalThreeCrackBlock1 d q),
      pathDifferences 0 (terminalThreeCrackBlock2 d q),
      pathDifferences 0 (terminalThreeCrackBlock3 d q),
      pathDifferences 0 (terminalThreeCrackBlock4 d q values)].flatten.Perm
        (canonicalRange q 23 ++ consecutiveAbsDifferences values) := by
  rw [terminalThreeCrack_pathDifferences_shape d q qLower dCases head]
  have mapped :=
    (terminalThreeCrackFixedDifferenceOffsets_perm d dCases).map
      (fun offset => offset + q)
  rw [canonicalRange_map_add] at mapped
  have fixed :
      ((terminalThreeCrackFixedDifferenceOffsets d).map
        (fun offset => q + offset)).Perm (canonicalRange q 23) := by
    simpa [Nat.add_comm] using mapped
  exact fixed.append_right _

/-- Generic hub-zero assembly for any of the four reviewed cracks. -/
theorem terminalThreeCrack_of_tail
    (d q : Nat) (qLower : 7 ≤ q)
    (dCases : d = 3 ∨ d = 4 ∨ d = 5 ∨ d = 6)
    {values : List Nat}
    (tail : IsInteriorEndpointGracefulPermutation q
      (terminalThreeCrackTailEndpoint d q) values) :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider d
        (q + terminalThreeCrackPrefixLength d)
        (by rcases dCases with rfl | rfl | rfl | rfl <;> omega)
        (by rcases dCases with rfl | rfl | rfl | rfl <;> omega))
      (terminalThreeCrackCertificate d q values) := by
  let n := q + terminalThreeCrackPrefixLength d
  let spider := terminalA0A1A2ThreeSpider d n
    (by rcases dCases with rfl | rfl | rfl | rfl <;> omega)
    (by rcases dCases with rfl | rfl | rfl | rfl <;> omega)
  let block0 := terminalThreeCrackBlock0 d q
  let block1 := terminalThreeCrackBlock1 d q
  let block2 := terminalThreeCrackBlock2 d q
  let block3 := terminalThreeCrackBlock3 d q
  let block4 := terminalThreeCrackBlock4 d q values
  have valuesLength : values.length = q := tail.2.1.1
  have length0 : block0.length = spider.l0 := by
    rcases dCases with rfl | rfl | rfl | rfl <;> rfl
  have length1 : block1.length = spider.l1 := by
    rcases dCases with rfl | rfl | rfl | rfl <;> rfl
  have length2 : block2.length = spider.l2 := by
    rcases dCases with rfl | rfl | rfl | rfl <;> rfl
  have length3 : block3.length = spider.l3 := by
    rcases dCases with rfl | rfl | rfl | rfl <;> rfl
  have length4 : block4.length = spider.l4 := by
    rcases dCases with rfl | rfl | rfl | rfl <;>
      simp [block4, spider, n, terminalThreeCrackBlock4,
        terminalThreeCrackPrefix, terminalThreeCrackTranslate,
        terminalThreeCrackPrefixLength, terminalA0A1A2ThreeSpider,
        valuesLength]
  have translatedExact := terminalThreeCrackTranslate_labels tail.2.1
  have translatedPerm := exactRange_perm_canonical translatedExact
  have fixedPerm := terminalThreeCrack_fixedLabels_perm d q dCases
  have labelsSeparated := fixedPerm.append translatedPerm
  let low := canonicalRange 1 9
  let middle := canonicalRange 10 q
  let high := canonicalRange (q + 10) 13
  have labelsReordered :
      (low ++ high ++ middle).Perm (low ++ middle ++ high) := by
    have moved : (high ++ middle).Perm (middle ++ high) :=
      List.perm_append_comm
    simpa [List.append_assoc] using moved.append_left low
  have lowMiddle : low ++ middle = canonicalRange 1 (9 + q) := by
    simpa [low, middle] using canonicalRange_append 1 9 q
  have allLabels : low ++ middle ++ high = canonicalRange 1 (q + 22) := by
    rw [lowMiddle]
    have joined := canonicalRange_append 1 (9 + q) 13
    simpa [high, Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using joined
  have edgeCount : spider.edgeCount = q + 22 := by
    rcases dCases with rfl | rfl | rfl | rfl <;>
      simp [spider, n, terminalThreeCrackPrefixLength] <;> omega
  have labelsPerm :
      [block0, block1, block2, block3, block4].flatten.Perm
        (canonicalRange 1 spider.edgeCount) := by
    have sourceShape :
        [block0, block1, block2, block3, block4].flatten =
          (terminalThreeCrackBlock0 d q ++
            terminalThreeCrackBlock1 d q ++
            terminalThreeCrackBlock2 d q ++
            terminalThreeCrackBlock3 d q ++
            terminalThreeCrackPrefix d q) ++
              terminalThreeCrackTranslate values := by
      simp [block0, block1, block2, block3, block4,
        terminalThreeCrackBlock4, List.append_assoc]
    rw [sourceShape]
    have assembled := labelsSeparated.trans labelsReordered
    rw [allLabels] at assembled
    rw [edgeCount]
    exact assembled
  have pathPerm := terminalThreeCrack_pathDifferences_perm
    d q qLower dCases tail.1
  have tailPerm := exactRange_perm_canonical tail.2.2
  have differencesReordered :
      (canonicalRange q 23 ++ consecutiveAbsDifferences values).Perm
        (canonicalRange 1 (q - 1) ++ canonicalRange q 23) := by
    have moved :
        (canonicalRange q 23 ++ consecutiveAbsDifferences values).Perm
          (consecutiveAbsDifferences values ++ canonicalRange q 23) :=
      List.perm_append_comm
    exact moved.trans (tailPerm.append_right _)
  have allDifferences :
      canonicalRange 1 (q - 1) ++ canonicalRange q 23 =
        canonicalRange 1 (q + 22) := by
    have joined := canonicalRange_append 1 (q - 1) 23
    simpa [show 1 + (q - 1) = q by omega,
      show q - 1 + 23 = q + 22 by omega] using joined
  have differencesPerm :
      [pathDifferences 0 block0, pathDifferences 0 block1,
        pathDifferences 0 block2, pathDifferences 0 block3,
        pathDifferences 0 block4].flatten.Perm
          (canonicalRange 1 spider.edgeCount) := by
    have sourceIdentity :
        [pathDifferences 0 block0, pathDifferences 0 block1,
          pathDifferences 0 block2, pathDifferences 0 block3,
          pathDifferences 0 block4] =
        [pathDifferences 0 (terminalThreeCrackBlock0 d q),
          pathDifferences 0 (terminalThreeCrackBlock1 d q),
          pathDifferences 0 (terminalThreeCrackBlock2 d q),
          pathDifferences 0 (terminalThreeCrackBlock3 d q),
          pathDifferences 0 (terminalThreeCrackBlock4 d q values)] := rfl
    rw [sourceIdentity]
    have assembled := pathPerm.trans differencesReordered
    rw [allDifferences] at assembled
    rw [edgeCount]
    exact assembled
  exact fiveBlockCertificate_hubZero spider
    block0 block1 block2 block3 block4
    length0 length1 length2 length3 length4 labelsPerm differencesPerm

/-- The complete `d=3` ray after its finite interval. -/
theorem terminalA0A1A2Three_d3_large_hubZero
    (n : Nat) (large : 17 ≤ n) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful
        (terminalA0A1A2ThreeSpider 3 n (by decide) (by omega))
        certificate := by
  let q := n - 10
  have qLower : 7 ≤ q := by simp [q]; omega
  obtain ⟨values, tail⟩ :=
    endpointSixReflectedGracefulFamily_closed q qLower
  refine ⟨terminalThreeCrackCertificate 3 q values, ?_⟩
  have assembled := terminalThreeCrack_of_tail 3 q qLower
    (Or.inl rfl) tail
  simpa [q, terminalThreeCrackPrefixLength,
    show n - 10 + 10 = n by omega] using assembled

/-- The complete `d=4` ray after its finite interval. -/
theorem terminalA0A1A2Three_d4_large_hubZero
    (n : Nat) (large : 17 ≤ n) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful
        (terminalA0A1A2ThreeSpider 4 n (by decide) (by omega))
        certificate := by
  let q := n - 9
  have qLower : 8 ≤ q := by simp [q]; omega
  obtain ⟨values, tail⟩ := endpointSevenGracefulFamily_closed q qLower
  have interiorTail : IsInteriorEndpointGracefulPermutation q 7 values := tail
  refine ⟨terminalThreeCrackCertificate 4 q values, ?_⟩
  have assembled := terminalThreeCrack_of_tail 4 q (by omega)
    (Or.inr (Or.inl rfl)) interiorTail
  simpa [q, terminalThreeCrackPrefixLength,
    show n - 9 + 9 = n by omega] using assembled

/-- The complete `d=5` ray after its finite interval. -/
theorem terminalA0A1A2Three_d5_large_hubZero
    (n : Nat) (large : 15 ≤ n) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful
        (terminalA0A1A2ThreeSpider 5 n (by decide) (by omega))
        certificate := by
  let q := n - 8
  have qLower : 7 ≤ q := by simp [q]; omega
  obtain ⟨values, tail⟩ :=
    endpointSixReflectedGracefulFamily_closed q qLower
  refine ⟨terminalThreeCrackCertificate 5 q values, ?_⟩
  have assembled := terminalThreeCrack_of_tail 5 q qLower
    (Or.inr (Or.inr (Or.inl rfl))) tail
  simpa [q, terminalThreeCrackPrefixLength,
    show n - 8 + 8 = n by omega] using assembled

/-- The complete `d=6` ray after its finite interval. -/
theorem terminalA0A1A2Three_d6_large_hubZero
    (n : Nat) (large : 15 ≤ n) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful
        (terminalA0A1A2ThreeSpider 6 n (by decide) (by omega))
        certificate := by
  let q := n - 7
  have qLower : 8 ≤ q := by simp [q]; omega
  obtain ⟨values, tail⟩ := endpointSevenGracefulFamily_closed q qLower
  have interiorTail : IsInteriorEndpointGracefulPermutation q 7 values := tail
  refine ⟨terminalThreeCrackCertificate 6 q values, ?_⟩
  have assembled := terminalThreeCrack_of_tail 6 q (by omega)
    (Or.inr (Or.inr (Or.inr rfl))) interiorTail
  simpa [q, terminalThreeCrackPrefixLength,
    show n - 7 + 7 = n by omega] using assembled

/-! ## Four-arm seam-five alpha cores -/

/-- Insert a numeric gap immediately above `cut`. -/
def terminalThreeShiftValue (cut gap value : Nat) : Nat :=
  if value ≤ cut then value else value + gap

def terminalThreeShiftBlock (cut gap : Nat) (block : List Nat) : List Nat :=
  block.map (terminalThreeShiftValue cut gap)

private theorem terminalThreeShiftValue_low
    (cut gap value : Nat) (low : value ≤ cut) :
    terminalThreeShiftValue cut gap value = value := by
  simp [terminalThreeShiftValue, low]

private theorem terminalThreeShiftValue_high
    (cut gap value : Nat) (high : cut < value) :
    terminalThreeShiftValue cut gap value = value + gap := by
  simp [terminalThreeShiftValue, Nat.not_le.mpr high]

private theorem terminalThreeShiftValue_injective (cut gap : Nat) :
    Function.Injective (terminalThreeShiftValue cut gap) := by
  intro left right equal
  by_cases leftLow : left ≤ cut
  · rw [terminalThreeShiftValue_low cut gap left leftLow] at equal
    by_cases rightLow : right ≤ cut
    · simpa [terminalThreeShiftValue_low cut gap right rightLow] using equal
    · rw [terminalThreeShiftValue_high cut gap right
        (Nat.lt_of_not_ge rightLow)] at equal
      omega
  · rw [terminalThreeShiftValue_high cut gap left
      (Nat.lt_of_not_ge leftLow)] at equal
    by_cases rightLow : right ≤ cut
    · rw [terminalThreeShiftValue_low cut gap right rightLow] at equal
      omega
    · rw [terminalThreeShiftValue_high cut gap right
        (Nat.lt_of_not_ge rightLow)] at equal
      omega

private theorem terminalThreePermOfNodupSubsetLength :
    ∀ {left right : List Nat},
      left.Nodup → right.Nodup → left ⊆ right →
      left.length = right.length → left.Perm right
  | [], right, _, _, _, sameLength => by
      have : right = [] := List.eq_nil_of_length_eq_zero sameLength.symm
      subst right
      exact .nil
  | head :: tail, right, leftNodup, rightNodup, subset, sameLength => by
      have headInRight : head ∈ right := subset List.mem_cons_self
      have tailNodup : tail.Nodup := (List.nodup_cons.mp leftNodup).2
      have headNotInTail : head ∉ tail := (List.nodup_cons.mp leftNodup).1
      have erasedNodup : (right.erase head).Nodup := rightNodup.erase head
      have tailSubset : tail ⊆ right.erase head := by
        intro value valueInTail
        have valueInRight : value ∈ right :=
          subset (List.mem_cons_of_mem head valueInTail)
        have valueNeHead : value ≠ head := by
          intro equal
          subst value
          exact headNotInTail valueInTail
        exact (List.mem_erase_of_ne valueNeHead).2 valueInRight
      have erasedLength : (right.erase head).length = tail.length := by
        rw [List.length_erase_of_mem headInRight]
        have rightLength : right.length = tail.length + 1 := by
          simpa using sameLength.symm
        rw [rightLength]
        simp
      have tailPermutation : tail.Perm (right.erase head) :=
        terminalThreePermOfNodupSubsetLength tailNodup erasedNodup
          tailSubset erasedLength.symm
      exact (tailPermutation.cons head).trans
        (List.perm_cons_erase headInRight).symm

/-- Shift an exact old range around a fresh exact gap. -/
theorem terminalThreeShiftedLabels_append_perm
    (M cut gap : Nat) (cutBound : cut ≤ M)
    {old fresh : List Nat}
    (oldPerm : old.Perm (canonicalRange 1 M))
    (freshPerm : fresh.Perm (canonicalRange (cut + 1) gap)) :
    (old.map (terminalThreeShiftValue cut gap) ++ fresh).Perm
      (canonicalRange 1 (M + gap)) := by
  have oldNodup : old.Nodup :=
    (oldPerm.nodup_iff).mpr (canonicalRange_nodup 1 M)
  have shiftedNodup :
      (old.map (terminalThreeShiftValue cut gap)).Nodup :=
    List.Pairwise.map (terminalThreeShiftValue cut gap)
      (fun left right notEqual equal =>
        notEqual (terminalThreeShiftValue_injective cut gap equal)) oldNodup
  have freshNodup : fresh.Nodup :=
    (freshPerm.nodup_iff).mpr (canonicalRange_nodup (cut + 1) gap)
  have disjoint : ∀ value ∈ old.map (terminalThreeShiftValue cut gap),
      ∀ inserted ∈ fresh, value ≠ inserted := by
    intro value valueIn inserted insertedIn equal
    obtain ⟨original, _originalIn, rfl⟩ := List.mem_map.mp valueIn
    have insertedCanonical := freshPerm.mem_iff.mp insertedIn
    have insertedBounds := exactRange_value_bounds
      (canonicalRange_exact (cut + 1) gap) insertedCanonical
    by_cases low : original ≤ cut
    · rw [terminalThreeShiftValue_low cut gap original low] at equal
      omega
    · rw [terminalThreeShiftValue_high cut gap original
        (Nat.lt_of_not_ge low)] at equal
      omega
  have constructedNodup :
      (old.map (terminalThreeShiftValue cut gap) ++ fresh).Nodup :=
    List.nodup_append.mpr ⟨shiftedNodup, freshNodup, disjoint⟩
  apply terminalThreePermOfNodupSubsetLength constructedNodup
    (canonicalRange_nodup 1 (M + gap))
  · intro value valueIn
    simp only [List.mem_append, List.mem_map] at valueIn
    simp only [canonicalRange, List.mem_map, List.mem_range]
    rcases valueIn with ⟨original, originalIn, rfl⟩ | insertedIn
    · have originalCanonical := oldPerm.mem_iff.mp originalIn
      have originalBounds := exactRange_value_bounds
        (canonicalRange_exact 1 M) originalCanonical
      by_cases low : original ≤ cut
      · rw [terminalThreeShiftValue_low cut gap original low]
        exact ⟨original - 1, by omega, by omega⟩
      · rw [terminalThreeShiftValue_high cut gap original
          (Nat.lt_of_not_ge low)]
        exact ⟨original + gap - 1, by omega, by omega⟩
    · have insertedCanonical := freshPerm.mem_iff.mp insertedIn
      have insertedBounds := exactRange_value_bounds
        (canonicalRange_exact (cut + 1) gap) insertedCanonical
      exact ⟨value - 1, by omega, by omega⟩
  · simp only [List.length_append, List.length_map]
    rw [oldPerm.length_eq, freshPerm.length_eq, canonicalRange_length,
      canonicalRange_length, canonicalRange_length]

private theorem terminalThreeShift_crosses
    (cut gap left right : Nat)
    (crosses : CrossesAlphaCut cut left right) :
    CrossesAlphaCut cut (terminalThreeShiftValue cut gap left)
      (terminalThreeShiftValue cut gap right) := by
  rcases crosses with ⟨leftLow, rightHigh⟩ | ⟨rightLow, leftHigh⟩
  · rw [terminalThreeShiftValue_low cut gap left leftLow,
      terminalThreeShiftValue_high cut gap right rightHigh]
    exact Or.inl (by omega)
  · rw [terminalThreeShiftValue_low cut gap right rightLow,
      terminalThreeShiftValue_high cut gap left leftHigh]
    exact Or.inr (by omega)

theorem terminalThreeShift_preserves_crossing (cut gap : Nat) :
    ∀ block : List Nat, AlphaAcrossCut cut block →
      AlphaAcrossCut cut (terminalThreeShiftBlock cut gap block)
  | [], _ => trivial
  | [_], _ => trivial
  | left :: right :: rest, crossing => by
      simp only [AlphaAcrossCut] at crossing ⊢
      exact ⟨terminalThreeShift_crosses cut gap left right crossing.1,
        terminalThreeShift_preserves_crossing cut gap (right :: rest)
          crossing.2⟩

private theorem terminalThreeShift_absDiff
    (cut gap left right : Nat)
    (crosses : CrossesAlphaCut cut left right) :
    absDiff (terminalThreeShiftValue cut gap left)
      (terminalThreeShiftValue cut gap right) = absDiff left right + gap := by
  rcases crosses with ⟨leftLow, rightHigh⟩ | ⟨rightLow, leftHigh⟩
  · rw [terminalThreeShiftValue_low cut gap left leftLow,
      terminalThreeShiftValue_high cut gap right rightHigh]
    simp [absDiff]
    omega
  · rw [terminalThreeShiftValue_low cut gap right rightLow,
      terminalThreeShiftValue_high cut gap left leftHigh]
    simp [absDiff]
    omega

private theorem terminalThreeShift_differencesFrom (cut gap : Nat) :
    ∀ (previous : Nat) (rest : List Nat),
      AlphaAcrossCut cut (previous :: rest) →
      consecutiveAbsDifferencesFrom
          (terminalThreeShiftValue cut gap previous)
          (rest.map (terminalThreeShiftValue cut gap)) =
        (consecutiveAbsDifferencesFrom previous rest).map
          (fun difference => difference + gap)
  | _, [], _ => rfl
  | previous, next :: rest, crossing => by
      simp only [AlphaAcrossCut] at crossing
      simp only [List.map_cons, consecutiveAbsDifferencesFrom,
        List.cons.injEq]
      exact ⟨terminalThreeShift_absDiff cut gap previous next crossing.1,
        terminalThreeShift_differencesFrom cut gap next rest crossing.2⟩

theorem terminalThreeShift_differences
    (cut gap : Nat) (block : List Nat)
    (crossing : AlphaAcrossCut cut block) :
    consecutiveAbsDifferences (terminalThreeShiftBlock cut gap block) =
      (consecutiveAbsDifferences block).map
        (fun difference => difference + gap) := by
  cases block with
  | nil => rfl
  | cons first rest =>
      exact terminalThreeShift_differencesFrom cut gap first rest crossing

theorem terminalThreeShift_pathDifferences
    (cut gap : Nat) (block : List Nat)
    (crossing : AlphaAcrossCut cut (0 :: block)) :
    pathDifferences 0 (terminalThreeShiftBlock cut gap block) =
      (pathDifferences 0 block).map (fun difference => difference + gap) := by
  have shifted := terminalThreeShift_differences cut gap (0 :: block) crossing
  simp only [pathDifferences_eq_consecutiveAbsDifferencesFrom]
  simpa [terminalThreeShiftBlock, terminalThreeShiftValue,
    consecutiveAbsDifferences] using shifted

def terminalThreeLowFiveZipper (cut : Nat) : List Nat :=
  [cut + 6, cut + 5, cut + 7, cut + 4, cut + 8,
    cut + 3, cut + 9, cut + 2, cut + 10, cut + 1]

def terminalThreeHighFiveZipper (cut : Nat) : List Nat :=
  [cut + 5, cut + 6, cut + 4, cut + 7, cut + 3,
    cut + 8, cut + 2, cut + 9, cut + 1, cut + 10]

theorem terminalThreeLowFiveZipper_perm (cut : Nat) :
    (terminalThreeLowFiveZipper cut).Perm
      (canonicalRange (cut + 1) 10) := by
  have offsets : [6, 5, 7, 4, 8, 3, 9, 2, 10, 1].Perm
      [1, 2, 3, 4, 5, 6, 7, 8, 9, 10] := by decide
  have mapped := offsets.map (fun offset => cut + offset)
  change
    [cut + 6, cut + 5, cut + 7, cut + 4, cut + 8,
      cut + 3, cut + 9, cut + 2, cut + 10, cut + 1].Perm
    [cut + 1, cut + 2, cut + 3, cut + 4, cut + 5,
      cut + 6, cut + 7, cut + 8, cut + 9, cut + 10]
  exact mapped

theorem terminalThreeHighFiveZipper_perm (cut : Nat) :
    (terminalThreeHighFiveZipper cut).Perm
      (canonicalRange (cut + 1) 10) := by
  have offsets : [5, 6, 4, 7, 3, 8, 2, 9, 1, 10].Perm
      [1, 2, 3, 4, 5, 6, 7, 8, 9, 10] := by decide
  have mapped := offsets.map (fun offset => cut + offset)
  change
    [cut + 5, cut + 6, cut + 4, cut + 7, cut + 3,
      cut + 8, cut + 2, cut + 9, cut + 1, cut + 10].Perm
    [cut + 1, cut + 2, cut + 3, cut + 4, cut + 5,
      cut + 6, cut + 7, cut + 8, cut + 9, cut + 10]
  exact mapped

theorem terminalThreeLowFiveZipper_freshDifferences
    (cut : Nat) (cutLower : 5 ≤ cut) :
    (consecutiveAbsDifferencesFrom (cut + 1 - 5)
      (terminalThreeLowFiveZipper cut)).Perm (canonicalRange 1 10) := by
  have identity :
      consecutiveAbsDifferencesFrom (cut + 1 - 5)
        (terminalThreeLowFiveZipper cut) =
        [10, 1, 2, 3, 4, 5, 6, 7, 8, 9] := by
    simp [terminalThreeLowFiveZipper, consecutiveAbsDifferencesFrom,
      absDiff]
    all_goals omega
  rw [identity]
  decide

theorem terminalThreeHighFiveZipper_freshDifferences (cut : Nat) :
    (consecutiveAbsDifferencesFrom (cut + 15)
      (terminalThreeHighFiveZipper cut)).Perm (canonicalRange 1 10) := by
  have identity :
      consecutiveAbsDifferencesFrom (cut + 15)
        (terminalThreeHighFiveZipper cut) =
        [10, 1, 2, 3, 4, 5, 6, 7, 8, 9] := by
    simp [terminalThreeHighFiveZipper, consecutiveAbsDifferencesFrom,
      absDiff]
    all_goals omega
  rw [identity]
  decide

@[simp] theorem terminalThreeLowFiveZipper_head (cut : Nat) :
    (terminalThreeLowFiveZipper cut).head? = some (cut + 6) := rfl

@[simp] theorem terminalThreeHighFiveZipper_head (cut : Nat) :
    (terminalThreeHighFiveZipper cut).head? = some (cut + 5) := rfl

@[simp] theorem terminalThreeLowFiveZipper_last (cut : Nat) :
    (terminalThreeLowFiveZipper cut).getLast? = some (cut + 1) := by
  simp [terminalThreeLowFiveZipper]

@[simp] theorem terminalThreeHighFiveZipper_last (cut : Nat) :
    (terminalThreeHighFiveZipper cut).getLast? = some (cut + 10) := by
  simp [terminalThreeHighFiveZipper]

theorem terminalThreeLowFiveZipper_crossing (cut : Nat) :
    AlphaAcrossCut (cut + 5) (terminalThreeLowFiveZipper cut) := by
  simp [terminalThreeLowFiveZipper, AlphaAcrossCut, CrossesAlphaCut]

theorem terminalThreeHighFiveZipper_crossing (cut : Nat) :
    AlphaAcrossCut (cut + 5) (terminalThreeHighFiveZipper cut) := by
  simp [terminalThreeHighFiveZipper, AlphaAcrossCut, CrossesAlphaCut]

private theorem terminalThreeAcrossCut_append_of_ends
    (cut : Nat) : ∀ {left right : List Nat} {last first : Nat},
      AlphaAcrossCut cut left → AlphaAcrossCut cut right →
      left.getLast? = some last → right.head? = some first →
      CrossesAlphaCut cut last first →
      AlphaAcrossCut cut (left ++ right)
  | [], _, _, _, _, _, leftLast, _, _ => by simp at leftLast
  | _ :: _, [], _, _, _, _, _, rightHead, _ => by simp at rightHead
  | [left], first :: rest, last, _, _, rightCrossing, leftLast, rightHead,
      bridge => by
      simp only [List.getLast?_singleton, Option.some.injEq] at leftLast
      simp only [List.head?_cons, Option.some.injEq] at rightHead
      subst last
      subst first
      simpa [AlphaAcrossCut] using ⟨bridge, rightCrossing⟩
  | left :: next :: rest, first :: rightRest, last, _, leftCrossing,
      rightCrossing, leftLast, rightHead, bridge => by
      simp only [AlphaAcrossCut] at leftCrossing ⊢
      exact ⟨leftCrossing.1,
        terminalThreeAcrossCut_append_of_ends cut leftCrossing.2
          rightCrossing leftLast rightHead bridge⟩

private theorem terminalThreeShiftBlock_last
    {cut gap last : Nat} {block : List Nat}
    (lastValue : block.getLast? = some last) :
    (terminalThreeShiftBlock cut gap block).getLast? =
      some (terminalThreeShiftValue cut gap last) := by
  rw [terminalThreeShiftBlock, List.getLast?_map, lastValue]
  rfl

def terminalThreeAlphaLeaf (d cut : Nat) : Nat :=
  if d % 2 = 0 then cut + 1 - 5 else cut + 5

/-- A four-arm graceful alpha core with the reviewed seam-five leaf. -/
structure TerminalThreeAlphaCore (d cut : Nat) where
  block0 : List Nat
  block1 : List Nat
  block2 : List Nat
  block3 : List Nat
  length0 : block0.length = 3
  length1 : block1.length = 3
  length2 : block2.length = 3
  length3 : block3.length = d
  labelsPerm : [block0, block1, block2, block3].flatten.Perm
    (canonicalRange 1 (d + 9))
  differencesPerm :
    [pathDifferences 0 block0, pathDifferences 0 block1,
      pathDifferences 0 block2, pathDifferences 0 block3].flatten.Perm
        (canonicalRange 1 (d + 9))
  cutLower : 5 ≤ cut
  cutBound : cut ≤ d + 9
  crossing0 : AlphaAcrossCut cut (0 :: block0)
  crossing1 : AlphaAcrossCut cut (0 :: block1)
  crossing2 : AlphaAcrossCut cut (0 :: block2)
  crossing3 : AlphaAcrossCut cut (0 :: block3)
  leaf3 : block3.getLast? = some (terminalThreeAlphaLeaf d cut)

def terminalThreeAlphaBaseBlock0 : Nat → List Nat
  | 7 => [10, 3, 12]
  | 8 => [11, 4, 13]
  | 9 => [10, 5, 14]
  | 10 => [13, 3, 15]
  | 11 => [14, 3, 16]
  | 12 => [15, 3, 17]
  | 13 => [16, 5, 18]
  | 14 => [17, 3, 19]
  | 15 => [18, 5, 20]
  | 16 => [19, 3, 21]
  | _ => []

def terminalThreeAlphaBaseBlock1 : Nat → List Nat
  | 7 => [13, 2, 14]
  | 8 => [12, 2, 15]
  | 9 => [13, 2, 16]
  | 10 => [16, 2, 17]
  | 11 => [17, 2, 18]
  | 12 => [18, 2, 19]
  | 13 => [19, 2, 20]
  | 14 => [20, 2, 21]
  | 15 => [21, 2, 22]
  | 16 => [22, 2, 23]
  | _ => []

def terminalThreeAlphaBaseBlock2 : Nat → List Nat
  | 7 => [16, 1, 15]
  | 8 => [17, 1, 16]
  | 9 => [18, 1, 17]
  | 10 => [19, 1, 18]
  | 11 => [20, 1, 19]
  | 12 => [21, 1, 20]
  | 13 => [22, 1, 21]
  | 14 => [23, 1, 22]
  | 15 => [24, 1, 23]
  | 16 => [25, 1, 24]
  | _ => []

def terminalThreeAlphaBaseBlock3 : Nat → List Nat
  | 7 => [8, 4, 9, 6, 7, 5, 11]
  | 8 => [14, 6, 10, 5, 8, 7, 9, 3]
  | 9 => [15, 3, 11, 4, 8, 7, 9, 6, 12]
  | 10 => [11, 6, 10, 7, 9, 8, 14, 5, 12, 4]
  | 11 => [12, 4, 11, 6, 15, 5, 9, 8, 10, 7, 13]
  | 12 => [13, 4, 14, 6, 12, 7, 11, 8, 10, 9, 16, 5]
  | 13 => [15, 3, 17, 7, 12, 8, 11, 9, 10, 4, 13, 6, 14]
  | 14 => [15, 4, 16, 7, 14, 9, 13, 5, 18, 8, 11, 10, 12, 6]
  | 15 => [17, 3, 19, 7, 16, 6, 14, 8, 13, 9, 12, 10, 11, 4, 15]
  | 16 => [17, 4, 18, 6, 16, 5, 20, 11, 12, 10, 13, 9, 14, 8, 15, 7]
  | _ => []

private theorem terminalThreeAlphaBase_cases (d : Nat)
    (lower : 7 ≤ d) (upper : d ≤ 16) :
    d = 7 ∨ d = 8 ∨ d = 9 ∨ d = 10 ∨ d = 11 ∨
    d = 12 ∨ d = 13 ∨ d = 14 ∨ d = 15 ∨ d = 16 := by
  omega

/-- The ten exact seam-five bases at `d=7,...,16`. -/
def terminalThreeAlphaBaseData (d : Nat)
    (lower : 7 ≤ d) (upper : d ≤ 16) :
    TerminalThreeAlphaCore d (3 + d / 2) where
  block0 := terminalThreeAlphaBaseBlock0 d
  block1 := terminalThreeAlphaBaseBlock1 d
  block2 := terminalThreeAlphaBaseBlock2 d
  block3 := terminalThreeAlphaBaseBlock3 d
  length0 := by
    rcases terminalThreeAlphaBase_cases d lower upper with
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide
  length1 := by
    rcases terminalThreeAlphaBase_cases d lower upper with
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide
  length2 := by
    rcases terminalThreeAlphaBase_cases d lower upper with
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide
  length3 := by
    rcases terminalThreeAlphaBase_cases d lower upper with
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide
  labelsPerm := by
    rcases terminalThreeAlphaBase_cases d lower upper with
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide
  differencesPerm := by
    rcases terminalThreeAlphaBase_cases d lower upper with
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide
  cutLower := by omega
  cutBound := by omega
  crossing0 := by
    rcases terminalThreeAlphaBase_cases d lower upper with
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
      simp [terminalThreeAlphaBaseBlock0, AlphaAcrossCut, CrossesAlphaCut]
  crossing1 := by
    rcases terminalThreeAlphaBase_cases d lower upper with
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
      simp [terminalThreeAlphaBaseBlock1, AlphaAcrossCut, CrossesAlphaCut]
  crossing2 := by
    rcases terminalThreeAlphaBase_cases d lower upper with
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
      simp [terminalThreeAlphaBaseBlock2, AlphaAcrossCut, CrossesAlphaCut]
  crossing3 := by
    rcases terminalThreeAlphaBase_cases d lower upper with
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
      simp [terminalThreeAlphaBaseBlock3, AlphaAcrossCut, CrossesAlphaCut]
  leaf3 := by
    rcases terminalThreeAlphaBase_cases d lower upper with
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide

def terminalThreeLowFiveExtend (cut : Nat) (block : List Nat) : List Nat :=
  terminalThreeShiftBlock cut 10 block ++ terminalThreeLowFiveZipper cut

def terminalThreeHighFiveExtend (cut : Nat) (block : List Nat) : List Nat :=
  terminalThreeShiftBlock cut 10 block ++ terminalThreeHighFiveZipper cut

private theorem terminalThreeShiftFive_crosses
    (cut left right : Nat) (crosses : CrossesAlphaCut cut left right) :
    CrossesAlphaCut (cut + 5) (terminalThreeShiftValue cut 10 left)
      (terminalThreeShiftValue cut 10 right) := by
  rcases crosses with ⟨leftLow, rightHigh⟩ | ⟨rightLow, leftHigh⟩
  · rw [terminalThreeShiftValue_low cut 10 left leftLow,
      terminalThreeShiftValue_high cut 10 right rightHigh]
    exact Or.inl (by omega)
  · rw [terminalThreeShiftValue_low cut 10 right rightLow,
      terminalThreeShiftValue_high cut 10 left leftHigh]
    exact Or.inr (by omega)

theorem terminalThreeShiftFive_preserves_crossing (cut : Nat) :
    ∀ block : List Nat, AlphaAcrossCut cut block →
      AlphaAcrossCut (cut + 5) (terminalThreeShiftBlock cut 10 block)
  | [], _ => trivial
  | [_], _ => trivial
  | left :: right :: rest, crossing => by
      simp only [AlphaAcrossCut] at crossing ⊢
      exact ⟨terminalThreeShiftFive_crosses cut left right crossing.1,
        terminalThreeShiftFive_preserves_crossing cut (right :: rest)
          crossing.2⟩

private theorem terminalThreeLowFiveExtend_pathDifferences
    (cut : Nat) (cutLower : 5 ≤ cut) {block : List Nat}
    (crossing : AlphaAcrossCut cut (0 :: block))
    (leaf : block.getLast? = some (cut + 1 - 5)) :
    pathDifferences 0 (terminalThreeLowFiveExtend cut block) =
      (pathDifferences 0 block).map (fun difference => difference + 10) ++
        consecutiveAbsDifferencesFrom (cut + 1 - 5)
          (terminalThreeLowFiveZipper cut) := by
  have leafLow : cut + 1 - 5 ≤ cut := by omega
  have shiftedLast :
      (terminalThreeShiftBlock cut 10 block).getLast? =
        some (cut + 1 - 5) := by
    rw [terminalThreeShiftBlock_last leaf,
      terminalThreeShiftValue_low cut 10 (cut + 1 - 5) leafLow]
  have appended := terminalThreePathDifferences_append
    (previous := 0) shiftedLast (terminalThreeLowFiveZipper_head cut)
  have shifted := terminalThreeShift_pathDifferences cut 10 block crossing
  rw [terminalThreeLowFiveExtend, appended, shifted]
  simp [terminalThreeLowFiveZipper, consecutiveAbsDifferencesFrom,
    consecutiveAbsDifferences, List.append_assoc]

private theorem terminalThreeHighFiveExtend_pathDifferences
    (cut : Nat) {block : List Nat}
    (crossing : AlphaAcrossCut cut (0 :: block))
    (leaf : block.getLast? = some (cut + 5)) :
    pathDifferences 0 (terminalThreeHighFiveExtend cut block) =
      (pathDifferences 0 block).map (fun difference => difference + 10) ++
        consecutiveAbsDifferencesFrom (cut + 15)
          (terminalThreeHighFiveZipper cut) := by
  have shiftedLast :
      (terminalThreeShiftBlock cut 10 block).getLast? =
        some (cut + 15) := by
    rw [terminalThreeShiftBlock_last leaf,
      terminalThreeShiftValue_high cut 10 (cut + 5) (by omega)]
  have appended := terminalThreePathDifferences_append
    (previous := 0) shiftedLast (terminalThreeHighFiveZipper_head cut)
  have shifted := terminalThreeShift_pathDifferences cut 10 block crossing
  rw [terminalThreeHighFiveExtend, appended, shifted]
  simp [terminalThreeHighFiveZipper, consecutiveAbsDifferencesFrom,
    consecutiveAbsDifferences, List.append_assoc]

private theorem terminalThreeLowFiveExtend_crossing
    (cut : Nat) (cutLower : 5 ≤ cut) {block : List Nat}
    (crossing : AlphaAcrossCut cut (0 :: block))
    (leaf : block.getLast? = some (cut + 1 - 5)) :
    AlphaAcrossCut (cut + 5)
      (0 :: terminalThreeLowFiveExtend cut block) := by
  have shiftedCrossing :=
    terminalThreeShiftFive_preserves_crossing cut (0 :: block) crossing
  have shiftedShape :
      terminalThreeShiftBlock cut 10 (0 :: block) =
        0 :: terminalThreeShiftBlock cut 10 block := by
    simp [terminalThreeShiftBlock, terminalThreeShiftValue]
  rw [shiftedShape] at shiftedCrossing
  have leafLow : cut + 1 - 5 ≤ cut := by omega
  have shiftedLast :
      (0 :: terminalThreeShiftBlock cut 10 block).getLast? =
        some (cut + 1 - 5) := by
    have blockLast := terminalThreeShiftBlock_last
      (cut := cut) (gap := 10) leaf
    rw [terminalThreeShiftValue_low cut 10 (cut + 1 - 5) leafLow]
      at blockLast
    have shiftedNonempty : terminalThreeShiftBlock cut 10 block ≠ [] := by
      intro empty
      rw [empty] at blockLast
      simp at blockLast
    rw [List.getLast?_cons_of_ne_nil shiftedNonempty]
    exact blockLast
  change AlphaAcrossCut (cut + 5)
    ((0 :: terminalThreeShiftBlock cut 10 block) ++
      terminalThreeLowFiveZipper cut)
  exact terminalThreeAcrossCut_append_of_ends (cut + 5)
    shiftedCrossing (terminalThreeLowFiveZipper_crossing cut)
    shiftedLast (terminalThreeLowFiveZipper_head cut) (Or.inl (by omega))

private theorem terminalThreeHighFiveExtend_crossing
    (cut : Nat) {block : List Nat}
    (crossing : AlphaAcrossCut cut (0 :: block))
    (leaf : block.getLast? = some (cut + 5)) :
    AlphaAcrossCut (cut + 5)
      (0 :: terminalThreeHighFiveExtend cut block) := by
  have shiftedCrossing :=
    terminalThreeShiftFive_preserves_crossing cut (0 :: block) crossing
  have shiftedShape :
      terminalThreeShiftBlock cut 10 (0 :: block) =
        0 :: terminalThreeShiftBlock cut 10 block := by
    simp [terminalThreeShiftBlock, terminalThreeShiftValue]
  rw [shiftedShape] at shiftedCrossing
  have shiftedLast :
      (0 :: terminalThreeShiftBlock cut 10 block).getLast? =
        some (cut + 15) := by
    have blockLast := terminalThreeShiftBlock_last
      (cut := cut) (gap := 10) leaf
    rw [terminalThreeShiftValue_high cut 10 (cut + 5) (by omega)]
      at blockLast
    have shiftedNonempty : terminalThreeShiftBlock cut 10 block ≠ [] := by
      intro empty
      rw [empty] at blockLast
      simp at blockLast
    rw [List.getLast?_cons_of_ne_nil shiftedNonempty]
    rw [show cut + 15 = cut + 5 + 10 by omega]
    exact blockLast
  change AlphaAcrossCut (cut + 5)
    ((0 :: terminalThreeShiftBlock cut 10 block) ++
      terminalThreeHighFiveZipper cut)
  exact terminalThreeAcrossCut_append_of_ends (cut + 5)
    shiftedCrossing (terminalThreeHighFiveZipper_crossing cut)
    shiftedLast (terminalThreeHighFiveZipper_head cut) (Or.inr (by omega))

private theorem terminalThreeRaisedDifferences_append_perm
    (M : Nat) {old fresh : List Nat}
    (oldPerm : old.Perm (canonicalRange 1 M))
    (freshPerm : fresh.Perm (canonicalRange 1 10)) :
    (old.map (fun difference => difference + 10) ++ fresh).Perm
      (canonicalRange 1 (M + 10)) := by
  have raised := oldPerm.map (fun difference => difference + 10)
  rw [canonicalRange_map_add] at raised
  have combined := raised.append freshPerm
  have swapped :
      (canonicalRange 11 M ++ canonicalRange 1 10).Perm
        (canonicalRange 1 10 ++ canonicalRange 11 M) :=
    List.perm_append_comm
  have joined := canonicalRange_append 1 10 M
  exact combined.trans <| swapped.trans <| by
    simpa [Nat.add_comm] using List.Perm.of_eq joined

/-- One seam-five alpha step, increasing only the long core arm by ten. -/
def terminalThreeAlphaCore_step {d cut : Nat}
    (data : TerminalThreeAlphaCore d cut) :
    TerminalThreeAlphaCore (d + 10) (cut + 5) := by
  by_cases even : d % 2 = 0
  · let block0 := terminalThreeShiftBlock cut 10 data.block0
    let block1 := terminalThreeShiftBlock cut 10 data.block1
    let block2 := terminalThreeShiftBlock cut 10 data.block2
    let block3 := terminalThreeLowFiveExtend cut data.block3
    have leafLow : data.block3.getLast? = some (cut + 1 - 5) := by
      simpa [terminalThreeAlphaLeaf, even] using data.leaf3
    have labelsAssembled := terminalThreeShiftedLabels_append_perm
      (d + 9) cut 10 data.cutBound data.labelsPerm
      (terminalThreeLowFiveZipper_perm cut)
    have difference0 := terminalThreeShift_pathDifferences
      cut 10 data.block0 data.crossing0
    have difference1 := terminalThreeShift_pathDifferences
      cut 10 data.block1 data.crossing1
    have difference2 := terminalThreeShift_pathDifferences
      cut 10 data.block2 data.crossing2
    have difference3 := terminalThreeLowFiveExtend_pathDifferences
      cut data.cutLower data.crossing3 leafLow
    have differencesAssembled := terminalThreeRaisedDifferences_append_perm
      (d + 9) data.differencesPerm
      (terminalThreeLowFiveZipper_freshDifferences cut data.cutLower)
    refine {
      block0 := block0
      block1 := block1
      block2 := block2
      block3 := block3
      length0 := ?_
      length1 := ?_
      length2 := ?_
      length3 := ?_
      labelsPerm := ?_
      differencesPerm := ?_
      cutLower := by omega
      cutBound := by
        have bound := data.cutBound
        omega
      crossing0 := ?_
      crossing1 := ?_
      crossing2 := ?_
      crossing3 := ?_
      leaf3 := ?_
    }
    · simpa [block0, terminalThreeShiftBlock] using data.length0
    · simpa [block1, terminalThreeShiftBlock] using data.length1
    · simpa [block2, terminalThreeShiftBlock] using data.length2
    · simp [block3, terminalThreeLowFiveExtend,
        terminalThreeShiftBlock, terminalThreeLowFiveZipper, data.length3]
    · have sourceShape :
          [block0, block1, block2, block3].flatten =
            [data.block0, data.block1, data.block2, data.block3].flatten.map
                (terminalThreeShiftValue cut 10) ++
              terminalThreeLowFiveZipper cut := by
        simp [block0, block1, block2, block3,
          terminalThreeShiftBlock, terminalThreeLowFiveExtend,
          List.map_append, List.append_assoc]
      rw [sourceShape]
      simpa [Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using
        labelsAssembled
    · rw [difference0, difference1, difference2, difference3]
      simp only [List.flatten_cons, List.flatten_nil, List.append_nil,
        List.map_append, List.append_assoc] at differencesAssembled ⊢
      simpa [Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using
        differencesAssembled
    · simpa [block0, terminalThreeShiftBlock,
        terminalThreeShiftValue] using
        terminalThreeShiftFive_preserves_crossing cut
          (0 :: data.block0) data.crossing0
    · simpa [block1, terminalThreeShiftBlock,
        terminalThreeShiftValue] using
        terminalThreeShiftFive_preserves_crossing cut
          (0 :: data.block1) data.crossing1
    · simpa [block2, terminalThreeShiftBlock,
        terminalThreeShiftValue] using
        terminalThreeShiftFive_preserves_crossing cut
          (0 :: data.block2) data.crossing2
    · exact terminalThreeLowFiveExtend_crossing
        cut data.cutLower data.crossing3 leafLow
    · have evenNext : (d + 10) % 2 = 0 := by omega
      simp [block3, terminalThreeLowFiveExtend,
        terminalThreeLowFiveZipper, terminalThreeAlphaLeaf, evenNext]
  · let block0 := terminalThreeShiftBlock cut 10 data.block0
    let block1 := terminalThreeShiftBlock cut 10 data.block1
    let block2 := terminalThreeShiftBlock cut 10 data.block2
    let block3 := terminalThreeHighFiveExtend cut data.block3
    have leafHigh : data.block3.getLast? = some (cut + 5) := by
      simpa [terminalThreeAlphaLeaf, even] using data.leaf3
    have labelsAssembled := terminalThreeShiftedLabels_append_perm
      (d + 9) cut 10 data.cutBound data.labelsPerm
      (terminalThreeHighFiveZipper_perm cut)
    have difference0 := terminalThreeShift_pathDifferences
      cut 10 data.block0 data.crossing0
    have difference1 := terminalThreeShift_pathDifferences
      cut 10 data.block1 data.crossing1
    have difference2 := terminalThreeShift_pathDifferences
      cut 10 data.block2 data.crossing2
    have difference3 := terminalThreeHighFiveExtend_pathDifferences
      cut data.crossing3 leafHigh
    have differencesAssembled := terminalThreeRaisedDifferences_append_perm
      (d + 9) data.differencesPerm
      (terminalThreeHighFiveZipper_freshDifferences cut)
    refine {
      block0 := block0
      block1 := block1
      block2 := block2
      block3 := block3
      length0 := ?_
      length1 := ?_
      length2 := ?_
      length3 := ?_
      labelsPerm := ?_
      differencesPerm := ?_
      cutLower := by omega
      cutBound := by
        have bound := data.cutBound
        omega
      crossing0 := ?_
      crossing1 := ?_
      crossing2 := ?_
      crossing3 := ?_
      leaf3 := ?_
    }
    · simpa [block0, terminalThreeShiftBlock] using data.length0
    · simpa [block1, terminalThreeShiftBlock] using data.length1
    · simpa [block2, terminalThreeShiftBlock] using data.length2
    · simp [block3, terminalThreeHighFiveExtend,
        terminalThreeShiftBlock, terminalThreeHighFiveZipper, data.length3]
    · have sourceShape :
          [block0, block1, block2, block3].flatten =
            [data.block0, data.block1, data.block2, data.block3].flatten.map
                (terminalThreeShiftValue cut 10) ++
              terminalThreeHighFiveZipper cut := by
        simp [block0, block1, block2, block3,
          terminalThreeShiftBlock, terminalThreeHighFiveExtend,
          List.map_append, List.append_assoc]
      rw [sourceShape]
      simpa [Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using
        labelsAssembled
    · rw [difference0, difference1, difference2, difference3]
      simp only [List.flatten_cons, List.flatten_nil, List.append_nil,
        List.map_append, List.append_assoc] at differencesAssembled ⊢
      simpa [Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using
        differencesAssembled
    · simpa [block0, terminalThreeShiftBlock,
        terminalThreeShiftValue] using
        terminalThreeShiftFive_preserves_crossing cut
          (0 :: data.block0) data.crossing0
    · simpa [block1, terminalThreeShiftBlock,
        terminalThreeShiftValue] using
        terminalThreeShiftFive_preserves_crossing cut
          (0 :: data.block1) data.crossing1
    · simpa [block2, terminalThreeShiftBlock,
        terminalThreeShiftValue] using
        terminalThreeShiftFive_preserves_crossing cut
          (0 :: data.block2) data.crossing2
    · exact terminalThreeHighFiveExtend_crossing
        cut data.crossing3 leafHigh
    · have oddNext : (d + 10) % 2 ≠ 0 := by omega
      simp [block3, terminalThreeHighFiveExtend,
        terminalThreeHighFiveZipper, terminalThreeAlphaLeaf, oddNext]

/-- Iterate the seam-five core recurrence. -/
def terminalThreeAlphaCore_iterate {d cut : Nat} :
    (steps : Nat) → TerminalThreeAlphaCore d cut →
      TerminalThreeAlphaCore (d + steps * 10) (cut + steps * 5)
  | 0, data => by simpa using data
  | steps + 1, data => by
      have next := terminalThreeAlphaCore_step
        (terminalThreeAlphaCore_iterate steps data)
      simpa [Nat.succ_mul, Nat.add_assoc, Nat.add_comm,
        Nat.add_left_comm] using next

/-- All ten residue classes are exhausted by the ten bases and the recurrence. -/
def terminalThreeAlphaCore_allData (d : Nat) (lower : 7 ≤ d) :
    TerminalThreeAlphaCore d (3 + d / 2) := by
  let x := d - 7
  let r := 7 + x % 10
  let steps := x / 10
  have modulusBound : x % 10 < 10 := Nat.mod_lt x (by decide)
  have residueLower : 7 ≤ r := by simp [r]
  have residueUpper : r ≤ 16 := by simp [r]; omega
  have decomposition0 := Nat.mod_add_div x 10
  have decomposition : d = r + steps * 10 := by
    simp [x, r, steps] at *
    omega
  have divided : (r + steps * 10) / 2 = r / 2 + steps * 5 := by
    rw [show steps * 10 = 2 * (steps * 5) by omega]
    exact Nat.add_mul_div_left r (steps * 5) (by decide)
  have cutIdentity : 3 + r / 2 + steps * 5 = 3 + d / 2 := by
    rw [decomposition]
    omega
  have iterated := terminalThreeAlphaCore_iterate steps
    (terminalThreeAlphaBaseData r residueLower residueUpper)
  rw [← decomposition, cutIdentity] at iterated
  exact iterated

theorem terminalThreeAlphaCore_all (d : Nat) (lower : 7 ≤ d) :
    Nonempty (TerminalThreeAlphaCore d (3 + d / 2)) :=
  ⟨terminalThreeAlphaCore_allData d lower⟩

/-! ## The local endpoint bridge -/

/-- The alternating-extremes path is a graceful permutation beginning at
zero.  This small lemma also closes the reflected maximum-endpoint case that
lies exactly on the aggregate wrapper's threshold. -/
theorem terminalThreeWaleckiPath_isGraceful (M : Nat) :
    IsInteriorEndpointGracefulPermutation (M + 1) 0 (waleckiPath M) := by
  have pathShape :
      waleckiPath M =
        waleckiLabel M 0 :: sampledSequence (waleckiLabel M) 1 M := by
    rw [waleckiPath, sampledSequence_succ]
  have differenceShape := pathDifferences_sampledWalecki M 1 M
    (by omega) (by omega)
  rw [waleckiLabel_zero] at differenceShape
  refine ⟨?_, waleckiPath_exact M, ?_⟩
  · rw [pathShape, waleckiLabel_zero]
    rfl
  · rw [pathShape, waleckiLabel_zero]
    change ExactRange
      (consecutiveAbsDifferencesFrom 0
        (sampledSequence (waleckiLabel M) 1 M)) 1 M
    rw [← pathDifferences_eq_consecutiveAbsDifferencesFrom,
      differenceShape]
    exact exactRange_iff_perm_canonical.mpr (waleckiDescending_perm M)

/-- A completely constructive graceful permutation with the largest possible
first label. -/
theorem terminalThreeMaximumEndpointGraceful
    (q : Nat) (positive : 1 ≤ q) :
    ∃ values : List Nat,
      IsInteriorEndpointGracefulPermutation q (q - 1) values := by
  let values := interiorEndpointReflect q (waleckiPath (q - 1))
  have base := terminalThreeWaleckiPath_isGraceful (q - 1)
  have baseAtQ :
      IsInteriorEndpointGracefulPermutation q 0 (waleckiPath (q - 1)) := by
    simpa [show q - 1 + 1 = q by omega] using base
  have reflected := interiorEndpointReflect_isGraceful baseAtQ
  refine ⟨values, ?_⟩
  simpa [values] using reflected

/-- Translate the `q` labels into the gap immediately above `cut`. -/
def terminalThreeAlphaTailTranslate (cut : Nat) (values : List Nat) :
    List Nat :=
  values.map (fun value => value + cut + 1)

theorem terminalThreeAlphaTailTranslate_labels
    {cut q : Nat} {values : List Nat}
    (labelsExact : ExactRange values 0 q) :
    ExactRange (terminalThreeAlphaTailTranslate cut values) (cut + 1) q := by
  have mapped := (exactRange_perm_canonical labelsExact).map
    (fun value => value + (cut + 1))
  rw [canonicalRange_map_add] at mapped
  apply exactRange_iff_perm_canonical.mpr
  simpa [terminalThreeAlphaTailTranslate, Nat.add_assoc,
    Nat.add_comm, Nat.add_left_comm] using mapped

theorem terminalThreeAlphaTailTranslate_differences
    (cut : Nat) (values : List Nat) :
    consecutiveAbsDifferences
        (terminalThreeAlphaTailTranslate cut values) =
      consecutiveAbsDifferences values := by
  simpa [terminalThreeAlphaTailTranslate, Nat.add_assoc,
    Nat.add_comm, Nat.add_left_comm] using
      consecutiveAbsDifferences_map_add (cut + 1) values

theorem terminalThreeAlphaTailTranslate_head
    {cut endpoint : Nat} {values : List Nat}
    (head : values.head? = some endpoint) :
    (terminalThreeAlphaTailTranslate cut values).head? =
      some (endpoint + cut + 1) := by
  cases values with
  | nil => simp at head
  | cons value rest =>
      simp only [List.head?_cons, Option.some.injEq] at head
      subst value
      simp [terminalThreeAlphaTailTranslate]

/-- The fifth block consists of the new maximum label followed by the
endpoint-controlled path occupying the transported core's label gap. -/
def terminalThreeAlphaBlock4 (d cut q : Nat) (values : List Nat) : List Nat :=
  (q + d + 10) :: terminalThreeAlphaTailTranslate cut values

def terminalThreeAlphaCertificate (d cut q : Nat) (data :
    TerminalThreeAlphaCore d cut) (values : List Nat) : GracefulCertificate :=
  fiveBlockCertificate
    (terminalThreeShiftBlock cut q data.block0)
    (terminalThreeShiftBlock cut q data.block1)
    (terminalThreeShiftBlock cut q data.block2)
    (terminalThreeShiftBlock cut q data.block3)
    (terminalThreeAlphaBlock4 d cut q values)

/-- A local, witness-level bridge.  The endpoint premise is deliberately
local: a later crack theorem can discharge this exact witness without changing
the core recurrence or the face-level API. -/
theorem terminalThreeAlphaCore_to_hubZero
    (d cut q : Nat) (lower : 3 ≤ d) (ordered : d ≤ q + 1)
    (data : TerminalThreeAlphaCore d cut) {values : List Nat}
    (tail : IsInteriorEndpointGracefulPermutation q
      (d + 9 - cut) values) :
    IsHubZeroGraceful
      (terminalA0A1A2ThreeSpider d (q + 1) lower ordered)
      (terminalThreeAlphaCertificate d cut q data values) := by
  let spider := terminalA0A1A2ThreeSpider d (q + 1) lower ordered
  let block0 := terminalThreeShiftBlock cut q data.block0
  let block1 := terminalThreeShiftBlock cut q data.block1
  let block2 := terminalThreeShiftBlock cut q data.block2
  let block3 := terminalThreeShiftBlock cut q data.block3
  let translated := terminalThreeAlphaTailTranslate cut values
  let block4 := terminalThreeAlphaBlock4 d cut q values
  have valuesLength : values.length = q := tail.2.1.1
  have length0 : block0.length = spider.l0 := by
    simpa [block0, spider, terminalThreeShiftBlock,
      terminalA0A1A2ThreeSpider] using data.length0
  have length1 : block1.length = spider.l1 := by
    simpa [block1, spider, terminalThreeShiftBlock,
      terminalA0A1A2ThreeSpider] using data.length1
  have length2 : block2.length = spider.l2 := by
    simpa [block2, spider, terminalThreeShiftBlock,
      terminalA0A1A2ThreeSpider] using data.length2
  have length3 : block3.length = spider.l3 := by
    simpa [block3, spider, terminalThreeShiftBlock,
      terminalA0A1A2ThreeSpider] using data.length3
  have length4 : block4.length = spider.l4 := by
    simp [block4, spider, terminalThreeAlphaBlock4,
      terminalThreeAlphaTailTranslate, terminalA0A1A2ThreeSpider,
      valuesLength]
  have translatedExact := terminalThreeAlphaTailTranslate_labels
    (cut := cut) tail.2.1
  have translatedPerm := exactRange_perm_canonical translatedExact
  have gapPerm := terminalThreeShiftedLabels_append_perm
    (d + 9) cut q data.cutBound data.labelsPerm translatedPerm
  have labelsMoved :
      ([data.block0, data.block1, data.block2, data.block3].flatten.map
          (terminalThreeShiftValue cut q) ++
        [q + d + 10] ++ translated).Perm
      ([data.block0, data.block1, data.block2, data.block3].flatten.map
          (terminalThreeShiftValue cut q) ++
        translated ++ [q + d + 10]) := by
    have moved :
        ([q + d + 10] ++ translated).Perm
          (translated ++ [q + d + 10]) := List.perm_append_comm
    simpa [List.append_assoc] using
      moved.append_left
        ([data.block0, data.block1, data.block2, data.block3].flatten.map
          (terminalThreeShiftValue cut q))
  have labelsAssembled := labelsMoved.trans
    (gapPerm.append_right [q + d + 10])
  have labelsTarget :
      canonicalRange 1 (d + 9 + q) ++ [q + d + 10] =
        canonicalRange 1 (q + d + 10) := by
    have joined := canonicalRange_append 1 (d + 9 + q) 1
    have rootIdentity :
        canonicalRange (1 + (d + 9 + q)) 1 = [q + d + 10] := by
      simp [canonicalRange]
      omega
    rw [← rootIdentity]
    simpa only [show d + 9 + q + 1 = q + d + 10 by omega] using joined
  have labelsPerm :
      [block0, block1, block2, block3, block4].flatten.Perm
        (canonicalRange 1 spider.edgeCount) := by
    have sourceShape :
        [block0, block1, block2, block3, block4].flatten =
          [data.block0, data.block1, data.block2,
              data.block3].flatten.map
                (terminalThreeShiftValue cut q) ++
            [q + d + 10] ++ translated := by
      simp [block0, block1, block2, block3, block4, translated,
        terminalThreeShiftBlock, terminalThreeAlphaBlock4,
        List.map_append, List.append_assoc]
    rw [sourceShape]
    rw [labelsTarget] at labelsAssembled
    have edgeCount : spider.edgeCount = q + d + 10 := by
      simp [spider]
      omega
    rw [edgeCount]
    exact labelsAssembled
  have difference0 := terminalThreeShift_pathDifferences
    cut q data.block0 data.crossing0
  have difference1 := terminalThreeShift_pathDifferences
    cut q data.block1 data.crossing1
  have difference2 := terminalThreeShift_pathDifferences
    cut q data.block2 data.crossing2
  have difference3 := terminalThreeShift_pathDifferences
    cut q data.block3 data.crossing3
  have coreMapped := data.differencesPerm.map
    (fun difference => difference + q)
  rw [canonicalRange_map_add] at coreMapped
  have coreRaisedPerm :
      [pathDifferences 0 data.block0, pathDifferences 0 data.block1,
        pathDifferences 0 data.block2,
        pathDifferences 0 data.block3].flatten.map
          (fun difference => difference + q) |>.Perm
            (canonicalRange (q + 1) (d + 9)) := by
    simpa [Nat.add_comm] using coreMapped
  have translatedHead := terminalThreeAlphaTailTranslate_head
    (cut := cut) tail.1
  have translatedHeadExact : translated.head? = some (d + 10) := by
    have endpointIdentity : d + 9 - cut + cut + 1 = d + 10 := by
      have bound := data.cutBound
      omega
    simpa [translated, endpointIdentity] using translatedHead
  have tailFromRoot := pathDifferences_eq_cons_consecutive
    (q + d + 10) (d + 10) (values := translated) translatedHeadExact
  have block4Differences :
      pathDifferences 0 block4 =
        [q + d + 10, q] ++ consecutiveAbsDifferences values := by
    change pathDifferences 0 ((q + d + 10) :: translated) = _
    simp only [pathDifferences]
    rw [tailFromRoot, terminalThreeAlphaTailTranslate_differences]
    simp [absDiff]
  have tailPerm := exactRange_perm_canonical tail.2.2
  let coreDifferences :=
    [pathDifferences 0 data.block0, pathDifferences 0 data.block1,
      pathDifferences 0 data.block2,
      pathDifferences 0 data.block3].flatten.map
        (fun difference => difference + q)
  let tailDifferences := consecutiveAbsDifferences values
  have differencesMoved :
      (coreDifferences ++ [q + d + 10] ++ [q] ++ tailDifferences).Perm
        (tailDifferences ++ [q] ++ coreDifferences ++ [q + d + 10]) := by
    have moveTail :
        ((coreDifferences ++ [q + d + 10] ++ [q]) ++
            tailDifferences).Perm
          (tailDifferences ++
            (coreDifferences ++ [q + d + 10] ++ [q])) :=
      List.perm_append_comm
    have moveSeam :
        (coreDifferences ++ [q + d + 10] ++ [q]).Perm
          ([q] ++ coreDifferences ++ [q + d + 10]) := by
      simpa [List.append_assoc] using
        (List.perm_append_comm
          (l₁ := coreDifferences ++ [q + d + 10]) (l₂ := [q]))
    have moved := moveTail.trans (moveSeam.append_left tailDifferences)
    simpa only [List.append_assoc] using moved
  have componentPerm :
      (tailDifferences ++ [q] ++ coreDifferences ++ [q + d + 10]).Perm
        (canonicalRange 1 (q - 1) ++ [q] ++
          canonicalRange (q + 1) (d + 9) ++ [q + d + 10]) := by
    have seamRefl : [q].Perm [q] := List.Perm.refl _
    have rootRefl : [q + d + 10].Perm [q + d + 10] := List.Perm.refl _
    have assembled := ((tailPerm.append seamRefl).append coreRaisedPerm).append
      rootRefl
    simpa [coreDifferences, tailDifferences, List.append_assoc] using assembled
  have differencesTarget :
      canonicalRange 1 (q - 1) ++ [q] ++
          canonicalRange (q + 1) (d + 9) ++ [q + d + 10] =
        canonicalRange 1 (q + d + 10) := by
    have qPositive : 1 ≤ q := by
      cases q with
      | zero =>
          have valuesEmpty : values = [] := by
            exact List.eq_nil_of_length_eq_zero valuesLength
          rw [valuesEmpty] at tail
          simp [IsInteriorEndpointGracefulPermutation] at tail
      | succ predecessor => omega
    have lowJoined := canonicalRange_append 1 (q - 1) 1
    have lowIdentity :
        canonicalRange 1 (q - 1) ++ [q] = canonicalRange 1 q := by
      have singleton : canonicalRange q 1 = [q] := by
        simp [canonicalRange]
      rw [← singleton]
      simpa only [show 1 + (q - 1) = q by omega,
        show q - 1 + 1 = q by omega] using lowJoined
    have middleJoined := canonicalRange_append 1 q (d + 9)
    have middleIdentity :
        canonicalRange 1 q ++ canonicalRange (q + 1) (d + 9) =
          canonicalRange 1 (q + d + 9) := by
      simpa [Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using middleJoined
    have rootJoined := canonicalRange_append 1 (q + d + 9) 1
    have rootIdentity :
        canonicalRange 1 (q + d + 9) ++ [q + d + 10] =
          canonicalRange 1 (q + d + 10) := by
      have singleton : canonicalRange (q + d + 10) 1 = [q + d + 10] := by
        simp [canonicalRange]
      rw [← singleton]
      simpa only [show 1 + (q + d + 9) = q + d + 10 by omega,
        show q + d + 9 + 1 = q + d + 10 by omega] using rootJoined
    calc
      canonicalRange 1 (q - 1) ++ [q] ++
            canonicalRange (q + 1) (d + 9) ++ [q + d + 10] =
          (canonicalRange 1 (q - 1) ++ [q]) ++
            canonicalRange (q + 1) (d + 9) ++ [q + d + 10] := by
              simp [List.append_assoc]
      _ = canonicalRange 1 q ++ canonicalRange (q + 1) (d + 9) ++
            [q + d + 10] := by rw [lowIdentity]
      _ = canonicalRange 1 (q + d + 9) ++ [q + d + 10] := by
            rw [middleIdentity]
      _ = canonicalRange 1 (q + d + 10) := rootIdentity
  have differencesPerm :
      [pathDifferences 0 block0, pathDifferences 0 block1,
        pathDifferences 0 block2, pathDifferences 0 block3,
        pathDifferences 0 block4].flatten.Perm
          (canonicalRange 1 spider.edgeCount) := by
    have sourceShape :
        [pathDifferences 0 block0, pathDifferences 0 block1,
          pathDifferences 0 block2, pathDifferences 0 block3,
          pathDifferences 0 block4].flatten =
        coreDifferences ++ [q + d + 10] ++ [q] ++ tailDifferences := by
      rw [difference0, difference1, difference2, difference3,
        block4Differences]
      simp [coreDifferences, tailDifferences, List.append_assoc]
    rw [sourceShape]
    have assembled := differencesMoved.trans componentPerm
    rw [differencesTarget] at assembled
    have edgeCount : spider.edgeCount = q + d + 10 := by
      simp [spider]
      omega
    rw [edgeCount]
    exact assembled
  simpa [terminalThreeAlphaCertificate, spider, block0, block1, block2,
    block3, block4] using
    fiveBlockCertificate_hubZero spider block0 block1 block2 block3 block4
      length0 length1 length2 length3 length4 labelsPerm differencesPerm

/-- The endpoint demanded by the reviewed seam-five bridge. -/
def terminalThreeAlphaEndpoint (d : Nat) : Nat :=
  d + 6 - d / 2

/-- The first `n` at which the family-based large branch is invoked. -/
def terminalThreeAlphaThreshold (d : Nat) : Nat :=
  (d + 1) / 2 + 8

theorem terminalThreeAlphaEndpoint_eq_ceiling_add_six
    (d : Nat) :
    terminalThreeAlphaEndpoint d = (d + 1) / 2 + 6 := by
  simp [terminalThreeAlphaEndpoint]
  omega

/-- Exact specialization of the local bridge to the all-residue core. -/
theorem terminalA0A1A2Three_dGe7_of_endpointWitness
    (d n : Nat) (lower : 7 ≤ d) (ordered : d ≤ n)
    {values : List Nat}
    (tail : IsInteriorEndpointGracefulPermutation (n - 1)
      (terminalThreeAlphaEndpoint d) values) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful
        (terminalA0A1A2ThreeSpider d n (by omega) ordered) certificate := by
  let q := n - 1
  let cut := 3 + d / 2
  let data := terminalThreeAlphaCore_allData d lower
  have qReconstruct : q + 1 = n := by
    simp [q]
    omega
  have endpointIdentity : d + 9 - cut = terminalThreeAlphaEndpoint d := by
    simp [cut, terminalThreeAlphaEndpoint]
    omega
  have tailAtCut :
      IsInteriorEndpointGracefulPermutation q (d + 9 - cut) values := by
    simpa [q, endpointIdentity] using tail
  have assembled := terminalThreeAlphaCore_to_hubZero d cut q
    (by omega) (by simpa [qReconstruct] using ordered) data tailAtCut
  refine ⟨terminalThreeAlphaCertificate d cut q data values, ?_⟩
  simpa [qReconstruct] using assembled

/-- For `d >= 7`, the threshold-and-above branch follows from the ordinary
prescribed-interior-endpoint family.  Equality at the threshold uses the
constructive reflected Walecki path, not the family premise. -/
theorem terminalA0A1A2Three_dGe7_large_of_interiorEndpointFamily
    (family : InteriorEndpointGracefulPathFamily)
    (d n : Nat) (lower : 7 ≤ d) (ordered : d ≤ n)
    (large : terminalThreeAlphaThreshold d ≤ n) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful
        (terminalA0A1A2ThreeSpider d n (by omega) ordered) certificate := by
  let q := n - 1
  let endpoint := terminalThreeAlphaEndpoint d
  have qPositive : 1 ≤ q := by simp [q]; omega
  have endpointPositive : 1 ≤ endpoint := by
    simp [endpoint, terminalThreeAlphaEndpoint]
    omega
  by_cases equality : n = terminalThreeAlphaThreshold d
  · have endpointMaximum : endpoint = q - 1 := by
      change terminalThreeAlphaEndpoint d = n - 1 - 1
      rw [terminalThreeAlphaEndpoint_eq_ceiling_add_six, equality]
      simp [terminalThreeAlphaThreshold]
    obtain ⟨values, tail⟩ := terminalThreeMaximumEndpointGraceful q qPositive
    have tailAtEndpoint :
        IsInteriorEndpointGracefulPermutation q endpoint values := by
      simpa [endpointMaximum] using tail
    exact terminalA0A1A2Three_dGe7_of_endpointWitness d n lower ordered
      (by simpa [q, endpoint] using tailAtEndpoint)
  · have endpointInterior : endpoint + 1 < q := by
      have thresholdStrict : terminalThreeAlphaThreshold d < n := by
        omega
      change terminalThreeAlphaEndpoint d + 1 < n - 1
      rw [terminalThreeAlphaEndpoint_eq_ceiling_add_six]
      simp [terminalThreeAlphaThreshold] at thresholdStrict
      omega
    obtain ⟨values, tail⟩ := family q endpoint endpointPositive
      endpointInterior
    exact terminalA0A1A2Three_dGe7_of_endpointWitness d n lower ordered
      (by simpa [q, endpoint] using tail)

/-- Sorted rows with `7 <= d` below the exact large threshold are precisely
the remaining finite-table rows. -/
theorem terminalA0A1A2Three_belowThreshold_finiteKey
    (d n : Nat) (lower : 7 ≤ d) (ordered : d ≤ n)
    (below : n < terminalThreeAlphaThreshold d) :
    TerminalA0A1A2ThreeFiniteKey d n := by
  unfold terminalThreeAlphaThreshold at below
  have upper : d ≤ 15 := by omega
  have cases : d = 7 ∨ d = 8 ∨ d = 9 ∨ d = 10 ∨ d = 11 ∨
      d = 12 ∨ d = 13 ∨ d = 14 ∨ d = 15 := by omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    simp [TerminalA0A1A2ThreeFiniteKey] <;> omega

/-- The complete bottom surface `3 <= d <= 6`, with no endpoint-family
premise. -/
theorem terminalA0A1A2Three_d3_to_d6_hubZero
    (d n : Nat) (lower : 3 ≤ d) (upper : d ≤ 6) (ordered : d ≤ n) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful
        (terminalA0A1A2ThreeSpider d n lower ordered) certificate := by
  have cases : d = 3 ∨ d = 4 ∨ d = 5 ∨ d = 6 := by omega
  rcases cases with rfl | rfl | rfl | rfl
  · by_cases finite : n ≤ 16
    · refine ⟨terminalA0A1A2ThreeFiniteCertificate 3 n, ?_⟩
      simpa using terminalA0A1A2Three_finite_hubZero 3 n (by decide)
        (by omega) (by simp [TerminalA0A1A2ThreeFiniteKey]; omega)
    · simpa using terminalA0A1A2Three_d3_large_hubZero n (by omega)
  · by_cases finite : n ≤ 16
    · refine ⟨terminalA0A1A2ThreeFiniteCertificate 4 n, ?_⟩
      simpa using terminalA0A1A2Three_finite_hubZero 4 n (by decide)
        (by omega) (by simp [TerminalA0A1A2ThreeFiniteKey]; omega)
    · simpa using terminalA0A1A2Three_d4_large_hubZero n (by omega)
  · by_cases finite : n ≤ 14
    · refine ⟨terminalA0A1A2ThreeFiniteCertificate 5 n, ?_⟩
      simpa using terminalA0A1A2Three_finite_hubZero 5 n (by decide)
        (by omega) (by simp [TerminalA0A1A2ThreeFiniteKey]; omega)
    · simpa using terminalA0A1A2Three_d5_large_hubZero n (by omega)
  · by_cases finite : n ≤ 14
    · refine ⟨terminalA0A1A2ThreeFiniteCertificate 6 n, ?_⟩
      simpa using terminalA0A1A2Three_finite_hubZero 6 n (by decide)
        (by omega) (by simp [TerminalA0A1A2ThreeFiniteKey]; omega)
    · simpa using terminalA0A1A2Three_d6_large_hubZero n (by omega)

/-- The complete sorted `(3,3,3,d,n)` face conditional on exactly the existing
prescribed-interior-endpoint path-family premise.  In particular, this theorem
does **not** assert that premise and is not an unconditional closure of the
face. -/
theorem terminalA0A1A2Three_hubZero_of_interiorEndpointFamily
    (family : InteriorEndpointGracefulPathFamily)
    (d n : Nat) (lower : 3 ≤ d) (ordered : d ≤ n) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful
        (terminalA0A1A2ThreeSpider d n lower ordered) certificate := by
  by_cases bottom : d ≤ 6
  · exact terminalA0A1A2Three_d3_to_d6_hubZero d n lower bottom ordered
  · have dLarge : 7 ≤ d := by omega
    by_cases large : terminalThreeAlphaThreshold d ≤ n
    · exact terminalA0A1A2Three_dGe7_large_of_interiorEndpointFamily
        family d n dLarge ordered large
    · have below : n < terminalThreeAlphaThreshold d := by omega
      have key := terminalA0A1A2Three_belowThreshold_finiteKey
        d n dLarge ordered below
      refine ⟨terminalA0A1A2ThreeFiniteCertificate d n, ?_⟩
      exact terminalA0A1A2Three_finite_hubZero d n lower ordered key
