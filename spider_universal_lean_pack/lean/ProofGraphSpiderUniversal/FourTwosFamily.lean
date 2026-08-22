import ProofGraphSpiderUniversal.WaleckiCuts

/-!
# Selective formalization handoff for the four-twos family

This module transcribes the retained Shan--Zhong construction for the sorted
five-arm spiders `S(2,2,2,2,L)`.  It deliberately stops short of asserting the
quantified family theorem: `fourTwos_hubZero_of_permutations` exposes the two
remaining formula-permutation obligations as hypotheses.

The concrete members at `L = 2,3,4,5` are checked below by the kernel.  This is
an additive research artifact; importing it creates no ProofGraph evidence,
status, closure, or authority.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-- The canonical sorted five-arm member `S(2,2,2,2,L)`. -/
def fourTwosSpider (L : Nat) (lower : 2 ≤ L) : FiveArmSpider where
  l0 := 2
  l1 := 2
  l2 := 2
  l3 := 2
  l4 := L
  l0_nontrivial := by decide
  l1_nontrivial := by decide
  l2_nontrivial := by decide
  l3_nontrivial := by decide
  l4_nontrivial := lower
  ordered01 := by decide
  ordered12 := by decide
  ordered23 := by decide
  ordered34 := lower

/-! The four short arms after specializing the paper construction to `s = 4`. -/

def fourTwosBlock0 (L : Nat) : List Nat :=
  if L % 2 = 0 then [L + 8, 1] else [L + 7, 1]

def fourTwosBlock1 (L : Nat) : List Nat :=
  if L % 2 = 0 then [L + 6, 3] else [L + 5, 3]

def fourTwosBlock2 (L : Nat) : List Nat :=
  if L % 2 = 0 then [L + 4, 5] else [L + 3, 5]

def fourTwosBlock3 (L : Nat) : List Nat :=
  if L % 2 = 0 then [L + 2, 7] else [L + 1, 7]

/-- The specialized long-arm formula at depth `j`, including `j = 0` for the
hub. -/
def fourTwosLongLabel (L j : Nat) : Nat :=
  let M := L + 8
  if L % 2 = 0 then
    match j % 4 with
    | 0 => j / 2
    | 1 => M - 8 - (j - 1) / 2
    | 2 => 7 + (j + 2) / 2
    | _ => M - 1 - (j - 3) / 2
  else
    match j % 4 with
    | 0 => j / 2
    | 1 => M - (j - 1) / 2
    | 2 => 7 + (j + 2) / 2
    | _ => M - 7 - (j + 1) / 2

/-- Long-arm labels at depths `1,...,L`. -/
def fourTwosBlock4 (L : Nat) : List Nat :=
  (List.range L).map (fun offset => fourTwosLongLabel L (offset + 1))

def fourTwosCertificate (L : Nat) : GracefulCertificate :=
  fiveBlockCertificate
    (fourTwosBlock0 L) (fourTwosBlock1 L) (fourTwosBlock2 L)
    (fourTwosBlock3 L) (fourTwosBlock4 L)

@[simp] theorem fourTwosBlock0_length (L : Nat) :
    (fourTwosBlock0 L).length = 2 := by
  simp only [fourTwosBlock0]
  split <;> rfl

@[simp] theorem fourTwosBlock1_length (L : Nat) :
    (fourTwosBlock1 L).length = 2 := by
  simp only [fourTwosBlock1]
  split <;> rfl

@[simp] theorem fourTwosBlock2_length (L : Nat) :
    (fourTwosBlock2 L).length = 2 := by
  simp only [fourTwosBlock2]
  split <;> rfl

@[simp] theorem fourTwosBlock3_length (L : Nat) :
    (fourTwosBlock3 L).length = 2 := by
  simp only [fourTwosBlock3]
  split <;> rfl

@[simp] theorem fourTwosBlock4_length (L : Nat) :
    (fourTwosBlock4 L).length = L := by
  simp [fourTwosBlock4]

/-- The retained generic five-block bridge discharges all graph-index and
hub-zero obligations once the two explicit permutation statements for the
paper formula are supplied.  This theorem does not discharge those two
quantified obligations. -/
theorem fourTwos_hubZero_of_permutations
    (L : Nat) (lower : 2 ≤ L)
    (labelsPerm :
      [fourTwosBlock0 L, fourTwosBlock1 L, fourTwosBlock2 L,
        fourTwosBlock3 L, fourTwosBlock4 L].flatten.Perm
          (canonicalRange 1 (fourTwosSpider L lower).edgeCount))
    (differencesPerm :
      [pathDifferences 0 (fourTwosBlock0 L),
        pathDifferences 0 (fourTwosBlock1 L),
        pathDifferences 0 (fourTwosBlock2 L),
        pathDifferences 0 (fourTwosBlock3 L),
        pathDifferences 0 (fourTwosBlock4 L)].flatten.Perm
          (canonicalRange 1 (fourTwosSpider L lower).edgeCount)) :
    IsHubZeroGraceful (fourTwosSpider L lower) (fourTwosCertificate L) := by
  exact fiveBlockCertificate_hubZero (fourTwosSpider L lower)
    (fourTwosBlock0 L) (fourTwosBlock1 L) (fourTwosBlock2 L)
    (fourTwosBlock3 L) (fourTwosBlock4 L)
    (by simp [fourTwosSpider]) (by simp [fourTwosSpider])
    (by simp [fourTwosSpider]) (by simp [fourTwosSpider])
    (by simp [fourTwosSpider]) labelsPerm differencesPerm

/-! ## Kernel-checked finite handoff points -/

theorem fourTwosCertificate_two_labels : (fourTwosCertificate 2).labels =
    [0, 10, 1, 8, 3, 6, 5, 4, 7, 2, 9] := by
  rfl

theorem fourTwos_two_hubZero : IsHubZeroGraceful
    (fourTwosSpider 2 (by decide)) (fourTwosCertificate 2) := by
  refine ⟨rfl, ?_, ?_⟩
  · exact checkExactRange_sound _ _ _ rfl
  · exact checkExactRange_sound _ _ _ rfl

theorem fourTwos_three_hubZero : IsHubZeroGraceful
    (fourTwosSpider 3 (by decide)) (fourTwosCertificate 3) := by
  refine ⟨rfl, ?_, ?_⟩
  · exact checkExactRange_sound _ _ _ rfl
  · exact checkExactRange_sound _ _ _ rfl

theorem fourTwos_four_hubZero : IsHubZeroGraceful
    (fourTwosSpider 4 (by decide)) (fourTwosCertificate 4) := by
  refine ⟨rfl, ?_, ?_⟩
  · exact checkExactRange_sound _ _ _ rfl
  · exact checkExactRange_sound _ _ _ rfl

theorem fourTwos_five_hubZero : IsHubZeroGraceful
    (fourTwosSpider 5 (by decide)) (fourTwosCertificate 5) := by
  refine ⟨rfl, ?_, ?_⟩
  · exact checkExactRange_sound _ _ _ rfl
  · exact checkExactRange_sound _ _ _ rfl

end ProofGraphSpiderUniversal
