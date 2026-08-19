import ProofGraphSpiderUniversal.EndpointSevenFamily
import ProofGraphSpiderUniversal.WaleckiCuts

/-!
# The complete `(2,2,3,3,n)` terminal long-tail family

This module formalizes the finite-crack construction retained from the
round-eleven terminal-boundary discovery.  The finite interval `4 ≤ n ≤ 18`
is checked directly from fifteen displayed certificates.  For `n ≥ 19`, a
fixed eleven-vertex crack is joined to the already-closed endpoint-seven
graceful-permutation family.

The symbolic construction is deliberately only a hub-zero certificate.  Its
five roots are not asserted to be the largest five labels.  This module makes
no residual-set, terminal-boundary exhaustion, five-arm-premise, or universal
six-arm claim.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Exact sorted family and finite base -/

/-- The exact sorted five-arm spider `(2,2,3,3,n)`, for `n ≥ 4`. -/
def terminalBoundaryLongTailSpider (n : Nat) (lower : 4 ≤ n) :
    FiveArmSpider where
  l0 := 2
  l1 := 2
  l2 := 3
  l3 := 3
  l4 := n
  l0_nontrivial := by decide
  l1_nontrivial := by decide
  l2_nontrivial := by decide
  l3_nontrivial := by decide
  l4_nontrivial := by omega
  ordered01 := by decide
  ordered12 := by decide
  ordered23 := by decide
  ordered34 := by omega

@[simp] theorem terminalBoundaryLongTailSpider_armLengths
    (n : Nat) (lower : 4 ≤ n) :
    (terminalBoundaryLongTailSpider n lower).armLengths = [2, 2, 3, 3, n] :=
  rfl

@[simp] theorem terminalBoundaryLongTailSpider_edgeCount
    (n : Nat) (lower : 4 ≤ n) :
    (terminalBoundaryLongTailSpider n lower).edgeCount = n + 10 := by
  simp [terminalBoundaryLongTailSpider, FiveArmSpider.edgeCount,
    FiveArmSpider.armLengths]
  omega

/-- The fifteen complete certificates displayed for `4 ≤ n ≤ 18`. -/
def terminalBoundaryLongTailSmallCertificate : Nat → GracefulCertificate
  | 4 => ⟨[0, 12, 8, 10, 1, 14, 9, 2, 11, 3, 6, 13, 7, 5, 4]⟩
  | 5 => ⟨[0, 15, 9, 13, 8, 12, 4, 3, 11, 1, 10,
      14, 7, 5, 2, 6]⟩
  | 6 => ⟨[0, 16, 10, 15, 8, 14, 9, 7, 13, 5, 4,
      12, 1, 11, 2, 6, 3]⟩
  | 7 => ⟨[0, 15, 10, 14, 5, 17, 11, 3, 16, 9, 6,
      13, 1, 12, 2, 4, 8, 7]⟩
  | 8 => ⟨[0, 18, 11, 16, 10, 17, 9, 4, 15, 6, 7,
      14, 1, 13, 2, 12, 8, 5, 3]⟩
  | 9 => ⟨[0, 19, 12, 18, 10, 17, 11, 8, 16, 7, 6,
      15, 1, 14, 2, 13, 3, 5, 9, 4]⟩
  | 10 => ⟨[0, 18, 12, 17, 7, 20, 13, 4, 19, 11, 10,
      16, 1, 15, 2, 14, 3, 8, 6, 9, 5]⟩
  | 11 => ⟨[0, 21, 13, 18, 8, 20, 11, 6, 19, 12, 9,
      17, 1, 16, 2, 15, 3, 14, 10, 4, 5, 7]⟩
  | 12 => ⟨[0, 22, 14, 20, 13, 21, 12, 6, 19, 9, 11,
      18, 1, 17, 2, 16, 3, 15, 4, 8, 7, 10, 5]⟩
  | 13 => ⟨[0, 22, 13, 21, 14, 23, 15, 5, 20, 9, 12,
      19, 1, 18, 2, 17, 3, 16, 4, 10, 8, 7, 11, 6]⟩
  | 14 => ⟨[0, 24, 15, 22, 14, 23, 13, 7, 21, 10, 9,
      20, 1, 19, 2, 18, 3, 17, 4, 16, 12, 5, 8, 6, 11]⟩
  | 15 => ⟨[0, 25, 16, 23, 15, 24, 14, 10, 22, 11, 9,
      21, 1, 20, 2, 19, 3, 18, 4, 17, 5, 8, 7, 12, 6, 13]⟩
  | 16 => ⟨[0, 24, 16, 23, 11, 26, 17, 6, 25, 15, 12,
      22, 1, 21, 2, 20, 3, 19, 4, 18, 5, 10, 8, 9, 13, 7, 14]⟩
  | 17 => ⟨[0, 27, 17, 26, 15, 25, 16, 11, 24, 12, 9,
      23, 1, 22, 2, 21, 3, 20, 4, 19, 5, 18, 14, 6, 13, 7, 8, 10]⟩
  | 18 => ⟨[0, 28, 18, 26, 17, 27, 16, 12, 25, 13, 10,
      24, 1, 23, 2, 22, 3, 21, 4, 20, 5, 19, 6, 11, 9, 8, 14, 7, 15]⟩
  | _ => ⟨[]⟩

private theorem terminalBoundaryLongTail_small4 :
    IsHubZeroGraceful (terminalBoundaryLongTailSpider 4 (by decide))
      (terminalBoundaryLongTailSmallCertificate 4) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalBoundaryLongTail_small5 :
    IsHubZeroGraceful (terminalBoundaryLongTailSpider 5 (by decide))
      (terminalBoundaryLongTailSmallCertificate 5) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalBoundaryLongTail_small6 :
    IsHubZeroGraceful (terminalBoundaryLongTailSpider 6 (by decide))
      (terminalBoundaryLongTailSmallCertificate 6) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalBoundaryLongTail_small7 :
    IsHubZeroGraceful (terminalBoundaryLongTailSpider 7 (by decide))
      (terminalBoundaryLongTailSmallCertificate 7) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalBoundaryLongTail_small8 :
    IsHubZeroGraceful (terminalBoundaryLongTailSpider 8 (by decide))
      (terminalBoundaryLongTailSmallCertificate 8) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalBoundaryLongTail_small9 :
    IsHubZeroGraceful (terminalBoundaryLongTailSpider 9 (by decide))
      (terminalBoundaryLongTailSmallCertificate 9) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalBoundaryLongTail_small10 :
    IsHubZeroGraceful (terminalBoundaryLongTailSpider 10 (by decide))
      (terminalBoundaryLongTailSmallCertificate 10) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalBoundaryLongTail_small11 :
    IsHubZeroGraceful (terminalBoundaryLongTailSpider 11 (by decide))
      (terminalBoundaryLongTailSmallCertificate 11) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalBoundaryLongTail_small12 :
    IsHubZeroGraceful (terminalBoundaryLongTailSpider 12 (by decide))
      (terminalBoundaryLongTailSmallCertificate 12) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalBoundaryLongTail_small13 :
    IsHubZeroGraceful (terminalBoundaryLongTailSpider 13 (by decide))
      (terminalBoundaryLongTailSmallCertificate 13) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalBoundaryLongTail_small14 :
    IsHubZeroGraceful (terminalBoundaryLongTailSpider 14 (by decide))
      (terminalBoundaryLongTailSmallCertificate 14) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalBoundaryLongTail_small15 :
    IsHubZeroGraceful (terminalBoundaryLongTailSpider 15 (by decide))
      (terminalBoundaryLongTailSmallCertificate 15) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalBoundaryLongTail_small16 :
    IsHubZeroGraceful (terminalBoundaryLongTailSpider 16 (by decide))
      (terminalBoundaryLongTailSmallCertificate 16) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalBoundaryLongTail_small17 :
    IsHubZeroGraceful (terminalBoundaryLongTailSpider 17 (by decide))
      (terminalBoundaryLongTailSmallCertificate 17) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalBoundaryLongTail_small18 :
    IsHubZeroGraceful (terminalBoundaryLongTailSpider 18 (by decide))
      (terminalBoundaryLongTailSmallCertificate 18) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

/-- Direct kernel checks for all fifteen finite certificates. -/
theorem terminalBoundaryLongTail_small_hubZero
    (n : Nat) (lower : 4 ≤ n) (upper : n ≤ 18) :
    IsHubZeroGraceful (terminalBoundaryLongTailSpider n lower)
      (terminalBoundaryLongTailSmallCertificate n) := by
  have cases :
      n = 4 ∨ n = 5 ∨ n = 6 ∨ n = 7 ∨ n = 8 ∨ n = 9 ∨
      n = 10 ∨ n = 11 ∨ n = 12 ∨ n = 13 ∨ n = 14 ∨
      n = 15 ∨ n = 16 ∨ n = 17 ∨ n = 18 := by
    omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · exact terminalBoundaryLongTail_small4
  · exact terminalBoundaryLongTail_small5
  · exact terminalBoundaryLongTail_small6
  · exact terminalBoundaryLongTail_small7
  · exact terminalBoundaryLongTail_small8
  · exact terminalBoundaryLongTail_small9
  · exact terminalBoundaryLongTail_small10
  · exact terminalBoundaryLongTail_small11
  · exact terminalBoundaryLongTail_small12
  · exact terminalBoundaryLongTail_small13
  · exact terminalBoundaryLongTail_small14
  · exact terminalBoundaryLongTail_small15
  · exact terminalBoundaryLongTail_small16
  · exact terminalBoundaryLongTail_small17
  · exact terminalBoundaryLongTail_small18

/-! ## Symbolic eleven-vertex crack -/

/-- Translate an endpoint-seven permutation onto the tail interval. -/
def terminalBoundaryLongTailTranslate (values : List Nat) : List Nat :=
  values.map (fun value => value + 10)

def terminalBoundaryLongTailBlock0 (q : Nat) : List Nat :=
  [q + 21, 1]

def terminalBoundaryLongTailBlock1 (q : Nat) : List Nat :=
  [q + 15, 3]

def terminalBoundaryLongTailBlock2 (q : Nat) : List Nat :=
  [q + 16, 5, q + 18]

def terminalBoundaryLongTailBlock3 (q : Nat) : List Nat :=
  [q + 19, 2, q + 20]

/-- The eleven fixed vertices on the long arm before its translated tail. -/
def terminalBoundaryLongTailPrefix (q : Nat) : List Nat :=
  [q + 14, 4, q + 13, 6, q + 12, 7,
    q + 11, 8, q + 10, 9, q + 17]

def terminalBoundaryLongTailBlock4 (q : Nat) (values : List Nat) :
    List Nat :=
  terminalBoundaryLongTailPrefix q ++
    terminalBoundaryLongTailTranslate values

/-- The deterministic hub-first certificate produced by the finite crack. -/
def terminalBoundaryLongTailLargeCertificate (q : Nat)
    (values : List Nat) : GracefulCertificate :=
  fiveBlockCertificate
    (terminalBoundaryLongTailBlock0 q)
    (terminalBoundaryLongTailBlock1 q)
    (terminalBoundaryLongTailBlock2 q)
    (terminalBoundaryLongTailBlock3 q)
    (terminalBoundaryLongTailBlock4 q values)

/-- The fixed crack labels are exactly the nine low and twelve high labels. -/
theorem terminalBoundaryLongTail_fixedLabels_perm (q : Nat) (_lower : 8 ≤ q) :
    (terminalBoundaryLongTailBlock0 q ++
      terminalBoundaryLongTailBlock1 q ++
      terminalBoundaryLongTailBlock2 q ++
      terminalBoundaryLongTailBlock3 q ++
      terminalBoundaryLongTailPrefix q).Perm
        (canonicalRange 1 9 ++ canonicalRange (q + 10) 12) := by
  change
    [q + 21, 1, q + 15, 3, q + 16, 5, q + 18,
      q + 19, 2, q + 20, q + 14, 4, q + 13, 6,
      q + 12, 7, q + 11, 8, q + 10, 9, q + 17].Perm
    ([1, 2, 3, 4, 5, 6, 7, 8, 9] ++
      [q + 10, q + 10 + 1, q + 10 + 2, q + 10 + 3,
        q + 10 + 4, q + 10 + 5, q + 10 + 6, q + 10 + 7,
        q + 10 + 8, q + 10 + 9, q + 10 + 10, q + 10 + 11])
  let decode : Sum Nat Nat → Nat
    | .inl low => low
    | .inr offset => q + offset
  have pattern :
      [Sum.inr 21, Sum.inl 1, Sum.inr 15, Sum.inl 3,
        Sum.inr 16, Sum.inl 5, Sum.inr 18, Sum.inr 19,
        Sum.inl 2, Sum.inr 20, Sum.inr 14, Sum.inl 4,
        Sum.inr 13, Sum.inl 6, Sum.inr 12, Sum.inl 7,
        Sum.inr 11, Sum.inl 8, Sum.inr 10, Sum.inl 9,
        Sum.inr 17].Perm
      [Sum.inl 1, Sum.inl 2, Sum.inl 3, Sum.inl 4,
        Sum.inl 5, Sum.inl 6, Sum.inl 7, Sum.inl 8, Sum.inl 9,
        Sum.inr 10, Sum.inr 11, Sum.inr 12, Sum.inr 13,
        Sum.inr 14, Sum.inr 15, Sum.inr 16, Sum.inr 17,
        Sum.inr 18, Sum.inr 19, Sum.inr 20, Sum.inr 21] := by
    decide
  have mapped := pattern.map decode
  simpa [decode] using mapped

theorem terminalBoundaryLongTailTranslate_labels
    {q : Nat} {values : List Nat}
    (labelsExact : ExactRange values 0 q) :
    ExactRange (terminalBoundaryLongTailTranslate values) 10 q := by
  have mapped := (exactRange_perm_canonical labelsExact).map
    (fun value => value + 10)
  rw [canonicalRange_map_add] at mapped
  have permutation :
      (terminalBoundaryLongTailTranslate values).Perm
        (canonicalRange 10 q) := by
    simpa [terminalBoundaryLongTailTranslate, Nat.add_comm] using mapped
  exact exactRange_iff_perm_canonical.mpr permutation

theorem terminalBoundaryLongTailTranslate_differences (values : List Nat) :
    consecutiveAbsDifferences (terminalBoundaryLongTailTranslate values) =
      consecutiveAbsDifferences values := by
  exact consecutiveAbsDifferences_map_add 10 values

theorem terminalBoundaryLongTailTranslate_head
    {values : List Nat} (head : values.head? = some 7) :
    (terminalBoundaryLongTailTranslate values).head? = some 17 := by
  cases values with
  | nil => simp at head
  | cons first rest =>
      simp only [List.head?_cons, Option.some.injEq] at head
      subst first
      simp [terminalBoundaryLongTailTranslate]

private theorem terminalBoundaryPathDifferences_append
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
          rw [List.getLast?_cons]
          rw [endpointIdentity]
          simp [consecutiveAbsDifferencesFrom,
            consecutiveAbsDifferences, List.append_assoc]

/-- All fixed crack differences, including the seam into the tail. -/
def terminalBoundaryLongTailFixedDifferences (q : Nat) : List Nat :=
  [q + 21, q + 20, q + 15, q + 12, q + 16, q + 11,
    q + 13, q + 19, q + 17, q + 18, q + 14, q + 10,
    q + 9, q + 7, q + 6, q + 5, q + 4, q + 3,
    q + 2, q + 1, q + 8, q]

theorem terminalBoundaryLongTail_fixedDifferences_perm (q : Nat) :
    (terminalBoundaryLongTailFixedDifferences q).Perm
      (canonicalRange q 22) := by
  change
    [q + 21, q + 20, q + 15, q + 12, q + 16, q + 11,
      q + 13, q + 19, q + 17, q + 18, q + 14, q + 10,
      q + 9, q + 7, q + 6, q + 5, q + 4, q + 3,
      q + 2, q + 1, q + 8, q].Perm
    [q, q + 1, q + 2, q + 3, q + 4, q + 5, q + 6,
      q + 7, q + 8, q + 9, q + 10, q + 11, q + 12,
      q + 13, q + 14, q + 15, q + 16, q + 17,
      q + 18, q + 19, q + 20, q + 21]
  have offsets :
      [21, 20, 15, 12, 16, 11, 13, 19, 17, 18, 14,
        10, 9, 7, 6, 5, 4, 3, 2, 1, 8, 0].Perm
      [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
        13, 14, 15, 16, 17, 18, 19, 20, 21] := by
    decide
  have mapped := offsets.map (fun offset => q + offset)
  simpa using mapped

theorem terminalBoundaryLongTail_pathDifferences
    (q : Nat) {values : List Nat}
    (head : values.head? = some 7) :
    [pathDifferences 0 (terminalBoundaryLongTailBlock0 q),
      pathDifferences 0 (terminalBoundaryLongTailBlock1 q),
      pathDifferences 0 (terminalBoundaryLongTailBlock2 q),
      pathDifferences 0 (terminalBoundaryLongTailBlock3 q),
      pathDifferences 0 (terminalBoundaryLongTailBlock4 q values)].flatten =
        terminalBoundaryLongTailFixedDifferences q ++
          consecutiveAbsDifferences values := by
  have translatedHead := terminalBoundaryLongTailTranslate_head head
  have prefixLast :
      (terminalBoundaryLongTailPrefix q).getLast? = some (q + 17) := by
    simp [terminalBoundaryLongTailPrefix]
  have appended := terminalBoundaryPathDifferences_append
    (previous := 0) prefixLast translatedHead
  have seam : absDiff (q + 17) 17 = q := by
    simp [absDiff]
  rw [seam] at appended
  rw [terminalBoundaryLongTailTranslate_differences] at appended
  simp only [terminalBoundaryLongTailBlock4]
  rw [appended]
  simp [terminalBoundaryLongTailBlock0, terminalBoundaryLongTailBlock1,
    terminalBoundaryLongTailBlock2, terminalBoundaryLongTailBlock3,
    terminalBoundaryLongTailPrefix, terminalBoundaryLongTailFixedDifferences,
    pathDifferences, absDiff]
  all_goals omega

/-! ## Generic crack bridge and closed family -/

/--
The symbolic finite-crack bridge.  An endpoint-seven graceful permutation of
length `q ≥ 8` yields a hub-zero certificate for `(2,2,3,3,q+11)`.
-/
theorem terminalBoundaryLongTail_of_endpointSeven
    (q : Nat) (lower : 8 ≤ q) {values : List Nat}
    (tail : IsEndpointSevenGracefulPermutation q values) :
    IsHubZeroGraceful
      (terminalBoundaryLongTailSpider (q + 11) (by omega))
      (terminalBoundaryLongTailLargeCertificate q values) := by
  let spider := terminalBoundaryLongTailSpider (q + 11) (by omega)
  let block0 := terminalBoundaryLongTailBlock0 q
  let block1 := terminalBoundaryLongTailBlock1 q
  let block2 := terminalBoundaryLongTailBlock2 q
  let block3 := terminalBoundaryLongTailBlock3 q
  let block4 := terminalBoundaryLongTailBlock4 q values
  have valuesLength : values.length = q := tail.2.1.1
  have length0 : block0.length = spider.l0 := by
    simp [block0, spider, terminalBoundaryLongTailBlock0,
      terminalBoundaryLongTailSpider]
  have length1 : block1.length = spider.l1 := by
    simp [block1, spider, terminalBoundaryLongTailBlock1,
      terminalBoundaryLongTailSpider]
  have length2 : block2.length = spider.l2 := by
    simp [block2, spider, terminalBoundaryLongTailBlock2,
      terminalBoundaryLongTailSpider]
  have length3 : block3.length = spider.l3 := by
    simp [block3, spider, terminalBoundaryLongTailBlock3,
      terminalBoundaryLongTailSpider]
  have length4 : block4.length = spider.l4 := by
    simp [block4, spider, terminalBoundaryLongTailBlock4,
      terminalBoundaryLongTailPrefix, terminalBoundaryLongTailTranslate,
      terminalBoundaryLongTailSpider, valuesLength]
  have translatedExact := terminalBoundaryLongTailTranslate_labels tail.2.1
  have translatedPermutation := exactRange_perm_canonical translatedExact
  have fixedPermutation := terminalBoundaryLongTail_fixedLabels_perm q lower
  have labelsSeparated := fixedPermutation.append translatedPermutation
  let low := canonicalRange 1 9
  let middle := canonicalRange 10 q
  let high := canonicalRange (q + 10) 12
  have labelsReordered :
      (low ++ high ++ middle).Perm (low ++ middle ++ high) := by
    have moved : (high ++ middle).Perm (middle ++ high) :=
      List.perm_append_comm
    simpa [List.append_assoc] using moved.append_left low
  have lowMiddle : low ++ middle = canonicalRange 1 (9 + q) := by
    simpa [low, middle] using canonicalRange_append 1 9 q
  have allLabels :
      low ++ middle ++ high = canonicalRange 1 (q + 21) := by
    rw [lowMiddle]
    have joined := canonicalRange_append 1 (9 + q) 12
    simpa [high, Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using joined
  have labelsPerm :
      [block0, block1, block2, block3, block4].flatten.Perm
        (canonicalRange 1 spider.edgeCount) := by
    have sourceShape :
        [block0, block1, block2, block3, block4].flatten =
          (terminalBoundaryLongTailBlock0 q ++
            terminalBoundaryLongTailBlock1 q ++
            terminalBoundaryLongTailBlock2 q ++
            terminalBoundaryLongTailBlock3 q ++
            terminalBoundaryLongTailPrefix q) ++
              terminalBoundaryLongTailTranslate values := by
      simp [block0, block1, block2, block3, block4,
        terminalBoundaryLongTailBlock4, List.append_assoc]
    rw [sourceShape]
    have separated :
        ((terminalBoundaryLongTailBlock0 q ++
            terminalBoundaryLongTailBlock1 q ++
            terminalBoundaryLongTailBlock2 q ++
            terminalBoundaryLongTailBlock3 q ++
            terminalBoundaryLongTailPrefix q) ++
          terminalBoundaryLongTailTranslate values).Perm
            (low ++ high ++ middle) := by
      simpa [low, middle, high, List.append_assoc] using labelsSeparated
    have complete := separated.trans labelsReordered
    rw [allLabels] at complete
    simpa [spider] using complete
  have pathShape := terminalBoundaryLongTail_pathDifferences q tail.1
  have fixedDifferences := terminalBoundaryLongTail_fixedDifferences_perm q
  have tailDifferences := exactRange_perm_canonical tail.2.2
  have differencesSeparated := fixedDifferences.append tailDifferences
  have differencesReordered :
      (canonicalRange q 22 ++ canonicalRange 1 (q - 1)).Perm
        (canonicalRange 1 (q - 1) ++ canonicalRange q 22) :=
    List.perm_append_comm
  have allDifferences :
      canonicalRange 1 (q - 1) ++ canonicalRange q 22 =
        canonicalRange 1 (q + 21) := by
    have joined := canonicalRange_append 1 (q - 1) 22
    have start : 1 + (q - 1) = q := by omega
    have count : q - 1 + 22 = q + 21 := by omega
    rw [start, count] at joined
    exact joined
  have differencesPerm :
      [pathDifferences 0 block0, pathDifferences 0 block1,
        pathDifferences 0 block2, pathDifferences 0 block3,
        pathDifferences 0 block4].flatten.Perm
          (canonicalRange 1 spider.edgeCount) := by
    have sourceShape :
        [pathDifferences 0 block0, pathDifferences 0 block1,
          pathDifferences 0 block2, pathDifferences 0 block3,
          pathDifferences 0 block4].flatten =
            terminalBoundaryLongTailFixedDifferences q ++
              consecutiveAbsDifferences values := by
      simpa [block0, block1, block2, block3, block4] using pathShape
    rw [sourceShape]
    have complete := differencesSeparated.trans differencesReordered
    rw [allDifferences] at complete
    simpa [spider] using complete
  simpa [spider, terminalBoundaryLongTailLargeCertificate, block0, block1,
    block2, block3, block4] using
    fiveBlockCertificate_hubZero spider block0 block1 block2 block3 block4
      length0 length1 length2 length3 length4 labelsPerm differencesPerm

/-- Every large member uses the already-closed endpoint-seven family. -/
theorem terminalBoundaryLongTail_large_hubZero
    (n : Nat) (lower : 19 ≤ n) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (terminalBoundaryLongTailSpider n (by omega))
        certificate := by
  let q := n - 11
  have qLower : 8 ≤ q := by
    simp [q]
    omega
  obtain ⟨values, tail⟩ := endpointSevenGracefulFamily_closed q qLower
  have decomposition : q + 11 = n := by
    simp [q]
    omega
  refine ⟨terminalBoundaryLongTailLargeCertificate q values, ?_⟩
  have constructed :=
    terminalBoundaryLongTail_of_endpointSeven q qLower tail
  simpa [decomposition] using constructed

/-- The seam case `n=19`, explicitly obtained from endpoint-seven length 8. -/
theorem terminalBoundaryLongTail_nineteen_hubZero :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (terminalBoundaryLongTailSpider 19 (by decide))
        certificate := by
  obtain ⟨values, tail⟩ := endpointSevenGracefulFamily_closed 8 (by decide)
  exact ⟨terminalBoundaryLongTailLargeCertificate 8 values,
    terminalBoundaryLongTail_of_endpointSeven 8 (by decide) tail⟩

/-- Hub-zero closure of the exact family `(2,2,3,3,n)` for every `n ≥ 4`. -/
theorem terminalBoundaryLongTail_hubZero
    (n : Nat) (lower : 4 ≤ n) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (terminalBoundaryLongTailSpider n lower) certificate := by
  by_cases small : n ≤ 18
  · exact ⟨terminalBoundaryLongTailSmallCertificate n,
      terminalBoundaryLongTail_small_hubZero n lower small⟩
  have large : 19 ≤ n := by omega
  simpa using terminalBoundaryLongTail_large_hubZero n large

end ProofGraphSpiderUniversal
