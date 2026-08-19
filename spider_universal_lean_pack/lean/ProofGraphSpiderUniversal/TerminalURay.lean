import ProofGraphSpiderUniversal.EndpointSevenFamily
import ProofGraphSpiderUniversal.WaleckiCuts

/-!
# The complete `U_n=(2,2,3,4,n)` terminal ray

This module formalizes the finite-crack construction retained from the
round-fifteen terminal-ray discovery.  The finite interval `4 ≤ n ≤ 18`
is checked directly from fifteen displayed certificates.  For `n ≥ 19`, a
fixed eleven-vertex crack is joined to the already-closed endpoint-seven
graceful-permutation family.

The symbolic construction is deliberately only a hub-zero certificate.  Its
five roots are not asserted to be the largest five labels.  This module makes
no residual-set, terminal-ray exhaustion, five-arm-premise, or universal
six-arm claim.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Exact sorted family and finite base -/

/-- The exact sorted five-arm spider `U_n=(2,2,3,4,n)`, for `n ≥ 4`. -/
def terminalURaySpider (n : Nat) (lower : 4 ≤ n) :
    FiveArmSpider where
  l0 := 2
  l1 := 2
  l2 := 3
  l3 := 4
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

@[simp] theorem terminalURaySpider_armLengths
    (n : Nat) (lower : 4 ≤ n) :
    (terminalURaySpider n lower).armLengths = [2, 2, 3, 4, n] :=
  rfl

@[simp] theorem terminalURaySpider_edgeCount
    (n : Nat) (lower : 4 ≤ n) :
    (terminalURaySpider n lower).edgeCount = n + 11 := by
  simp [terminalURaySpider, FiveArmSpider.edgeCount,
    FiveArmSpider.armLengths]
  omega

/-- The fifteen complete certificates displayed for `4 ≤ n ≤ 18`. -/
def terminalURaySmallCertificate : Nat → GracefulCertificate
  | 4 => ⟨[0, 15, 9, 12, 4, 11, 1, 10, 14, 7, 6, 2,
      13, 8, 5, 3]⟩
  | 5 => ⟨[0, 16, 10, 14, 9, 13, 5, 4, 12, 1, 11, 2,
      15, 8, 6, 3, 7]⟩
  | 6 => ⟨[0, 16, 9, 15, 10, 17, 11, 3, 13, 1, 12, 2,
      14, 5, 6, 8, 4, 7]⟩
  | 7 => ⟨[0, 18, 11, 16, 10, 15, 6, 5, 17, 9, 7, 4,
      14, 1, 13, 2, 12, 8, 3]⟩
  | 8 => ⟨[0, 19, 12, 17, 11, 18, 10, 6, 16, 7, 5, 8,
      15, 1, 14, 2, 13, 3, 4, 9]⟩
  | 9 => ⟨[0, 19, 11, 18, 12, 17, 7, 10, 20, 13, 4, 6,
      16, 1, 15, 2, 14, 3, 8, 9, 5]⟩
  | 10 => ⟨[0, 21, 13, 18, 8, 20, 11, 6, 19, 12, 9, 7,
      17, 1, 16, 2, 15, 3, 14, 10, 4, 5]⟩
  | 11 => ⟨[0, 20, 13, 19, 9, 21, 12, 6, 22, 14, 11, 7,
      18, 1, 17, 2, 16, 3, 15, 4, 5, 10, 8]⟩
  | 12 => ⟨[0, 22, 13, 21, 14, 23, 15, 5, 20, 9, 11, 6,
      19, 1, 18, 2, 17, 3, 16, 4, 10, 7, 8, 12]⟩
  | 13 => ⟨[0, 24, 15, 22, 14, 23, 13, 8, 21, 10, 7, 6,
      20, 1, 19, 2, 18, 3, 17, 4, 16, 12, 5, 11, 9]⟩
  | 14 => ⟨[0, 25, 16, 23, 15, 24, 14, 10, 22, 11, 8, 9,
      21, 1, 20, 2, 19, 3, 18, 4, 17, 5, 7, 12, 6, 13]⟩
  | 15 => ⟨[0, 25, 15, 24, 16, 23, 11, 10, 26, 17, 6, 12,
      22, 1, 21, 2, 20, 3, 19, 4, 18, 5, 8, 13, 9, 7, 14]⟩
  | 16 => ⟨[0, 27, 17, 25, 16, 26, 15, 10, 24, 12, 11, 8,
      23, 1, 22, 2, 21, 3, 20, 4, 19, 5, 18, 14, 6, 13, 7, 9]⟩
  | 17 => ⟨[0, 28, 18, 26, 17, 27, 16, 11, 25, 13, 12, 9,
      24, 1, 23, 2, 22, 3, 21, 4, 20, 5, 19, 6, 10, 8, 14, 7, 15]⟩
  | 18 => ⟨[0, 28, 17, 27, 18, 26, 13, 10, 29, 19, 7, 14,
      25, 1, 24, 2, 23, 3, 22, 4, 21, 5, 20, 6, 11, 9, 15, 16, 8, 12]⟩
  | _ => ⟨[]⟩

private theorem terminalURay_small4 :
    IsHubZeroGraceful (terminalURaySpider 4 (by decide))
      (terminalURaySmallCertificate 4) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalURay_small5 :
    IsHubZeroGraceful (terminalURaySpider 5 (by decide))
      (terminalURaySmallCertificate 5) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalURay_small6 :
    IsHubZeroGraceful (terminalURaySpider 6 (by decide))
      (terminalURaySmallCertificate 6) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalURay_small7 :
    IsHubZeroGraceful (terminalURaySpider 7 (by decide))
      (terminalURaySmallCertificate 7) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalURay_small8 :
    IsHubZeroGraceful (terminalURaySpider 8 (by decide))
      (terminalURaySmallCertificate 8) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalURay_small9 :
    IsHubZeroGraceful (terminalURaySpider 9 (by decide))
      (terminalURaySmallCertificate 9) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalURay_small10 :
    IsHubZeroGraceful (terminalURaySpider 10 (by decide))
      (terminalURaySmallCertificate 10) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalURay_small11 :
    IsHubZeroGraceful (terminalURaySpider 11 (by decide))
      (terminalURaySmallCertificate 11) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalURay_small12 :
    IsHubZeroGraceful (terminalURaySpider 12 (by decide))
      (terminalURaySmallCertificate 12) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalURay_small13 :
    IsHubZeroGraceful (terminalURaySpider 13 (by decide))
      (terminalURaySmallCertificate 13) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalURay_small14 :
    IsHubZeroGraceful (terminalURaySpider 14 (by decide))
      (terminalURaySmallCertificate 14) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalURay_small15 :
    IsHubZeroGraceful (terminalURaySpider 15 (by decide))
      (terminalURaySmallCertificate 15) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalURay_small16 :
    IsHubZeroGraceful (terminalURaySpider 16 (by decide))
      (terminalURaySmallCertificate 16) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalURay_small17 :
    IsHubZeroGraceful (terminalURaySpider 17 (by decide))
      (terminalURaySmallCertificate 17) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

private theorem terminalURay_small18 :
    IsHubZeroGraceful (terminalURaySpider 18 (by decide))
      (terminalURaySmallCertificate 18) := by
  exact ⟨rfl, checkExactRange_sound _ _ _ rfl,
    checkExactRange_sound _ _ _ rfl⟩

/-- Direct kernel checks for all fifteen finite certificates. -/
theorem terminalURay_small_hubZero
    (n : Nat) (lower : 4 ≤ n) (upper : n ≤ 18) :
    IsHubZeroGraceful (terminalURaySpider n lower)
      (terminalURaySmallCertificate n) := by
  have cases :
      n = 4 ∨ n = 5 ∨ n = 6 ∨ n = 7 ∨ n = 8 ∨ n = 9 ∨
      n = 10 ∨ n = 11 ∨ n = 12 ∨ n = 13 ∨ n = 14 ∨
      n = 15 ∨ n = 16 ∨ n = 17 ∨ n = 18 := by
    omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · exact terminalURay_small4
  · exact terminalURay_small5
  · exact terminalURay_small6
  · exact terminalURay_small7
  · exact terminalURay_small8
  · exact terminalURay_small9
  · exact terminalURay_small10
  · exact terminalURay_small11
  · exact terminalURay_small12
  · exact terminalURay_small13
  · exact terminalURay_small14
  · exact terminalURay_small15
  · exact terminalURay_small16
  · exact terminalURay_small17
  · exact terminalURay_small18

/-! ## Symbolic eleven-vertex crack -/

/-- Translate an endpoint-seven permutation onto the tail interval. -/
def terminalURayTranslate (values : List Nat) : List Nat :=
  values.map (fun value => value + 11)

def terminalURayBlock0 (q : Nat) : List Nat :=
  [q + 22, 1]

def terminalURayBlock1 (q : Nat) : List Nat :=
  [q + 20, 2]

def terminalURayBlock2 (q : Nat) : List Nat :=
  [q + 19, 4, q + 21]

def terminalURayBlock3 (q : Nat) : List Nat :=
  [q + 16, 8, q + 13, 3]

/-- The eleven fixed vertices on the long arm before its translated tail. -/
def terminalURayPrefix (q : Nat) : List Nat :=
  [q + 14, 7, q + 11, 10, q + 12, 9,
    q + 15, 6, q + 17, 5, q + 18]

def terminalURayBlock4 (q : Nat) (values : List Nat) :
    List Nat :=
  terminalURayPrefix q ++
    terminalURayTranslate values

/-- The deterministic hub-first certificate produced by the finite crack. -/
def terminalURayLargeCertificate (q : Nat)
    (values : List Nat) : GracefulCertificate :=
  fiveBlockCertificate
    (terminalURayBlock0 q)
    (terminalURayBlock1 q)
    (terminalURayBlock2 q)
    (terminalURayBlock3 q)
    (terminalURayBlock4 q values)

/-- The fixed crack labels are exactly the ten low and twelve high labels. -/
theorem terminalURay_fixedLabels_perm (q : Nat) (_lower : 8 ≤ q) :
    (terminalURayBlock0 q ++
      terminalURayBlock1 q ++
      terminalURayBlock2 q ++
      terminalURayBlock3 q ++
      terminalURayPrefix q).Perm
        (canonicalRange 1 10 ++ canonicalRange (q + 11) 12) := by
  change
    [q + 22, 1, q + 20, 2, q + 19, 4, q + 21,
      q + 16, 8, q + 13, 3, q + 14, 7, q + 11,
      10, q + 12, 9, q + 15, 6, q + 17, 5, q + 18].Perm
    ([1, 2, 3, 4, 5, 6, 7, 8, 9, 10] ++
      [q + 11, q + 11 + 1, q + 11 + 2, q + 11 + 3,
        q + 11 + 4, q + 11 + 5, q + 11 + 6, q + 11 + 7,
        q + 11 + 8, q + 11 + 9, q + 11 + 10, q + 11 + 11])
  let decode : Sum Nat Nat → Nat
    | .inl low => low
    | .inr offset => q + offset
  have pattern :
      [Sum.inr 22, Sum.inl 1, Sum.inr 20, Sum.inl 2,
        Sum.inr 19, Sum.inl 4, Sum.inr 21, Sum.inr 16,
        Sum.inl 8, Sum.inr 13, Sum.inl 3, Sum.inr 14,
        Sum.inl 7, Sum.inr 11, Sum.inl 10, Sum.inr 12,
        Sum.inl 9, Sum.inr 15, Sum.inl 6, Sum.inr 17,
        Sum.inl 5, Sum.inr 18].Perm
      [Sum.inl 1, Sum.inl 2, Sum.inl 3, Sum.inl 4,
        Sum.inl 5, Sum.inl 6, Sum.inl 7, Sum.inl 8, Sum.inl 9,
        Sum.inl 10, Sum.inr 11, Sum.inr 12, Sum.inr 13,
        Sum.inr 14, Sum.inr 15, Sum.inr 16, Sum.inr 17,
        Sum.inr 18, Sum.inr 19, Sum.inr 20, Sum.inr 21,
        Sum.inr 22] := by
    decide
  have mapped := pattern.map decode
  simpa [decode] using mapped

theorem terminalURayTranslate_labels
    {q : Nat} {values : List Nat}
    (labelsExact : ExactRange values 0 q) :
    ExactRange (terminalURayTranslate values) 11 q := by
  have mapped := (exactRange_perm_canonical labelsExact).map
    (fun value => value + 11)
  rw [canonicalRange_map_add] at mapped
  have permutation :
      (terminalURayTranslate values).Perm
        (canonicalRange 11 q) := by
    simpa [terminalURayTranslate, Nat.add_comm] using mapped
  exact exactRange_iff_perm_canonical.mpr permutation

theorem terminalURayTranslate_differences (values : List Nat) :
    consecutiveAbsDifferences (terminalURayTranslate values) =
      consecutiveAbsDifferences values := by
  exact consecutiveAbsDifferences_map_add 11 values

theorem terminalURayTranslate_head
    {values : List Nat} (head : values.head? = some 7) :
    (terminalURayTranslate values).head? = some 18 := by
  cases values with
  | nil => simp at head
  | cons first rest =>
      simp only [List.head?_cons, Option.some.injEq] at head
      subst first
      simp [terminalURayTranslate]

private theorem terminalURayPathDifferences_append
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
def terminalURayFixedDifferences (q : Nat) : List Nat :=
  [q + 22, q + 21, q + 20, q + 18, q + 19, q + 15,
    q + 17, q + 16, q + 8, q + 5, q + 10, q + 14,
    q + 7, q + 4, q + 1, q + 2, q + 3, q + 6,
    q + 9, q + 11, q + 12, q + 13, q]

theorem terminalURay_fixedDifferences_perm (q : Nat) :
    (terminalURayFixedDifferences q).Perm
      (canonicalRange q 23) := by
  change
    [q + 22, q + 21, q + 20, q + 18, q + 19, q + 15,
      q + 17, q + 16, q + 8, q + 5, q + 10, q + 14,
      q + 7, q + 4, q + 1, q + 2, q + 3, q + 6,
      q + 9, q + 11, q + 12, q + 13, q].Perm
    [q, q + 1, q + 2, q + 3, q + 4, q + 5, q + 6,
      q + 7, q + 8, q + 9, q + 10, q + 11, q + 12,
      q + 13, q + 14, q + 15, q + 16, q + 17,
      q + 18, q + 19, q + 20, q + 21, q + 22]
  have offsets :
      [22, 21, 20, 18, 19, 15, 17, 16, 8, 5, 10,
        14, 7, 4, 1, 2, 3, 6, 9, 11, 12, 13, 0].Perm
      [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
        13, 14, 15, 16, 17, 18, 19, 20, 21, 22] := by
    decide
  have mapped := offsets.map (fun offset => q + offset)
  simpa using mapped

theorem terminalURay_pathDifferences
    (q : Nat) {values : List Nat}
    (head : values.head? = some 7) :
    [pathDifferences 0 (terminalURayBlock0 q),
      pathDifferences 0 (terminalURayBlock1 q),
      pathDifferences 0 (terminalURayBlock2 q),
      pathDifferences 0 (terminalURayBlock3 q),
      pathDifferences 0 (terminalURayBlock4 q values)].flatten =
        terminalURayFixedDifferences q ++
          consecutiveAbsDifferences values := by
  have translatedHead := terminalURayTranslate_head head
  have prefixLast :
      (terminalURayPrefix q).getLast? = some (q + 18) := by
    simp [terminalURayPrefix]
  have appended := terminalURayPathDifferences_append
    (previous := 0) prefixLast translatedHead
  have seam : absDiff (q + 18) 18 = q := by
    simp [absDiff]
  rw [seam] at appended
  rw [terminalURayTranslate_differences] at appended
  simp only [terminalURayBlock4]
  rw [appended]
  simp [terminalURayBlock0, terminalURayBlock1,
    terminalURayBlock2, terminalURayBlock3,
    terminalURayPrefix, terminalURayFixedDifferences,
    pathDifferences, absDiff]
  all_goals omega

/-! ## Generic crack bridge and closed family -/

/--
The symbolic finite-crack bridge.  An endpoint-seven graceful permutation of
length `q ≥ 8` yields a hub-zero certificate for `(2,2,3,4,q+11)`.
-/
theorem terminalURay_of_endpointSeven
    (q : Nat) (lower : 8 ≤ q) {values : List Nat}
    (tail : IsEndpointSevenGracefulPermutation q values) :
    IsHubZeroGraceful
      (terminalURaySpider (q + 11) (by omega))
      (terminalURayLargeCertificate q values) := by
  let spider := terminalURaySpider (q + 11) (by omega)
  let block0 := terminalURayBlock0 q
  let block1 := terminalURayBlock1 q
  let block2 := terminalURayBlock2 q
  let block3 := terminalURayBlock3 q
  let block4 := terminalURayBlock4 q values
  have valuesLength : values.length = q := tail.2.1.1
  have length0 : block0.length = spider.l0 := by
    simp [block0, spider, terminalURayBlock0,
      terminalURaySpider]
  have length1 : block1.length = spider.l1 := by
    simp [block1, spider, terminalURayBlock1,
      terminalURaySpider]
  have length2 : block2.length = spider.l2 := by
    simp [block2, spider, terminalURayBlock2,
      terminalURaySpider]
  have length3 : block3.length = spider.l3 := by
    simp [block3, spider, terminalURayBlock3,
      terminalURaySpider]
  have length4 : block4.length = spider.l4 := by
    simp [block4, spider, terminalURayBlock4,
      terminalURayPrefix, terminalURayTranslate,
      terminalURaySpider, valuesLength]
  have translatedExact := terminalURayTranslate_labels tail.2.1
  have translatedPermutation := exactRange_perm_canonical translatedExact
  have fixedPermutation := terminalURay_fixedLabels_perm q lower
  have labelsSeparated := fixedPermutation.append translatedPermutation
  let low := canonicalRange 1 10
  let middle := canonicalRange 11 q
  let high := canonicalRange (q + 11) 12
  have labelsReordered :
      (low ++ high ++ middle).Perm (low ++ middle ++ high) := by
    have moved : (high ++ middle).Perm (middle ++ high) :=
      List.perm_append_comm
    simpa [List.append_assoc] using moved.append_left low
  have lowMiddle : low ++ middle = canonicalRange 1 (10 + q) := by
    simpa [low, middle] using canonicalRange_append 1 10 q
  have allLabels :
      low ++ middle ++ high = canonicalRange 1 (q + 22) := by
    rw [lowMiddle]
    have joined := canonicalRange_append 1 (10 + q) 12
    simpa [high, Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using joined
  have labelsPerm :
      [block0, block1, block2, block3, block4].flatten.Perm
        (canonicalRange 1 spider.edgeCount) := by
    have sourceShape :
        [block0, block1, block2, block3, block4].flatten =
          (terminalURayBlock0 q ++
            terminalURayBlock1 q ++
            terminalURayBlock2 q ++
            terminalURayBlock3 q ++
            terminalURayPrefix q) ++
              terminalURayTranslate values := by
      simp [block0, block1, block2, block3, block4,
        terminalURayBlock4, List.append_assoc]
    rw [sourceShape]
    have separated :
        ((terminalURayBlock0 q ++
            terminalURayBlock1 q ++
            terminalURayBlock2 q ++
            terminalURayBlock3 q ++
            terminalURayPrefix q) ++
          terminalURayTranslate values).Perm
            (low ++ high ++ middle) := by
      simpa [low, middle, high, List.append_assoc] using labelsSeparated
    have complete := separated.trans labelsReordered
    rw [allLabels] at complete
    simpa [spider] using complete
  have pathShape := terminalURay_pathDifferences q tail.1
  have fixedDifferences := terminalURay_fixedDifferences_perm q
  have tailDifferences := exactRange_perm_canonical tail.2.2
  have differencesSeparated := fixedDifferences.append tailDifferences
  have differencesReordered :
      (canonicalRange q 23 ++ canonicalRange 1 (q - 1)).Perm
        (canonicalRange 1 (q - 1) ++ canonicalRange q 23) :=
    List.perm_append_comm
  have allDifferences :
      canonicalRange 1 (q - 1) ++ canonicalRange q 23 =
        canonicalRange 1 (q + 22) := by
    have joined := canonicalRange_append 1 (q - 1) 23
    have start : 1 + (q - 1) = q := by omega
    have count : q - 1 + 23 = q + 22 := by omega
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
            terminalURayFixedDifferences q ++
              consecutiveAbsDifferences values := by
      simpa [block0, block1, block2, block3, block4] using pathShape
    rw [sourceShape]
    have complete := differencesSeparated.trans differencesReordered
    rw [allDifferences] at complete
    simpa [spider] using complete
  simpa [spider, terminalURayLargeCertificate, block0, block1,
    block2, block3, block4] using
    fiveBlockCertificate_hubZero spider block0 block1 block2 block3 block4
      length0 length1 length2 length3 length4 labelsPerm differencesPerm

/-- Every large member uses the already-closed endpoint-seven family. -/
theorem terminalURay_large_hubZero
    (n : Nat) (lower : 19 ≤ n) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (terminalURaySpider n (by omega))
        certificate := by
  let q := n - 11
  have qLower : 8 ≤ q := by
    simp [q]
    omega
  obtain ⟨values, tail⟩ := endpointSevenGracefulFamily_closed q qLower
  have decomposition : q + 11 = n := by
    simp [q]
    omega
  refine ⟨terminalURayLargeCertificate q values, ?_⟩
  have constructed :=
    terminalURay_of_endpointSeven q qLower tail
  simpa [decomposition] using constructed

/-- The seam case `n=19`, explicitly obtained from endpoint-seven length 8. -/
theorem terminalURay_nineteen_hubZero :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (terminalURaySpider 19 (by decide))
        certificate := by
  obtain ⟨values, tail⟩ := endpointSevenGracefulFamily_closed 8 (by decide)
  exact ⟨terminalURayLargeCertificate 8 values,
    terminalURay_of_endpointSeven 8 (by decide) tail⟩

/-- Hub-zero closure of the exact family `(2,2,3,4,n)` for every `n ≥ 4`. -/
theorem terminalURay_hubZero
    (n : Nat) (lower : 4 ≤ n) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (terminalURaySpider n lower) certificate := by
  by_cases small : n ≤ 18
  · exact ⟨terminalURaySmallCertificate n,
      terminalURay_small_hubZero n lower small⟩
  have large : 19 ≤ n := by omega
  simpa using terminalURay_large_hubZero n large

end ProofGraphSpiderUniversal
