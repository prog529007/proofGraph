import ProofGraphSpiderUniversal.EndpointTenFamily

/-!
# Invariant cuts of the alternating-extremes path

This module formalizes the cut-and-reset construction retained by the
round-four five-arm complement node.  It is an additive mathematical module:
it creates neither ProofGraph evidence nor claim-status authority.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## The bounded alternating-extremes path -/

/-- The `j`-th entry of `0,M,1,M-1,2,M-2,...`.  Its mathematical lemmas
always carry the explicit bound `j ≤ M`. -/
def waleckiLabel (M j : Nat) : Nat :=
  if j % 2 = 0 then j / 2 else M - j / 2

/-- The complete alternating-extremes path on `0,...,M`. -/
def waleckiPath (M : Nat) : List Nat :=
  sampledSequence (waleckiLabel M) 0 (M + 1)

/-- The non-hub tail of the alternating-extremes path. -/
def waleckiTail (M : Nat) : List Nat :=
  sampledSequence (waleckiLabel M) 1 M

theorem waleckiLabel_zero (M : Nat) : waleckiLabel M 0 = 0 := by
  simp [waleckiLabel]

theorem waleckiLabel_one (M : Nat) : waleckiLabel M 1 = M := by
  simp [waleckiLabel]

theorem waleckiLabel_le (M j : Nat) (bounded : j ≤ M) :
    waleckiLabel M j ≤ M := by
  unfold waleckiLabel
  split <;> omega

theorem waleckiLabel_even (M k : Nat) (bounded : 2 * k ≤ M) :
    waleckiLabel M (2 * k) = k := by
  have indexBound : k ≤ M := by omega
  clear indexBound
  simp [waleckiLabel]

theorem waleckiLabel_odd (M k : Nat) (bounded : 2 * k + 1 ≤ M) :
    waleckiLabel M (2 * k + 1) = M - k := by
  have indexBound : k ≤ M := by omega
  clear indexBound
  have quotient : (2 * k + 1) / 2 = k := by omega
  simp [waleckiLabel, quotient]

/-- Every bounded adjacent Walecki edge has the advertised descending
difference. -/
theorem waleckiLabel_adjacent (M j : Nat) (positive : 0 < j)
    (bounded : j ≤ M) :
    absDiff (waleckiLabel M (j - 1)) (waleckiLabel M j) = M - j + 1 := by
  have modulusBound : j % 2 < 2 := Nat.mod_lt _ (by decide)
  by_cases even : j % 2 = 0
  · have previousOdd : (j - 1) % 2 = 1 := by omega
    simp only [waleckiLabel, even, previousOdd, if_pos,
      Nat.one_ne_zero, ite_false]
    unfold absDiff
    omega
  · have odd : j % 2 = 1 := by omega
    have previousEven : (j - 1) % 2 = 0 := by omega
    simp only [waleckiLabel, odd, previousEven, if_pos,
      Nat.one_ne_zero, ite_false]
    unfold absDiff
    omega

theorem sampledSequence_append (function : Nat → Nat)
    (offset first second : Nat) :
    sampledSequence function offset first ++
        sampledSequence function (offset + first) second =
      sampledSequence function offset (first + second) := by
  simp [sampledSequence, ← List.map_append, List.range'_append_1]

/-- A bounded even-length sample of Walecki labels is literally a sequence of
low/high pairs. -/
theorem sampledWalecki_pairs (M offset count : Nat)
    (bounded : 2 * (offset + count) ≤ M + 1) :
    sampledSequence (waleckiLabel M) (2 * offset) (2 * count) =
      pairSequence (fun index => index) (fun index => M - index)
        offset count := by
  induction count generalizing offset with
  | zero => rfl
  | succ count inductionHypothesis =>
      rw [show 2 * (count + 1) = 2 + 2 * count by omega]
      rw [← sampledSequence_append (waleckiLabel M)
        (2 * offset) 2 (2 * count)]
      have headPair :
          sampledSequence (waleckiLabel M) (2 * offset) 2 =
            [offset, M - offset] := by
        rw [show 2 = 1 + 1 by rfl]
        rw [sampledSequence_succ]
        rw [sampledSequence_succ]
        rw [sampledSequence_zero]
        rw [waleckiLabel_even M offset (by omega)]
        rw [show 2 * offset + 1 = 2 * offset + 1 by rfl]
        rw [waleckiLabel_odd M offset (by omega)]
      rw [headPair]
      rw [show 2 * offset + 2 = 2 * (offset + 1) by omega]
      rw [pairSequence]
      rw [inductionHypothesis (offset := offset + 1) (by omega)]
      rfl

/-- Walecki labels form exactly the vertex-label range. -/
theorem waleckiPath_perm (M : Nat) :
    (waleckiPath M).Perm (canonicalRange 0 (M + 1)) := by
  have modulusBound : M % 2 < 2 := Nat.mod_lt _ (by decide)
  by_cases even : M % 2 = 0
  · let half := M / 2
    have total : M = 2 * half := by
      dsimp [half]
      omega
    have paired :
        sampledSequence (waleckiLabel M) 0 (2 * half) =
          pairSequence (fun index => index) (fun index => M - index)
            0 half := by
      simpa using sampledWalecki_pairs M 0 half (by omega)
    have pathShape :
        waleckiPath M =
          pairSequence (fun index => index) (fun index => M - index)
              0 half ++ [half] := by
      rw [waleckiPath]
      rw [show M + 1 = 2 * half + 1 by omega]
      rw [← sampledSequence_append (waleckiLabel M) 0 (2 * half) 1]
      rw [paired]
      simp [sampledSequence, waleckiLabel_even M half (by omega)]
    rw [pathShape]
    have separated :=
      (pairSequence_perm_sampled
        (fun index => index) (fun index => M - index) 0 half).append_right
          [half]
    have low : sampledSequence (fun index => index) 0 half =
        canonicalRange 0 half := by
      simpa using sampledSequence_add 0 0 half
    have high : sampledSequence (fun index => M - index) 0 half =
        (canonicalRange (half + 1) half).reverse := by
      have mass : M = half + half := by omega
      simpa only [mass, Nat.add_comm] using
        endpointTenSampledDescending half half
    rw [low, high] at separated
    have reorderMiddle :
        ((canonicalRange (half + 1) half).reverse ++ [half]).Perm
          (half :: canonicalRange (half + 1) half) := by
      exact List.perm_append_comm.trans
        ((List.Perm.refl [half]).append
          (List.reverse_perm (canonicalRange (half + 1) half)))
    have reordered := reorderMiddle.append_left (canonicalRange 0 half)
    have all :
        canonicalRange 0 half ++ half :: canonicalRange (half + 1) half =
          canonicalRange 0 (M + 1) := by
      calc
        _ = (canonicalRange 0 half ++ [half]) ++
              canonicalRange (half + 1) half := by simp [List.append_assoc]
        _ = canonicalRange 0 (half + 1) ++
              canonicalRange (half + 1) half := by
                rw [show canonicalRange 0 half ++ [half] =
                    canonicalRange 0 (half + 1) by
                  rw [← show canonicalRange half 1 = [half] by rfl]
                  simpa only [Nat.zero_add] using
                    canonicalRange_append 0 half 1]
        _ = canonicalRange 0 ((half + 1) + half) :=
              (by simpa only [Nat.zero_add] using
                canonicalRange_append 0 (half + 1) half)
        _ = canonicalRange 0 (M + 1) := by
              rw [show (half + 1) + half = M + 1 by omega]
    have reordered' :
        (canonicalRange 0 half ++
            (canonicalRange (half + 1) half).reverse ++ [half]).Perm
          (canonicalRange 0 half ++ half ::
            canonicalRange (half + 1) half) := by
      simpa [List.append_assoc] using reordered
    exact separated.trans <| reordered'.trans <| List.Perm.of_eq all
  · have odd : M % 2 = 1 := by omega
    let half := M / 2
    have total : M = 2 * half + 1 := by
      dsimp [half]
      omega
    have pathShape :
        waleckiPath M =
          pairSequence (fun index => index) (fun index => M - index)
            0 (half + 1) := by
      rw [waleckiPath]
      rw [show M + 1 = 2 * (half + 1) by omega]
      exact sampledWalecki_pairs M 0 (half + 1) (by omega)
    rw [pathShape]
    have separated := pairSequence_perm_sampled
      (fun index => index) (fun index => M - index) 0 (half + 1)
    have low : sampledSequence (fun index => index) 0 (half + 1) =
        canonicalRange 0 (half + 1) := by
      simpa using sampledSequence_add 0 0 (half + 1)
    have high : sampledSequence (fun index => M - index) 0 (half + 1) =
        (canonicalRange (half + 1) (half + 1)).reverse := by
      have mass : M = half + (half + 1) := by omega
      simpa only [mass] using endpointTenSampledDescending half (half + 1)
    rw [low, high] at separated
    have reversed := List.reverse_perm (canonicalRange (half + 1) (half + 1))
    have reordered := reversed.append_left (canonicalRange 0 (half + 1))
    have all :
        canonicalRange 0 (half + 1) ++
            canonicalRange (half + 1) (half + 1) =
          canonicalRange 0 (M + 1) := by
      calc
        _ = canonicalRange 0 ((half + 1) + (half + 1)) :=
          (by simpa only [Nat.zero_add] using
            canonicalRange_append 0 (half + 1) (half + 1))
        _ = canonicalRange 0 (M + 1) := by
          rw [show (half + 1) + (half + 1) = M + 1 by omega]
    exact separated.trans <| reordered.trans <| List.Perm.of_eq all

theorem waleckiPath_exact (M : Nat) :
    ExactRange (waleckiPath M) 0 (M + 1) := by
  exact exactRange_of_perm (waleckiPath_perm M).symm
    (canonicalRange_exact 0 (M + 1))

/-! ## Four cuts and their five reset blocks -/

/-- Four strict internal cut positions in a path with `M` edges. -/
structure WaleckiFourCuts (M : Nat) where
  c1 : Nat
  c2 : Nat
  c3 : Nat
  c4 : Nat
  c1_positive : 0 < c1
  c12 : c1 < c2
  c23 : c2 < c3
  c34 : c3 < c4
  c4_lt_total : c4 < M

def WaleckiFourCuts.indices {M : Nat} (cuts : WaleckiFourCuts M) : List Nat :=
  [cuts.c1, cuts.c2, cuts.c3, cuts.c4]

def WaleckiFourCuts.gaps {M : Nat} (cuts : WaleckiFourCuts M) : List Nat :=
  [cuts.c1, cuts.c2 - cuts.c1, cuts.c3 - cuts.c2,
    cuts.c4 - cuts.c3, M - cuts.c4]

/-- The block after path position `previous`, containing `length` labels. -/
def waleckiBlock (M previous length : Nat) : List Nat :=
  sampledSequence (waleckiLabel M) (previous + 1) length

def WaleckiFourCuts.blocks {M : Nat} (cuts : WaleckiFourCuts M) :
    List (List Nat) :=
  [waleckiBlock M 0 cuts.c1,
    waleckiBlock M cuts.c1 (cuts.c2 - cuts.c1),
    waleckiBlock M cuts.c2 (cuts.c3 - cuts.c2),
    waleckiBlock M cuts.c3 (cuts.c4 - cuts.c3),
    waleckiBlock M cuts.c4 (M - cuts.c4)]

def WaleckiFourCuts.block0 {M : Nat} (cuts : WaleckiFourCuts M) : List Nat :=
  waleckiBlock M 0 cuts.c1

def WaleckiFourCuts.block1 {M : Nat} (cuts : WaleckiFourCuts M) : List Nat :=
  waleckiBlock M cuts.c1 (cuts.c2 - cuts.c1)

def WaleckiFourCuts.block2 {M : Nat} (cuts : WaleckiFourCuts M) : List Nat :=
  waleckiBlock M cuts.c2 (cuts.c3 - cuts.c2)

def WaleckiFourCuts.block3 {M : Nat} (cuts : WaleckiFourCuts M) : List Nat :=
  waleckiBlock M cuts.c3 (cuts.c4 - cuts.c3)

def WaleckiFourCuts.block4 {M : Nat} (cuts : WaleckiFourCuts M) : List Nat :=
  waleckiBlock M cuts.c4 (M - cuts.c4)

/-- The cut-index map whose invariance characterizes the reset template. -/
def waleckiCutMap (M c : Nat) : Nat :=
  M - waleckiLabel M (c + 1)

/-- Multiset-safe invariance of the four cut indices. -/
def WaleckiFourCuts.Invariant {M : Nat} (cuts : WaleckiFourCuts M) : Prop :=
  (cuts.indices.map (waleckiCutMap M)).Perm cuts.indices

theorem waleckiCutMap_formula (M c : Nat) (bounded : c < M) :
    waleckiCutMap M c =
      if c % 2 = 0 then c / 2 else M - (c + 1) / 2 := by
  unfold waleckiCutMap waleckiLabel
  have nextBound : c + 1 ≤ M := by omega
  have nextLabelBound := waleckiLabel_le M (c + 1) nextBound
  have modulusBound : c % 2 < 2 := Nat.mod_lt _ (by decide)
  by_cases even : c % 2 = 0
  · have nextOdd : (c + 1) % 2 = 1 := by omega
    simp only [even, nextOdd, if_pos, Nat.one_ne_zero, ite_false]
    omega
  · have odd : c % 2 = 1 := by omega
    have nextEven : (c + 1) % 2 = 0 := by omega
    simp only [odd, nextEven, if_pos, Nat.one_ne_zero, ite_false]

theorem walecki_removed_of_cutMap (M c : Nat) (bounded : c < M) :
    M - waleckiCutMap M c = waleckiLabel M (c + 1) := by
  unfold waleckiCutMap
  have labelBound := waleckiLabel_le M (c + 1) (by omega)
  omega

theorem WaleckiFourCuts.gaps_length {M : Nat} (cuts : WaleckiFourCuts M) :
    cuts.gaps.length = 5 := rfl

theorem WaleckiFourCuts.gaps_positive {M : Nat}
    (cuts : WaleckiFourCuts M) :
    ∀ gap ∈ cuts.gaps, 0 < gap := by
  intro gap member
  simp only [WaleckiFourCuts.gaps, List.mem_cons, List.not_mem_nil,
    or_false]
    at member
  have h1 := cuts.c1_positive
  have h12 := cuts.c12
  have h23 := cuts.c23
  have h34 := cuts.c34
  have h4 := cuts.c4_lt_total
  rcases member with rfl | rfl | rfl | rfl | rfl <;> omega

theorem WaleckiFourCuts.gaps_sum {M : Nat} (cuts : WaleckiFourCuts M) :
    cuts.gaps.sum = M := by
  change cuts.c1 + ((cuts.c2 - cuts.c1) +
    ((cuts.c3 - cuts.c2) + ((cuts.c4 - cuts.c3) + (M - cuts.c4)))) = M
  have h12 := cuts.c12
  have h23 := cuts.c23
  have h34 := cuts.c34
  have h4 := cuts.c4_lt_total
  omega

theorem waleckiBlock_length (M previous length : Nat) :
    (waleckiBlock M previous length).length = length := by
  simp [waleckiBlock, sampledSequence]

theorem WaleckiFourCuts.block_lengths {M : Nat}
    (cuts : WaleckiFourCuts M) :
    cuts.blocks.map List.length = cuts.gaps := by
  simp [WaleckiFourCuts.blocks, WaleckiFourCuts.gaps,
    waleckiBlock_length]

theorem WaleckiFourCuts.blocks_flatten {M : Nat}
    (cuts : WaleckiFourCuts M) :
    cuts.blocks.flatten = waleckiTail M := by
  have first :
      waleckiBlock M 0 cuts.c1 ++
          waleckiBlock M cuts.c1 (cuts.c2 - cuts.c1) =
        sampledSequence (waleckiLabel M) 1 cuts.c2 := by
    have h12 := cuts.c12
    unfold waleckiBlock
    have joined := sampledSequence_append (waleckiLabel M) 1 cuts.c1
      (cuts.c2 - cuts.c1)
    simpa [Nat.add_comm, Nat.add_left_comm, Nat.add_assoc,
      show cuts.c1 + (cuts.c2 - cuts.c1) = cuts.c2 by omega] using joined
  have second :
      sampledSequence (waleckiLabel M) 1 cuts.c2 ++
          waleckiBlock M cuts.c2 (cuts.c3 - cuts.c2) =
        sampledSequence (waleckiLabel M) 1 cuts.c3 := by
    have h23 := cuts.c23
    unfold waleckiBlock
    have joined := sampledSequence_append (waleckiLabel M) 1 cuts.c2
      (cuts.c3 - cuts.c2)
    simpa [Nat.add_comm, Nat.add_left_comm, Nat.add_assoc,
      show cuts.c2 + (cuts.c3 - cuts.c2) = cuts.c3 by omega] using joined
  have third :
      sampledSequence (waleckiLabel M) 1 cuts.c3 ++
          waleckiBlock M cuts.c3 (cuts.c4 - cuts.c3) =
        sampledSequence (waleckiLabel M) 1 cuts.c4 := by
    have h34 := cuts.c34
    unfold waleckiBlock
    have joined := sampledSequence_append (waleckiLabel M) 1 cuts.c3
      (cuts.c4 - cuts.c3)
    simpa [Nat.add_comm, Nat.add_left_comm, Nat.add_assoc,
      show cuts.c3 + (cuts.c4 - cuts.c3) = cuts.c4 by omega] using joined
  have fourth :
      sampledSequence (waleckiLabel M) 1 cuts.c4 ++
          waleckiBlock M cuts.c4 (M - cuts.c4) =
        sampledSequence (waleckiLabel M) 1 M := by
    have h4 := cuts.c4_lt_total
    unfold waleckiBlock
    have joined := sampledSequence_append (waleckiLabel M) 1 cuts.c4
      (M - cuts.c4)
    simpa [Nat.add_comm, Nat.add_left_comm, Nat.add_assoc,
      show cuts.c4 + (M - cuts.c4) = M by omega] using joined
  simp only [WaleckiFourCuts.blocks, List.flatten_cons,
    List.flatten_nil, List.append_nil]
  rw [← List.append_assoc, first]
  rw [← List.append_assoc, second]
  rw [← List.append_assoc, third]
  rw [fourth]
  rfl

theorem waleckiTail_perm (M : Nat) :
    (waleckiTail M).Perm (canonicalRange 1 M) := by
  have pathShape : waleckiPath M = 0 :: waleckiTail M := by
    rw [waleckiPath, waleckiTail]
    rw [sampledSequence_succ]
    simp [waleckiLabel_zero]
  have targetShape : canonicalRange 0 (M + 1) =
      0 :: canonicalRange 1 M := by
    have joined := canonicalRange_append 0 1 M
    symm
    rw [show canonicalRange 0 1 = [0] by rfl] at joined
    simpa [show 1 + M = M + 1 by omega] using joined
  have permutation := waleckiPath_perm M
  rw [pathShape, targetShape] at permutation
  exact permutation.cons_inv

theorem WaleckiFourCuts.blocks_labels_perm {M : Nat}
    (cuts : WaleckiFourCuts M) :
    cuts.blocks.flatten.Perm (canonicalRange 1 M) := by
  rw [cuts.blocks_flatten]
  exact waleckiTail_perm M

/-! ## Difference bookkeeping -/

/-- Interleave one distinguished head with each corresponding tail. -/
def interleaveHeads : List Nat → List (List Nat) → List Nat
  | head :: heads, tail :: tails =>
      head :: (tail ++ interleaveHeads heads tails)
  | _, _ => []

theorem interleaveHeads_perm (heads : List Nat) (tails : List (List Nat))
    (sameLength : heads.length = tails.length) :
    (interleaveHeads heads tails).Perm (heads ++ tails.flatten) := by
  induction heads generalizing tails with
  | nil =>
      cases tails <;> simp_all [interleaveHeads]
  | cons head heads inductionHypothesis =>
      cases tails with
      | nil => simp at sameLength
      | cons tail tails =>
          have tailLength : heads.length = tails.length := by
            simpa using sameLength
          have induction := inductionHypothesis tails tailLength
          apply List.Perm.cons
          have first := induction.append_left tail
          have swap := (List.perm_append_comm (l₁ := tail) (l₂ := heads)).append_right
            tails.flatten
          have first' :
              (tail ++ interleaveHeads heads tails).Perm
                ((tail ++ heads) ++ tails.flatten) := by
            simpa [List.append_assoc] using first
          simpa [interleaveHeads, List.append_assoc] using first'.trans swap

/-- Descending Walecki differences along a bounded unreset segment. -/
theorem pathDifferences_sampledWalecki (M start count : Nat)
    (positive : 0 < start) (bounded : start + count ≤ M + 1) :
    pathDifferences (waleckiLabel M (start - 1))
        (sampledSequence (waleckiLabel M) start count) =
      sampledSequence (fun index => M - index + 1) start count := by
  induction count generalizing start with
  | zero => rfl
  | succ count inductionHypothesis =>
      rw [sampledSequence_succ, sampledSequence_succ]
      simp only [pathDifferences, List.cons.injEq]
      constructor
      · exact waleckiLabel_adjacent M start positive (by omega)
      · simpa [Nat.add_assoc] using
          inductionHypothesis (start + 1) (by omega) (by omega)

/-- Internal (non-reset) differences in a block beginning after `previous`. -/
def waleckiInternalDifferences (M previous length : Nat) : List Nat :=
  sampledSequence (fun index => M - index + 1) (previous + 2) (length - 1)

theorem waleckiBlock_resetDifferences (M previous length : Nat)
    (positive : 0 < length) (bounded : previous + length ≤ M) :
    pathDifferences 0 (waleckiBlock M previous length) =
      waleckiLabel M (previous + 1) ::
        waleckiInternalDifferences M previous length := by
  have lengthShape : length = (length - 1) + 1 := by omega
  rw [waleckiBlock, lengthShape, sampledSequence_succ]
  simp only [pathDifferences, List.cons.injEq]
  constructor
  · have labelBound := waleckiLabel_le M (previous + 1) (by omega)
    unfold absDiff
    omega
  · have unreset := pathDifferences_sampledWalecki M (previous + 2)
      (length - 1) (by omega) (by omega)
    simpa [waleckiInternalDifferences, Nat.add_assoc] using unreset

def WaleckiFourCuts.internalDifferences {M : Nat}
    (cuts : WaleckiFourCuts M) : List (List Nat) :=
  [waleckiInternalDifferences M 0 cuts.c1,
    waleckiInternalDifferences M cuts.c1 (cuts.c2 - cuts.c1),
    waleckiInternalDifferences M cuts.c2 (cuts.c3 - cuts.c2),
    waleckiInternalDifferences M cuts.c3 (cuts.c4 - cuts.c3),
    waleckiInternalDifferences M cuts.c4 (M - cuts.c4)]

def WaleckiFourCuts.addedDifferences {M : Nat}
    (cuts : WaleckiFourCuts M) : List Nat :=
  [M, waleckiLabel M (cuts.c1 + 1), waleckiLabel M (cuts.c2 + 1),
    waleckiLabel M (cuts.c3 + 1), waleckiLabel M (cuts.c4 + 1)]

def WaleckiFourCuts.removedDifferences {M : Nat}
    (cuts : WaleckiFourCuts M) : List Nat :=
  [M, M - cuts.c1, M - cuts.c2, M - cuts.c3, M - cuts.c4]

def WaleckiFourCuts.resetDifferences {M : Nat}
    (cuts : WaleckiFourCuts M) : List Nat :=
  (cuts.blocks.map (pathDifferences 0)).flatten

theorem waleckiRemoved_cons_internal (M previous length : Nat)
    (positive : 0 < length) (bounded : previous + length ≤ M) :
    (M - previous) :: waleckiInternalDifferences M previous length =
      sampledSequence (fun index => M - index + 1)
        (previous + 1) length := by
  have lengthShape : length = (length - 1) + 1 := by omega
  rw [lengthShape, sampledSequence_succ]
  simp only [List.cons.injEq]
  constructor
  · omega
  · simp [waleckiInternalDifferences, Nat.add_assoc]

theorem WaleckiFourCuts.resetDifferences_eq_interleave {M : Nat}
    (cuts : WaleckiFourCuts M) :
    cuts.resetDifferences =
      interleaveHeads cuts.addedDifferences cuts.internalDifferences := by
  have h1 := cuts.c1_positive
  have h12 := cuts.c12
  have h23 := cuts.c23
  have h34 := cuts.c34
  have h4 := cuts.c4_lt_total
  unfold WaleckiFourCuts.resetDifferences WaleckiFourCuts.blocks
  simp only [List.map_cons, List.map_nil, List.flatten_cons,
    List.flatten_nil, List.append_nil]
  rw [waleckiBlock_resetDifferences M 0 cuts.c1 (by omega) (by omega)]
  rw [waleckiBlock_resetDifferences M cuts.c1 (cuts.c2 - cuts.c1)
    (by omega) (by omega)]
  rw [waleckiBlock_resetDifferences M cuts.c2 (cuts.c3 - cuts.c2)
    (by omega) (by omega)]
  rw [waleckiBlock_resetDifferences M cuts.c3 (cuts.c4 - cuts.c3)
    (by omega) (by omega)]
  rw [waleckiBlock_resetDifferences M cuts.c4 (M - cuts.c4)
    (by omega) (by omega)]
  simp [WaleckiFourCuts.addedDifferences,
    WaleckiFourCuts.internalDifferences, interleaveHeads,
    waleckiLabel_one]

theorem WaleckiFourCuts.removedInterleave_eq_descending {M : Nat}
    (cuts : WaleckiFourCuts M) :
    interleaveHeads cuts.removedDifferences cuts.internalDifferences =
      sampledSequence (fun index => M - index + 1) 1 M := by
  have h1 := cuts.c1_positive
  have h12 := cuts.c12
  have h23 := cuts.c23
  have h34 := cuts.c34
  have h4 := cuts.c4_lt_total
  have segment0 := waleckiRemoved_cons_internal M 0 cuts.c1
    (by omega) (by omega)
  have segment1 := waleckiRemoved_cons_internal M cuts.c1
    (cuts.c2 - cuts.c1) (by omega) (by omega)
  have segment2 := waleckiRemoved_cons_internal M cuts.c2
    (cuts.c3 - cuts.c2) (by omega) (by omega)
  have segment3 := waleckiRemoved_cons_internal M cuts.c3
    (cuts.c4 - cuts.c3) (by omega) (by omega)
  have segment4 := waleckiRemoved_cons_internal M cuts.c4
    (M - cuts.c4) (by omega) (by omega)
  have first := sampledSequence_append
    (fun index => M - index + 1) 1 cuts.c1 (cuts.c2 - cuts.c1)
  have second := sampledSequence_append
    (fun index => M - index + 1) 1 cuts.c2 (cuts.c3 - cuts.c2)
  have third := sampledSequence_append
    (fun index => M - index + 1) 1 cuts.c3 (cuts.c4 - cuts.c3)
  have fourth := sampledSequence_append
    (fun index => M - index + 1) 1 cuts.c4 (M - cuts.c4)
  have interleavedShape :
      interleaveHeads cuts.removedDifferences cuts.internalDifferences =
        ((M :: waleckiInternalDifferences M 0 cuts.c1) ++
          (((M - cuts.c1) :: waleckiInternalDifferences M cuts.c1
              (cuts.c2 - cuts.c1)) ++
          (((M - cuts.c2) :: waleckiInternalDifferences M cuts.c2
              (cuts.c3 - cuts.c2)) ++
          (((M - cuts.c3) :: waleckiInternalDifferences M cuts.c3
              (cuts.c4 - cuts.c3)) ++
           ((M - cuts.c4) :: waleckiInternalDifferences M cuts.c4
              (M - cuts.c4)))))) := by
    simp [WaleckiFourCuts.removedDifferences,
      WaleckiFourCuts.internalDifferences, interleaveHeads]
  rw [interleavedShape]
  have segment0' :
      (M :: waleckiInternalDifferences M 0 cuts.c1) =
        sampledSequence (fun index => M - index + 1) 1 cuts.c1 := by
    simpa using segment0
  rw [segment0', segment1, segment2, segment3, segment4]
  rw [Nat.add_comm 1 cuts.c1] at first
  rw [Nat.add_comm 1 cuts.c2] at second
  rw [Nat.add_comm 1 cuts.c3] at third
  rw [Nat.add_comm 1 cuts.c4] at fourth
  rw [← List.append_assoc]
  rw [show sampledSequence (fun index => M - index + 1) 1 cuts.c1 ++
      sampledSequence (fun index => M - index + 1) (cuts.c1 + 1)
        (cuts.c2 - cuts.c1) =
      sampledSequence (fun index => M - index + 1) 1 cuts.c2 by
    simpa [show cuts.c1 + (cuts.c2 - cuts.c1) = cuts.c2 by omega]
      using first]
  rw [← List.append_assoc]
  rw [show sampledSequence (fun index => M - index + 1) 1 cuts.c2 ++
      sampledSequence (fun index => M - index + 1) (cuts.c2 + 1)
        (cuts.c3 - cuts.c2) =
      sampledSequence (fun index => M - index + 1) 1 cuts.c3 by
    simpa [show cuts.c2 + (cuts.c3 - cuts.c2) = cuts.c3 by omega]
      using second]
  rw [← List.append_assoc]
  rw [show sampledSequence (fun index => M - index + 1) 1 cuts.c3 ++
      sampledSequence (fun index => M - index + 1) (cuts.c3 + 1)
        (cuts.c4 - cuts.c3) =
      sampledSequence (fun index => M - index + 1) 1 cuts.c4 by
    simpa [show cuts.c3 + (cuts.c4 - cuts.c3) = cuts.c4 by omega]
      using third]
  simpa [show cuts.c4 + (M - cuts.c4) = M by omega] using fourth

theorem waleckiDescending_perm (M : Nat) :
    (sampledSequence (fun index => M - index + 1) 1 M).Perm
      (canonicalRange 1 M) := by
  have shifted :
      sampledSequence (fun index => M - index + 1) 1 M =
        sampledSequence (fun offset => M - offset) 0 M := by
    simp only [sampledSequence, List.range'_eq_map_range, List.map_map,
      Function.comp_def, Nat.zero_add]
    apply List.map_congr_left
    intro offset member
    simp only [List.mem_range] at member
    omega
  rw [shifted]
  have descending : sampledSequence (fun offset => M - offset) 0 M =
      (canonicalRange 1 M).reverse := by
    simpa using endpointTenSampledDescending 0 M
  exact (List.Perm.of_eq descending).trans
    (List.reverse_perm (canonicalRange 1 M))

theorem WaleckiFourCuts.added_perm_removed {M : Nat}
    (cuts : WaleckiFourCuts M) (invariant : cuts.Invariant) :
    cuts.addedDifferences.Perm cuts.removedDifferences := by
  have h12 := cuts.c12
  have h23 := cuts.c23
  have h34 := cuts.c34
  have h4 := cuts.c4_lt_total
  have mapped := invariant.map (fun cut => M - cut)
  unfold WaleckiFourCuts.indices at mapped
  simp only [List.map_cons, List.map_nil] at mapped
  rw [walecki_removed_of_cutMap M cuts.c1 (by omega)] at mapped
  rw [walecki_removed_of_cutMap M cuts.c2 (by omega)] at mapped
  rw [walecki_removed_of_cutMap M cuts.c3 (by omega)] at mapped
  rw [walecki_removed_of_cutMap M cuts.c4 (by omega)] at mapped
  unfold WaleckiFourCuts.addedDifferences WaleckiFourCuts.removedDifferences
  exact mapped.cons M

/-- Sound direction of the invariant-cut criterion: invariant cuts make the
five reset blocks realize every difference `1,...,M` exactly once. -/
theorem WaleckiFourCuts.resetDifferences_perm {M : Nat}
    (cuts : WaleckiFourCuts M) (invariant : cuts.Invariant) :
    cuts.resetDifferences.Perm (canonicalRange 1 M) := by
  rw [cuts.resetDifferences_eq_interleave]
  have addedShape := interleaveHeads_perm cuts.addedDifferences
    cuts.internalDifferences (by rfl)
  have removedShape := interleaveHeads_perm cuts.removedDifferences
    cuts.internalDifferences (by rfl)
  have changed := (cuts.added_perm_removed invariant).append_right
    cuts.internalDifferences.flatten
  have descending := cuts.removedInterleave_eq_descending
  exact addedShape.trans <| changed.trans <| removedShape.symm.trans <|
    (List.Perm.of_eq descending).trans (waleckiDescending_perm M)

theorem WaleckiFourCuts.resetDifferences_exact {M : Nat}
    (cuts : WaleckiFourCuts M) (invariant : cuts.Invariant) :
    ExactRange cuts.resetDifferences 1 M := by
  exact exactRange_of_perm (cuts.resetDifferences_perm invariant).symm
    (canonicalRange_exact 1 M)

/-! ## Bridge from whole blocks to the numeric five-arm graph -/

/-- Certificate list in hub-first, five-contiguous-block order. -/
def fiveBlockCertificate (block0 block1 block2 block3 block4 : List Nat) :
    GracefulCertificate where
  labels := [0] ++ block0 ++ block1 ++ block2 ++ block3 ++ block4

private theorem waleckiArmEdges_endpoint_lt (start length : Nat)
    (startPositive : 0 < start) {edge : Nat × Nat}
    (member : edge ∈ armEdges start length) :
    edge.1 < start + length ∧ edge.2 < start + length := by
  cases length with
  | zero => simp [armEdges] at member
  | succ tailLength =>
      simp only [armEdges, List.mem_cons, List.mem_map, List.mem_range]
        at member
      rcases member with rfl | ⟨offset, offsetLt, rfl⟩
      · simp
        omega
      · constructor <;> omega

private theorem waleckiArmDifferences_append_trailing
    {labels trailing : List Nat} {start length : Nat}
    (startPositive : 0 < start)
    (labelsLength : labels.length = start + length) :
    (armEdges start length).map
        (edgeDifference (labels ++ trailing)) =
      (armEdges start length).map (edgeDifference labels) := by
  apply List.map_congr_left
  intro edge edgeMember
  have bounds := waleckiArmEdges_endpoint_lt start length startPositive edgeMember
  unfold edgeDifference
  rw [natAt_append_left, natAt_append_left]
  · simpa [labelsLength] using bounds.2
  · simpa [labelsLength] using bounds.1

private theorem waleckiArmDifferences_embedded
    {initial block trailing : List Nat} {start length : Nat}
    (startPositive : 0 < start)
    (initialLength : initial.length = start)
    (blockLength : block.length = length) :
    (armEdges start length).map
        (edgeDifference (initial ++ block ++ trailing)) =
      pathDifferences (natAt initial 0) block := by
  have prefixLength : (initial ++ block).length = start + length := by
    simp [initialLength, blockLength]
  calc
    _ = (armEdges start length).map
        (edgeDifference (initial ++ block)) :=
      waleckiArmDifferences_append_trailing startPositive prefixLength
    _ = pathDifferences (natAt initial 0) block :=
      armDifferences_append_eq_pathDifferences startPositive initialLength blockLength

theorem fiveBlockCertificate_edgeDifferences
    (spider : FiveArmSpider) (block0 block1 block2 block3 block4 : List Nat)
    (length0 : block0.length = spider.l0)
    (length1 : block1.length = spider.l1)
    (length2 : block2.length = spider.l2)
    (length3 : block3.length = spider.l3)
    (length4 : block4.length = spider.l4) :
    spider.edgeDifferences
        (fiveBlockCertificate block0 block1 block2 block3 block4) =
      pathDifferences 0 block0 ++ pathDifferences 0 block1 ++
        pathDifferences 0 block2 ++ pathDifferences 0 block3 ++
          pathDifferences 0 block4 := by
  let initial0 : List Nat := [0]
  let initial1 : List Nat := initial0 ++ block0
  let initial2 : List Nat := initial1 ++ block1
  let initial3 : List Nat := initial2 ++ block2
  let initial4 : List Nat := initial3 ++ block3
  have initial0Length : initial0.length = 1 := rfl
  have initial1Length : initial1.length = 1 + spider.l0 := by
    simp [initial1, initial0, length0, Nat.add_comm]
  have initial2Length : initial2.length = 1 + spider.l0 + spider.l1 := by
    simp [initial2, initial1Length, length1]
  have initial3Length : initial3.length =
      1 + spider.l0 + spider.l1 + spider.l2 := by
    simp [initial3, initial2Length, length2]
  have initial4Length : initial4.length =
      1 + spider.l0 + spider.l1 + spider.l2 + spider.l3 := by
    simp [initial4, initial3Length, length3]
  have arm0 := waleckiArmDifferences_embedded
    (initial := initial0) (block := block0)
    (trailing := block1 ++ block2 ++ block3 ++ block4)
    (start := 1) (length := spider.l0) (by omega)
    initial0Length length0
  have arm1 := waleckiArmDifferences_embedded
    (initial := initial1) (block := block1)
    (trailing := block2 ++ block3 ++ block4)
    (start := 1 + spider.l0) (length := spider.l1) (by omega)
    initial1Length length1
  have arm2 := waleckiArmDifferences_embedded
    (initial := initial2) (block := block2)
    (trailing := block3 ++ block4)
    (start := 1 + spider.l0 + spider.l1) (length := spider.l2) (by omega)
    initial2Length length2
  have arm3 := waleckiArmDifferences_embedded
    (initial := initial3) (block := block3) (trailing := block4)
    (start := 1 + spider.l0 + spider.l1 + spider.l2)
    (length := spider.l3) (by omega) initial3Length length3
  have arm4 := waleckiArmDifferences_embedded
    (initial := initial4) (block := block4) (trailing := [])
    (start := 1 + spider.l0 + spider.l1 + spider.l2 + spider.l3)
    (length := spider.l4) (by omega) initial4Length length4
  have hub0 : natAt initial0 0 = 0 := rfl
  have hub1 : natAt initial1 0 = 0 := by simp [initial1, initial0, natAt]
  have hub2 : natAt initial2 0 = 0 := by simp [initial2, initial1, initial0, natAt]
  have hub3 : natAt initial3 0 = 0 := by
    simp [initial3, initial2, initial1, initial0, natAt]
  have hub4 : natAt initial4 0 = 0 := by
    simp [initial4, initial3, initial2, initial1, initial0, natAt]
  rw [hub0] at arm0
  rw [hub1] at arm1
  rw [hub2] at arm2
  rw [hub3] at arm3
  rw [hub4] at arm4
  have arm0' :
      (armEdges 1 spider.l0).map
          (edgeDifference
            ([0] ++ (block0 ++ (block1 ++ (block2 ++ (block3 ++ block4)))))) =
        pathDifferences 0 block0 := by
    simpa [initial0, List.append_assoc] using arm0
  have arm1' :
      (armEdges (1 + spider.l0) spider.l1).map
          (edgeDifference
            ([0] ++ (block0 ++ (block1 ++ (block2 ++ (block3 ++ block4)))))) =
        pathDifferences 0 block1 := by
    simpa [initial0, initial1, List.append_assoc] using arm1
  have arm2' :
      (armEdges (1 + spider.l0 + spider.l1) spider.l2).map
          (edgeDifference
            ([0] ++ (block0 ++ (block1 ++ (block2 ++ (block3 ++ block4)))))) =
        pathDifferences 0 block2 := by
    simpa [initial0, initial1, initial2, List.append_assoc] using arm2
  have arm3' :
      (armEdges (1 + spider.l0 + spider.l1 + spider.l2) spider.l3).map
          (edgeDifference
            ([0] ++ (block0 ++ (block1 ++ (block2 ++ (block3 ++ block4)))))) =
        pathDifferences 0 block3 := by
    simpa [initial0, initial1, initial2, initial3,
      List.append_assoc] using arm3
  have arm4' :
      (armEdges (1 + spider.l0 + spider.l1 + spider.l2 + spider.l3)
          spider.l4).map
          (edgeDifference
            ([0] ++ (block0 ++ (block1 ++ (block2 ++ (block3 ++ block4)))))) =
        pathDifferences 0 block4 := by
    simpa [initial0, initial1, initial2, initial3, initial4,
      List.append_assoc] using arm4
  change
    ((armEdges 1 spider.l0 ++ armEdges (1 + spider.l0) spider.l1 ++
      armEdges (1 + spider.l0 + spider.l1) spider.l2 ++
      armEdges (1 + spider.l0 + spider.l1 + spider.l2) spider.l3 ++
      armEdges (1 + spider.l0 + spider.l1 + spider.l2 + spider.l3)
        spider.l4).map
      (edgeDifference
        ([0] ++ block0 ++ block1 ++ block2 ++ block3 ++ block4))) = _
  simp only [List.map_append, List.append_assoc]
  rw [arm0', arm1', arm2', arm3', arm4']

/-- A generic whole-block bridge into the exact numeric `FiveArmSpider`
semantics. -/
theorem fiveBlockCertificate_hubZero
    (spider : FiveArmSpider) (block0 block1 block2 block3 block4 : List Nat)
    (length0 : block0.length = spider.l0)
    (length1 : block1.length = spider.l1)
    (length2 : block2.length = spider.l2)
    (length3 : block3.length = spider.l3)
    (length4 : block4.length = spider.l4)
    (labelsPerm :
      [block0, block1, block2, block3, block4].flatten.Perm
        (canonicalRange 1 spider.edgeCount))
    (differencesPerm :
      [pathDifferences 0 block0, pathDifferences 0 block1,
        pathDifferences 0 block2, pathDifferences 0 block3,
        pathDifferences 0 block4].flatten.Perm
          (canonicalRange 1 spider.edgeCount)) :
    IsHubZeroGraceful spider
      (fiveBlockCertificate block0 block1 block2 block3 block4) := by
  refine ⟨?_, ?_, ?_⟩
  · simp [fiveBlockCertificate]
  · have targetShape : canonicalRange 0 spider.vertexCount =
        0 :: canonicalRange 1 spider.edgeCount := by
      have joined := canonicalRange_append 0 1 spider.edgeCount
      rw [show canonicalRange 0 1 = [0] by rfl] at joined
      have count : 1 + spider.edgeCount = spider.vertexCount := by
        simp [FiveArmSpider.vertexCount]
        omega
      rw [count] at joined
      simpa using joined.symm
    have withHub := labelsPerm.cons 0
    have certificatePerm :
        (fiveBlockCertificate block0 block1 block2 block3 block4).labels.Perm
          (canonicalRange 0 spider.vertexCount) := by
      rw [targetShape]
      simpa [fiveBlockCertificate, List.append_assoc] using withHub
    exact exactRange_of_perm certificatePerm.symm
      (canonicalRange_exact 0 spider.vertexCount)
  · rw [fiveBlockCertificate_edgeDifferences spider
      block0 block1 block2 block3 block4
      length0 length1 length2 length3 length4]
    have permutation :
        (pathDifferences 0 block0 ++ pathDifferences 0 block1 ++
          pathDifferences 0 block2 ++ pathDifferences 0 block3 ++
          pathDifferences 0 block4).Perm
            (canonicalRange 1 spider.edgeCount) := by
      simpa [List.append_assoc] using differencesPerm
    exact exactRange_of_perm permutation.symm
      (canonicalRange_exact 1 spider.edgeCount)

/-- Main formal promotion theorem.  Any whole-block permutation whose lengths
match a concrete sorted spider transports an invariant Walecki cut set to an
exact hub-zero graceful certificate. -/
theorem waleckiInvariantCuts_hubZeroGraceful {M : Nat}
    (cuts : WaleckiFourCuts M) (invariant : cuts.Invariant)
    (spider : FiveArmSpider) (block0 block1 block2 block3 block4 : List Nat)
    (blockOrder :
      [block0, block1, block2, block3, block4].Perm cuts.blocks)
    (total : spider.edgeCount = M)
    (length0 : block0.length = spider.l0)
    (length1 : block1.length = spider.l1)
    (length2 : block2.length = spider.l2)
    (length3 : block3.length = spider.l3)
    (length4 : block4.length = spider.l4) :
    IsHubZeroGraceful spider
      (fiveBlockCertificate block0 block1 block2 block3 block4) := by
  have labelsFromOrder := blockOrder.flatten
  have labelsPerm :
      [block0, block1, block2, block3, block4].flatten.Perm
        (canonicalRange 1 spider.edgeCount) := by
    rw [total]
    exact labelsFromOrder.trans cuts.blocks_labels_perm
  have differenceOrder := blockOrder.map (pathDifferences 0)
  have differenceFlatten := differenceOrder.flatten
  have differencesPerm :
      [pathDifferences 0 block0, pathDifferences 0 block1,
        pathDifferences 0 block2, pathDifferences 0 block3,
        pathDifferences 0 block4].flatten.Perm
          (canonicalRange 1 spider.edgeCount) := by
    rw [total]
    have toReset :
        [pathDifferences 0 block0, pathDifferences 0 block1,
          pathDifferences 0 block2, pathDifferences 0 block3,
          pathDifferences 0 block4].flatten.Perm cuts.resetDifferences := by
      simpa [WaleckiFourCuts.resetDifferences] using differenceFlatten
    exact toReset.trans (cuts.resetDifferences_perm invariant)
  exact fiveBlockCertificate_hubZero spider
    block0 block1 block2 block3 block4
    length0 length1 length2 length3 length4 labelsPerm differencesPerm

/-! ## Five explicit odd-parameter families -/

/-- Write the odd parameter as `d = 2*k+1`.  Family A has total
`(9*d+1)/2 = 9*k+5`. -/
def waleckiFamilyACuts (k : Nat) : WaleckiFourCuts (9 * k + 5) where
  c1 := 2 * k + 1
  c2 := 2 * (2 * k + 1)
  c3 := 3 * (2 * k + 1)
  c4 := 4 * (2 * k + 1)
  c1_positive := by omega
  c12 := by omega
  c23 := by omega
  c34 := by omega
  c4_lt_total := by omega

theorem waleckiFamilyACuts_invariant (k : Nat) :
    (waleckiFamilyACuts k).Invariant := by
  let M := 9 * k + 5
  let d := 2 * k + 1
  have map1 : waleckiCutMap M d = 4 * d := by
    rw [waleckiCutMap_formula M d (by dsimp [M, d]; omega)]
    split <;> dsimp [M, d] at * <;> omega
  have map2 : waleckiCutMap M (2 * d) = d := by
    rw [waleckiCutMap_formula M (2 * d) (by dsimp [M, d]; omega)]
    split <;> dsimp [M, d] at * <;> omega
  have map3 : waleckiCutMap M (3 * d) = 3 * d := by
    rw [waleckiCutMap_formula M (3 * d) (by dsimp [M, d]; omega)]
    split <;> dsimp [M, d] at * <;> omega
  have map4 : waleckiCutMap M (4 * d) = 2 * d := by
    rw [waleckiCutMap_formula M (4 * d) (by dsimp [M, d]; omega)]
    split <;> dsimp [M, d] at * <;> omega
  unfold WaleckiFourCuts.Invariant WaleckiFourCuts.indices
  change
    [waleckiCutMap M d, waleckiCutMap M (2 * d),
      waleckiCutMap M (3 * d), waleckiCutMap M (4 * d)].Perm
      [d, 2 * d, 3 * d, 4 * d]
  rw [map1, map2, map3, map4]
  have moveFront :
      [4 * d, d, 3 * d, 2 * d].Perm [d, 3 * d, 2 * d, 4 * d] := by
    simpa using (List.perm_append_comm
      (l₁ := [4 * d]) (l₂ := [d, 3 * d, 2 * d]))
  have swapMiddle :
      [d, 3 * d, 2 * d, 4 * d].Perm [d, 2 * d, 3 * d, 4 * d] := by
    exact (List.Perm.swap (2 * d) (3 * d) [4 * d]).cons d
  exact moveFront.trans swapMiddle

def waleckiFamilyASpider (k : Nat) (lower : 2 ≤ k) : FiveArmSpider where
  l0 := k + 1
  l1 := 2 * k + 1
  l2 := 2 * k + 1
  l3 := 2 * k + 1
  l4 := 2 * k + 1
  l0_nontrivial := by omega
  l1_nontrivial := by omega
  l2_nontrivial := by omega
  l3_nontrivial := by omega
  l4_nontrivial := by omega
  ordered01 := by omega
  ordered12 := by omega
  ordered23 := by omega
  ordered34 := by omega

def waleckiFamilyACertificate (k : Nat) : GracefulCertificate :=
  let cuts := waleckiFamilyACuts k
  fiveBlockCertificate cuts.block4 cuts.block0 cuts.block1 cuts.block2 cuts.block3

/-- Family A: `((d+1)/2,d,d,d,d)` for every odd `d=2*k+1 ≥ 5`. -/
theorem waleckiFamilyA_hubZero (k : Nat) (lower : 2 ≤ k) :
    IsHubZeroGraceful (waleckiFamilyASpider k lower)
      (waleckiFamilyACertificate k) := by
  let cuts := waleckiFamilyACuts k
  let spider := waleckiFamilyASpider k lower
  change IsHubZeroGraceful spider
    (fiveBlockCertificate cuts.block4 cuts.block0 cuts.block1
      cuts.block2 cuts.block3)
  apply waleckiInvariantCuts_hubZeroGraceful cuts
    (waleckiFamilyACuts_invariant k) spider
  · simpa [cuts, waleckiFamilyACuts, WaleckiFourCuts.blocks,
        WaleckiFourCuts.block0, WaleckiFourCuts.block1,
        WaleckiFourCuts.block2, WaleckiFourCuts.block3,
        WaleckiFourCuts.block4] using
      (List.perm_append_comm
        (l₁ := [(waleckiFamilyACuts k).block4])
        (l₂ := [(waleckiFamilyACuts k).block0,
          (waleckiFamilyACuts k).block1, (waleckiFamilyACuts k).block2,
          (waleckiFamilyACuts k).block3]))
  · simp [spider, waleckiFamilyASpider, FiveArmSpider.edgeCount,
      FiveArmSpider.armLengths]
    omega
  all_goals
    (simp [cuts, spider, waleckiFamilyACuts, waleckiFamilyASpider,
        WaleckiFourCuts.block0, WaleckiFourCuts.block1,
        WaleckiFourCuts.block2, WaleckiFourCuts.block3,
        WaleckiFourCuts.block4, waleckiBlock_length] <;> omega)

theorem waleckiFamilyA_in_complement (k : Nat) (lower : 2 ≤ k) :
    (waleckiFamilyASpider k lower).l0 + 2 ≤
        (waleckiFamilyASpider k lower).l4 ∧
      3 ≤ (waleckiFamilyASpider k lower).l3 := by
  simp [waleckiFamilyASpider]
  omega

/-! ### Family B -/

def waleckiFamilyBCuts (k : Nat) : WaleckiFourCuts (15 * k + 8) where
  c1 := 2 * k + 1
  c2 := 2 * (2 * k + 1)
  c3 := 4 * (2 * k + 1)
  c4 := 7 * (2 * k + 1)
  c1_positive := by omega
  c12 := by omega
  c23 := by omega
  c34 := by omega
  c4_lt_total := by omega

theorem waleckiFamilyBCuts_invariant (k : Nat) :
    (waleckiFamilyBCuts k).Invariant := by
  let M := 15 * k + 8
  let d := 2 * k + 1
  have map1 : waleckiCutMap M d = 7 * d := by
    rw [waleckiCutMap_formula M d (by dsimp [M, d]; omega)]
    split <;> dsimp [M, d] at * <;> omega
  have map2 : waleckiCutMap M (2 * d) = d := by
    rw [waleckiCutMap_formula M (2 * d) (by dsimp [M, d]; omega)]
    split <;> dsimp [M, d] at * <;> omega
  have map4 : waleckiCutMap M (4 * d) = 2 * d := by
    rw [waleckiCutMap_formula M (4 * d) (by dsimp [M, d]; omega)]
    split <;> dsimp [M, d] at * <;> omega
  have map7 : waleckiCutMap M (7 * d) = 4 * d := by
    rw [waleckiCutMap_formula M (7 * d) (by dsimp [M, d]; omega)]
    split <;> dsimp [M, d] at * <;> omega
  unfold WaleckiFourCuts.Invariant WaleckiFourCuts.indices
  change
    [waleckiCutMap M d, waleckiCutMap M (2 * d),
      waleckiCutMap M (4 * d), waleckiCutMap M (7 * d)].Perm
      [d, 2 * d, 4 * d, 7 * d]
  rw [map1, map2, map4, map7]
  simpa using (List.perm_append_comm
    (l₁ := [7 * d]) (l₂ := [d, 2 * d, 4 * d]))

def waleckiFamilyBSpider (k : Nat) (lower : 1 ≤ k) : FiveArmSpider where
  l0 := k + 1
  l1 := 2 * k + 1
  l2 := 2 * k + 1
  l3 := 2 * (2 * k + 1)
  l4 := 3 * (2 * k + 1)
  l0_nontrivial := by omega
  l1_nontrivial := by omega
  l2_nontrivial := by omega
  l3_nontrivial := by omega
  l4_nontrivial := by omega
  ordered01 := by omega
  ordered12 := by omega
  ordered23 := by omega
  ordered34 := by omega

def waleckiFamilyBCertificate (k : Nat) : GracefulCertificate :=
  let cuts := waleckiFamilyBCuts k
  fiveBlockCertificate cuts.block4 cuts.block0 cuts.block1 cuts.block2 cuts.block3

/-- Family B: `((d+1)/2,d,d,2d,3d)` for odd `d=2*k+1 ≥ 3`. -/
theorem waleckiFamilyB_hubZero (k : Nat) (lower : 1 ≤ k) :
    IsHubZeroGraceful (waleckiFamilyBSpider k lower)
      (waleckiFamilyBCertificate k) := by
  let cuts := waleckiFamilyBCuts k
  let spider := waleckiFamilyBSpider k lower
  change IsHubZeroGraceful spider
    (fiveBlockCertificate cuts.block4 cuts.block0 cuts.block1
      cuts.block2 cuts.block3)
  apply waleckiInvariantCuts_hubZeroGraceful cuts
    (waleckiFamilyBCuts_invariant k) spider
  · simpa [cuts, waleckiFamilyBCuts, WaleckiFourCuts.blocks,
        WaleckiFourCuts.block0, WaleckiFourCuts.block1,
        WaleckiFourCuts.block2, WaleckiFourCuts.block3,
        WaleckiFourCuts.block4] using
      (List.perm_append_comm
        (l₁ := [(waleckiFamilyBCuts k).block4])
        (l₂ := [(waleckiFamilyBCuts k).block0,
          (waleckiFamilyBCuts k).block1, (waleckiFamilyBCuts k).block2,
          (waleckiFamilyBCuts k).block3]))
  · simp [spider, waleckiFamilyBSpider, FiveArmSpider.edgeCount,
      FiveArmSpider.armLengths]
    omega
  all_goals
    (simp [cuts, spider, waleckiFamilyBCuts, waleckiFamilyBSpider,
        WaleckiFourCuts.block0, WaleckiFourCuts.block1,
        WaleckiFourCuts.block2, WaleckiFourCuts.block3,
        WaleckiFourCuts.block4, waleckiBlock_length] <;> omega)

theorem waleckiFamilyB_in_complement (k : Nat) (lower : 1 ≤ k) :
    (waleckiFamilyBSpider k lower).l0 + 2 ≤
        (waleckiFamilyBSpider k lower).l4 ∧
      3 ≤ (waleckiFamilyBSpider k lower).l3 := by
  simp [waleckiFamilyBSpider]
  omega

/-! ### Family D -/

def waleckiFamilyDCuts (k : Nat) : WaleckiFourCuts (17 * k + 9) where
  c1 := 2 * k + 1
  c2 := 2 * (2 * k + 1)
  c3 := 4 * (2 * k + 1)
  c4 := 8 * (2 * k + 1)
  c1_positive := by omega
  c12 := by omega
  c23 := by omega
  c34 := by omega
  c4_lt_total := by omega

theorem waleckiFamilyDCuts_invariant (k : Nat) :
    (waleckiFamilyDCuts k).Invariant := by
  let M := 17 * k + 9
  let d := 2 * k + 1
  have map1 : waleckiCutMap M d = 8 * d := by
    rw [waleckiCutMap_formula M d (by dsimp [M, d]; omega)]
    split <;> dsimp [M, d] at * <;> omega
  have map2 : waleckiCutMap M (2 * d) = d := by
    rw [waleckiCutMap_formula M (2 * d) (by dsimp [M, d]; omega)]
    split <;> dsimp [M, d] at * <;> omega
  have map4 : waleckiCutMap M (4 * d) = 2 * d := by
    rw [waleckiCutMap_formula M (4 * d) (by dsimp [M, d]; omega)]
    split <;> dsimp [M, d] at * <;> omega
  have map8 : waleckiCutMap M (8 * d) = 4 * d := by
    rw [waleckiCutMap_formula M (8 * d) (by dsimp [M, d]; omega)]
    split <;> dsimp [M, d] at * <;> omega
  unfold WaleckiFourCuts.Invariant WaleckiFourCuts.indices
  change
    [waleckiCutMap M d, waleckiCutMap M (2 * d),
      waleckiCutMap M (4 * d), waleckiCutMap M (8 * d)].Perm
      [d, 2 * d, 4 * d, 8 * d]
  rw [map1, map2, map4, map8]
  simpa using (List.perm_append_comm
    (l₁ := [8 * d]) (l₂ := [d, 2 * d, 4 * d]))

def waleckiFamilyDSpider (k : Nat) (lower : 1 ≤ k) : FiveArmSpider where
  l0 := k + 1
  l1 := 2 * k + 1
  l2 := 2 * k + 1
  l3 := 2 * (2 * k + 1)
  l4 := 4 * (2 * k + 1)
  l0_nontrivial := by omega
  l1_nontrivial := by omega
  l2_nontrivial := by omega
  l3_nontrivial := by omega
  l4_nontrivial := by omega
  ordered01 := by omega
  ordered12 := by omega
  ordered23 := by omega
  ordered34 := by omega

def waleckiFamilyDCertificate (k : Nat) : GracefulCertificate :=
  let cuts := waleckiFamilyDCuts k
  fiveBlockCertificate cuts.block4 cuts.block0 cuts.block1 cuts.block2 cuts.block3

/-- Family D: `((d+1)/2,d,d,2d,4d)` for odd `d=2*k+1 ≥ 3`. -/
theorem waleckiFamilyD_hubZero (k : Nat) (lower : 1 ≤ k) :
    IsHubZeroGraceful (waleckiFamilyDSpider k lower)
      (waleckiFamilyDCertificate k) := by
  let cuts := waleckiFamilyDCuts k
  let spider := waleckiFamilyDSpider k lower
  change IsHubZeroGraceful spider
    (fiveBlockCertificate cuts.block4 cuts.block0 cuts.block1
      cuts.block2 cuts.block3)
  apply waleckiInvariantCuts_hubZeroGraceful cuts
    (waleckiFamilyDCuts_invariant k) spider
  · simpa [cuts, waleckiFamilyDCuts, WaleckiFourCuts.blocks,
        WaleckiFourCuts.block0, WaleckiFourCuts.block1,
        WaleckiFourCuts.block2, WaleckiFourCuts.block3,
        WaleckiFourCuts.block4] using
      (List.perm_append_comm
        (l₁ := [(waleckiFamilyDCuts k).block4])
        (l₂ := [(waleckiFamilyDCuts k).block0,
          (waleckiFamilyDCuts k).block1, (waleckiFamilyDCuts k).block2,
          (waleckiFamilyDCuts k).block3]))
  · simp [spider, waleckiFamilyDSpider, FiveArmSpider.edgeCount,
      FiveArmSpider.armLengths]
    omega
  all_goals
    (simp [cuts, spider, waleckiFamilyDCuts, waleckiFamilyDSpider,
        WaleckiFourCuts.block0, WaleckiFourCuts.block1,
        WaleckiFourCuts.block2, WaleckiFourCuts.block3,
        WaleckiFourCuts.block4, waleckiBlock_length] <;> omega)

theorem waleckiFamilyD_in_complement (k : Nat) (lower : 1 ≤ k) :
    (waleckiFamilyDSpider k lower).l0 + 2 ≤
        (waleckiFamilyDSpider k lower).l4 ∧
      3 ≤ (waleckiFamilyDSpider k lower).l3 := by
  simp [waleckiFamilyDSpider]
  omega

/-! ### Family C -/

def waleckiFamilyCCuts (k : Nat) : WaleckiFourCuts (17 * k + 9) where
  c1 := 3 * (2 * k + 1)
  c2 := 5 * (2 * k + 1)
  c3 := 6 * (2 * k + 1)
  c4 := 7 * (2 * k + 1)
  c1_positive := by omega
  c12 := by omega
  c23 := by omega
  c34 := by omega
  c4_lt_total := by omega

theorem waleckiFamilyCCuts_invariant (k : Nat) :
    (waleckiFamilyCCuts k).Invariant := by
  let M := 17 * k + 9
  let d := 2 * k + 1
  have map3 : waleckiCutMap M (3 * d) = 7 * d := by
    rw [waleckiCutMap_formula M (3 * d) (by dsimp [M, d]; omega)]
    split <;> dsimp [M, d] at * <;> omega
  have map5 : waleckiCutMap M (5 * d) = 6 * d := by
    rw [waleckiCutMap_formula M (5 * d) (by dsimp [M, d]; omega)]
    split <;> dsimp [M, d] at * <;> omega
  have map6 : waleckiCutMap M (6 * d) = 3 * d := by
    rw [waleckiCutMap_formula M (6 * d) (by dsimp [M, d]; omega)]
    split <;> dsimp [M, d] at * <;> omega
  have map7 : waleckiCutMap M (7 * d) = 5 * d := by
    rw [waleckiCutMap_formula M (7 * d) (by dsimp [M, d]; omega)]
    split <;> dsimp [M, d] at * <;> omega
  unfold WaleckiFourCuts.Invariant WaleckiFourCuts.indices
  change
    [waleckiCutMap M (3 * d), waleckiCutMap M (5 * d),
      waleckiCutMap M (6 * d), waleckiCutMap M (7 * d)].Perm
      [3 * d, 5 * d, 6 * d, 7 * d]
  rw [map3, map5, map6, map7]
  have move :
      [7 * d, 6 * d, 3 * d, 5 * d].Perm
        [3 * d, 5 * d, 7 * d, 6 * d] := by
    simpa using (List.perm_append_comm
      (l₁ := [7 * d, 6 * d]) (l₂ := [3 * d, 5 * d]))
  have swap :
      [3 * d, 5 * d, 7 * d, 6 * d].Perm
        [3 * d, 5 * d, 6 * d, 7 * d] := by
    exact (List.Perm.swap (6 * d) (7 * d) []).cons (5 * d) |>.cons (3 * d)
  exact move.trans swap

def waleckiFamilyCSpider (k : Nat) (lower : 1 ≤ k) : FiveArmSpider where
  l0 := 2 * k + 1
  l1 := 2 * k + 1
  l2 := 3 * k + 2
  l3 := 2 * (2 * k + 1)
  l4 := 3 * (2 * k + 1)
  l0_nontrivial := by omega
  l1_nontrivial := by omega
  l2_nontrivial := by omega
  l3_nontrivial := by omega
  l4_nontrivial := by omega
  ordered01 := by omega
  ordered12 := by omega
  ordered23 := by omega
  ordered34 := by omega

def waleckiFamilyCCertificate (k : Nat) : GracefulCertificate :=
  let cuts := waleckiFamilyCCuts k
  fiveBlockCertificate cuts.block2 cuts.block3 cuts.block4 cuts.block1 cuts.block0

/-- Family C: `(d,d,(3d+1)/2,2d,3d)` for odd `d=2*k+1 ≥ 3`. -/
theorem waleckiFamilyC_hubZero (k : Nat) (lower : 1 ≤ k) :
    IsHubZeroGraceful (waleckiFamilyCSpider k lower)
      (waleckiFamilyCCertificate k) := by
  let cuts := waleckiFamilyCCuts k
  let spider := waleckiFamilyCSpider k lower
  change IsHubZeroGraceful spider
    (fiveBlockCertificate cuts.block2 cuts.block3 cuts.block4
      cuts.block1 cuts.block0)
  apply waleckiInvariantCuts_hubZeroGraceful cuts
    (waleckiFamilyCCuts_invariant k) spider
  · have move :
        [cuts.block2, cuts.block3, cuts.block4, cuts.block1, cuts.block0].Perm
          [cuts.block1, cuts.block0, cuts.block2, cuts.block3,
            cuts.block4] := by
      simpa using (List.perm_append_comm
        (l₁ := [cuts.block2, cuts.block3, cuts.block4])
        (l₂ := [cuts.block1, cuts.block0]))
    have swap :
        [cuts.block1, cuts.block0, cuts.block2, cuts.block3,
          cuts.block4].Perm
        [cuts.block0, cuts.block1, cuts.block2, cuts.block3,
          cuts.block4] := by
      exact (List.Perm.swap cuts.block0 cuts.block1
        [cuts.block2, cuts.block3, cuts.block4])
    simpa [cuts, waleckiFamilyCCuts, WaleckiFourCuts.blocks,
      WaleckiFourCuts.block0, WaleckiFourCuts.block1,
      WaleckiFourCuts.block2, WaleckiFourCuts.block3,
      WaleckiFourCuts.block4] using move.trans swap
  · simp [spider, waleckiFamilyCSpider, FiveArmSpider.edgeCount,
      FiveArmSpider.armLengths]
    omega
  all_goals
    (simp [cuts, spider, waleckiFamilyCCuts, waleckiFamilyCSpider,
        WaleckiFourCuts.block0, WaleckiFourCuts.block1,
        WaleckiFourCuts.block2, WaleckiFourCuts.block3,
        WaleckiFourCuts.block4, waleckiBlock_length] <;> omega)

theorem waleckiFamilyC_in_complement (k : Nat) (lower : 1 ≤ k) :
    (waleckiFamilyCSpider k lower).l0 + 2 ≤
        (waleckiFamilyCSpider k lower).l4 ∧
      3 ≤ (waleckiFamilyCSpider k lower).l3 := by
  simp [waleckiFamilyCSpider]
  omega

/-! ### Family E -/

def waleckiFamilyECuts (k : Nat) : WaleckiFourCuts (21 * k + 11) where
  c1 := 3 * (2 * k + 1)
  c2 := 6 * (2 * k + 1)
  c3 := 7 * (2 * k + 1)
  c4 := 9 * (2 * k + 1)
  c1_positive := by omega
  c12 := by omega
  c23 := by omega
  c34 := by omega
  c4_lt_total := by omega

theorem waleckiFamilyECuts_invariant (k : Nat) :
    (waleckiFamilyECuts k).Invariant := by
  let M := 21 * k + 11
  let d := 2 * k + 1
  have map3 : waleckiCutMap M (3 * d) = 9 * d := by
    rw [waleckiCutMap_formula M (3 * d) (by dsimp [M, d]; omega)]
    split <;> dsimp [M, d] at * <;> omega
  have map6 : waleckiCutMap M (6 * d) = 3 * d := by
    rw [waleckiCutMap_formula M (6 * d) (by dsimp [M, d]; omega)]
    split <;> dsimp [M, d] at * <;> omega
  have map7 : waleckiCutMap M (7 * d) = 7 * d := by
    rw [waleckiCutMap_formula M (7 * d) (by dsimp [M, d]; omega)]
    split <;> dsimp [M, d] at * <;> omega
  have map9 : waleckiCutMap M (9 * d) = 6 * d := by
    rw [waleckiCutMap_formula M (9 * d) (by dsimp [M, d]; omega)]
    split <;> dsimp [M, d] at * <;> omega
  unfold WaleckiFourCuts.Invariant WaleckiFourCuts.indices
  change
    [waleckiCutMap M (3 * d), waleckiCutMap M (6 * d),
      waleckiCutMap M (7 * d), waleckiCutMap M (9 * d)].Perm
      [3 * d, 6 * d, 7 * d, 9 * d]
  rw [map3, map6, map7, map9]
  have move :
      [9 * d, 3 * d, 7 * d, 6 * d].Perm
        [3 * d, 7 * d, 6 * d, 9 * d] := by
    simpa using (List.perm_append_comm
      (l₁ := [9 * d]) (l₂ := [3 * d, 7 * d, 6 * d]))
  have swap :
      [3 * d, 7 * d, 6 * d, 9 * d].Perm
        [3 * d, 6 * d, 7 * d, 9 * d] := by
    exact (List.Perm.swap (6 * d) (7 * d) [9 * d]).cons (3 * d)
  exact move.trans swap

def waleckiFamilyESpider (k : Nat) (lower : 1 ≤ k) : FiveArmSpider where
  l0 := 2 * k + 1
  l1 := 3 * k + 2
  l2 := 2 * (2 * k + 1)
  l3 := 3 * (2 * k + 1)
  l4 := 3 * (2 * k + 1)
  l0_nontrivial := by omega
  l1_nontrivial := by omega
  l2_nontrivial := by omega
  l3_nontrivial := by omega
  l4_nontrivial := by omega
  ordered01 := by omega
  ordered12 := by omega
  ordered23 := by omega
  ordered34 := by omega

def waleckiFamilyECertificate (k : Nat) : GracefulCertificate :=
  let cuts := waleckiFamilyECuts k
  fiveBlockCertificate cuts.block2 cuts.block4 cuts.block3 cuts.block0 cuts.block1

/-- Family E: `(d,(3d+1)/2,2d,3d,3d)` for odd `d=2*k+1 ≥ 3`. -/
theorem waleckiFamilyE_hubZero (k : Nat) (lower : 1 ≤ k) :
    IsHubZeroGraceful (waleckiFamilyESpider k lower)
      (waleckiFamilyECertificate k) := by
  let cuts := waleckiFamilyECuts k
  let spider := waleckiFamilyESpider k lower
  change IsHubZeroGraceful spider
    (fiveBlockCertificate cuts.block2 cuts.block4 cuts.block3
      cuts.block0 cuts.block1)
  apply waleckiInvariantCuts_hubZeroGraceful cuts
    (waleckiFamilyECuts_invariant k) spider
  · have move :
        [cuts.block2, cuts.block4, cuts.block3, cuts.block0,
          cuts.block1].Perm
        [cuts.block0, cuts.block1, cuts.block2, cuts.block4,
          cuts.block3] := by
      simpa using (List.perm_append_comm
        (l₁ := [cuts.block2, cuts.block4, cuts.block3])
        (l₂ := [cuts.block0, cuts.block1]))
    have swap :
        [cuts.block0, cuts.block1, cuts.block2, cuts.block4,
          cuts.block3].Perm
        [cuts.block0, cuts.block1, cuts.block2, cuts.block3,
          cuts.block4] := by
      exact (List.Perm.swap cuts.block3 cuts.block4 []).append_left
        [cuts.block0, cuts.block1, cuts.block2]
    simpa [cuts, waleckiFamilyECuts, WaleckiFourCuts.blocks,
      WaleckiFourCuts.block0, WaleckiFourCuts.block1,
      WaleckiFourCuts.block2, WaleckiFourCuts.block3,
      WaleckiFourCuts.block4] using move.trans swap
  · simp [spider, waleckiFamilyESpider, FiveArmSpider.edgeCount,
      FiveArmSpider.armLengths]
    omega
  all_goals
    (simp [cuts, spider, waleckiFamilyECuts, waleckiFamilyESpider,
        WaleckiFourCuts.block0, WaleckiFourCuts.block1,
        WaleckiFourCuts.block2, WaleckiFourCuts.block3,
        WaleckiFourCuts.block4, waleckiBlock_length] <;> omega)

theorem waleckiFamilyE_in_complement (k : Nat) (lower : 1 ≤ k) :
    (waleckiFamilyESpider k lower).l0 + 2 ≤
        (waleckiFamilyESpider k lower).l4 ∧
      3 ≤ (waleckiFamilyESpider k lower).l3 := by
  simp [waleckiFamilyESpider]
  omega

/-! ## Small representatives named for audit -/

theorem waleckiFamilyA_ground_3_5_5_5_5 :
    IsHubZeroGraceful (waleckiFamilyASpider 2 (by decide))
      (waleckiFamilyACertificate 2) :=
  waleckiFamilyA_hubZero 2 (by decide)

theorem waleckiFamilyB_ground_2_3_3_6_9 :
    IsHubZeroGraceful (waleckiFamilyBSpider 1 (by decide))
      (waleckiFamilyBCertificate 1) :=
  waleckiFamilyB_hubZero 1 (by decide)

theorem waleckiFamilyC_ground_3_3_5_6_9 :
    IsHubZeroGraceful (waleckiFamilyCSpider 1 (by decide))
      (waleckiFamilyCCertificate 1) :=
  waleckiFamilyC_hubZero 1 (by decide)

theorem waleckiFamilyD_ground_2_3_3_6_12 :
    IsHubZeroGraceful (waleckiFamilyDSpider 1 (by decide))
      (waleckiFamilyDCertificate 1) :=
  waleckiFamilyD_hubZero 1 (by decide)

theorem waleckiFamilyE_ground_3_5_6_9_9 :
    IsHubZeroGraceful (waleckiFamilyESpider 1 (by decide))
      (waleckiFamilyECertificate 1) :=
  waleckiFamilyE_hubZero 1 (by decide)



end ProofGraphSpiderUniversal
