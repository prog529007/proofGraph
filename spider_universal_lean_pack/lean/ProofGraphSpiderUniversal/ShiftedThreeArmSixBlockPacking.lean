import ProofGraphSpiderUniversal.ShiftedThreeEqualAmalgamation

/-!
# Six-block packing for shifted three-arm blocks

This module formalizes the reusable conditional kernel from the reviewed
six-block packing construction.  It transports three explicitly supplied
endpoint-alpha paths into six low/high label blocks and packages the result as
a shifted, gapped three-arm block.

The endpoint paths are hypotheses.  In particular, this module does not
formalize or assume the Cattell endpoint-existence theorem, the LOW/HIGH
parameter bands, or any claim about the residual parameter set.  A shifted
block with positive gap is not, by itself, a conventional graceful labeling
on the vertex interval beginning at zero.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Explicit endpoint-alpha witnesses -/

/-- A root-to-leaf alpha-labeled path on `n` vertices.  The canonical low
class is `0,...,ell-1`, the high class is `ell,...,n-1`, and `root` is the
label at the endpoint that will be joined to the zero hub.

This is deliberately an explicit witness object, not a literature-backed
existence assertion. -/
structure EndpointAlphaPathWitness (n ell root : Nat) where
  values : List Nat
  ellPositive : 1 ≤ ell
  ellLt : ell < n
  length : values.length = n
  head : values.head? = some root
  labelsExact : ExactRange values 0 n
  acrossCut : AlphaAcrossCut (ell - 1) values
  internalDifferencesExact :
    ExactRange (consecutiveAbsDifferences values) 1 (n - 1)

/-! ## Low/high block transport -/

/-- Translate the canonical low class to the block beginning at `lowStart`
and the canonical high class to the block beginning at `highStart`. -/
def sixBlockTranslate (ell lowStart highStart value : Nat) : Nat :=
  if value < ell then lowStart + value
  else highStart + (value - ell)

/-- Translate every label of one endpoint-alpha path. -/
def sixBlockTranslateArm (ell lowStart highStart : Nat)
    (values : List Nat) : List Nat :=
  values.map (sixBlockTranslate ell lowStart highStart)

/-- The gap, in label coordinates, between one low block and its following
high block. -/
def sixBlockOffset (ell lowStart highStart : Nat) : Nat :=
  highStart - lowStart - ell

@[simp] theorem sixBlockTranslate_low
    {ell lowStart highStart value : Nat} (low : value < ell) :
    sixBlockTranslate ell lowStart highStart value = lowStart + value := by
  simp [sixBlockTranslate, low]

@[simp] theorem sixBlockTranslate_high
    {ell lowStart highStart value : Nat} (high : ell ≤ value) :
    sixBlockTranslate ell lowStart highStart value =
      highStart + (value - ell) := by
  simp [sixBlockTranslate, Nat.not_lt.mpr high]

@[simp] theorem sixBlockTranslateArm_length
    (ell lowStart highStart : Nat) (values : List Nat) :
    (sixBlockTranslateArm ell lowStart highStart values).length =
      values.length := by
  simp [sixBlockTranslateArm]

theorem sixBlockTranslateArm_head
    {n ell root lowStart highStart : Nat}
    (path : EndpointAlphaPathWitness n ell root) :
    (sixBlockTranslateArm ell lowStart highStart path.values).head? =
      some (sixBlockTranslate ell lowStart highStart root) := by
  simp [sixBlockTranslateArm, path.head]

private theorem canonicalRange_map_sixBlockTranslate_low
    (ell lowStart highStart : Nat) :
    (canonicalRange 0 ell).map
        (sixBlockTranslate ell lowStart highStart) =
      canonicalRange lowStart ell := by
  simp only [canonicalRange, List.map_map, Function.comp_def, Nat.zero_add]
  apply List.map_congr_left
  intro offset member
  simp only [List.mem_range] at member
  exact sixBlockTranslate_low member

private theorem canonicalRange_map_sixBlockTranslate_high
    (n ell lowStart highStart : Nat) :
    (canonicalRange ell (n - ell)).map
        (sixBlockTranslate ell lowStart highStart) =
      canonicalRange highStart (n - ell) := by
  simp only [canonicalRange, List.map_map, Function.comp_def]
  apply List.map_congr_left
  intro offset member
  simp only [List.mem_range] at member
  rw [sixBlockTranslate_high (by omega)]
  congr 1
  omega

/-- The translated labels of one witness occupy exactly its named low and
high blocks.  This lemma exposes the label-transport fact needed by later
concrete block-order corollaries. -/
theorem EndpointAlphaPathWitness.translatedLabelsPerm
    {n ell root lowStart highStart : Nat}
    (path : EndpointAlphaPathWitness n ell root) :
    (sixBlockTranslateArm ell lowStart highStart path.values).Perm
      (canonicalRange lowStart ell ++
        canonicalRange highStart (n - ell)) := by
  have ellLe : ell ≤ n := Nat.le_of_lt path.ellLt
  have source := (exactRange_perm_canonical path.labelsExact).map
    (sixBlockTranslate ell lowStart highStart)
  have split :
      canonicalRange 0 n =
        canonicalRange 0 ell ++ canonicalRange ell (n - ell) := by
    have joined := canonicalRange_append 0 ell (n - ell)
    rw [Nat.add_sub_of_le ellLe] at joined
    simpa using joined.symm
  rw [split, List.map_append,
    canonicalRange_map_sixBlockTranslate_low,
    canonicalRange_map_sixBlockTranslate_high n ell lowStart highStart]
    at source
  simpa [sixBlockTranslateArm] using source

/-- Translating an edge across separated low/high blocks adds the block gap
to its absolute difference. -/
theorem sixBlockTranslate_absDiff
    {ell lowStart highStart left right : Nat}
    (ellPositive : 1 ≤ ell)
    (separated : lowStart + ell ≤ highStart)
    (crosses : CrossesAlphaCut (ell - 1) left right) :
    absDiff (sixBlockTranslate ell lowStart highStart left)
        (sixBlockTranslate ell lowStart highStart right) =
      absDiff left right + sixBlockOffset ell lowStart highStart := by
  rcases crosses with ⟨leftLow, rightHigh⟩ | ⟨rightLow, leftHigh⟩
  · rw [sixBlockTranslate_low (by omega),
      sixBlockTranslate_high (by omega)]
    simp [absDiff, sixBlockOffset]
    omega
  · rw [sixBlockTranslate_high (by omega),
      sixBlockTranslate_low (by omega)]
    simp [absDiff, sixBlockOffset]
    omega

private theorem sixBlockTranslate_differencesFrom
    (ell lowStart highStart : Nat)
    (ellPositive : 1 ≤ ell)
    (separated : lowStart + ell ≤ highStart) :
    ∀ (previous : Nat) (rest : List Nat),
      AlphaAcrossCut (ell - 1) (previous :: rest) →
      consecutiveAbsDifferencesFrom
          (sixBlockTranslate ell lowStart highStart previous)
          (sixBlockTranslateArm ell lowStart highStart rest) =
        (consecutiveAbsDifferencesFrom previous rest).map
          (fun difference =>
            difference + sixBlockOffset ell lowStart highStart)
  | _, [], _ => rfl
  | previous, next :: tail, crossing => by
      simp only [AlphaAcrossCut] at crossing
      simp only [sixBlockTranslateArm, List.map_cons,
        consecutiveAbsDifferencesFrom, List.map_cons, List.cons.injEq]
      constructor
      · exact sixBlockTranslate_absDiff ellPositive separated crossing.1
      · exact sixBlockTranslate_differencesFrom ell lowStart highStart
          ellPositive separated next tail crossing.2

/-- Every internal difference of a translated endpoint-alpha path is raised
by its low/high block offset. -/
theorem sixBlockTranslate_consecutiveAbsDifferences
    {n ell root lowStart highStart : Nat}
    (path : EndpointAlphaPathWitness n ell root)
    (separated : lowStart + ell ≤ highStart) :
    consecutiveAbsDifferences
        (sixBlockTranslateArm ell lowStart highStart path.values) =
      (consecutiveAbsDifferences path.values).map
        (fun difference =>
          difference + sixBlockOffset ell lowStart highStart) := by
  cases values : path.values with
  | nil => rfl
  | cons first rest =>
      have crossing : AlphaAcrossCut (ell - 1) (first :: rest) := by
        simpa [values] using path.acrossCut
      simp only [sixBlockTranslateArm, List.map_cons,
        consecutiveAbsDifferences]
      exact sixBlockTranslate_differencesFrom ell lowStart highStart
        path.ellPositive separated first rest crossing

/-- The translated internal differences occupy the interval
`D+1,...,D+n-1`, where `D` is the low/high block offset. -/
theorem EndpointAlphaPathWitness.translatedInternalDifferencesPerm
    {n ell root lowStart highStart : Nat}
    (path : EndpointAlphaPathWitness n ell root)
    (separated : lowStart + ell ≤ highStart) :
    (consecutiveAbsDifferences
        (sixBlockTranslateArm ell lowStart highStart path.values)).Perm
      (canonicalRange (sixBlockOffset ell lowStart highStart + 1)
        (n - 1)) := by
  rw [sixBlockTranslate_consecutiveAbsDifferences path separated]
  have mapped :=
    (exactRange_perm_canonical path.internalDifferencesExact).map
      (fun difference =>
        difference + sixBlockOffset ell lowStart highStart)
  rw [canonicalRange_map_add
    (sixBlockOffset ell lowStart highStart) 1 (n - 1)] at mapped
  simpa [Nat.add_comm] using mapped

/-! ## Exact finite packing hypotheses -/

/-- The six canonical low/high blocks, grouped by arm.  `ExactRange` on this
list is the finite, visibly checkable form of the six blocks tiling the shifted
nonhub-label interval. -/
def sixBlockLabelIntervals
    (n0 ell0 low0 high0 n1 ell1 low1 high1 n2 ell2 low2 high2 : Nat) :
    List Nat :=
  canonicalRange low0 ell0 ++ canonicalRange high0 (n0 - ell0) ++
    canonicalRange low1 ell1 ++ canonicalRange high1 (n1 - ell1) ++
      canonicalRange low2 ell2 ++ canonicalRange high2 (n2 - ell2)

/-- The three translated internal-difference intervals, each followed by its
translated root difference.  Exactness of this list is equivalent to the
pairwise-disjoint interval and complementary-root packing conditions used in
the paper proof. -/
def sixBlockDifferenceIntervals
    (n0 ell0 low0 high0 root0 n1 ell1 low1 high1 root1
      n2 ell2 low2 high2 root2 : Nat) : List Nat :=
  canonicalRange (sixBlockOffset ell0 low0 high0 + 1) (n0 - 1) ++
      [sixBlockTranslate ell0 low0 high0 root0] ++
    canonicalRange (sixBlockOffset ell1 low1 high1 + 1) (n1 - 1) ++
      [sixBlockTranslate ell1 low1 high1 root1] ++
    canonicalRange (sixBlockOffset ell2 low2 high2 + 1) (n2 - 1) ++
      [sixBlockTranslate ell2 low2 high2 root2]

def SixBlockLabelPacking
    (n0 ell0 low0 high0 n1 ell1 low1 high1 n2 ell2 low2 high2 gap : Nat) :
    Prop :=
  ExactRange
    (sixBlockLabelIntervals
      n0 ell0 low0 high0 n1 ell1 low1 high1 n2 ell2 low2 high2)
    (gap + 1) (n0 + n1 + n2)

def SixBlockDifferencePacking
    (n0 ell0 low0 high0 root0 n1 ell1 low1 high1 root1
      n2 ell2 low2 high2 root2 : Nat) : Prop :=
  ExactRange
    (sixBlockDifferenceIntervals
      n0 ell0 low0 high0 root0 n1 ell1 low1 high1 root1
      n2 ell2 low2 high2 root2)
    1 (n0 + n1 + n2)

/-! ## Shifted three-arm semantic payload and constructor -/

/-- Exact semantics of a shifted/gapped three-arm block.  The zero hub is
implicit.  When `gap > 0`, this is a building block rather than a conventional
graceful labeling on a vertex interval beginning at zero. -/
structure ShiftedThreeArmBlock (n0 n1 n2 gap : Nat) where
  arm0 : List Nat
  arm1 : List Nat
  arm2 : List Nat
  length0 : arm0.length = n0
  length1 : arm1.length = n1
  length2 : arm2.length = n2
  labelsExact :
    ExactRange ([arm0, arm1, arm2].flatten) (gap + 1) (n0 + n1 + n2)
  differencesExact :
    ExactRange
      ([pathDifferences 0 arm0, pathDifferences 0 arm1,
        pathDifferences 0 arm2].flatten) 1 (n0 + n1 + n2)

private theorem pathDifferences_zero_eq_root_cons
    {root : Nat} {values : List Nat}
    (head : values.head? = some root) :
    pathDifferences 0 values = root :: consecutiveAbsDifferences values := by
  have decomposed := pathDifferences_eq_cons_consecutive 0 root head
  rw [decomposed]
  simp [absDiff]

private theorem translatedPathDifferencesPerm
    {n ell root lowStart highStart : Nat}
    (path : EndpointAlphaPathWitness n ell root)
    (separated : lowStart + ell ≤ highStart) :
    (pathDifferences 0
      (sixBlockTranslateArm ell lowStart highStart path.values)).Perm
      (canonicalRange (sixBlockOffset ell lowStart highStart + 1) (n - 1) ++
        [sixBlockTranslate ell lowStart highStart root]) := by
  rw [pathDifferences_zero_eq_root_cons
    (sixBlockTranslateArm_head path)]
  have internal := path.translatedInternalDifferencesPerm separated
  have withRoot := internal.cons
    (sixBlockTranslate ell lowStart highStart root)
  have rotate :
      (sixBlockTranslate ell lowStart highStart root ::
        canonicalRange (sixBlockOffset ell lowStart highStart + 1) (n - 1)).Perm
      (canonicalRange (sixBlockOffset ell lowStart highStart + 1) (n - 1) ++
        [sixBlockTranslate ell lowStart highStart root]) := by
    simpa using
      (List.perm_append_comm :
        ([sixBlockTranslate ell lowStart highStart root] ++
          canonicalRange (sixBlockOffset ell lowStart highStart + 1)
            (n - 1)).Perm
        (canonicalRange (sixBlockOffset ell lowStart highStart + 1)
            (n - 1) ++
          [sixBlockTranslate ell lowStart highStart root]))
  exact withRoot.trans rotate

/-- The general six-block packing constructor.  Its two packing hypotheses
are finite exact-range identities: one for the six label blocks and one for
the three internal-difference intervals together with the translated roots.
The construction is effective once its three endpoint-alpha witnesses are
supplied. -/
def shiftedThreeArmBlock_of_sixBlockPacking
    {n0 ell0 root0 low0 high0 n1 ell1 root1 low1 high1
      n2 ell2 root2 low2 high2 gap : Nat}
    (path0 : EndpointAlphaPathWitness n0 ell0 root0)
    (path1 : EndpointAlphaPathWitness n1 ell1 root1)
    (path2 : EndpointAlphaPathWitness n2 ell2 root2)
    (separated0 : low0 + ell0 ≤ high0)
    (separated1 : low1 + ell1 ≤ high1)
    (separated2 : low2 + ell2 ≤ high2)
    (labelPacking :
      SixBlockLabelPacking
        n0 ell0 low0 high0 n1 ell1 low1 high1 n2 ell2 low2 high2 gap)
    (differencePacking :
      SixBlockDifferencePacking
        n0 ell0 low0 high0 root0 n1 ell1 low1 high1 root1
        n2 ell2 low2 high2 root2) :
    ShiftedThreeArmBlock n0 n1 n2 gap := by
  let arm0 := sixBlockTranslateArm ell0 low0 high0 path0.values
  let arm1 := sixBlockTranslateArm ell1 low1 high1 path1.values
  let arm2 := sixBlockTranslateArm ell2 low2 high2 path2.values
  refine
    { arm0 := arm0
      arm1 := arm1
      arm2 := arm2
      length0 := ?_
      length1 := ?_
      length2 := ?_
      labelsExact := ?_
      differencesExact := ?_ }
  · simpa [arm0] using path0.length
  · simpa [arm1] using path1.length
  · simpa [arm2] using path2.length
  · have labels0 := path0.translatedLabelsPerm (lowStart := low0)
        (highStart := high0)
    have labels1 := path1.translatedLabelsPerm (lowStart := low1)
        (highStart := high1)
    have labels2 := path2.translatedLabelsPerm (lowStart := low2)
        (highStart := high2)
    have allLabels := labels0.append (labels1.append labels2)
    have actualToIntervals :
        [arm0, arm1, arm2].flatten.Perm
          (sixBlockLabelIntervals
            n0 ell0 low0 high0 n1 ell1 low1 high1
            n2 ell2 low2 high2) := by
      simpa [arm0, arm1, arm2, sixBlockLabelIntervals,
        List.append_assoc] using allLabels
    exact exactRange_of_perm actualToIntervals.symm labelPacking
  · have differences0 := translatedPathDifferencesPerm path0 separated0
    have differences1 := translatedPathDifferencesPerm path1 separated1
    have differences2 := translatedPathDifferencesPerm path2 separated2
    have allDifferences := differences0.append
      (differences1.append differences2)
    have actualToIntervals :
        [pathDifferences 0 arm0, pathDifferences 0 arm1,
          pathDifferences 0 arm2].flatten.Perm
          (sixBlockDifferenceIntervals
            n0 ell0 low0 high0 root0 n1 ell1 low1 high1 root1
            n2 ell2 low2 high2 root2) := by
      simpa [arm0, arm1, arm2, sixBlockDifferenceIntervals,
        List.append_assoc] using allDifferences
    exact exactRange_of_perm actualToIntervals.symm differencePacking

/-- Proposition-valued wrapper around the explicit six-block constructor. -/
theorem exists_shiftedThreeArmBlock_of_sixBlockPacking
    {n0 ell0 root0 low0 high0 n1 ell1 root1 low1 high1
      n2 ell2 root2 low2 high2 gap : Nat}
    (path0 : EndpointAlphaPathWitness n0 ell0 root0)
    (path1 : EndpointAlphaPathWitness n1 ell1 root1)
    (path2 : EndpointAlphaPathWitness n2 ell2 root2)
    (separated0 : low0 + ell0 ≤ high0)
    (separated1 : low1 + ell1 ≤ high1)
    (separated2 : low2 + ell2 ≤ high2)
    (labelPacking :
      SixBlockLabelPacking
        n0 ell0 low0 high0 n1 ell1 low1 high1 n2 ell2 low2 high2 gap)
    (differencePacking :
      SixBlockDifferencePacking
        n0 ell0 low0 high0 root0 n1 ell1 low1 high1 root1
        n2 ell2 low2 high2 root2) :
    Nonempty (ShiftedThreeArmBlock n0 n1 n2 gap) :=
  ⟨shiftedThreeArmBlock_of_sixBlockPacking path0 path1 path2
    separated0 separated1 separated2 labelPacking differencePacking⟩

end ProofGraphSpiderUniversal
