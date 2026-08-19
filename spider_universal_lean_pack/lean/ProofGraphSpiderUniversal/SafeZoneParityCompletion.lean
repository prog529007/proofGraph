import ProofGraphSpiderUniversal.SafeZoneParity

/-!
# Symbolic completion of the Safe-Zone parity construction

This additive research module is bound to the four Safe-Zone routes in the
round-2 frontier routing plan.  It proves their two label and two primary
difference exact-range obligations and then closes the isolated
`SafeZoneAssemblyObligation`.  It does not address the independent
`FiveArmHubZeroPremise` and carries no ProofGraph authority or claim status.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Generic list and path lemmas -/

/-- Values sampled at consecutive natural-number arguments. -/
def sampledSequence (function : Nat → Nat) (offset count : Nat) : List Nat :=
  (List.range' offset count).map function

theorem sampledSequence_zero (function : Nat → Nat) (offset : Nat) :
    sampledSequence function offset 0 = [] := by
  rfl

theorem sampledSequence_succ (function : Nat → Nat)
    (offset count : Nat) :
    sampledSequence function offset (count + 1) =
      function offset :: sampledSequence function (offset + 1) count := by
  simp [sampledSequence, List.range'_succ]

theorem perm_cons_append (value : Nat) (left right : List Nat) :
    (value :: left ++ right).Perm (left ++ value :: right) := by
  have moved : ([value] ++ left).Perm (left ++ [value]) :=
    List.perm_append_comm
  simpa [List.append_assoc] using moved.append_right right

theorem pairSequence_perm_sampled (first second : Nat → Nat)
    (offset count : Nat) :
    (pairSequence first second offset count).Perm
      (sampledSequence first offset count ++
        sampledSequence second offset count) := by
  induction count generalizing offset with
  | zero => simp [pairSequence, sampledSequence]
  | succ count inductionHypothesis =>
      rw [pairSequence, sampledSequence_succ, sampledSequence_succ]
      simp only [List.cons_append]
      exact (inductionHypothesis (offset := offset + 1)).cons (second offset) |>.cons
        (first offset) |>.trans
          ((perm_cons_append (second offset)
            (sampledSequence first (offset + 1) count)
            (sampledSequence second (offset + 1) count)).cons (first offset))

/-- Edge differences along a path whose first vertex has the supplied label. -/
def pathDifferences : Nat → List Nat → List Nat
  | _, [] => []
  | previous, next :: rest =>
      absDiff previous next :: pathDifferences next rest

theorem rangePathDifferences {initial : List Nat} {start : Nat}
    (initialLength : initial.length = start) (head : Nat) (tail : List Nat) :
    (List.range' start tail.length).map (fun index =>
        edgeDifference (initial ++ head :: tail) (index, index + 1)) =
      pathDifferences head tail := by
  subst start
  induction tail generalizing initial head with
  | nil => simp [pathDifferences]
  | cons next rest inductionHypothesis =>
      rw [List.length_cons, List.range'_succ]
      simp only [List.map_cons, pathDifferences, List.cons.injEq]
      constructor
      · unfold edgeDifference
        have atHead :
            natAt (initial ++ head :: next :: rest) initial.length = head := by
          simpa [natAt] using
            natAt_append_right initial (head :: next :: rest) 0
        have atNext :
            natAt (initial ++ head :: next :: rest) (initial.length + 1) =
              next := by
          simpa [natAt] using
            natAt_append_right initial (head :: next :: rest) 1
        rw [atHead, atNext]
      · have tailResult := inductionHypothesis
          (initial := initial ++ [head]) (head := next)
        simpa [List.append_assoc] using tailResult

theorem armDifferences_append_eq_pathDifferences
    {initial suffix : List Nat} {start length : Nat}
    (startPositive : 0 < start)
    (initialLength : initial.length = start)
    (suffixLength : suffix.length = length) :
    (armEdges start length).map
        (edgeDifference (initial ++ suffix)) =
      pathDifferences (natAt initial 0) suffix := by
  cases suffix with
  | nil =>
      have : length = 0 := by simpa using suffixLength.symm
      subst length
      simp [armEdges, pathDifferences]
  | cons head tail =>
      have lengthEquation : length = tail.length + 1 := by
        simpa using suffixLength.symm
      rw [lengthEquation]
      simp only [armEdges, List.map_cons, pathDifferences,
        List.cons.injEq]
      constructor
      · unfold edgeDifference
        rw [natAt_append_left
          (by simpa [initialLength] using startPositive)]
        have atHead : natAt (initial ++ head :: tail) start = head := by
          simpa [initialLength, natAt] using
            natAt_append_right initial (head :: tail) 0
        rw [atHead]
      · have pathResult := rangePathDifferences initialLength head tail
        rw [List.range'_eq_map_range, List.map_map] at pathResult
        simpa [Function.comp_def, Nat.add_assoc] using pathResult

/-! ## Closed forms for the label blocks -/

theorem sampledSequence_add (start offset count : Nat) :
    sampledSequence (fun index => start + index) offset count =
      canonicalRange (start + offset) count := by
  simp [sampledSequence, canonicalRange, List.range'_eq_map_range,
    List.map_map, Function.comp_def, Nat.add_assoc]

theorem sampledSequence_evenLow (half : Nat) :
    sampledSequence (fun index => half - index - 1) 0 half =
      (canonicalRange 0 half).reverse := by
  rw [show canonicalRange 0 half = List.range' 0 half by
    simp [canonicalRange, List.range'_eq_map_range]]
  rw [List.reverse_range']
  simp [sampledSequence, List.range'_eq_map_range]
  intro index indexLt
  omega

theorem sampledSequence_oddLow (half : Nat) :
    sampledSequence (fun index => half - index) 0 half =
      (canonicalRange 1 half).reverse := by
  rw [show canonicalRange 1 half = List.range' 1 half by
    simp [canonicalRange, List.range'_eq_map_range]]
  rw [List.reverse_range']
  simp [sampledSequence, List.range'_eq_map_range]

theorem mappedDescendingResidual (residualEdges half : Nat) :
    (canonicalRange 0 (residualEdges + 1)).map
        (fun label => residualEdges + half + 1 - label) =
      (canonicalRange (half + 1) (residualEdges + 1)).reverse := by
  rw [show canonicalRange (half + 1) (residualEdges + 1) =
      List.range' (half + 1) (residualEdges + 1) by
    simp [canonicalRange, List.range'_eq_map_range]]
  rw [List.reverse_range']
  simp [canonicalRange]
  intro index indexLt
  omega

theorem reversedCanonicalRange_exact (start count : Nat) :
    ExactRange (canonicalRange start count).reverse start count := by
  exact exactRange_of_perm (List.reverse_perm _).symm
    (canonicalRange_exact start count)

theorem canonicalThreeRanges_exact (first second third : Nat) :
    ExactRange
      (canonicalRange 0 first ++
        canonicalRange first second ++
        canonicalRange (first + second) third)
      0 (first + second + third) := by
  have firstTwo : ExactRange
      (canonicalRange 0 first ++ canonicalRange first second)
      0 (first + second) := by
    have secondExact :
        ExactRange (canonicalRange first second) (0 + first) second := by
      simpa using canonicalRange_exact first second
    exact exactRange_append_adjacent
      (canonicalRange_exact 0 first) secondExact
  have thirdExact : ExactRange (canonicalRange (first + second) third)
      (0 + (first + second)) third := by
    simpa using canonicalRange_exact (first + second) third
  exact exactRange_append_adjacent firstTwo thirdExact

theorem canonicalFourRanges_exact (first second third fourth : Nat) :
    ExactRange
      (canonicalRange 0 first ++
        canonicalRange first second ++
        canonicalRange (first + second) third ++
        canonicalRange (first + second + third) fourth)
      0 (first + second + third + fourth) := by
  have firstThree := canonicalThreeRanges_exact first second third
  have fourthExact :
      ExactRange (canonicalRange (first + second + third) fourth)
        (0 + (first + second + third)) fourth := by
    simpa using canonicalRange_exact (first + second + third) fourth
  simpa [List.append_assoc] using
    exactRange_append_adjacent firstThree fourthExact

theorem evenPrimaryLabels_perm_blocks (residualEdges half : Nat) :
    (evenPrimaryLabels residualEdges half).Perm
      (canonicalRange (residualEdges + half + 1) half ++
        (canonicalRange 0 half).reverse) := by
  have separated := pairSequence_perm_sampled
    (fun offset => residualEdges + half + 1 + offset)
    (fun offset => half - offset - 1) 0 half
  rw [sampledSequence_evenLow] at separated
  have high :
      sampledSequence
          (fun offset => residualEdges + half + 1 + offset) 0 half =
        canonicalRange (residualEdges + half + 1) half := by
    simpa using sampledSequence_add (residualEdges + half + 1) 0 half
  rw [high] at separated
  exact separated

theorem oddPrimaryLabels_perm_blocks (residualEdges half : Nat) :
    (oddPrimaryLabels residualEdges half).Perm
      ((canonicalRange 1 half).reverse ++
        canonicalRange (residualEdges + half + 2) half ++ [0]) := by
  have separated := pairSequence_perm_sampled
    (fun offset => half - offset)
    (fun offset => residualEdges + half + 2 + offset) 0 half
  rw [sampledSequence_oddLow] at separated
  have high :
      sampledSequence
          (fun offset => residualEdges + half + 2 + offset) 0 half =
        canonicalRange (residualEdges + half + 2) half := by
    simpa using sampledSequence_add (residualEdges + half + 2) 0 half
  rw [high] at separated
  simpa [oddPrimaryLabels, List.append_assoc] using
    separated.append (List.Perm.refl [0])

theorem evenCanonicalResidualLabels_eq (spider : SixArmSpider) (half : Nat) :
    canonicalResidualLabels spider (evenSafeZoneCandidate spider half) =
      canonicalRange half (residualFive spider).vertexCount := by
  simp [canonicalResidualLabels, evenSafeZoneCandidate, canonicalRange,
    transportResidualLabel]

theorem oddCanonicalResidualLabels_eq (spider : SixArmSpider) (half : Nat) :
    canonicalResidualLabels spider (oddSafeZoneCandidate spider half) =
      (canonicalRange (half + 1)
        (residualFive spider).vertexCount).reverse := by
  change
    (canonicalRange 0 ((residualFive spider).edgeCount + 1)).map
        (fun label => (residualFive spider).edgeCount + half + 1 - label) =
      (canonicalRange (half + 1)
        ((residualFive spider).edgeCount + 1)).reverse
  exact mappedDescendingResidual (residualFive spider).edgeCount half

/-! ## The two complementary-label routes -/

/-- Route `safe-zone-even-complementary-label-exact-range`. -/
theorem evenSafeZoneCandidate_assembledCanonicalLabels
    (spider : SixArmSpider) (half : Nat)
    (longest : spider.l5 = 2 * half) :
    ExactRange
      (canonicalAssemblyLabels spider (evenSafeZoneCandidate spider half))
      0 spider.vertexCount := by
  rw [canonicalAssemblyLabels, evenCanonicalResidualLabels_eq]
  simp only [FiveArmSpider.vertexCount]
  let residualEdges := (residualFive spider).edgeCount
  let low := canonicalRange 0 half
  let residual := canonicalRange half (residualEdges + 1)
  let high := canonicalRange (residualEdges + half + 1) half
  have primarySeparated :
      (evenPrimaryLabels residualEdges half).Perm (high ++ low.reverse) := by
    exact evenPrimaryLabels_perm_blocks residualEdges half
  have assemblySeparated :
      (residual ++ evenPrimaryLabels residualEdges half).Perm
        (residual ++ (high ++ low.reverse)) :=
    (List.Perm.refl residual).append primarySeparated
  have rotateLow :
      (residual ++ (high ++ low.reverse)).Perm
        (low.reverse ++ (residual ++ high)) := by
    simpa [List.append_assoc] using
      (List.perm_append_comm (l₁ := residual ++ high)
        (l₂ := low.reverse))
  have unreverseLow :
      (low.reverse ++ (residual ++ high)).Perm
        (low ++ (residual ++ high)) :=
    (List.reverse_perm low).append (List.Perm.refl (residual ++ high))
  have assemblyToOrdered :
      (residual ++ evenPrimaryLabels residualEdges half).Perm
        (low ++ (residual ++ high)) :=
    assemblySeparated.trans (rotateLow.trans unreverseLow)
  have highStart : half + (residualEdges + 1) =
      residualEdges + half + 1 := by omega
  have orderedExact :
      ExactRange (low ++ (residual ++ high)) 0
        (half + (residualEdges + 1) + half) := by
    simpa only [low, residual, high, List.append_assoc, highStart] using
      canonicalThreeRanges_exact half (residualEdges + 1) half
  have assemblyExact :=
    exactRange_of_perm assemblyToOrdered.symm orderedExact
  have countEquation :
      half + (residualEdges + 1) + half = spider.vertexCount := by
    rw [SixArmSpider.vertexCount,
      ← residualFive_edgeCount_plus_longest spider, longest]
    change half + (residualEdges + 1) + half = residualEdges + 2 * half + 1
    omega
  simpa only [residualEdges, residual, countEquation,
    evenSafeZoneCandidate] using assemblyExact

/-- Route `safe-zone-odd-complementary-label-exact-range`. -/
theorem oddSafeZoneCandidate_assembledCanonicalLabels
    (spider : SixArmSpider) (half : Nat)
    (longest : spider.l5 = 2 * half + 1) :
    ExactRange
      (canonicalAssemblyLabels spider (oddSafeZoneCandidate spider half))
      0 spider.vertexCount := by
  rw [canonicalAssemblyLabels, oddCanonicalResidualLabels_eq]
  simp only [FiveArmSpider.vertexCount]
  let residualEdges := (residualFive spider).edgeCount
  let zeroBlock := canonicalRange 0 1
  let low := canonicalRange 1 half
  let residual := canonicalRange (half + 1) (residualEdges + 1)
  let high := canonicalRange (residualEdges + half + 2) half
  have zeroBlockEquation : zeroBlock = [0] := by rfl
  have primarySeparated :
      (oddPrimaryLabels residualEdges half).Perm
        ((low.reverse ++ high) ++ [0]) := by
    simpa only [List.append_assoc] using
      oddPrimaryLabels_perm_blocks residualEdges half
  have assemblySeparated :
      (residual.reverse ++ oddPrimaryLabels residualEdges half).Perm
        (residual.reverse ++ ((low.reverse ++ high) ++ [0])) :=
    (List.Perm.refl residual.reverse).append primarySeparated
  have rotateZero :
      (residual.reverse ++ ((low.reverse ++ high) ++ [0])).Perm
        ([0] ++ (residual.reverse ++ (low.reverse ++ high))) := by
    simpa [List.append_assoc] using
      (List.perm_append_comm
        (l₁ := residual.reverse ++ low.reverse ++ high) (l₂ := [0]))
  have swapResidualLow :
      (residual.reverse ++ (low.reverse ++ high)).Perm
        (low.reverse ++ (residual.reverse ++ high)) := by
    simpa [List.append_assoc] using
      (List.perm_append_comm (l₁ := residual.reverse) (l₂ := low.reverse)
        |>.append_right high)
  have moveLowFirst :
      ([0] ++ (residual.reverse ++ (low.reverse ++ high))).Perm
        ([0] ++ (low.reverse ++ (residual.reverse ++ high))) :=
    (List.Perm.refl [0]).append swapResidualLow
  have unreverseBlocks :
      ([0] ++ (low.reverse ++ (residual.reverse ++ high))).Perm
        ([0] ++ (low ++ (residual ++ high))) := by
    exact (List.Perm.refl [0]).append
      ((List.reverse_perm low).append
        ((List.reverse_perm residual).append (List.Perm.refl high)))
  have assemblyToOrdered :
      (residual.reverse ++ oddPrimaryLabels residualEdges half).Perm
        (zeroBlock ++ (low ++ (residual ++ high))) := by
    rw [zeroBlockEquation]
    exact assemblySeparated.trans
      (rotateZero.trans (moveLowFirst.trans unreverseBlocks))
  have residualStart : 1 + half = half + 1 := by omega
  have highStart : half + 1 + (residualEdges + 1) =
      residualEdges + half + 2 := by omega
  have orderedExact :
      ExactRange (zeroBlock ++ (low ++ (residual ++ high))) 0
        (1 + half + (residualEdges + 1) + half) := by
    simpa only [zeroBlock, low, residual, high, List.append_assoc,
      residualStart, highStart] using
      canonicalFourRanges_exact 1 half (residualEdges + 1) half
  have assemblyExact :=
    exactRange_of_perm assemblyToOrdered.symm orderedExact
  have countEquation :
      1 + half + (residualEdges + 1) + half = spider.vertexCount := by
    rw [SixArmSpider.vertexCount,
      ← residualFive_edgeCount_plus_longest spider, longest]
    change
      1 + half + (residualEdges + 1) + half =
        residualEdges + (2 * half + 1) + 1
    omega
  simpa only [residualEdges, residual, countEquation,
    oddSafeZoneCandidate] using assemblyExact

/-! ## Closed forms for the two primary difference blocks -/

theorem canonicalRange_succ (start count : Nat) :
    canonicalRange start (count + 1) =
      start :: canonicalRange (start + 1) count := by
  rw [show canonicalRange start (count + 1) =
      List.range' start (count + 1) by
    simp [canonicalRange, List.range'_eq_map_range]]
  rw [List.range'_succ]
  congr 1
  simp [canonicalRange, List.range'_eq_map_range]

theorem canonicalRange_twoSucc (start count : Nat) :
    canonicalRange start (2 * (count + 1)) =
      start :: (start + 1) :: canonicalRange (start + 2) (2 * count) := by
  rw [show 2 * (count + 1) = (2 * count + 1) + 1 by omega,
    canonicalRange_succ,
    show 2 * count + 1 = (2 * count) + 1 by rfl,
    canonicalRange_succ]

theorem evenPairPath_closedForm (residualEdges half offset count : Nat)
    (bounded : offset + count ≤ half) (suffix : List Nat) :
    pathDifferences (half - offset)
        (pairSequence
            (fun index => residualEdges + half + 1 + index)
            (fun index => half - index - 1)
            offset count ++ suffix) =
      canonicalRange (residualEdges + 1 + 2 * offset) (2 * count) ++
        pathDifferences (half - (offset + count)) suffix := by
  induction count generalizing offset with
  | zero => simp [pairSequence, canonicalRange]
  | succ count inductionHypothesis =>
      rw [pairSequence]
      simp only [List.cons_append, pathDifferences]
      rw [canonicalRange_twoSucc]
      simp only [List.cons_append, List.cons.injEq]
      have nextBound : offset + 1 + count ≤ half := by omega
      have tailResult := inductionHypothesis (offset := offset + 1) nextBound
      constructor
      · unfold absDiff
        omega
      · constructor
        · unfold absDiff
          omega
        · simpa only [
            show half - offset - 1 = half - (offset + 1) by omega,
            show residualEdges + 1 + 2 * offset + 2 =
              residualEdges + 1 + 2 * (offset + 1) by omega,
            show offset + (count + 1) = offset + 1 + count by omega]
            using tailResult

theorem oddPairPath_closedForm (residualEdges half offset count : Nat)
    (bounded : offset + count ≤ half) (suffix : List Nat) :
    pathDifferences (residualEdges + half + 1 + offset)
        (pairSequence
            (fun index => half - index)
            (fun index => residualEdges + half + 2 + index)
            offset count ++ suffix) =
      canonicalRange (residualEdges + 1 + 2 * offset) (2 * count) ++
        pathDifferences
          (residualEdges + half + 1 + (offset + count)) suffix := by
  induction count generalizing offset with
  | zero => simp [pairSequence, canonicalRange]
  | succ count inductionHypothesis =>
      rw [pairSequence]
      simp only [List.cons_append, pathDifferences]
      rw [canonicalRange_twoSucc]
      simp only [List.cons_append, List.cons.injEq]
      have nextBound : offset + 1 + count ≤ half := by omega
      have tailResult := inductionHypothesis (offset := offset + 1) nextBound
      constructor
      · unfold absDiff
        omega
      · constructor
        · unfold absDiff
          omega
        · simpa only [
            show residualEdges + half + 2 + offset =
              residualEdges + half + 1 + (offset + 1) by omega,
            show residualEdges + 1 + 2 * offset + 2 =
              residualEdges + 1 + 2 * (offset + 1) by omega,
            show offset + (count + 1) = offset + 1 + count by omega]
            using tailResult

theorem evenPrimaryPathDifferences_eq (residualEdges half : Nat) :
    pathDifferences half (evenPrimaryLabels residualEdges half) =
      canonicalRange (residualEdges + 1) (2 * half) := by
  have closed := evenPairPath_closedForm residualEdges half 0 half
    (by omega) []
  simpa [evenPrimaryLabels, pathDifferences] using closed

theorem oddPrimaryPathDifferences_eq (residualEdges half : Nat) :
    pathDifferences (residualEdges + half + 1)
        (oddPrimaryLabels residualEdges half) =
      canonicalRange (residualEdges + 1) (2 * half + 1) := by
  have closed := oddPairPath_closedForm residualEdges half 0 half
    (by omega) [0]
  have tailValue :
      pathDifferences (residualEdges + half + 1 + (0 + half)) [0] =
        [residualEdges + 1 + 2 * half] := by
    simp [pathDifferences, absDiff]
    omega
  rw [tailValue] at closed
  have adjacent :=
    canonicalRange_append_adjacent (residualEdges + 1) (2 * half) 1
  have combined :
      canonicalRange (residualEdges + 1) (2 * half) ++
          [residualEdges + 1 + 2 * half] =
        canonicalRange (residualEdges + 1) (2 * half + 1) := by
    simpa [canonicalRange] using adjacent
  rw [oddPrimaryLabels]
  exact closed.trans combined

theorem evenCanonicalPrimaryDifferences_eq
    (spider : SixArmSpider) (half : Nat)
    (longest : spider.l5 = 2 * half) :
    canonicalPrimaryDifferences spider (evenSafeZoneCandidate spider half) =
      canonicalRange ((residualFive spider).edgeCount + 1) spider.l5 := by
  have reduced := armDifferences_append_eq_pathDifferences
    (initial := canonicalResidualLabels spider
      (evenSafeZoneCandidate spider half))
    (suffix := (evenSafeZoneCandidate spider half).primaryArmLabels)
    (start := (residualFive spider).vertexCount)
    (length := spider.l5)
    (by simp [FiveArmSpider.vertexCount])
    (canonicalResidualLabels_length spider
      (evenSafeZoneCandidate spider half))
    (evenSafeZoneCandidate_primaryLength spider half longest)
  rw [canonicalResidualLabels_hub] at reduced
  unfold canonicalPrimaryDifferences canonicalAssemblyLabels
  rw [reduced]
  simpa [evenSafeZoneCandidate, longest] using
    evenPrimaryPathDifferences_eq (residualFive spider).edgeCount half

theorem oddCanonicalPrimaryDifferences_eq
    (spider : SixArmSpider) (half : Nat)
    (longest : spider.l5 = 2 * half + 1) :
    canonicalPrimaryDifferences spider (oddSafeZoneCandidate spider half) =
      canonicalRange ((residualFive spider).edgeCount + 1) spider.l5 := by
  have reduced := armDifferences_append_eq_pathDifferences
    (initial := canonicalResidualLabels spider
      (oddSafeZoneCandidate spider half))
    (suffix := (oddSafeZoneCandidate spider half).primaryArmLabels)
    (start := (residualFive spider).vertexCount)
    (length := spider.l5)
    (by simp [FiveArmSpider.vertexCount])
    (canonicalResidualLabels_length spider
      (oddSafeZoneCandidate spider half))
    (oddSafeZoneCandidate_primaryLength spider half longest)
  rw [canonicalResidualLabels_hub] at reduced
  unfold canonicalPrimaryDifferences canonicalAssemblyLabels
  rw [reduced]
  simpa [oddSafeZoneCandidate, longest] using
    oddPrimaryPathDifferences_eq (residualFive spider).edgeCount half

/-! ## Routed exact ranges, valid candidates, and assembly -/

/-- Route `safe-zone-even-primary-difference-exact-range`. -/
theorem evenSafeZoneCandidate_primaryDifferencesExact
    (spider : SixArmSpider) (half : Nat)
    (longest : spider.l5 = 2 * half) :
    ExactRange
      (canonicalPrimaryDifferences spider (evenSafeZoneCandidate spider half))
      ((residualFive spider).edgeCount + 1) spider.l5 := by
  rw [evenCanonicalPrimaryDifferences_eq spider half longest]
  exact canonicalRange_exact _ _

/-- Route `safe-zone-odd-primary-difference-exact-range`. -/
theorem oddSafeZoneCandidate_primaryDifferencesExact
    (spider : SixArmSpider) (half : Nat)
    (longest : spider.l5 = 2 * half + 1) :
    ExactRange
      (canonicalPrimaryDifferences spider (oddSafeZoneCandidate spider half))
      ((residualFive spider).edgeCount + 1) spider.l5 := by
  rw [oddCanonicalPrimaryDifferences_eq spider half longest]
  exact canonicalRange_exact _ _

theorem evenSafeZoneCandidate_valid
    (spider : SixArmSpider) (half : Nat)
    (longest : spider.l5 = 2 * half) :
    IsValidSafeZoneCandidate spider (evenSafeZoneCandidate spider half) :=
  evenSafeZoneCandidate_valid_of_exactRanges spider half longest
    (evenSafeZoneCandidate_assembledCanonicalLabels spider half longest)
    (evenSafeZoneCandidate_primaryDifferencesExact spider half longest)

theorem oddSafeZoneCandidate_valid
    (spider : SixArmSpider) (half : Nat)
    (longest : spider.l5 = 2 * half + 1) :
    IsValidSafeZoneCandidate spider (oddSafeZoneCandidate spider half) :=
  oddSafeZoneCandidate_valid_of_exactRanges spider half longest
    (oddSafeZoneCandidate_assembledCanonicalLabels spider half longest)
    (oddSafeZoneCandidate_primaryDifferencesExact spider half longest)

theorem nat_eq_two_mul_or_two_mul_add_one (value : Nat) :
    (∃ half, value = 2 * half) ∨
      (∃ half, value = 2 * half + 1) := by
  rcases Nat.mod_two_eq_zero_or_one value with even | odd
  · left
    refine ⟨value / 2, ?_⟩
    have division := Nat.mod_add_div value 2
    omega
  · right
    refine ⟨value / 2, ?_⟩
    have division := Nat.mod_add_div value 2
    omega

theorem allSpiders_have_validSafeZoneCandidate :
    ∀ spider : SixArmSpider,
      ∃ candidate : SafeZoneCandidate spider,
        IsValidSafeZoneCandidate spider candidate := by
  intro spider
  rcases nat_eq_two_mul_or_two_mul_add_one spider.l5 with
    ⟨half, even⟩ | ⟨half, odd⟩
  · exact ⟨evenSafeZoneCandidate spider half,
      evenSafeZoneCandidate_valid spider half even⟩
  · exact ⟨oddSafeZoneCandidate spider half,
      oddSafeZoneCandidate_valid spider half odd⟩

/--
The isolated Safe-Zone construction is now complete.  This theorem does not
prove or assume the independent five-arm hub-zero premise.
-/
theorem safeZoneAssemblyObligation_closed : SafeZoneAssemblyObligation :=
  safeZoneAssembly_of_validCandidates allSpiders_have_validSafeZoneCandidate

/-- After Safe-Zone completion, the only premise on this universal route is
the independently open five-arm hub-zero statement. -/
theorem universal_of_hubZeroFive
    (fiveArm : FiveArmHubZeroPremise) : UniversalSixArmGraceful :=
  universal_of_hubZeroFive_and_safeZoneAssembly fiveArm
    safeZoneAssemblyObligation_closed

end ProofGraphSpiderUniversal
