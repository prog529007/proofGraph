import ProofGraphSpiderUniversal.TopFiveComplementRefreshK

/-!
# Audit surface for the second even-threshold complement-refresh family

These probes expose the exact threshold base, the complete sorted TopFive
certificates at `t=0,1,2`, both sorting ties and both adjacent transitions,
the chosen whole-block orders at those boundaries, and the quantified
TopFive/hub-zero results.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Exact threshold base -/

example : complementRefreshKBaseData.block0 = [27, 3] := by decide
example : complementRefreshKBaseData.block1 = [26, 1] := by decide
example : complementRefreshKBaseData.block2 = [29, 6, 24, 2] := by decide
example : complementRefreshKBaseData.block3 = [28, 7, 23, 4] := by decide
example : complementRefreshKBaseData.block4 =
    [30, 15, 16, 14, 17, 13, 18, 12, 19, 11, 20, 10, 21, 9, 22, 8, 25, 5] := by
  decide
example :
    [complementRefreshKBaseData.leaf0,
      complementRefreshKBaseData.leaf1,
      complementRefreshKBaseData.leaf2,
      complementRefreshKBaseData.leaf3] = [3, 1, 2, 4] := by
  decide
example : complementRefreshKBaseData.block4.getLast? = some 5 := by decide

/-! ## Complete exact sorted certificates at `t=0,1,2` -/

example :
    [(complementRefreshKCover 0).block0,
      (complementRefreshKCover 0).block1,
      (complementRefreshKCover 0).block2,
      (complementRefreshKCover 0).block3,
      (complementRefreshKCover 0).block4] =
    [[27, 3],
      [26, 1],
      [29, 6, 24, 2],
      [28, 7, 23, 4],
      [30, 15, 16, 14, 17, 13, 18, 12, 19, 11, 20, 10, 21, 9, 22, 8,
        25, 5]] := by
  decide

example :
    [(complementRefreshKCover 1).block0,
      (complementRefreshKCover 1).block1,
      (complementRefreshKCover 1).block2,
      (complementRefreshKCover 1).block3,
      (complementRefreshKCover 1).block4] =
    [[36, 8, 32, 3],
      [35, 9, 34, 1],
      [38, 6, 29, 11, 33, 2],
      [37, 7, 28, 12, 31, 4],
      [39, 5, 20, 19, 21, 18, 22, 17, 23, 16, 24, 15, 25, 14, 26, 13, 27,
        10, 30]] := by
  decide

example :
    [(complementRefreshKCover 2).block0,
      (complementRefreshKCover 2).block1,
      (complementRefreshKCover 2).block2,
      (complementRefreshKCover 2).block3,
      (complementRefreshKCover 2).block4] =
    [[45, 8, 36, 12, 41, 3],
      [44, 9, 35, 10, 43, 1],
      [47, 6, 38, 15, 33, 11, 42, 2],
      [46, 7, 37, 16, 32, 13, 40, 4],
      [48, 5, 39, 24, 25, 23, 26, 22, 27, 21, 28, 20, 29, 19, 30, 18, 31,
        17, 34, 14]] := by
  decide

example : (complementRefreshKSpider 0).armLengths = [2, 2, 4, 4, 18] := by
  decide
example : (complementRefreshKSpider 1).armLengths = [4, 4, 6, 6, 19] := by
  decide
example : (complementRefreshKSpider 2).armLengths = [6, 6, 8, 8, 20] := by
  decide

/-! ## Both ties and both adjacent sorting transitions -/

/-- At `t=14`, the repeated `4+2t` lengths tie the fifth raw length. -/
example : (complementRefreshKSpider 14).armLengths = [30, 30, 32, 32, 32] := by
  decide

/-- Immediately after the first tie, the fifth raw block moves to slot two. -/
example : (complementRefreshKSpider 15).armLengths = [32, 32, 33, 34, 34] := by
  decide

/-- At `t=16`, the repeated `2+2t` lengths tie the fifth raw length. -/
example : (complementRefreshKSpider 16).armLengths = [34, 34, 34, 36, 36] := by
  decide

/-- Immediately after the second tie, the fifth raw block moves to slot zero. -/
example : (complementRefreshKSpider 17).armLengths = [35, 36, 36, 38, 38] := by
  decide

/-- The first tie keeps the two raw `4+2t` blocks before raw block four. -/
example : (complementRefreshKInterpretation 14).block2 =
    (complementRefreshKData 14).block2 := by
  decide
example : (complementRefreshKInterpretation 14).block3 =
    (complementRefreshKData 14).block3 := by
  decide
example : (complementRefreshKInterpretation 14).block4 =
    (complementRefreshKData 14).block4 := by
  decide

/-- Between the ties, raw block four occupies sorted slot two. -/
example : (complementRefreshKInterpretation 15).block2 =
    (complementRefreshKData 15).block4 := by
  decide

/-- The second tie keeps both raw `2+2t` blocks before raw block four. -/
example : (complementRefreshKInterpretation 16).block0 =
    (complementRefreshKData 16).block0 := by
  decide
example : (complementRefreshKInterpretation 16).block1 =
    (complementRefreshKData 16).block1 := by
  decide
example : (complementRefreshKInterpretation 16).block2 =
    (complementRefreshKData 16).block4 := by
  decide

/-- After the second tie, raw block four is the first sorted block. -/
example : (complementRefreshKInterpretation 17).block0 =
    (complementRefreshKData 17).block4 := by
  decide
example : (complementRefreshKInterpretation 17).block1 =
    (complementRefreshKData 17).block0 := by
  decide
example : (complementRefreshKInterpretation 17).block2 =
    (complementRefreshKData 17).block1 := by
  decide

/-! ## Quantified theorem probes -/

example (steps : Nat) : TopFivePathCover (complementRefreshKSpider steps) :=
  topFivePathCover_complementRefreshK steps

example (steps : Nat) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (complementRefreshKSpider steps) certificate :=
  complementRefreshK_hubZeroGraceful steps

#print axioms complementRefreshKBaseData
#print axioms complementRefreshKData
#print axioms complementRefreshKSpider_armLengths
#print axioms complementRefreshKInterpretation
#print axioms complementRefreshKCover
#print axioms topFivePathCover_complementRefreshK
#print axioms complementRefreshK_hubZeroGraceful

end ProofGraphSpiderUniversal
