import ProofGraphSpiderUniversal.TopFiveZipperJ

/-!
# Audit surface for the terminal-boundary J alpha family

These probes expose the mixed leaf orientations of the exact base, the full
raw certificates at `t=0,1,2`, the fixed seam and length formulas, two rejected
base mutations, and the quantified TopFive/hub-zero results.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Exact base and its deliberately mixed orientations -/

example : alphaJBaseData.block0 = [31, 2] := by decide
example : alphaJBaseData.block1 = [30, 3] := by decide
example : alphaJBaseData.block2 = [33, 5, 29] := by decide
example : alphaJBaseData.block3 = [32, 6, 28] := by decide
example : alphaJBaseData.block4 =
    [34, 16, 17, 15, 18, 14, 19, 13, 20, 12, 21, 11,
      22, 10, 23, 9, 24, 8, 25, 4, 27, 7, 26, 1] := by
  decide

/-- Blocks two and three end above cut 16; the base is not four-low/one-high. -/
example : alphaJBaseData.block2.getLast? = some 29 := by decide
example : alphaJBaseData.block3.getLast? = some 28 := by decide
example : 16 < 29 ∧ 16 < 28 := by decide

/-- Only the selected long-arm seam is part of the carrier API. -/
example : alphaJBaseData.block4.getLast? = some (16 + 1 - 16) := by decide

/-! ## Complete exact raw certificates at `t=0,1,2` -/

example :
    [(alphaJData 0).block0, (alphaJData 0).block1,
      (alphaJData 0).block2, (alphaJData 0).block3,
      (alphaJData 0).block4] =
    [[31, 2],
      [30, 3],
      [33, 5, 29],
      [32, 6, 28],
      [34, 16, 17, 15, 18, 14, 19, 13, 20, 12, 21, 11,
        22, 10, 23, 9, 24, 8, 25, 4, 27, 7, 26, 1]] := by
  decide

example :
    [(alphaJData 1).block0, (alphaJData 1).block1,
      (alphaJData 1).block2, (alphaJData 1).block3,
      (alphaJData 1).block4] =
    [[63, 2],
      [62, 3],
      [65, 5, 61],
      [64, 6, 60],
      [66, 16, 49, 15, 50, 14, 51, 13, 52, 12, 53, 11,
        54, 10, 55, 9, 56, 8, 57, 4, 59, 7, 58, 1,
        33, 32, 34, 31, 35, 30, 36, 29, 37, 28, 38, 27,
        39, 26, 40, 25, 41, 24, 42, 23, 43, 22, 44, 21,
        45, 20, 46, 19, 47, 18, 48, 17]] := by
  decide

example :
    [(alphaJData 2).block0, (alphaJData 2).block1,
      (alphaJData 2).block2, (alphaJData 2).block3,
      (alphaJData 2).block4] =
    [[95, 2],
      [94, 3],
      [97, 5, 93],
      [96, 6, 92],
      [98, 16, 81, 15, 82, 14, 83, 13, 84, 12, 85, 11,
        86, 10, 87, 9, 88, 8, 89, 4, 91, 7, 90, 1,
        65, 32, 66, 31, 67, 30, 68, 29, 69, 28, 70, 27,
        71, 26, 72, 25, 73, 24, 74, 23, 75, 22, 76, 21,
        77, 20, 78, 19, 79, 18, 80, 17,
        49, 48, 50, 47, 51, 46, 52, 45, 53, 44, 54, 43,
        55, 42, 56, 41, 57, 40, 58, 39, 59, 38, 60, 37,
        61, 36, 62, 35, 63, 34, 64, 33]] := by
  decide

/-! ## Formula and seam probes -/

example : (alphaJSpider 0).armLengths = [2, 2, 3, 3, 24] := by decide
example : (alphaJSpider 1).armLengths = [2, 2, 3, 3, 56] := by decide
example : (alphaJSpider 2).armLengths = [2, 2, 3, 3, 88] := by decide

example (steps : Nat) : (alphaJData steps).block4.length = 24 + 32 * steps :=
  (alphaJData steps).length4

example (steps : Nat) :
    (alphaJData steps).block4.getLast? =
      some ((16 + 16 * steps) + 1 - 16) :=
  (alphaJData steps).leaf4

/-! ## Rejected exact mutations -/

/-- Replacing the selected base leaf `1` by `2` duplicates a label and loses
label `1`, so it cannot satisfy the exact label permutation. -/
example :
    ¬ ([ [31, 2], [30, 3], [33, 5, 29], [32, 6, 28],
          [34, 16, 17, 15, 18, 14, 19, 13, 20, 12, 21, 11,
            22, 10, 23, 9, 24, 8, 25, 4, 27, 7, 26, 2] ].flatten.Perm
        (canonicalRange 1 34)) := by
  decide

/-- The same base leaf cannot carry the mutated seam `h=15`. -/
example :
    ¬ ([34, 16, 17, 15, 18, 14, 19, 13, 20, 12, 21, 11,
          22, 10, 23, 9, 24, 8, 25, 4, 27, 7, 26, 1].getLast? =
        some (16 + 1 - 15)) := by
  decide

/-! ## Quantified theorem probes -/

example (steps : Nat) : TopFivePathCover (alphaJSpider steps) :=
  topFivePathCover_J steps

example (steps : Nat) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (alphaJSpider steps) certificate :=
  J_hubZeroGraceful steps

#print axioms AlphaFixedLowPathCoverData
#print axioms alphaFixedLow_step4
#print axioms alphaFixedLow_step4_iterate
#print axioms alphaJBaseData
#print axioms alphaJData
#print axioms alphaJCover
#print axioms topFivePathCover_J
#print axioms J_hubZeroGraceful

end ProofGraphSpiderUniversal
