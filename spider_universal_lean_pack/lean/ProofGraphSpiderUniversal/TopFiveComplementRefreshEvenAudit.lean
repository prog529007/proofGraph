import ProofGraphSpiderUniversal.TopFiveComplementRefreshEven

/-!
# Audit surface for the all-even complement-refresh family

These probes expose the reordered base, exact first refreshed certificate,
both sides of the sorting boundary, the explicit choice at the `t=2` tie,
and the quantified TopFive/hub-zero results.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Reordered exact base -/

example : complementRefreshEvenBaseData.block0 = [28, 3] := by decide
example : complementRefreshEvenBaseData.block1 =
    [29, 7, 21, 8, 24, 1] := by decide
example : complementRefreshEvenBaseData.block2 =
    [26, 9, 20, 10, 19, 11, 23, 2] := by decide
example : complementRefreshEvenBaseData.block3 =
    [27, 12, 18, 13, 17, 14, 16, 15, 22, 4] := by decide
example : complementRefreshEvenBaseData.block4 = [30, 6, 25, 5] := by decide
example :
    [complementRefreshEvenBaseData.leaf0,
      complementRefreshEvenBaseData.leaf1,
      complementRefreshEvenBaseData.leaf2,
      complementRefreshEvenBaseData.leaf3] = [3, 1, 2, 4] := by decide
example : complementRefreshEvenBaseData.block4.getLast? = some 5 := by decide

/-! ## Exact first refresh, in raw order -/

example : (complementRefreshHData 1).block0 = [37, 7, 32, 3] := by decide
example : (complementRefreshHData 1).block1 =
    [38, 6, 28, 14, 27, 11, 34, 1] := by decide
example : (complementRefreshHData 1).block2 =
    [35, 9, 26, 15, 25, 16, 24, 12, 33, 2] := by decide
example : (complementRefreshHData 1).block3 =
    [36, 8, 23, 17, 22, 18, 21, 19, 20, 13, 31, 4] := by decide
example : (complementRefreshHData 1).block4 = [39, 5, 29, 10, 30] := by
  decide

/-! ## Exact first sorted TopFive certificate -/

example : (complementRefreshHCover 1).block0 = [37, 7, 32, 3] := by decide
example : (complementRefreshHCover 1).block1 = [39, 5, 29, 10, 30] := by
  decide
example : (complementRefreshHCover 1).block2 =
    [38, 6, 28, 14, 27, 11, 34, 1] := by decide
example : (complementRefreshHCover 1).block3 =
    [35, 9, 26, 15, 25, 16, 24, 12, 33, 2] := by decide
example : (complementRefreshHCover 1).block4 =
    [36, 8, 23, 17, 22, 18, 21, 19, 20, 13, 31, 4] := by decide

/-! ## Sorting boundary and the explicit tie order -/

example : (complementRefreshHSpider 0).armLengths = [2, 4, 6, 8, 10] := by
  decide
example : (complementRefreshHSpider 1).armLengths = [4, 5, 8, 10, 12] := by
  decide
example : (complementRefreshHSpider 2).armLengths = [6, 6, 10, 12, 14] := by
  decide
example : (complementRefreshHSpider 3).armLengths = [7, 8, 12, 14, 16] := by
  decide

/-- At the tie, the interpretation explicitly puts raw block zero first. -/
example : (complementRefreshHInterpretation 2).block0 =
    (complementRefreshHData 2).block0 := by decide

/-- At the tie, the interpretation explicitly puts raw block four second. -/
example : (complementRefreshHInterpretation 2).block1 =
    (complementRefreshHData 2).block4 := by decide

/-- Immediately after the tie, raw block four is first. -/
example : (complementRefreshHInterpretation 3).block0 =
    (complementRefreshHData 3).block4 := by decide

/-- Immediately after the tie, raw block zero is second. -/
example : (complementRefreshHInterpretation 3).block1 =
    (complementRefreshHData 3).block0 := by decide

/-! ## Quantified theorem probes -/

example (steps : Nat) : TopFivePathCover (complementRefreshHSpider steps) :=
  topFivePathCover_complementRefreshH steps

example (steps : Nat) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (complementRefreshHSpider steps) certificate :=
  complementRefreshH_hubZeroGraceful steps

#print axioms complementRefreshEvenBaseData
#print axioms complementRefreshHData
#print axioms complementRefreshHSpider_armLengths
#print axioms complementRefreshHInterpretation
#print axioms topFivePathCover_complementRefreshH
#print axioms complementRefreshH_hubZeroGraceful

end ProofGraphSpiderUniversal
