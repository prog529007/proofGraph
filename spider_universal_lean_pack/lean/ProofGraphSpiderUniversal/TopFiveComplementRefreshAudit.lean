import ProofGraphSpiderUniversal.TopFiveComplementRefresh

/-!
# Audit surface for the complement refresh

These probes keep the generic four-leaf premise, the first exact certificates,
the five sorting regimes, and the final TopFive/hub-zero theorem on the
kernel-checked surface.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## The premise is explicit and remains block-associated -/

example {a0 a1 a2 a3 a4 : Nat}
    (data : ComplementRefreshData a0 a1 a2 a3 a4) :
    (complementRefreshStep data).leaf0 = data.leaf0 :=
  rfl

example {a0 a1 a2 a3 a4 : Nat}
    (data : ComplementRefreshData a0 a1 a2 a3 a4) :
    (complementRefreshStep data).leaf1 = data.leaf1 :=
  rfl

example {a0 a1 a2 a3 a4 : Nat}
    (data : ComplementRefreshData a0 a1 a2 a3 a4) :
    (complementRefreshStep data).leaf2 = data.leaf2 :=
  rfl

example {a0 a1 a2 a3 a4 : Nat}
    (data : ComplementRefreshData a0 a1 a2 a3 a4) :
    (complementRefreshStep data).leaf3 = data.leaf3 :=
  rfl

example {a0 a1 a2 a3 a4 : Nat}
    (data : ComplementRefreshData a0 a1 a2 a3 a4) :
    [(complementRefreshStep data).leaf0,
      (complementRefreshStep data).leaf1,
      (complementRefreshStep data).leaf2,
      (complementRefreshStep data).leaf3].Perm [1, 2, 3, 4] :=
  (complementRefreshStep data).leavesPerm

example {a0 a1 a2 a3 a4 : Nat}
    (data : ComplementRefreshData a0 a1 a2 a3 a4) :
    (complementRefreshStep data).block0.getLast? =
      some (complementRefreshStep data).leaf0 :=
  (complementRefreshStep data).leafAt0

/-! ## Exact base and first two refreshed certificates -/

example : complementRefreshBaseData.block0 = [27, 1] := by decide
example : complementRefreshBaseData.block1 = [31, 7, 25, 3] := by decide
example : complementRefreshBaseData.block2 = [29, 6, 21, 8, 24, 4] := by decide
example : complementRefreshBaseData.block3 =
    [28, 9, 20, 10, 19, 11, 23, 2] := by decide
example : complementRefreshBaseData.block4 =
    [30, 5, 22, 15, 16, 14, 17, 13, 18, 12, 26] := by decide

example : (complementRefreshGData 1).block0 = [36, 9, 35, 1] := by decide
example : (complementRefreshGData 1).block1 = [40, 5, 29, 11, 33, 3] := by
  decide
example : (complementRefreshGData 1).block2 =
    [38, 7, 30, 15, 28, 12, 32, 4] := by decide
example : (complementRefreshGData 1).block3 =
    [37, 8, 27, 16, 26, 17, 25, 13, 34, 2] := by decide
example : (complementRefreshGData 1).block4 =
    [39, 6, 31, 14, 21, 20, 22, 19, 23, 18, 24, 10] := by decide

example : (complementRefreshGData 2).block0 = [45, 9, 36, 10, 44, 1] := by
  decide
example : (complementRefreshGData 2).block1 =
    [49, 5, 40, 16, 34, 12, 42, 3] := by decide
example : (complementRefreshGData 2).block2 =
    [47, 7, 38, 15, 30, 17, 33, 13, 41, 4] := by decide
example : (complementRefreshGData 2).block3 =
    [46, 8, 37, 18, 29, 19, 28, 20, 32, 11, 43, 2] := by decide
example : (complementRefreshGData 2).block4 =
    [48, 6, 39, 14, 31, 24, 25, 23, 26, 22, 27, 21, 35] := by decide

/-! ## Every sorting boundary is checked on both sides -/

example : (complementRefreshGSpider 0).armLengths = [2, 4, 6, 8, 11] := by
  decide
example : (complementRefreshGSpider 3).armLengths = [8, 10, 12, 14, 14] := by
  decide
example : (complementRefreshGSpider 4).armLengths = [10, 12, 14, 15, 16] := by
  decide
example : (complementRefreshGSpider 5).armLengths = [12, 14, 16, 16, 18] := by
  decide
example : (complementRefreshGSpider 6).armLengths = [14, 16, 17, 18, 20] := by
  decide
example : (complementRefreshGSpider 7).armLengths = [16, 18, 18, 20, 22] := by
  decide
example : (complementRefreshGSpider 8).armLengths = [18, 19, 20, 22, 24] := by
  decide
example : (complementRefreshGSpider 9).armLengths = [20, 20, 22, 24, 26] := by
  decide
example : (complementRefreshGSpider 10).armLengths = [21, 22, 24, 26, 28] := by
  decide

/-! ## Quantified theorem probes -/

example (steps : Nat) : TopFivePathCover (complementRefreshGSpider steps) :=
  topFivePathCover_complementRefreshG steps

example (steps : Nat) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (complementRefreshGSpider steps) certificate :=
  complementRefreshG_hubZeroGraceful steps

#print axioms complementRefreshStep
#print axioms complementRefreshIterate
#print axioms complementRefreshGSpider_armLengths
#print axioms topFivePathCover_complementRefreshG
#print axioms complementRefreshG_hubZeroGraceful

end ProofGraphSpiderUniversal
