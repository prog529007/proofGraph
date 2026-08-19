# Open research submission: discharging `SafeZoneAssemblyObligation`

Status: **untrusted mathematical/formal research output; no authority, validation, claim status, or closure is asserted**.

## Bottom line

I did not find a counterexample or a missing mathematical hypothesis in the frozen obligation. There is a direct parity-split construction of the required `SafeZoneCandidate`, and its arithmetic matches Dumitru--Nacu's Safe Zone Lemma and Proposition 3.8. The remaining work is substantial but routine Lean infrastructure: turn the custom `ExactRange` predicate into usable permutation lemmas, prove the affine maps preserve `absDiff`, and prove that the frozen numeric list layout decomposes into the residual five-arm prefix plus the sixth-arm path.

This submission is not a Lean proof. It gives exact formulas and a proposed lemma boundary intended to make such a proof small and auditable.

## Exact inputs inspected

Primary mathematical source:

- Bogdan Dumitru and Mihai Nacu, *Alternating Extremes in Graceful Labelings of Full Binary Trees and Spider Trees*, [arXiv:2607.12597v2](https://arxiv.org/html/2607.12597v2), 15 July 2026.
- Relevant statements: [Lemma 3.1, Safe zone](https://arxiv.org/html/2607.12597v2#S3.SS1) and [Proposition 3.8, Hub-zero five-arm reduction](https://arxiv.org/html/2607.12597v2#S3.SS5).
- Accompanying source repository at commit [`d9518625725b430aec34f3ceab6796c5cfa9ea2d`](https://github.com/bogdan27182/graceful-paper/tree/d9518625725b430aec34f3ceab6796c5cfa9ea2d). Its `src/ldf_spider_search.cpp` has SHA-256 `d2462b6c7df91cfb230bfce36e331c664ebc1e9e8e90d4051a5730f46f768e74`; functions `predicted_hub_label` and `primary_arm_seq` implement the same hub and reversed alternating-extremes sequence derived below. That program is corroboration, not proof.

Frozen local formal inputs, hashed as inspected:

- `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/HubZeroReduction.lean`: SHA-256 `6e310ff58011759017aae450d97c9679c821724c151d74e708295311935350d1`.
- `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/UniformTwoRoute.lean`: SHA-256 `e9176a45cfc6c87c09a78f6a1699be113a33b91f831c3efc9b8910bfe61c03fd`.
- `spider_pack/lean/ProofGraphSpiders/Spider.lean`: SHA-256 `42998951f476e63ba48f36b01a61e7eb09067b95498e421bb20a1bd7ac2b1718`.

The formal target inspected is exactly:

```lean
def SafeZoneAssemblyObligation : Prop :=
  ∀ spider : SixArmSpider,
    ∃ safeZone : SafeZoneCandidate spider,
      ∀ residualCertificate : GracefulCertificate,
        IsHubZeroGraceful (residualFive spider) residualCertificate →
        IsGraceful spider
          (assembleCandidate safeZone residualCertificate)
```

## Fixed notation and assumptions

For a scoped `SixArmSpider`, let

```text
s = l0 + l1 + l2 + l3 + l4       (residual edge count)
L = l5                             (selected longest-arm length)
M = s + L                          (total edge count)
n = M + 1                          (vertex count)
```

The type already supplies six sorted arm lengths, each at least two. `residualFive` therefore has five sorted arms, each at least two, and its edge count is `s`. A residual witness satisfying `IsHubZeroGraceful` has its hub at list index zero with label zero, contains exactly the labels `0,...,s`, and realizes exactly the differences `1,...,s`.

The frozen assembly maps the entire residual list, including its hub entry, and then appends the `L` new labels of the sixth arm. This is representation-correct because the first five arms occupy numeric vertex IDs `1,...,s`, while the sixth arm occupies IDs `s+1,...,M`.

## Direct parity construction

### Even primary length

Suppose `L = 2m`. Choose

```text
side = hubBelow
H    = m
primaryArmLabels =
  [s+m+1, m-1, s+m+2, m-2, ..., s+2m, 0].
```

Equivalently, for every `r = 0,...,m-1`, append the pair

```text
high(r) = s + m + 1 + r = n - m + r
low(r)  = m - r - 1.
```

Starting from hub label `H=m`, the consecutive differences are

```text
H -> high(0):            s + 1
high(r) -> low(r):       s + 2 + 2r
low(r) -> high(r+1):     s + 3 + 2r       (r < m-1).
```

Thus the primary arm realizes `s+1,s+2,...,M` in order. Its labels are the two outside blocks

```text
[0,m-1]  and  [s+m+1,M].
```

The affine residual transport is `f(x)=H+x=m+x`; it maps `0,...,s` bijectively onto `[m,m+s]`. In particular `f(0)=H`, so the residual list's first entry remains the common hub. The three blocks partition `0,...,M`, and translation preserves every absolute difference.

### Odd primary length

Suppose `L = 2m+1`. Choose

```text
side = hubAbove
H    = s + m + 1 = n - m - 1
primaryArmLabels =
  [m, s+m+2, m-1, s+m+3, ..., 1, s+2m+1, 0].
```

Equivalently, for every `r = 0,...,m-1`, append

```text
low(r)  = m - r
high(r) = s + m + 2 + r = n - m + r,
```

then append the final zero. The consecutive differences are

```text
H -> low(0):             s + 1
low(r) -> high(r):       s + 2 + 2r
high(r) -> low(r+1):     s + 3 + 2r,
```

where `low(m)=0` denotes the final appended label. Again these are precisely `s+1,...,M`. The primary labels are

```text
[0,m]  and  [s+m+2,M].
```

The residual transport is `f(x)=H-x`. Natural-number truncation is not a hidden problem: `H-s=m+1`, hence every residual label `x<=s` also satisfies `x<=H`. The map sends `0,...,s` bijectively, in reverse order, onto `[m+1,H]`; it sends zero to the hub `H` and preserves every absolute difference. These labels and the two primary blocks again partition `0,...,M`.

## Missing-hypothesis and representation audit

I specifically checked the following possible failure points:

- **Pinned hub:** ordinary five-arm gracefulness would be insufficient, but `IsHubZeroGraceful` explicitly requires the list head to be zero. The frozen premise is strong enough.
- **Natural subtraction:** in the only subtractive branch, `s <= H` follows from `H-s=m+1`. No transported residual label truncates to zero accidentally.
- **Out-of-range residual labels:** `ExactRange labels 0 (s+1)` has length `s+1`, distinctness, and coverage of all `0,...,s`; semantically this excludes extras. Extracting that fact is a Lean lemma obligation, not a mathematical assumption.
- **Hub duplication:** the mapped residual list contains `H` exactly once, at its head. `primaryArmLabels` excludes `H` in both parity cases.
- **Numeric vertex layout:** a residual exact-range witness has length `s+1`. Appending the primary list therefore places its first element at vertex ID `s+1`, exactly the start used by `armEdges (s+1) L` for arm six.
- **Edge-list layout:** the first five concatenands in `SixArmSpider.edges` are definitionally the same arm lists as `FiveArmSpider.edges`; only associativity/arithmetic normalization obscures the equality. The last concatenand is `armEdges (s+1) L`.
- **Longest-arm tie:** selecting `l5` is valid even when other arms have the same maximum length. Nothing in the arithmetic needs uniqueness.
- **Candidate dependence:** `side`, `H`, and the primary list depend only on `s` and `L`, not on the particular residual certificate, so the `exists candidate; forall residualCertificate` quantifier order is satisfied.
- **Scope restriction:** the paper treats a wider positive-arm scope. The pack's sorted arms of length at least two are a direct sub-scope; no additional source hypothesis is lost.

I therefore find no reason to weaken or add hypotheses to `SafeZoneAssemblyObligation`.

## Recommended Lean decomposition

Trying to unfold `IsGraceful` directly inside the final theorem will mix arithmetic, permutations, and numeric-index bookkeeping. A cleaner proof boundary is to add a predicate on the existing data-only candidate, without changing `SafeZoneCandidate`:

```lean
def pathDifferences (hub : Nat) (labels : List Nat) : List Nat :=
  List.zipWith absDiff (hub :: labels) labels

structure IsValidSafeZoneCandidate
    (spider : SixArmSpider) (candidate : SafeZoneCandidate spider) : Prop where
  primaryLength : candidate.primaryArmLabels.length = spider.l5
  hubTransport :
    transportResidualLabel candidate.side candidate.hubLabel 0 =
      candidate.hubLabel
  transportPreservesDifference :
    ∀ x y, x <= (residualFive spider).edgeCount →
      y <= (residualFive spider).edgeCount →
      absDiff
          (transportResidualLabel candidate.side candidate.hubLabel x)
          (transportResidualLabel candidate.side candidate.hubLabel y) =
        absDiff x y
  assembledCanonicalLabels :
    ExactRange
      (((List.range ((residualFive spider).edgeCount + 1)).map
          (transportResidualLabel candidate.side candidate.hubLabel)) ++
        candidate.primaryArmLabels)
      0 spider.vertexCount
  primaryDifferences :
    ExactRange
      (pathDifferences candidate.hubLabel candidate.primaryArmLabels)
      ((residualFive spider).edgeCount + 1) spider.l5
```

Then split the proof into these independently useful lemmas.

1. **Exact-range/permutation layer**

   ```lean
   theorem exactRange_iff_perm_range :
     ExactRange xs start count ↔
       xs.Perm ((List.range count).map fun i => start + i)

   theorem exactRange_append_adjacent ...
   theorem exactRange_map_of_perm ...
   ```

   The equivalence is the key missing library fact. The current definition already has fixed length, distinctness, and complete coverage, so it is mathematically equivalent to permutation of the canonical range. Once available, `List.Perm.map` and `List.Perm.append` handle arbitrary residual label order and complementary difference blocks.

2. **Affine layer**

   ```lean
   theorem absDiff_add_left (H x y : Nat) :
     absDiff (H+x) (H+y) = absDiff x y

   theorem absDiff_sub_left_of_le
       (hx : x <= H) (hy : y <= H) :
     absDiff (H-x) (H-y) = absDiff x y
   ```

   Add a bound extractor from `ExactRange xs 0 (s+1)` so the odd theorem applies to every label encountered in the residual edge list.

3. **Graph/list-layout layer**

   ```lean
   theorem sixEdges_eq_residualEdges_append_primary (spider) :
     spider.edges =
       (residualFive spider).edges ++
       armEdges ((residualFive spider).vertexCount) spider.l5

   theorem assembled_edgeDifferences (valid : IsValidSafeZoneCandidate spider c)
       (hubZero : residual.labels.head? = some 0)
       (residualLength : residual.labels.length =
          (residualFive spider).vertexCount) :
     spider.edgeDifferences (assembleCandidate c residual) =
       (residualFive spider).edgeDifferences residual ++
       pathDifferences c.hubLabel c.primaryArmLabels
   ```

   Supporting facts should be small `natAt_map`, `natAt_append_left`, and `natAt_append_right` lemmas with explicit index bounds, plus endpoint bounds for `armEdges`.

4. **Generic assembly theorem**

   ```lean
   theorem validSafeZoneCandidate_assembles
       (valid : IsValidSafeZoneCandidate spider candidate) :
     ∀ residual,
       IsHubZeroGraceful (residualFive spider) residual →
       IsGraceful spider (assembleCandidate candidate residual)
   ```

5. **Parity constructor**

   Define `canonicalSafeZoneCandidate spider` by branching on `L % 2`. Use `m=L/2` and `Nat.mod_two_eq_zero_or_one`; `Nat.mod_add_div L 2` yields either `L=2m` or `L=2m+1`. Prove `IsValidSafeZoneCandidate` by induction over `List.range m` using the formulas above. The final target then becomes:

   ```lean
   theorem safeZoneAssembly : SafeZoneAssemblyObligation := by
     intro spider
     exact ⟨canonicalSafeZoneCandidate spider,
       validSafeZoneCandidate_assembles
         (canonicalSafeZoneCandidate_valid spider)⟩
   ```

This decomposition separates a reusable theorem about safe-zone arithmetic from the idiosyncratic hub-first/contiguous-arm certificate encoding. It also gives hostile review clear intermediate statements to attack.

## Calculations checked during this node

An independent Python reconstruction of `armEdges`, both affine transports, both parity candidates, and the frozen append layout performed these finite checks:

- `15,484` scalar safe-zone cases with `2 <= L <= 80` and every `10 <= s <= 5L`: candidate length, label distinctness and partition, nonnegative reflection, and ordered primary differences `s+1,...,M` all passed.
- All `924` nondecreasing six-arm profiles with every arm in `2,...,8` were checked for exact residual-edge-prefix and sixth-arm-suffix layout.
- For those profiles, `7,392` deterministic pseudorandom permutations of residual labels `1,...,s` (with hub zero fixed) were transported and assembled. Every trial preserved the entire residual edge-difference list, produced the exact full label range `0,...,M`, and appended exactly the top difference block `s+1,...,M`. These arbitrary permutations were not claimed to be graceful; deliberately, the test isolates transport and layout from residual existence.
- Seven scalar Nat-arithmetic obligations covering the displayed even/odd difference formulas and odd-case subtraction bound were accepted by Lean `4.32.2` with `import Std` and `omega` through standard input. This was an ephemeral calculation check, not a retained kernel artifact.

These checks are bug-finding evidence only. They do not establish the quantified Lean theorem and say nothing about whether every residual five-arm profile possesses a hub-zero graceful witness.

## Honest outcome and next target

The safe-zone assembly node appears *mathematically dischargeable as stated*. I would prioritize proving `exactRange_iff_perm_range` and `assembled_edgeDifferences`; they are the two representation lemmas most likely to expose an unnoticed encoding error. After those land, the parity arithmetic should be straightforward induction plus `omega`.

Even a completed proof of `SafeZoneAssemblyObligation` would only close the assembly dependency. The separate universal premise `FiveArmHubZeroPremise` remains an open mathematical problem in this campaign. Nothing in this submission establishes that premise or the universal six-arm root.

Again: this document is free-form, untrusted research output. It creates no ProofGraph core record, evidence authority, validation receipt, approval, activation, claim status, or closure.
