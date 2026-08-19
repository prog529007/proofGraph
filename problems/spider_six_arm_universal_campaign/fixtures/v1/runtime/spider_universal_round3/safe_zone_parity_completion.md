# Round 3 research submission: Safe-Zone parity completion

Status: **kernel-checked research output.** This file and its Lean attachments
carry no ProofGraph authority, validation, activation, claim status, or graph
closure. The mathematical `SafeZoneAssemblyObligation` is proved in Lean, but
that fact still requires the framework's separate validation and promotion
process before it can affect authoritative graph state.

## Result

All four machine-routed Safe-Zone obligations are closed:

1. `safe-zone-even-complementary-label-exact-range`
2. `safe-zone-even-primary-difference-exact-range`
3. `safe-zone-odd-complementary-label-exact-range`
4. `safe-zone-odd-primary-difference-exact-range`

The even and odd exact-range proofs feed the retained
`*_valid_of_exactRanges` theorems. A total parity decomposition of `spider.l5`
then supplies a valid candidate for every `SixArmSpider`, so the retained
generic assembly theorem yields:

```lean
theorem safeZoneAssemblyObligation_closed : SafeZoneAssemblyObligation
```

The now-exact frontier of the universal route is exposed without hiding its
remaining premise:

```lean
theorem universal_of_hubZeroFive
    (fiveArm : FiveArmHubZeroPremise) : UniversalSixArmGraceful
```

Thus this node does **not** prove `FiveArmHubZeroPremise` or unconditional
`UniversalSixArmGraceful`. It removes the Safe-Zone assembly branch as a
mathematical gap and leaves the five-arm hub-zero premise as the sole premise
of this route.

## Exact routing binding

The worker read and bound itself to:

```text
runtime/spider_universal_second_campaign/frontier.routing.json
SHA-256 5708d4593a1957e16232681e3df1cae5710b1973c50f048baafac88b58feec1f
```

The routing document declares:

```text
parent_round2_snapshot_digest:
  sha256:82e4819bf8a979b9d7c4dce6702247a29b4f4a3049f5e2c34fe6f63f5996ac8d
Safe-Zone source_binding_digest:
  sha256:652e11c44c3827b0fdcd1fbf375e2e87086e592ea0bfaf16d82047d95244975f
Safe-Zone primary_output_payload_digest:
  sha256:0902597cf2e9941057ef1489324bb66a8c27e6d192bf3e1cf4f8f401e6587af4
Safe-Zone research_submission_digest:
  sha256:a71e1d67bfb4708cd65fc33216e651716ff0710c3748982808a0feb6f7a04ece
```

Only the four route IDs listed above were treated as this node's routed
targets. No other route in the seven-route plan was modified or claimed.

## Proof decomposition

The retained formulas were proved symbolically rather than by bounded
checking.

- `pairSequence_perm_sampled` separates each interleaved primary-arm list
  into its two sampled blocks up to `List.Perm`.
- The even label proof identifies low, residual, and high consecutive blocks;
  the odd proof identifies zero, low, residual, and high blocks. Reversal and
  block permutations preserve exact range.
- `armDifferences_append_eq_pathDifferences` proves that the graph-indexed
  `armEdges` calculation equals a recursive path-difference calculation for
  any correctly sized prefix and suffix.
- `evenPairPath_closedForm` and `oddPairPath_closedForm` prove the alternating
  extremes difference formulas by induction, including natural subtraction
  bounds.
- `nat_eq_two_mul_or_two_mul_add_one` derives the exhaustive parity split
  from division and remainder by two.
- `allSpiders_have_validSafeZoneCandidate` combines the branch theorems, and
  `safeZoneAssembly_of_validCandidates` supplies the final obligation.

The four routed public theorem types are:

```lean
theorem evenSafeZoneCandidate_assembledCanonicalLabels
    (spider : SixArmSpider) (half : Nat)
    (longest : spider.l5 = 2 * half) :
    ExactRange
      (canonicalAssemblyLabels spider (evenSafeZoneCandidate spider half))
      0 spider.vertexCount

theorem evenSafeZoneCandidate_primaryDifferencesExact
    (spider : SixArmSpider) (half : Nat)
    (longest : spider.l5 = 2 * half) :
    ExactRange
      (canonicalPrimaryDifferences spider (evenSafeZoneCandidate spider half))
      ((residualFive spider).edgeCount + 1) spider.l5

theorem oddSafeZoneCandidate_assembledCanonicalLabels
    (spider : SixArmSpider) (half : Nat)
    (longest : spider.l5 = 2 * half + 1) :
    ExactRange
      (canonicalAssemblyLabels spider (oddSafeZoneCandidate spider half))
      0 spider.vertexCount

theorem oddSafeZoneCandidate_primaryDifferencesExact
    (spider : SixArmSpider) (half : Nat)
    (longest : spider.l5 = 2 * half + 1) :
    ExactRange
      (canonicalPrimaryDifferences spider (oddSafeZoneCandidate spider half))
      ((residualFive spider).edgeCount + 1) spider.l5
```

## Assumptions and scope

- The theorem quantifies over the existing `SixArmSpider` type. Its six arms
  are therefore nontrivial and nondecreasing, and `l5` is the designated
  longest arm, exactly as in the campaign scope.
- No additional ordering, lower-bound, or dominance hypothesis is introduced
  by this module. The parity branch equalities are obtained for every natural
  `l5`; they are not assumed globally.
- The even and odd induction lemmas explicitly carry the subtraction bound
  `offset + count <= half`; the concrete applications discharge it with
  `offset = 0` and `count = half`.
- Assembly remains parametrized by an arbitrary certificate satisfying
  `IsHubZeroGraceful (residualFive spider)`. Existence of such a certificate
  for every five-arm residual is exactly the separate, still-open
  `FiveArmHubZeroPremise`.

## Retained outputs

```text
spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/SafeZoneParityCompletion.lean
SHA-256 eba6b58b9c9dcea80b0fb7d81c7fe167ce66c58a8be600a485af90522c052c33
26333 bytes

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/SafeZoneRound3Audit.lean
SHA-256 c6ed630e20cc8823b92a32e9b796b4b3c6f0bbce00652eb5dd4a5cdbda8e0660
1633 bytes
```

The Markdown report's digest is intentionally supplied by the enclosing
submission/materialization layer, rather than embedded self-referentially.

## Kernel and source audit

Lean reports the same foundational dependency set for all four routed
theorems, the two valid-candidate theorems,
`allSpiders_have_validSafeZoneCandidate`,
`safeZoneAssemblyObligation_closed`, and the conditional universal corollary:

```text
[propext, Classical.choice, Quot.sound]
```

These are Lean's standard foundations exposed by `#print axioms`. No
project-defined assumption declaration or proof placeholder is present in the
two new sources. A token scan found none of `sorry`, `admit`, `axiom`,
`unsafe`, or `native_decide` in either source.

Verification used Lean 4.32.2, commit
`f3b06c705e6c85f5314019d5d3baab0fec5b580c`, and passed:

```text
lake env lean -DwarningAsError=true SafeZoneParityCompletion.lean  PASS
lake build ProofGraphSpiderUniversal.SafeZoneParityCompletion      PASS
lake env lean -DwarningAsError=true SafeZoneRound3Audit.lean       PASS
```

The base spider package and universal package were also copied to an isolated
temporary tree while excluding `.lake` and `lake-manifest.json`. The complete
11-job dependency build, warning-as-error compilation, and direct audit all
passed there. The temporary tree was then moved recoverably to the system
trash.

## Local context actually read

```text
runtime/spider_universal_round2/safe_zone_formalization.md
0902597cf2e9941057ef1489324bb66a8c27e6d192bf3e1cf4f8f401e6587af4

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/HubZeroReduction.lean
6e310ff58011759017aae450d97c9679c821724c151d74e708295311935350d1

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/SafeZoneArithmetic.lean
398a0a48101de98d0902f273e06e363d120ffdd2bb1dc4ff6ff33d55f405189a

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/SafeZoneAssembly.lean
eff2ba41541d6a82f74fa3b2953ac881296d93650506aaea2fefe99396274526

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/SafeZoneGround.lean
c0830d361e1356b8d437121dfbb19d1c77330e5c1228a38b434b0328c88b692f

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/SafeZoneParity.lean
946d446ab00c653cf2888c86e29724f8cd0c7b4664c86f614531bb0b0682a62a

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/SafeZoneRound2Audit.lean
9e224f2b183306b9768272cc1f3cbfc57e67c199522c4cc1892009bc07948c3d

spider_pack/lean/ProofGraphSpiders/Spider.lean
42998951f476e63ba48f36b01a61e7eb09067b95498e421bb20a1bd7ac2b1718

spider_universal_lean_pack/lakefile.toml
142e0bd1835671caa768b019f54b586effd6febea8163084e062e0c53f79f3c3

spider_universal_lean_pack/lean-toolchain
2bdc48adfa58d0017e538a0ad117c5d73d35deec879978f909406a80c8037273
```

No live web page, remote repository, or external service was consulted by
this node.
