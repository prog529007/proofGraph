# Round 2 research submission: Safe-Zone formalization

Status: **kernel-checked research artifact, but not a proof of
`SafeZoneAssemblyObligation`; no ProofGraph authority, validation, activation,
claim status, or closure is asserted.**

## Bottom line

This node discharged the general representation layer proposed by the first
Safe-Zone research report.  A new theorem,
`validSafeZoneCandidate_assembles`, proves that a candidate checked only on the
canonical residual labels assembles **every** valid hub-zero residual
certificate, including arbitrary permutations of `0,...,s`.  The proof covers
the custom `ExactRange`/permutation bridge, affine difference preservation,
numeric endpoint bounds, the residual/sixth-arm edge decomposition, lookup
through `map` and `append`, and independence of sixth-arm differences from the
interior order of the residual prefix.

The exact even and odd Safe-Zone formulas are now retained as Lean definitions.
Their primary-list lengths and affine transport fields are proved.  For each
parity, the theorem surface isolates the remaining work to two explicit
combinatorial `ExactRange` hypotheses: the complementary vertex-label
partition and the ordered top difference block.

The full quantified obligation is **not** proved.  In particular, this node
does not supply the two symbolic `ExactRange` proofs for either parity and does
not claim the separate `FiveArmHubZeroPremise`.

## Declared context actually used

Local inputs read by this worker:

- `runtime/spider_universal_first_campaign/safe_zone_followup.md`, SHA-256
  `e69deb2398d62c439822152b249b7a33b6c81a851237af694047f9ed595691ee`.
  This was the mathematical construction and proposed proof decomposition.
- `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/HubZeroReduction.lean`,
  SHA-256
  `6e310ff58011759017aae450d97c9679c821724c151d74e708295311935350d1`.
  This supplied the frozen obligation, five-arm semantics, candidate type,
  transport, and assembly function.
- `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/UniformTwoRoute.lean`,
  SHA-256
  `e9176a45cfc6c87c09a78f6a1699be113a33b91f831c3efc9b8910bfe61c03fd`.
  This supplied the existing ground candidate and checked residual witness.
- `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/Audit.lean` and
  `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal.lean` were read to
  preserve the existing audit/import boundary.  Neither was modified.
- `spider_universal_lean_pack/lakefile.toml` and `lean-toolchain` were read for
  package and toolchain context.  Neither was modified.
- `spider_pack/lean/ProofGraphSpiders/Spider.lean`, SHA-256
  `42998951f476e63ba48f36b01a61e7eb09067b95498e421bb20a1bd7ac2b1718`.
  This supplied `natAt`, `armEdges`, `absDiff`, `ExactRange`, and `IsGraceful`.

No live web page or repository was fetched during this node.  The parity
formulas were inherited from the retained report, whose declared primary
source is Dumitru--Nacu, *Alternating Extremes in Graceful Labelings of Full
Binary Trees and Spider Trees*, arXiv:2607.12597v2, specifically
<https://arxiv.org/html/2607.12597v2#S3.SS1>.  That URL is provenance carried
through the inspected report, not an independently reopened source in this
worker run.

## New retained Lean outputs

All modules are under namespace `ProofGraphSpiderUniversal` and are intended
to be imported by their direct module paths; the pre-existing top-level module
was intentionally not edited.

### `ProofGraphSpiderUniversal.SafeZoneArithmetic`

Path and SHA-256:

```text
spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/SafeZoneArithmetic.lean
398a0a48101de98d0902f273e06e363d120ffdd2bb1dc4ff6ff33d55f405189a
```

Principal theorem surface:

- `occurs_iff_mem`
- `distinct_iff_nodup`
- `canonicalRange`, `canonicalRange_exact`
- `exactRange_perm_canonical`
- `exactRange_of_perm`
- `exactRange_iff_perm_canonical`
- `exactRange_value_bounds`, `exactRange_zero_value_le`
- `absDiff_add_left`
- `absDiff_sub_left_of_le`
- `transport_hubBelow_preserves_absDiff`
- `transport_hubAbove_preserves_absDiff`
- `transport_zero`
- `sixEdges_eq_residualEdges_append_primary`

### `ProofGraphSpiderUniversal.SafeZoneAssembly`

Path and SHA-256:

```text
spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/SafeZoneAssembly.lean
eff2ba41541d6a82f74fa3b2953ac881296d93650506aaea2fefe99396274526
```

Principal theorem/data surface:

- `canonicalRange_append_adjacent`, `exactRange_append_adjacent`
- `natAt_append_left`, `natAt_append_right`, `natAt_map`, `natAt_mem`
- `armEdges_endpoint_bounds`, `fiveArmEdges_endpoint_bounds`
- `canonicalResidualLabels`, `canonicalAssemblyLabels`
- `canonicalPrimaryDifferences`
- `IsValidSafeZoneCandidate`
- `residualEdgeDifferences_transport`
- `primaryDifferences_prefix_independent`
- `canonicalResidualLabels_hub`, `mappedResidualLabels_hub`
- `validSafeZoneCandidate_assembles`
- `safeZoneAssembly_of_validCandidates`

The central checked type is:

```lean
theorem validSafeZoneCandidate_assembles {spider : SixArmSpider}
    {candidate : SafeZoneCandidate spider}
    (valid : IsValidSafeZoneCandidate spider candidate) :
    ∀ residual : GracefulCertificate,
      IsHubZeroGraceful (residualFive spider) residual →
      IsGraceful spider (assembleCandidate candidate residual)
```

The universal bridge is:

```lean
theorem safeZoneAssembly_of_validCandidates
    (allValid : ∀ spider : SixArmSpider,
      ∃ candidate : SafeZoneCandidate spider,
        IsValidSafeZoneCandidate spider candidate) :
    SafeZoneAssemblyObligation
```

### `ProofGraphSpiderUniversal.SafeZoneParity`

Path and SHA-256:

```text
spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/SafeZoneParity.lean
946d446ab00c653cf2888c86e29724f8cd0c7b4664c86f614531bb0b0682a62a
```

Principal theorem/data surface:

- `pairSequence`, `pairSequence_length`
- `evenPrimaryLabels`, `oddPrimaryLabels`
- `evenSafeZoneCandidate`, `oddSafeZoneCandidate`
- `evenPrimaryLabels_length`, `oddPrimaryLabels_length`
- `evenSafeZoneCandidate_primaryLength`
- `oddSafeZoneCandidate_primaryLength`
- `evenSafeZoneCandidate_transportPreservesDifference`
- `oddSafeZoneCandidate_transportPreservesDifference`
- `evenSafeZoneCandidate_valid_of_exactRanges`
- `oddSafeZoneCandidate_valid_of_exactRanges`

The final two theorems make the residual gap syntactically explicit: given
`l5 = 2*m` or `l5 = 2*m+1`, respectively, only
`ExactRange (canonicalAssemblyLabels ...) 0 vertexCount` and
`ExactRange (canonicalPrimaryDifferences ...) (s+1) l5` are required to obtain
`IsValidSafeZoneCandidate`.

### `ProofGraphSpiderUniversal.SafeZoneGround`

Path and SHA-256:

```text
spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/SafeZoneGround.lean
c0830d361e1356b8d437121dfbb19d1c77330e5c1228a38b434b0328c88b692f
```

Principal theorem surface:

- `s222222SafeZoneCandidate_valid`
- `s222222_assembles_every_hubZero_residual`

The second theorem strengthens the old one-certificate conformance check: the
same ground Safe-Zone candidate is now proved correct for every certificate
satisfying `IsHubZeroGraceful s22222`.

### `ProofGraphSpiderUniversal.SafeZoneRound2Audit`

Path and SHA-256:

```text
spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/SafeZoneRound2Audit.lean
9e224f2b183306b9768272cc1f3cbfc57e67c199522c4cc1892009bc07948c3d
```

This direct-import audit checks the public surface above and prints the axioms
of fifteen principal theorems.

## Axiom and trust audit

Lean 4.32.2 reports the following exact foundational dependencies:

- `absDiff_add_left`, `absDiff_sub_left_of_le`,
  `sixEdges_eq_residualEdges_append_primary`,
  `primaryDifferences_prefix_independent`, the two parity
  `*_valid_of_exactRanges` theorems, and
  `s222222SafeZoneCandidate_valid` depend on `[propext, Quot.sound]`.
- The permutation/range results, endpoint and residual-transport results,
  `validSafeZoneCandidate_assembles`,
  `safeZoneAssembly_of_validCandidates`, and the ground all-residual theorem
  depend on `[propext, Classical.choice, Quot.sound]`.

These are Lean's standard logical foundations exposed by `#print axioms`.
There are no project-defined axioms, `sorry`, `admit`, or `unsafe`
declarations in any new source.

## Verification performed

Toolchain:

```text
Lean 4.32.2, x86_64-unknown-linux-gnu
commit f3b06c705e6c85f5314019d5d3baab0fec5b580c
```

The dependency chain was compiled in order and the audit was run:

```text
SafeZoneArithmetic.lean  PASS
SafeZoneAssembly.lean    PASS
SafeZoneGround.lean      PASS
SafeZoneParity.lean      PASS
SafeZoneRound2Audit.lean PASS
```

All four proof-bearing modules also passed direct compilation with
`-DwarningAsError=true`.  A source scan over all five modules found no
`sorry`, `admit`, `axiom`, or `unsafe` token.  The audit's `#print axioms`
output matched the dependency sets recorded above.  Finally, both Lean packs
were copied into an isolated temporary tree while excluding `.lake` and
`lake-manifest.json`; the base package and all five new modules rebuilt there
offline with warnings treated as errors.  The temporary build tree was then
moved recoverably to the system trash.

## Exact remaining gap

To prove `SafeZoneAssemblyObligation` from these files, a successor node must:

1. split `spider.l5` as `2*m` or `2*m+1`;
2. in the even branch, prove the complementary label partition and primary
   difference `ExactRange` hypotheses displayed by
   `evenSafeZoneCandidate_valid_of_exactRanges`;
3. prove the analogous two hypotheses displayed by
   `oddSafeZoneCandidate_valid_of_exactRanges`;
4. feed the resulting per-spider witnesses to
   `safeZoneAssembly_of_validCandidates`.

The intended inductions are now localized to `pairSequence`; no residual
certificate, graph endpoint, append-index, or arbitrary-permutation reasoning
should remain in that successor node.

Even if those obligations are proved, the universal six-arm root still also
requires the independent `FiveArmHubZeroPremise`.  Nothing in this submission
establishes it.

Again: the checked Lean files are retained research artifacts.  This Markdown
submission and those files create no core ProofGraph evidence authority,
validation receipt, approval, activation, claim status, or closure.
