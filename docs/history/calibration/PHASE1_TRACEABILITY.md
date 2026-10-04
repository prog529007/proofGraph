# Phase 0/1 traceability audit

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

Audit date: 2026-08-12. Normative source: [`plan.md`](../design/ORIGINAL_DESIGN.md). This
document audits only the active Phase 0/1 scope and the MVP hooks required by
Section 16. Later roadmap phases are not treated as current requirements.

Status terms are deliberately strict:

- **implemented** — production behavior exists and has direct executable
  coverage, or an exact immutable data requirement is present and checked;
- **partial** — a useful implementation exists, but at least one stated
  requirement or integration check is missing;
- **blocked** — the requirement depends on absent external review/data, or the
  required end-to-end behavior is not currently present.

Passing unit tests proves the behavior exercised by those tests. It does not
constitute human semantic approval, authenticate a reviewer, freeze a draft
historical manifest, or by itself make a mathematical claim accepted.

## Gate verdict

- **Phase 0 is blocked.** Both historical traces are explicitly open,
  partially inventoried reconstructions. Their withholding manifests are
  named `*.draft.json`, declare `frozen: false`, and have unresolved freeze
  checklists.
- **The exact Phase 1 roadmap exit has been demonstrated, but this audit does
  not declare Phase 1 generally complete.** The chronology-corrected true and
  false packages ran under their explicit successor approvals, derived
  `proved` and `disproved`, closed and reopened their durable traces, and
  freshly reproduced result verification and the pinned builds offline without
  an LLM. Standalone CLI audit of each workspace passed with 107 records, 10
  attempts, 21 events, 41 unique non-envelope blobs, and 107 envelope mirrors.
  Exact approval, claim, closure, bundle, and trace identities are recorded in
  [`APPROVED_REPLAY.md`](../../../benchmarks/synthetic/APPROVED_REPLAY.md). The
  remaining Section 10, installed-toolchain, lifecycle, and publication gaps
  below are unaffected by that successful calibration run.
- **The regression suite separately exercises the same mechanism with test-only
  approvals.**
  [`test_synthetic_end_to_end.py`](../../../tests/test_synthetic_end_to_end.py) runs
  the known-true and known-false packages through discovery, explicit import,
  independent checking, Lean audit, policy closure, durable trace reopening,
  offline result verification, and pinned build reproduction. It deliberately
  supplies records labeled `TEST-ONLY unauthenticated in-memory fixture`.
  That exercises the mechanism, not human review of either package. Every
  scheduled attempt names a `CampaignActivationRecord` whose manifest,
  approval, policy, non-weaker comparison, and registry chain is recomputed.
  Validation eligibility requires the exact Runtime-issued
  `ValidatorExecutionRecord` DAG; a free-standing positive
  `ValidationRecord` is ineligible. Lean capability execution is the pinned
  `lean_build -> trusted Audit.lean -> artifact_binding` chain: the audit
  wrapper imports the exact compiled `Spec.olean`, and the binder ties its
  theorem/axiom output to the exact `Artifact` envelope and payload. Raw stage
  inputs, outputs, runtime records, and receipts are retained in CAS and the
  runnable capsule.
- **Reproduction is execution-authoritative.** Closure requires the actual
  exact-byte-verified bundle, an exact route subject including proof/disproof
  polarity and `ProblemManifest`, and a `ReproductionExecutionRecord` issued
  from an exact `LocalExecutor` run. Reopening performs a fresh durable replay
  and rejects any record, executable, result channel, output, environment, or
  receipt mismatch. This still neither cryptographically authenticates the
  semantic reviewer nor creates a release seal.
- **Both current synthetic semantic locks were approved by reviewer `abhi`.**
  The exact current records are
  [`sha256:ca8154c1…dea1`](../../../approvals/v1/sha256/ca8154c19cbc9d3a1ae90fb0dbb38ac92433b723a6de08faffc7b9d39f93dea1.json)
  and
  [`sha256:db0d3d2e…7a9a`](../../../approvals/v1/sha256/db0d3d2ea5363b6352ac20053143d33969ba12f300254c43819897eafa267a9a.json).
  They bind the exact package fingerprints, policies, and registries. Package
  loading remains explicit: without `--approval` it reports
  `eligible_for_search=False`, while selecting the matching record reports
  `true`. The bootstrap records preserve the conversation-supplied reviewer
  identity but do not cryptographically authenticate it. Test-created
  approvals remain fixtures only.
- Therefore, **the repository must not yet report Phase 0 complete, Phase 1
  generally complete, or either synthetic calibration as accepted mathematical
  novelty**, even though the narrow Phase 1 roadmap exit is satisfied and the
  user has authorized progression toward Phase 2.

## Untested or noncompliant gaps

These are audit findings, not proposed code changes.

1. **The approved production replay is complete but is not a release deposit.**
   The first real run correctly failed closed before search because its
   activation would have predated approval. The repaired timestamp propagated
   through the complete chain, changed the implementation-bound identities,
   received explicit successor approvals, and then passed campaign,
   close/reopen, fresh reproduction, and standalone CLI workspace checks. Its
   `runtime/` workspace remains intentionally ignored development state; the
   content identities retained in the synthetic replay note do not replace a
   referee-facing export or the provenance still required below.
2. **Reviewer authentication remains a bootstrap trust boundary.** The current
   records reflect an explicit in-session human decision and are exact-package
   bound, but v1 does not carry a signature or independently authenticated
   reviewer credential. The test harness additionally continues to use clearly
   labeled fixture approvals for regression coverage. The provenance and
   release gates below must still be satisfied before any result is described
   as accepted.
3. **Implementation-lock activation remains package-specific.** The generic
   runtime now requires a valid `CampaignActivationRecord` before scheduling
   and recomputes the complete semantic-approval/non-weaker-policy/registry
   chain. The synthetic harness separately performs a read-only implementation
   lock preflight. The activation record does not yet itself commit to a
   general package implementation-closure lock, so new domain entry points
   must explicitly perform the equivalent preflight.
4. **The theorem audit record is narrower than Section 10.** Source digests,
   forbidden-token/native-decision checks, rendered types, and axiom output are
   checked. A single typed audit record does not yet carry the specification
   digest, Git commit and dirty patch, complete imported dependency closure,
   certificate/solver hashes, and native compiler/platform details enumerated
   by the plan.
5. **The full installed toolchain is still host TCB.** Validator and
   reproduction commands bind the resolved executable bytes, declared
   toolchain identity, sources, environment, and result channels. They do not
   recursively content-address the installed Lean sysroot, imported standard
   library `.olean` files, dynamic libraries, host kernel, or every interpreter
   dependency.
6. **Lifecycle transitions are not exercised end to end.** Strict generic
   `HumanDecision`, `PolicyVersionRecord`, and `StalenessRecord` hooks now
   preserve exact actors/actions, reasons, bindings, and supersession or
   replacement links. Evidence edges also name forks, supersession, and
   retraction. The remaining gap is a tested correction/retraction workflow
   that derives status without rewriting its predecessor records.
7. **Artifact namespace and scope enforcement is split across layers.** Kind
   syntax and policy allowlisting are strict, and unscoped claim evidence is
   ineligible. There is no central core/domain namespace registry that detects
   namespace collisions, and runtime candidate import does not reject a
   claim-bearing kind solely because `logical_scope` is absent.
8. **Knowledge snapshots are not first-class activated records.**
   `CampaignSpec` contains a digest-bound `knowledge_snapshot` mapping, but
   there is no separately typed knowledge-snapshot schema, lineage policy, or
   activation-time resolution of its referenced corpus.
9. **The referee publication layer is incomplete.** The runnable capsule and
   outer `CampaignTraceIndex` together retain the relevant package, validation,
   reproduction, and closure material. A bundle cannot contain its own later
   reproduction receipt or final closure without a digest cycle. A release
   exporter still must package these layers, the complete executable
   implementation closure, and explicit supersession/retraction metadata into
   a referee-facing deposit.
10. **Phase 0 source checks are not a clean replay.** The repository CLI's
   default historical check validates the exact provisional schema and
   cross-document consistency without source access. Its opt-in mode streams
   selected source bytes and rechecks Git HEAD/history/metadata, status,
   patches, and structured complete-HEAD inventories. Unmaterialized SSNC
   artifact-tree and auditor-derived Lean-closure aggregates remain explicitly
   provisional observations rather than CLI-recomputed manifests. Ramsey's
   executable suite was also rerun from an isolated tracked-HEAD export, and
   SSNC's current-workspace input and axiom audits were rerun. None of those
   checks supplies complete dependency closure, leakage review,
   author-confirmed chronology, or a self-contained immutable replay.

## Non-negotiable invariants

| Plan invariant | Status | Concrete evidence | Exact remaining gate |
|---|---|---|---|
| Target cannot drift; source, executable model, and Lean statement are versioned, hashed, and human-approved on change. | **partial** | [`manifest.py`](../../../src/proofgraph/manifest.py), activation-chain validation in [`runtime.py`](../../../src/proofgraph/runtime.py), [`lock_synthetic_packages.py`](../../../tools/lock_synthetic_packages.py), exact current approvals under [`approvals/`](../../../approvals), `test_manifest.py::test_semantic_drift_breaks_fresh_load_and_reverify`, and the activation drift tests in [`test_runtime_typed_records.py`](../../../tests/test_runtime_typed_records.py). | Make the package implementation-closure lock a generic activation input and add authenticated reviewer credentials if required by deployment policy. |
| LLM/prose/code output is never proof evidence by itself. | **implemented** | [`runtime.py`](../../../src/proofgraph/runtime.py) quarantines outputs and requires explicit candidate import; `test_runtime.py::test_candidate_import_is_explicit_validated_and_not_acceptance`; the end-to-end suite runs discovery, explicit import, validation, and closure as separate steps. | None for the Phase 1 mechanism. |
| Finite testing does not imply a universal result; scopes and subjects are exact. | **implemented** | `ScopeRef`, `Claim`, `ValidationRecord`, and metadata subject digests in [`models.py`](../../../src/proofgraph/models.py); [`coverage.py`](../../../src/proofgraph/coverage.py); `test_closure.py`, `test_coverage.py`, and `test_report.py::test_partial_does_not_change_root_status`. | Central import-time claim-bearing scope classification remains a Section 16 hardening gap, but closure already fails closed. |
| Generators and validators are separate. | **implemented** | Versioned protocols in [`interfaces.py`](../../../src/proofgraph/interfaces.py); separate `discover.py`/`verify_certificate.py` and `search.py`/`check_witness.py`; distinct frozen capabilities; `test_synthetic_end_to_end.py::test_real_discovery_import_and_independent_checker_attempts`. | None for the Phase 1 synthetic paths. |
| Attempts are immutable; repair/resume creates descendants. | **implemented** | [`ledger.py`](../../../src/proofgraph/ledger.py), [`runtime.py`](../../../src/proofgraph/runtime.py); `test_storage_ledger.py::test_database_triggers_block_update_delete_and_out_of_order_insert`; `test_runtime.py::test_interrupted_attempt_resumes_with_descendant_events`. | None for the primitive; campaign-level repair policy remains outside current tests. |
| Every accepted result declares its trust boundary, including `native_decide`. | **partial** | Trust enums and records in [`models.py`](../../../src/proofgraph/models.py); [`policy.py`](../../../src/proofgraph/policy.py) requires canonical artifact-bound output plus an exact Runtime-issued execution DAG for every validator; native evaluation is forbidden and audited in both synthetic paths. | Complete the remaining Section 10 and installed-toolchain provenance. |
| No silent weakening of target, assumptions, checker, or policy. | **partial** | [`runtime.py`](../../../src/proofgraph/runtime.py) recomputes the exact activation chain and rejects weaker/incompatible campaign policy; [`closure.py`](../../../src/proofgraph/closure.py) recomputes route polarity and exact `ProblemManifest`; package fingerprints, implementation locks, and adversarial substitution tests fail closed. | Generalize the package implementation-lock preflight and complete lifecycle/knowledge-snapshot policy. |
| Solved means clean, pinned, offline reproduction without an LLM. | **partial** | [`bundle.py`](../../../src/proofgraph/bundle.py), [`reproduction.py`](../../../src/proofgraph/reproduction.py), and [`test_reproduction_execution.py`](../../../tests/test_reproduction_execution.py) require an actual verified bundle, exact LocalExecutor-derived receipt, and fresh replay; the approved synthetic traces retain both publication records and execution receipts and passed fresh replay. | Complete the remaining Section 10 and release provenance before describing either calibration as a publication-accepted result. |

## Phase 0 requirements

| Requirement / exit condition | Status | Concrete evidence | Exact remaining gate |
|---|---|---|---|
| Reconstruct the Ramsey and SSNC degree-8 evidence graphs. | **partial** | [`ramsey/trace.json`](../../../benchmarks/historical/ramsey/trace.json), [`ssnc/trace.json`](../../../benchmarks/historical/ssnc/trace.json), and [`benchmarks/historical/README.md`](../../../benchmarks/historical/README.md). The records now bind aggregate source/corpus identities, selected stage artifacts, dependency and leakage surfaces, and observed partial rechecks. Both still declare `phase0_status.complete=false` and `partial_manual_inventory`. | Complete the semantic/transitive inventories and obtain author review of both graphs and chronologies. |
| Record artifacts available at every stage, decisive transitions, failures, and final trust path. | **partial** | Each trace has decisive, intermediate, and failed/inconclusive inventories, chronology, dependency information, approach outcomes or retained branches, and an explicit trust path. The Ramsey executable suite passed from a fresh tracked-HEAD archive; SSNC's final-input/manifests and fail-closed axiom audit passed in the current workspace. | Author-confirm chronology, retain durable replay receipts, and close the Python/C++/Lean runtime, generated-data, external-certificate, and publication dependencies. |
| Label every event contemporaneous or reconstructed. | **partial** | Every event has an exact allowed `evidence_class`, ordering confidence, date precision, nonempty hash-addressed artifact set, and explicit predecessor-event IDs. [`cli.py`](../../../src/proofgraph/cli.py) validates the resulting acyclic partial order and rejects missing/invalid labels, paths, dates, and Git-event bindings; independent roots remain possible where order is unknown. | Obtain author review of reconstructed event meaning and ordering; machine validation cannot authenticate historical interpretation. |
| Record later refinements, planted false refinements, and leakage-free snapshots. | **blocked** | Both traces now contain mandatory, explicit resolution blocks. They honestly remain `unresolved`: observed possible later material is distinguished from approved refinements, and no planted-false set or sealed leakage-free snapshot is claimed. | Define benchmark modes/cutoffs, approve false refinements, build sanitized snapshots, and complete leakage scans of every named surface. |
| Freeze withholding manifests with artifact digests, parameters, allowed knowledge, budgets, and thresholds before replay. | **blocked** | Both drafts contain typed digest-bound candidate sets that explicitly cover every decisive and known-later artifact, plus unresolved `parameter_sets`, `allowed_knowledge_snapshots`, `budgets`, and `success_thresholds`. The provisional-v0 validator rejects reserved `complete`/`frozen` aliases, resolved claims, unknown actions, incomplete coverage, and unpaired trace/manifest collections. | Make and review those preregistration decisions, finish each checklist, then issue a new frozen schema/manifest rather than relabelling v0. |
| Exit: documented completeness checklists pass, manifests are frozen, and labels are honest. | **blocked** | The checker reports `phase0_complete=false` and `withholding_manifests_frozen=false`; both drafts retain concrete gaps and checklists. | Human review, complete inventories, immutable clean replays, leakage review, durable SSNC corpus publication, immutable Ramsey paper identity, and approved replay contracts. |

## Phase 1 roadmap and first milestone

| Requirement / milestone edge | Status | Concrete evidence | Exact remaining gate |
|---|---|---|---|
| Strict schemas and immutable artifact store. | **implemented** | [`models.py`](../../../src/proofgraph/models.py), [`canonical.py`](../../../src/proofgraph/canonical.py), [`storage.py`](../../../src/proofgraph/storage.py), and [`test_runtime_schema_version.py`](../../../tests/test_runtime_schema_version.py). The generic ledger rejects versionless/wrong-version envelopes, including unreferenced records; runtime configuration and environment mappings use strict typed envelopes. | None for the Phase 1 storage/schema mechanism. |
| SQLite event ledger. | **implemented** | WAL, foreign keys, append-only triggers, ordered events, and rebuildable projections in [`ledger.py`](../../../src/proofgraph/ledger.py); `test_storage_ledger.py::SQLiteLedgerTests`; ledger adversarial tests. | None for the Phase 1 typed paths. |
| Claim graph and execution DAG. | **implemented** | [`graph.py`](../../../src/proofgraph/graph.py), [`closure.py`](../../../src/proofgraph/closure.py), attempt models, ledger projections, runtime event folding, and the durable joined traces exercised by `test_synthetic_end_to_end.py`. | None for the Phase 1 mechanism. |
| Local executor with cache, resume, limits, and isolation. | **partial** | Historical V1 evidence remains in [`executor.py`](../../../src/proofgraph/executor.py), [`sandbox.py`](../../../src/proofgraph/sandbox.py), and [`runtime.py`](../../../src/proofgraph/runtime.py). The additive [`executor_v2.py`](../../../src/proofgraph/executor_v2.py) Linux candidates use an isolated descriptor-bound helper/executable, bounded capture, exact runtime-file identities, and descriptor-relative bounded harvesting. The separately versioned [`executor_darwin_v2.py`](../../../src/proofgraph/executor_darwin_v2.py) candidate binds architecture-specific Seatbelt, launcher/runtime, capability, and monitored/final peak-RSS acceptance semantics. Coordinator-owned staging, native Linux and Darwin qualification evidence, platform-specific external reviews, factory-sealed validator/audit execution, reproduction/3 with V4 execution records, and generation-3 closure wire are implemented in the additive V2 modules described by [`EXECUTOR_V2_MIGRATION.md`](../../verification/EXECUTOR_V2_MIGRATION.md). | The locked V1 launcher still imports its worker before controls and its parent handling remains unbounded; approved bytes are intentionally unchanged. V2 now addresses the implementation and execution-evidence shapes, but no exact Linux, native Darwin, or Mac-hosted Linux VM deployment has yet supplied its live platform-specific review, owner-issued `VerifierApprovalV3`, and authenticated V3 state enablement. The legacy native Darwin research shadow remains authority-ineligible; the separate native Darwin V2 candidate is baseline-capable only through the new review/approval/state path and is not high assurance. |
| Frozen problem manifests. | **partial** | Both package manifests, policies, registries, implementation locks, and command locks are canonical and byte-stable; `test_synthetic_packages.py` and the read-only-default lock tool check drift. `CampaignActivationRecord` resolves the exact manifest and separately stored successor approval before scheduling. | Generalize the separate implementation-lock preflight. |
| Basic proposer, verifier, and report nodes. | **implemented** | The synthetic proposal/check scripts execute as separate runtime attempts with quarantine/import boundaries; generator/validator/reporter interfaces live in [`interfaces.py`](../../../src/proofgraph/interfaces.py); concrete reporters are covered by `test_report.py`. | None for the basic Phase 1 layer. |
| Milestone proof branch: candidate discovery, Lean verification, policy closure. | **implemented** | The successor-approved known-true campaign derived `proved` at closure `sha256:03386c4e71d0d5aa62e005b47140c5cac62337f31eb3bcbcf4b51d73d01cf568`. Its pinned three-stage Lean validator compiles exact `Spec.lean`, audits the resulting `Spec.olean` through trusted `Audit.lean`, and binds that audit to the exact certificate envelope/payload; durable reopen and CLI audit revalidated the trace. | None for the synthetic branch mechanism; publication acceptance remains separate. |
| Milestone refutation branch: search, independent witness validation, refutation closure. | **implemented** | The successor-approved known-false campaign derived `disproved` at closure `sha256:b79af1b7efdf1fe30c5eb85580b294dbcd8257178538ebc3b77549ebfbb7beb6` through independent checking, execution-authoritative Lean binding, exact route polarity, durable reopen, and CLI audit; scope/policy/reference/output substitutions fail closed. | None for the synthetic branch mechanism; publication acceptance remains separate. |
| Acceptance-policy, trust, dependency audit, and offline reproductions feed the final closure. | **implemented** | [`closure.py`](../../../src/proofgraph/closure.py) requires exact Runtime validation snapshots, verified bundles, route subjects, and reproduction execution snapshots. The approved harness persists the records and raw channels in a `CampaignTraceIndex`, reopens them, freshly replays reproduction, and re-derives status. | None for the closure mechanism; release provenance remains a separate gate. |
| Phase 1 exit: one true and one false problem run end to end, with offline result and pinned build replay and no LLM. | **implemented** | The successor-approved run produced true trace `sha256:94dd1ac3c468d1a477f43065df8e9b9167ad03137bcf1c11279092e5f49beb73` with bundle `sha256:7a4f5fb55939e2117ec3e0307d90dddc3e9f53c5366b6c850b13252d9764dc54`, and false trace `sha256:7ae61022cbede7224ee2e0c930e2b6df80bc670433ffa4d75872d85fa3740f29` with bundle `sha256:40027a1880d015438a06c1fb175dc32a9647d8e220ecadbe91262ec716796519`. Both passed close/reopen, fresh offline result/build replay, and standalone workspace audit. | None for the exact roadmap exit demonstration. This does not close the separate Phase 0, Section 10, installed-toolchain, lifecycle, or release gates and is not a declaration that Phase 1 is generally complete. |

## Semantic lock and policy

| Requirement | Status | Concrete evidence | Exact remaining gate |
|---|---|---|---|
| Required package files and manifest fields are strict. | **implemented** | Both `problems/synthetic_*` packages; [`manifest.py`](../../../src/proofgraph/manifest.py); `test_manifest.py::test_required_nested_fields_and_strict_nested_keys`, path tests, sanity/negation tests, and duplicate-key tests. | None for file/schema loading. |
| Policy and registry are content-addressed and linked transitively. | **implemented** | `AcceptancePolicy`, `ValidatorRegistry`, `PolicyComparisonRecord`, and `CampaignActivationRecord` in [`models.py`](../../../src/proofgraph/models.py); activation re-resolves the manifest baseline policy, campaign policy, approval, and registry before scheduling; typed-record and adversarial substitution tests cover the chain. | The package implementation-closure lock remains a separate concern. |
| Artifact-kind map is an allowlist; node requirements can add but not remove capabilities. | **implemented** | [`policy.py`](../../../src/proofgraph/policy.py); `test_policy.py::test_policy_artifact_and_node_requirements_are_unioned_in_order`, unknown-kind, and allowlist comparison tests. | Central namespace collision registry remains absent. |
| Frozen registry resolution is exact and never ambient. | **implemented** | `PolicyResolver`, validation/reproduction eligibility functions, exact validator/reproducer tuples, activation-chain resolution, split synthetic capabilities, and mutation tests. | None for registry resolution; installed dependency closure remains part of the broader toolchain TCB gap. |
| Campaign policy equals or strengthens package policy. | **implemented** | [`runtime.py`](../../../src/proofgraph/runtime.py) recomputes the exact `PolicyComparisonRecord` while validating `CampaignActivationRecord`, admits only equal/stronger policy, and requires the exact activation on scheduled attempts. [`test_runtime_typed_records.py`](../../../tests/test_runtime_typed_records.py) covers wrong links, drift, exact recomputation, stronger policy, and weaker-policy rejection. | None for the Phase 1 activation mechanism. |
| Semantic triangle records source statement, executable predicate, Lean signature, conventions, exact negation, sanity cases, and hash. | **implemented** | Package statements, models, `Spec.lean`, counterexample schemas, sanity suites, `problem.yaml`, semantic fingerprints, semantic-triangle implementation lock paths, and reviewer `abhi`'s exact current approvals; `test_synthetic_packages.py` and `test_manifest.py::test_fingerprint_covers_every_semantic_component_exactly`. | None for the current synthetic versions; any semantic change requires a new version and review. |
| Compare executable and Lean models on small instances; create equivalence/transport obligations. | **implemented** | The same frozen positive/negative cases (8, 7, 9) run through the sandboxed executable predicate and the compiled Lean `Sanity.lean`; the report is digest-bound, traced before search, and mutation-tested. The byte-identical `Spec.lean`/`Verification.lean` contains checker-soundness and target transport, and the pinned validator binds each runtime artifact to it. | None for the synthetic semantic-triangle mechanism. |
| Changing semantics creates a new problem version and requires human approval. | **partial** | Drift invalidates load/reverify, stale pre-chronology records fail against the current packages, and the current successor records demonstrate explicit reapproval after a non-semantic identity change. | Add a complete version-allocation workflow; cryptographic reviewer authentication remains external to v1. |
| Search begins only after semantic approval. | **implemented** | Loader and harness reject absent/stale approvals. Runtime scheduling additionally requires a `CampaignActivationRecord` whose exact approval, manifest fingerprint, policy comparison, and registry links revalidate. Each current package is ineligible without an explicit approval path and eligible with its exact record under [`approvals/`](../../../approvals). | Add a signed reviewer-identity mechanism for deployments that require cryptographic authentication; the exact-package gate itself is implemented. |

## Formal trust and completion criteria

| Requirement | Status | Concrete evidence | Exact remaining gate |
|---|---|---|---|
| Distinguish unverified, external, Lean-native, and Lean-kernel trust. | **implemented** | `TrustClassification` and exact enums in [`models.py`](../../../src/proofgraph/models.py); policy comparison and aggregate-trust tests. | None for classification. |
| Independent checks use distinct validators and implementation identities. | **implemented** | [`policy.py`](../../../src/proofgraph/policy.py) resolves distinct frozen statement/candidate/kernel capabilities and requires a nonempty exact execution chain for each eligible record. [`test_runtime_validation_execution.py`](../../../tests/test_runtime_validation_execution.py) and the end-to-end mutation tests reject workflow, channel, attempt-DAG, executable, and implementation substitutions. | None for the Phase 1 mechanism. |
| Kernel trust forbids unexpected axioms/native evaluation according to policy. | **implemented** | [`audit.py`](../../../src/proofgraph/audit.py) requires exact complete theorem/axiom report lines, rejects missing, duplicate, contradictory, or noise-embedded reports, and applies the native-evaluation policy. [`test_audit.py`](../../../tests/test_audit.py) covers these boundaries. | None for the parser/policy mechanism; fuller provenance remains the next row's gap. |
| Lean-kernel validation is bound to the exact artifact it validates. | **implemented** | The locked workflow compiles the exact `Spec.lean` to `Spec.olean`; trusted package-owned `Audit.lean` imports that passive upstream object and alone emits `#check`/`#print axioms`; the final binder consumes that exact output and binds it to the artifact envelope, payload, locked spec, theorem, validator, policy, command, and toolchain. [`runtime.py`](../../../src/proofgraph/runtime.py) issues and deeply revalidates every stage receipt. [`test_synthetic_end_to_end.py`](../../../tests/test_synthetic_end_to_end.py) includes a source-print-spoof regression and fresh-digest binding mutations. | None for the Phase 1 binding mechanism. |
| Theorem-level audit records every Section 10 provenance item. | **partial** | Exact source set, hashes, rendered theorem type, exact axiom output, toolchain/environment digests, and native-decision policy are supported. | Add and test Git commit/dirty patch, complete imported dependency closure, certificate/solver inputs where applicable, and native compiler/platform details. Recursively seal the installed toolchain/sysroot or declare its precise TCB boundary. |
| Proof represents the exact locked theorem and covers all obligations/regions. | **partial** | The approved known-true trace binds the exact statement, scope, theorem type, dependency closure, execution-authoritative validations, route polarity, and closure; generic AND/OR/coverage tests cover non-leaf composition. | Remaining Section 10 and release provenance are required before this calibration can be treated as a publication-accepted proof. |
| Every computational certificate in proof closure has a checked soundness bridge. | **implemented** | The byte-identical locked `Spec.lean`/`Verification.lean` defines the certificate/counterexample semantics, proves checker soundness, and transports the candidate value to the target or negation. The three-stage validator binds the exact runtime artifact to the compiled-and-audited specification. | None for the synthetic fixture mechanism. |
| Unconditional top-level theorem builds and axiom report meets policy. | **implemented** | The validator workflow builds exact `Spec.lean`, then trusted `Audit.lean` imports the resulting `Spec.olean` and emits the exact theorem/axiom report. The separate build-reproduction command runs the pinned `Verification.lean`; both paths are execution-receipted. | None for the fixture mechanism; full installed-toolchain provenance remains external TCB. |
| Disproof witness is source-compatible and independently checked/formalized. | **partial** | The approved known-false trace binds the schema-compatible witness, independent checker, Lean negation theorem, exact validation DAGs, route polarity, and closure; seeded mutations are rejected. | Remaining Section 10 and release provenance are required before this calibration can be treated as a publication-accepted disproof. |
| Disproof is minimized/canonicalized when feasible. | **partial** | Exhaustive ascending search returns the first counterexample, and tests reject 7 and 9. | Persist an explicit minimality/canonicalization result or record why it is unnecessary. |
| Offline result verification and clean pinned build reproduction succeed. | **implemented** | Exact locked commands run from verified bundles through `LocalExecutor`; [`reproduction.py`](../../../src/proofgraph/reproduction.py) derives both publication and execution records from the run. Durable reopen reruns each command and requires full stored-record/receipt equality. | None for the reproduction mechanism; semantic acceptance and the full toolchain TCB are separate. |
| Literature status is refreshed. | **implemented** | Both `literature.md` files identify themselves as synthetic, make no novelty/open-status claim, and record the current status-check date. | A real research release would require an externally reviewed refresh; that is not applicable to these synthetic claims. |
| Otherwise root remains unresolved with evidence retained. | **implemented** | [`closure.py`](../../../src/proofgraph/closure.py), [`report.py`](../../../src/proofgraph/report.py); no-eligible/stale/missing-record and partial-report tests. | None for derivation semantics. |

## Reproduction contract

| Requirement | Status | Concrete evidence | Exact remaining gate |
|---|---|---|---|
| Keep all four reproduction levels distinct. | **implemented** | `ReproductionLevel` in [`models.py`](../../../src/proofgraph/models.py); policy requires result/build only; policy tests cover exact mandatory sets. | Experiment regeneration and discovery replay remain optional/deferred as intended. |
| Result verification is deterministic, offline, mandatory, and inexpensive where practical. | **implemented** | The exact low-memory checker commands and policy flags are frozen. `run_and_issue_reproduction` accepts only an exact verified bundle and built-in `LocalExecutor`, captures all result channels, and issues success records only after the declared command succeeds. | None for the Phase 1 mechanism. |
| Build reproduction uses pinned sources/toolchain and is mandatory. | **implemented** | The exact `lean -j 1 Verification.lean` command, resource limits, bundle inputs, executable digest/path, network-disabled environment, and output channels are receipt-bound and replayed. | Recursively sealing the installed Lean sysroot/import closure remains a provenance/host-TCB gap, not an assertion-only record gap. |
| Reproduction record binds subject, policy, bundle, runner, command, toolchain, and successful exit. | **implemented** | `ClosureRouteSubject` binds claim, scope, polarity, selected edge, dependency closure, `ProblemManifest`, policy, and closure validator. `ReproductionRecord` plus `ReproductionExecutionRecord` bind the verified bundle, command, executable, result channels, outputs, environment, runner, toolchain, executor/issuer authority, and exit. [`policy.py`](../../../src/proofgraph/policy.py) requires the actual bundle and exact execution resolver. | None for Phase 1 eligibility semantics. |
| Capsule is canonical, exact-byte verified, safely extracted, offline, and resource constrained. | **partial** | [`bundle.py`](../../../src/proofgraph/bundle.py), extensive build/verify/extract/runner tests, historical `LocalExecutor` isolation tests, and the additive Linux V2 startup and capture/output adversarial suite. | Canonical verification and safe extraction are implemented. The non-authorizing V2 candidate removes the identified startup shape and bounds parent channels/harvesting, but authoritative capsule execution still requires a separately frozen environment, retained qualification evidence, an exact V4 deployment review, an owner-issued V3 approval, authenticated approval lifecycle/revocation state, and the V3/V4 execution-evidence and closure path in [`EXECUTOR_V2_MIGRATION.md`](../../verification/EXECUTOR_V2_MIGRATION.md). |
| Referee capsule contains the complete listed scientific and provenance material. | **partial** | The runnable fixture capsule includes package locks and semantic inputs, Lean modules, claim/route/edge/dependency records, artifact envelopes, validations, audit, validator execution trace, commands, resource limits, provenance, citation, and license; exact inventory and trace channels are tested. The outer campaign trace retains the later reproduction records/receipts and final closure. | Add a release/export layer spanning both non-self-referential layers, complete executable implementation-closure bytes, fuller Section 10 provenance, and explicit supersession/retraction metadata or an exact “none” declaration. |
| Discovery/LLM replay is not needed to trust the result. | **implemented** | Both exact result/build commands consume frozen candidate/source bytes, run offline from verified capsules, invoke neither generator nor LLM, and suffice to reproduce the checked mathematical output in the E2E suite. | None. |

## Section 16 MVP hooks

| Required hook | Status | Concrete evidence | Exact remaining gate |
|---|---|---|---|
| `schema_version` and namespaced artifact kinds. | **partial** | All strict models, generated locks, runtime mapping envelopes, cache/telemetry envelopes, and generic ledger records require exact integer `schema_version=1`; [`test_runtime_schema_version.py`](../../../tests/test_runtime_schema_version.py) covers direct append, legacy-row, reopen, and configuration/environment cases. `validate_artifact_kind` enforces kind syntax. | Add a central core/domain namespace registry with collision detection; version enforcement itself is implemented. |
| Canonical serialization and stable content digests. | **implemented** | [`canonical.py`](../../../src/proofgraph/canonical.py), exact-byte CAS, identity-aware ledger, canonical bundle; canonical/model/storage/bundle/adversarial tests. | None. |
| Append-only events and completely rebuildable derived indexes. | **implemented** | SQLite triggers and guarded rebuild in [`ledger.py`](../../../src/proofgraph/ledger.py); runtime state folding; typed `CampaignTraceIndex`; rebuild, wrong-index, tamper, durable E2E reopen, and re-derived closure tests. | None. |
| Versioned domain, generator, validator, scheduler, executor, storage, and report interfaces. | **implemented** | Protocols in [`interfaces.py`](../../../src/proofgraph/interfaces.py); concrete scheduler/executor/storage/report versions; coverage and graph interface versions. | Concrete domain/generator/validator implementations are later work; the stable hooks exist. |
| Transport-neutral local executor boundary. | **implemented** | `ExecutionRequest`, `ExecutionResult`, `Executor`, and [`LocalExecutor`](../../../src/proofgraph/executor.py); fake/custom executor and capability tests. | No Phase 1 gate. |
| Filesystem CAS behind a storage interface. | **implemented** | Storage protocol and versioned [`FilesystemContentAddressedStore`](../../../src/proofgraph/storage.py); strict containment, quarantine, tamper, and idempotence tests. | None. |
| Structured trust, validation, audit, and reproduction records. | **implemented** | Strict records in [`models.py`](../../../src/proofgraph/models.py), including `CampaignActivationRecord`, `ValidatorExecutionRecord`, `ClosureRouteSubject`, and `ReproductionExecutionRecord`; policy/closure require the corresponding deep-verifying snapshots. Durable fixture traces persist and reconstruct records plus raw evidence channels. | Fuller theorem-audit metadata remains a trust requirement, not a missing record category. |
| Typed human decisions, approvals, and policy-version changes. | **implemented** | Strict `SemanticLockApproval`, `HumanDecision`, and `PolicyVersionRecord` models; exact parsing, digest, optional-link, and immutability tests in `test_canonical_models.py`. | None for the stable hook; authenticating and authorizing a real reviewer remains external to these structural records. |
| Exact dependency invalidation by problem/artifact version. | **implemented** | Content identities, problem versions, dependency closures, policy-relative recomputation, typed `StalenessRecord`, and stale-reference attacks in `test_adversarial_boundaries.py`. | No automatic mutation is needed; derived eligibility already fails closed. |
| Raw diagnostics plus normalized diagnostic classes. | **implemented** | Runtime quarantines exact stdout/stderr; `AttemptTelemetry` stores diagnostic class, classifier digest, and raw diagnostic digest; sandbox worker emits structured setup failure; runtime tests cover failure/timeout/crash. | A richer classifier may evolve as allowed by the plan. |
| Toolchain, platform, seed, code, model, and validator provenance. | **partial** | Node specs, telemetry, exact executable identities, validator/reproduction execution records, bundle platform constraints, and implementation/toolchain lock path sets cover these dimensions. | Add Git/dirty-patch and native compiler/platform audit bindings, and recursively seal or precisely declare the installed toolchain/sysroot/import closure. |
| Versioned benchmark suites and explicit knowledge snapshots. | **partial** | Historical trace schemas are versioned/provisional; `CampaignSpec` contains a digest-bound `knowledge_snapshot` mapping and activation binds the exact campaign. | Freeze Phase 0 manifests and define a strict typed knowledge-snapshot record with lineage and activation-time resolution. |
| Core imports no graph-domain implementation. | **implemented** | `src/proofgraph` contains domain-neutral claim/evidence abstractions and imports no `problems/` or future graph-domain package. Both synthetic domains use the same core. | None. |
| Promotion creates immutable artifacts; corrections/forks/supersession/retraction never rewrite. | **partial** | CAS/ledger immutability, explicit runtime import, typed `HumanDecision`/`PolicyVersionRecord`/`StalenessRecord`, and evidence-edge kinds `derived_from`, `forks`, `supersedes`, and `retracts`. | Add tested workflows that create and resolve those lifecycle objects/edges; no rewrite path exists today. |
| Record complete `AttemptTelemetry` from the MVP, retaining raw sources and extractor/classifier versions. | **implemented** | Exact telemetry model and caller-owned `TelemetryContext` in [`runtime.py`](../../../src/proofgraph/runtime.py); raw quarantine linkage; `test_runtime.py::test_success_quarantines_every_raw_output_and_records_telemetry` and incomplete-telemetry rejection. | None for the Phase 1 schema. |

## Reproducible audit commands

The following commands are evidence checks, not approval operations:

```sh
make check
python3 tools/lock_synthetic_packages.py --check
PYTHONPATH=src python3 -m unittest tests.test_synthetic_end_to_end -v
PYTHONPATH=src python3 -m proofgraph.cli problem check problems/synthetic_true
PYTHONPATH=src python3 -m proofgraph.cli problem check problems/synthetic_false
PYTHONPATH=src python3 -m proofgraph.cli workspace audit runtime/phase1-approved-v2/synthetic_true/runtime
PYTHONPATH=src python3 -m proofgraph.cli workspace audit runtime/phase1-approved-v2/synthetic_false/runtime
PYTHONPATH=src python3 -m proofgraph.cli historical check
```

The two `problem check` commands are expected to succeed while reporting
`eligible_for_search: false` because approval selection is intentionally
explicit. With the exact successor paths shown in
[`APPROVED_REPLAY.md`](../../../benchmarks/synthetic/APPROVED_REPLAY.md), the same
checks report `true`. Both saved-workspace audit commands passed with 107
records, 10 attempts, 21 events, 41 unique non-envelope blobs, and 107 envelope
mirrors each. The `runtime/` tree is local ignored state, so those commands are
not a substitute for a release deposit. The historical command is expected to
validate four internally consistent JSON documents while reporting
`rechecked_sources: false`; that output is not a Phase 0 replay seal.
