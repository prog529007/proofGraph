from __future__ import annotations

from dataclasses import FrozenInstanceError
import hashlib
import math
from pathlib import Path
import sys
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from proofgraph.canonical import (  # noqa: E402
    CanonicalizationError,
    DigestValidationError,
    FrozenDict,
    SchemaValidationError,
    canonical_json_bytes,
    record_digest,
    sha256_digest,
    validate_artifact_kind,
    validate_digest,
    verify_record_digest,
)
from proofgraph.models import (  # noqa: E402
    AcceptancePolicy,
    Artifact,
    ArtifactValidationRequirement,
    AttemptEvent,
    AttemptRecord,
    AttemptTelemetry,
    AuditStatus,
    CampaignActivationRecord,
    CampaignSpec,
    CampaignTraceBlobRef,
    CampaignTraceIndex,
    CampaignTraceRecordRef,
    Claim,
    ClaimStatus,
    EvidenceEdge,
    HumanDecision,
    NativeDecidePolicy,
    NodeSpec,
    PolicyComparison,
    PolicyVersionRecord,
    ProblemManifest,
    ReproducerEntry,
    ReproductionLevel,
    ScopeRef,
    StalenessRecord,
    TrustClassification,
    ValidatorEntry,
    ValidatorRegistry,
)
from proofgraph.result_identity import ClaimResultIdentity  # noqa: E402


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class CanonicalJsonTests(unittest.TestCase):
    def test_canonical_json_is_sorted_compact_utf8_and_order_sensitive(self) -> None:
        value = {"é": "✓", "a": [2, 1]}
        self.assertEqual(
            canonical_json_bytes(value),
            '{"a":[2,1],"é":"✓"}'.encode(),
        )
        self.assertNotEqual(
            canonical_json_bytes({"a": [2, 1]}),
            canonical_json_bytes({"a": [1, 2]}),
        )

    def test_non_finite_numbers_and_non_string_keys_are_rejected(self) -> None:
        for value in (math.nan, math.inf, -math.inf):
            with self.subTest(value=value):
                with self.assertRaises(CanonicalizationError):
                    canonical_json_bytes({"value": value})
        with self.assertRaises(CanonicalizationError):
            canonical_json_bytes({1: "silently-stringified keys are forbidden"})

    def test_exact_byte_digest_uses_prefix(self) -> None:
        payload = b"\x00proof\n"
        expected = "sha256:" + hashlib.sha256(payload).hexdigest()
        self.assertEqual(sha256_digest(payload), expected)
        self.assertNotEqual(sha256_digest(payload), sha256_digest(payload + b"\n"))
        with self.assertRaises(TypeError):
            sha256_digest("not bytes")  # type: ignore[arg-type]

    def test_record_digest_omits_only_declared_identity(self) -> None:
        record = {"schema_version": 1, "digest": "", "payload": {"b": 2, "a": 1}}
        record["digest"] = record_digest(record)
        self.assertTrue(verify_record_digest(record))
        record["payload"]["a"] = 3
        self.assertFalse(verify_record_digest(record))

    def test_digest_and_artifact_kind_grammars_are_strict(self) -> None:
        self.assertEqual(validate_digest(digest("x")), digest("x"))
        for invalid in ("", "0" * 64, "sha256:" + "A" * 64, "sha1:" + "0" * 64):
            with self.subTest(invalid=invalid):
                with self.assertRaises(DigestValidationError):
                    validate_digest(invalid)

        for valid in ("core/Claim@1", "graphs/WitnessFamily@12", "proof.graph/LeanModule@2"):
            self.assertEqual(validate_artifact_kind(valid), valid)
        for invalid in (
            "Core/Claim@1",
            "core/claim@1",
            "core/Claim@0",
            "core/Claim@01",
            "core/Claim",
            "core-extra/Claim@1",
        ):
            with self.subTest(invalid=invalid):
                with self.assertRaises(SchemaValidationError):
                    validate_artifact_kind(invalid)


class ModelTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scope = ScopeRef(
            domain_pack_and_version="graphs@1",
            normalized_scope_digest=digest("scope"),
            scope_payload={"upper": 29, "classes": [1, 3, 5]},
        )

    def test_records_are_deeply_immutable(self) -> None:
        self.assertIsInstance(self.scope.scope_payload, FrozenDict)
        self.assertEqual(self.scope.scope_payload["classes"], (1, 3, 5))
        with self.assertRaises(FrozenInstanceError):
            self.scope.domain_pack_and_version = "changed"  # type: ignore[misc]
        with self.assertRaises(TypeError):
            self.scope.scope_payload["upper"] = 30  # type: ignore[index]
        with self.assertRaises(TypeError):
            self.scope.scope_payload["classes"][0] = 7  # type: ignore[index]

    def test_claim_digest_round_trip_and_tamper_detection(self) -> None:
        claim = Claim(
            problem_version="odd-ramsey@1",
            kind="Conjecture",
            statement_artifact_digest=digest("statement"),
            logical_scope=self.scope,
        ).with_digest()
        self.assertTrue(claim.verify_digest())
        self.assertEqual(Claim.from_dict(claim.to_dict()), claim)

        tampered = claim.to_dict()
        tampered["kind"] = "Lemma"
        with self.assertRaises(DigestValidationError):
            Claim.from_dict(tampered)

    def test_claim_result_identity_is_a_strict_semantic_projection(self) -> None:
        claim = Claim(
            problem_version="odd-ramsey@1",
            kind="Conjecture",
            statement_artifact_digest=digest("statement"),
            logical_scope=self.scope,
        ).with_digest()
        result = ClaimResultIdentity(
            problem_manifest_digest=digest("manifest"),
            claim_digest=claim.claim_digest,
            logical_scope=claim.logical_scope,
            derived_status=ClaimStatus.PROVED,
        ).with_digest()
        self.assertTrue(result.verify_digest())
        self.assertEqual(ClaimResultIdentity.from_dict(result.to_dict()), result)

        unknown = result.to_dict() | {"closure_digest": digest("closure")}
        with self.assertRaisesRegex(SchemaValidationError, "unknown fields"):
            ClaimResultIdentity.from_dict(unknown)

        missing = result.to_dict()
        del missing["logical_scope"]
        with self.assertRaisesRegex(SchemaValidationError, "missing fields"):
            ClaimResultIdentity.from_dict(missing)

        unresolved = result.to_dict()
        unresolved["derived_status"] = ClaimStatus.UNRESOLVED.value
        unresolved["digest"] = ""
        with self.assertRaisesRegex(SchemaValidationError, "proved or disproved"):
            ClaimResultIdentity(**unresolved)

        wrong_type = result.to_dict()
        wrong_type["derived_status"] = True
        with self.assertRaises(SchemaValidationError):
            ClaimResultIdentity.from_dict(wrong_type)

        tampered = result.to_dict()
        tampered["derived_status"] = ClaimStatus.DISPROVED.value
        with self.assertRaises(DigestValidationError):
            ClaimResultIdentity.from_dict(tampered)

        changed_manifest = ClaimResultIdentity(
            problem_manifest_digest=digest("other-manifest"),
            claim_digest=claim.claim_digest,
            logical_scope=claim.logical_scope,
            derived_status=ClaimStatus.PROVED,
        ).with_digest()
        changed_claim = ClaimResultIdentity(
            problem_manifest_digest=digest("manifest"),
            claim_digest=digest("other-claim"),
            logical_scope=claim.logical_scope,
            derived_status=ClaimStatus.PROVED,
        ).with_digest()
        changed_scope = ClaimResultIdentity(
            problem_manifest_digest=digest("manifest"),
            claim_digest=claim.claim_digest,
            logical_scope=ScopeRef(
                domain_pack_and_version="graphs@1",
                normalized_scope_digest=digest("other-scope"),
                scope_payload={"upper": 31},
            ),
            derived_status=ClaimStatus.PROVED,
        ).with_digest()
        changed_status = ClaimResultIdentity(
            problem_manifest_digest=digest("manifest"),
            claim_digest=claim.claim_digest,
            logical_scope=claim.logical_scope,
            derived_status=ClaimStatus.DISPROVED,
        ).with_digest()
        self.assertEqual(
            len(
                {
                    result.digest,
                    changed_manifest.digest,
                    changed_claim.digest,
                    changed_scope.digest,
                    changed_status.digest,
                }
            ),
            5,
        )
        from proofgraph.runtime import TYPED_RECORD_KINDS, typed_record_kind

        self.assertNotIn(ClaimResultIdentity, TYPED_RECORD_KINDS)
        with self.assertRaisesRegex(TypeError, "unsupported durable typed record"):
            typed_record_kind(result)

    def test_unknown_missing_and_bool_as_int_fields_are_rejected(self) -> None:
        claim = Claim(
            problem_version="p@1",
            kind="Conjecture",
            statement_artifact_digest=digest("statement"),
            logical_scope=self.scope,
        ).with_digest()
        unknown = claim.to_dict() | {"confidence": 0.99}
        with self.assertRaisesRegex(SchemaValidationError, "unknown fields"):
            Claim.from_dict(unknown)

        missing = claim.to_dict()
        del missing["problem_version"]
        with self.assertRaisesRegex(SchemaValidationError, "missing fields"):
            Claim.from_dict(missing)

        malformed = claim.to_dict()
        malformed["schema_version"] = True
        with self.assertRaises(SchemaValidationError):
            Claim.from_dict(malformed)

        with self.assertRaisesRegex(SchemaValidationError, "booleans are not integers"):
            AttemptEvent(
                attempt_id="attempt-1",
                sequence_number=True,  # type: ignore[arg-type]
                event_type="scheduled",
                timestamp="2026-08-11T00:00:00Z",
            )
        with self.assertRaisesRegex(SchemaValidationError, "RFC 3339 UTC"):
            AttemptEvent(
                attempt_id="attempt-1",
                sequence_number=0,
                event_type="scheduled",
                timestamp="2026-08-11 00:00:00",
            )

    def test_optional_fields_are_omitted_and_null_is_not_canonical(self) -> None:
        artifact = Artifact(
            payload_digest=digest("payload"),
            kind="core/LiteratureSnapshot@1",
            problem_version="p@1",
            domain_pack_and_version="core@1",
            logical_scope=None,
            producer_attempt="attempt-1",
            parent_artifact_digests=(),
            declared_trust_requirements={},
            provenance={"source": "manual"},
            media_type="application/json",
        ).with_digest()
        encoded = artifact.to_dict()
        self.assertNotIn("logical_scope", encoded)
        self.assertEqual(Artifact.from_dict(encoded), artifact)

        encoded["logical_scope"] = None
        with self.assertRaisesRegex(SchemaValidationError, "omit optional fields"):
            Artifact.from_dict(encoded)

    def test_array_order_contributes_to_identity(self) -> None:
        common = dict(
            kind="depends_on",
            parent_claim_digest=digest("parent"),
            evidence_artifact_digests=(),
        )
        left = EvidenceEdge(
            child_claim_digests=(digest("a"), digest("b")), **common
        ).with_digest()
        right = EvidenceEdge(
            child_claim_digests=(digest("b"), digest("a")), **common
        ).with_digest()
        self.assertNotEqual(left.edge_digest, right.edge_digest)
        self.assertNotIn("assembly_artifact_digest", left.to_dict())
        self.assertNotIn("coverage_obligation_digest", left.to_dict())

    def test_lifecycle_records_are_immutable_digest_bound_and_exact(self) -> None:
        decision = HumanDecision(
            subject_digest=digest("claim"),
            action="approve_release",
            reason="Reviewed the exact accepted closure.",
            bindings={
                "closure": digest("closure"),
                "policy": digest("policy"),
            },
            decided_by="reviewer@example.test",
            timestamp="2026-08-11T00:02:00Z",
        ).with_digest()
        policy_version = PolicyVersionRecord(
            policy_digest=digest("policy-v2"),
            version="2",
            action="supersede",
            reason="Require an additional independent validator.",
            bindings={"problem": digest("problem-version")},
            timestamp="2026-08-11T00:03:00Z",
            supersedes_policy_digest=digest("policy-v1"),
        ).with_digest()
        staleness = StalenessRecord(
            subject_digest=digest("old-validation"),
            cause_digest=policy_version.digest,
            action="mark_stale",
            reason="The validation was made under the superseded policy.",
            bindings={
                "old_policy": digest("policy-v1"),
                "new_policy": policy_version.policy_digest,
            },
            timestamp="2026-08-11T00:04:00Z",
            replacement_digest=digest("new-validation"),
        ).with_digest()

        for record_type, record in (
            (HumanDecision, decision),
            (PolicyVersionRecord, policy_version),
            (StalenessRecord, staleness),
        ):
            with self.subTest(record_type=record_type.__name__):
                self.assertTrue(record.verify_digest())
                self.assertEqual(record_type.from_dict(record.to_dict()), record)
                self.assertIsInstance(record.bindings, FrozenDict)
                with self.assertRaises(FrozenInstanceError):
                    record.action = "rewrite"  # type: ignore[misc]

                tampered = record.to_dict()
                tampered["reason"] = "A different reason"
                with self.assertRaises(DigestValidationError):
                    record_type.from_dict(tampered)

    def test_lifecycle_optional_links_are_omitted_and_null_is_rejected(self) -> None:
        records = (
            (
                HumanDecision(
                    subject_digest=digest("subject"),
                    action="acknowledge",
                    reason="An exact human decision.",
                    bindings={"policy": digest("policy")},
                    decided_by="reviewer",
                    timestamp="2026-08-11T00:00:00Z",
                ).with_digest(),
                ("supersedes_decision_digest",),
            ),
            (
                PolicyVersionRecord(
                    policy_digest=digest("policy"),
                    version="1",
                    action="create",
                    reason="Initial acceptance policy.",
                    bindings={"problem": digest("problem")},
                    timestamp="2026-08-11T00:00:00Z",
                ).with_digest(),
                ("supersedes_policy_digest",),
            ),
            (
                StalenessRecord(
                    subject_digest=digest("subject"),
                    cause_digest=digest("cause"),
                    action="mark_stale",
                    reason="An exact dependency changed.",
                    bindings={"dependency": digest("dependency")},
                    timestamp="2026-08-11T00:00:00Z",
                ).with_digest(),
                ("supersedes_staleness_digest", "replacement_digest"),
            ),
        )
        for record, optional_names in records:
            encoded = record.to_dict()
            for name in optional_names:
                with self.subTest(record=type(record).__name__, field=name):
                    self.assertNotIn(name, encoded)
                    malformed = dict(encoded)
                    malformed[name] = None
                    with self.assertRaisesRegex(
                        SchemaValidationError, "omit optional fields"
                    ):
                        type(record).from_dict(malformed)

    def test_lifecycle_records_reject_implicit_or_malformed_bindings(self) -> None:
        with self.assertRaisesRegex(SchemaValidationError, "missing fields: action"):
            HumanDecision.from_dict(
                {
                    "schema_version": 1,
                    "digest": digest("placeholder"),
                    "subject_digest": digest("subject"),
                    "reason": "reason",
                    "bindings": {"policy": digest("policy")},
                    "decided_by": "reviewer",
                    "timestamp": "2026-08-11T00:00:00Z",
                }
            )
        with self.assertRaisesRegex(SchemaValidationError, "nonempty trimmed string"):
            HumanDecision(
                subject_digest=digest("subject"),
                action=" acknowledge ",
                reason="reason",
                bindings={"policy": digest("policy")},
                decided_by="reviewer",
                timestamp="2026-08-11T00:00:00Z",
            )
        with self.assertRaisesRegex(SchemaValidationError, "at least one exact digest"):
            PolicyVersionRecord(
                policy_digest=digest("policy"),
                version="1",
                action="create",
                reason="reason",
                bindings={},
                timestamp="2026-08-11T00:00:00Z",
            )
        with self.assertRaisesRegex(SchemaValidationError, "must be an exact digest"):
            StalenessRecord(
                subject_digest=digest("subject"),
                cause_digest=digest("cause"),
                action="mark_stale",
                reason="reason",
                bindings={"dependency": "not-a-digest"},
                timestamp="2026-08-11T00:00:00Z",
            )
        with self.assertRaisesRegex(SchemaValidationError, "RFC 3339 UTC"):
            StalenessRecord(
                subject_digest=digest("subject"),
                cause_digest=digest("cause"),
                action="mark_stale",
                reason="reason",
                bindings={"dependency": digest("dependency")},
                timestamp="2026-08-11 00:00:00",
            )
        with self.assertRaises(DigestValidationError):
            HumanDecision(
                subject_digest="SHA256:" + "0" * 64,
                action="acknowledge",
                reason="reason",
                bindings={"policy": digest("policy")},
                decided_by="reviewer",
                timestamp="2026-08-11T00:00:00Z",
            )
        with self.assertRaisesRegex(SchemaValidationError, "same policy digest"):
            PolicyVersionRecord(
                policy_digest=digest("policy"),
                version="2",
                action="supersede",
                reason="reason",
                bindings={"problem": digest("problem")},
                timestamp="2026-08-11T00:00:00Z",
                supersedes_policy_digest=digest("policy"),
            )
        with self.assertRaisesRegex(SchemaValidationError, "must differ"):
            StalenessRecord(
                subject_digest=digest("subject"),
                cause_digest=digest("cause"),
                action="replace",
                reason="reason",
                bindings={"dependency": digest("dependency")},
                timestamp="2026-08-11T00:00:00Z",
                replacement_digest=digest("subject"),
            )

    def test_campaign_trace_index_is_canonical_ordered_and_exact(self) -> None:
        policy_ref = CampaignTraceRecordRef(
            label="acceptance_policy",
            kind="AcceptancePolicy",
            record_id=digest("policy-record"),
            envelope_digest=digest("policy-envelope"),
        )
        closure_ref = CampaignTraceRecordRef(
            label="closure",
            kind="ClosureRecord",
            record_id=digest("closure-record"),
            envelope_digest=digest("closure-envelope"),
        )
        blob_ref = CampaignTraceBlobRef(
            label="reproduction_bundle",
            digest=digest("bundle-bytes"),
        )
        trace = CampaignTraceIndex(
            campaign_spec_digest=digest("campaign"),
            semantic_approval_digest=digest("approval"),
            record_refs=(policy_ref, closure_ref),
            blob_refs=(blob_ref,),
            created_at="2026-08-11T00:05:00Z",
        ).with_digest()

        self.assertTrue(trace.verify_digest())
        self.assertEqual(CampaignTraceIndex.from_dict(trace.to_dict()), trace)
        self.assertEqual(trace.digest, record_digest(trace))
        reordered = CampaignTraceIndex(
            campaign_spec_digest=trace.campaign_spec_digest,
            semantic_approval_digest=trace.semantic_approval_digest,
            record_refs=(closure_ref, policy_ref),
            blob_refs=(blob_ref,),
            created_at=trace.created_at,
        ).with_digest()
        self.assertNotEqual(trace.digest, reordered.digest)

        tampered = trace.to_dict()
        tampered["record_refs"][0]["envelope_digest"] = digest("tampered")
        with self.assertRaises(DigestValidationError):
            CampaignTraceIndex.from_dict(tampered)

    def test_campaign_trace_index_rejects_ambiguous_or_malformed_refs(self) -> None:
        record_ref = CampaignTraceRecordRef(
            label="closure",
            kind="ClosureRecord",
            record_id=digest("closure-record"),
            envelope_digest=digest("closure-envelope"),
        )
        with self.assertRaisesRegex(SchemaValidationError, "unique"):
            CampaignTraceIndex(
                campaign_spec_digest=digest("campaign"),
                semantic_approval_digest=digest("approval"),
                record_refs=(record_ref,),
                blob_refs=(
                    CampaignTraceBlobRef(
                        label="closure", digest=digest("closure-blob")
                    ),
                ),
                created_at="2026-08-11T00:05:00Z",
            )
        with self.assertRaisesRegex(SchemaValidationError, "must not be empty"):
            CampaignTraceIndex(
                campaign_spec_digest=digest("campaign"),
                semantic_approval_digest=digest("approval"),
                record_refs=(),
                blob_refs=(),
                created_at="2026-08-11T00:05:00Z",
            )
        with self.assertRaisesRegex(SchemaValidationError, "invalid syntax"):
            CampaignTraceRecordRef(
                label="bad label",
                kind="ClosureRecord",
                record_id=digest("record"),
                envelope_digest=digest("envelope"),
            )
        with self.assertRaises(DigestValidationError):
            CampaignTraceBlobRef(label="blob", digest="sha256:" + "A" * 64)
        with self.assertRaisesRegex(SchemaValidationError, "RFC 3339 UTC"):
            CampaignTraceIndex(
                campaign_spec_digest=digest("campaign"),
                semantic_approval_digest=digest("approval"),
                record_refs=(record_ref,),
                blob_refs=(),
                created_at="2026-08-11T00:05:00+00:00",
            )

    def test_exact_enum_literals(self) -> None:
        self.assertEqual(
            [item.value for item in ClaimStatus],
            ["unresolved", "proved", "disproved"],
        )
        self.assertEqual(
            [item.value for item in TrustClassification],
            ["unverified", "external_checked", "lean_native_verified", "lean_kernel_verified"],
        )
        self.assertEqual(
            [item.value for item in AuditStatus],
            ["unaudited", "audited", "audit_failed"],
        )
        self.assertEqual(
            [item.value for item in ReproductionLevel],
            [
                "result_verification",
                "build_reproduction",
                "experiment_regeneration",
                "discovery_replay",
            ],
        )
        self.assertEqual(
            [item.value for item in PolicyComparison],
            ["equal", "stronger", "weaker", "incompatible"],
        )

    def test_registry_and_policy_are_strict_and_digestible(self) -> None:
        registry = ValidatorRegistry(
            validator_entries=(
                ValidatorEntry(
                    capability="check.graph",
                    validator_digest=digest("validator"),
                    implementation_digest=digest("implementation"),
                    toolchain_digest=digest("toolchain"),
                    supported_trust_classification=TrustClassification.EXTERNAL_CHECKED,
                ),
            ),
            reproducer_entries=(
                ReproducerEntry(
                    level=ReproductionLevel.RESULT_VERIFICATION,
                    runner_digest=digest("runner"),
                    allowed_command_digests=(digest("command"),),
                    implementation_digest=digest("reproducer"),
                    toolchain_digest=digest("toolchain"),
                ),
            ),
        ).with_digest()
        self.assertEqual(ValidatorRegistry.from_dict(registry.to_dict()), registry)

        policy = AcceptancePolicy(
            version="1",
            validator_registry_digest=registry.digest,
            required_validation_capabilities=("check.graph",),
            artifact_validation_requirements=(
                ArtifactValidationRequirement(
                    artifact_kind="graphs/WitnessFamily@1",
                    required_capabilities=("check.graph",),
                ),
            ),
            minimum_trust_classification=TrustClassification.EXTERNAL_CHECKED,
            allowed_axioms=("propext",),
            native_decide=NativeDecidePolicy.FORBIDDEN,
            lean_version="4.32.2",
            mathlib_revision="v4.32.2",
            result_verification_required=True,
            build_reproduction_required=True,
            independent_second_check_required=False,
        ).with_digest()
        self.assertTrue(policy.verify_digest())
        self.assertEqual(AcceptancePolicy.from_dict(policy.to_dict()), policy)

        malformed = policy.to_dict()
        malformed["artifact_validation_requirements"][0]["extra"] = "no"
        with self.assertRaises(SchemaValidationError):
            AcceptancePolicy.from_dict(malformed)

    def test_execution_problem_campaign_and_telemetry_records(self) -> None:
        node = NodeSpec(
            id="finite-search",
            version="1",
            implementation_digest=digest("node"),
            domain_pack_and_version="graphs@1",
            input_types=("core/ProblemSpec@1",),
            output_types=("graphs/WitnessFamily@1",),
            deterministic=True,
            resource_limits={"wall_seconds": 10},
            network_policy={"mode": "forbidden"},
            required_validation_capabilities=("check.graph",),
            retry_policy={"max_attempts": 1},
            toolchain_digest=digest("toolchain"),
        )
        self.assertEqual(NodeSpec.from_dict(node.to_dict()), node)

        manifest = ProblemManifest(
            id="known-false",
            version="1",
            source={"citation": "synthetic", "open_status_checked_at": "2026-08-11"},
            parameters={"variables": ["n"], "target_region": "n = 4"},
            formal_target={
                "module": "Synthetic",
                "theorem": "target",
                "specification_hash": "opaque",
            },
            acceptance_policy_digest=digest("policy"),
            models={"executable": "model.py", "lean": "Spec.lean"},
            symmetries=("vertex_permutations",),
        )
        self.assertEqual(ProblemManifest.from_dict(manifest.to_dict()), manifest)

        campaign = CampaignSpec(
            campaign_id="campaign-1",
            version="1",
            problem_version=manifest.version,
            root_claim={"claim_digest": digest("claim")},
            knowledge_snapshot={"digest": digest("knowledge")},
            budget={"attempts": 5},
            stop_policy={"on_root_closure": True},
            acceptance_policy_digest=digest("policy"),
            tool_and_model_policy={"models": []},
            network_policy={"mode": "forbidden"},
            human_approval_policy={"publication": True},
            publication_policy={"partial_allowed": True},
        ).with_digest()
        self.assertEqual(CampaignSpec.from_dict(campaign.to_dict()), campaign)

        attempt = AttemptRecord(
            attempt_id="attempt-1",
            campaign_id=campaign.campaign_id,
            campaign_spec_digest=campaign.digest,
            campaign_activation_digest=digest("campaign-activation"),
            parent_attempt_ids=(),
            node_spec_digest=digest("node-spec"),
            configuration_digest=digest("configuration"),
            input_artifact_digests=(digest("input"),),
            environment_digest=digest("environment"),
            scheduled_at="2026-08-11T00:00:00Z",
        )
        self.assertEqual(AttemptRecord.from_dict(attempt.to_dict()), attempt)
        legacy_attempt = attempt.to_dict()
        legacy_attempt.pop("campaign_activation_digest")
        with self.assertRaises(SchemaValidationError):
            AttemptRecord.from_dict(legacy_attempt)

        activation = CampaignActivationRecord(
            campaign_spec_digest=campaign.digest,
            problem_manifest_digest=digest("problem-manifest"),
            semantic_approval_digest=digest("semantic-approval"),
            acceptance_policy_digest=campaign.acceptance_policy_digest,
            validator_registry_digest=digest("validator-registry"),
            policy_comparison_digest=digest("policy-comparison"),
            activated_at="2026-08-11T00:00:30Z",
        ).with_digest()
        self.assertTrue(activation.verify_digest())
        self.assertEqual(
            CampaignActivationRecord.from_dict(activation.to_dict()), activation
        )
        tampered_activation = activation.to_dict()
        tampered_activation["campaign_spec_digest"] = digest("other-campaign")
        with self.assertRaises(DigestValidationError):
            CampaignActivationRecord.from_dict(tampered_activation)
        with self.assertRaisesRegex(SchemaValidationError, "RFC 3339 UTC"):
            CampaignActivationRecord(
                campaign_spec_digest=campaign.digest,
                problem_manifest_digest=digest("problem-manifest"),
                semantic_approval_digest=digest("semantic-approval"),
                acceptance_policy_digest=campaign.acceptance_policy_digest,
                validator_registry_digest=digest("validator-registry"),
                policy_comparison_digest=digest("policy-comparison"),
                activated_at="2026-08-11 00:00:30",
            )

        telemetry = AttemptTelemetry(
            timestamp="2026-08-11T00:01:00Z",
            attempt_id=attempt.attempt_id,
            campaign_id=campaign.campaign_id,
            campaign_spec_digest=campaign.digest,
            problem_version=manifest.version,
            claim_digest=digest("claim"),
            domain_pack_and_version="graphs@1",
            problem_features={"vertices": 4},
            problem_feature_extractor_digest=digest("problem-features"),
            claim_features={"kind": "Conjecture"},
            claim_feature_extractor_digest=digest("claim-features"),
            representation_ids=("adjacency-bits",),
            strategy_id="exhaustive",
            scheduler_policy_digest=digest("scheduler"),
            candidate_action_digests=(digest("action"),),
            selected_action_digest=digest("action"),
            selection_probability=1.0,
            budget_state_before={"attempts": 5},
            budget_state_after={"attempts": 4},
            node_spec_digest=digest("node-spec"),
            tool_and_model_versions={"python": "3.14"},
            validator_digest=digest("validator"),
            random_seed=7,
            input_digests=(digest("input"),),
            output_digests=(digest("output"),),
            outcome="success",
            diagnostic_class="none",
            diagnostic_classifier_digest=digest("classifier"),
            raw_diagnostic_digest=digest("diagnostic"),
            coverage_delta={"closed": 1},
            reused_artifacts=(digest("input"),),
            human_interventions=(),
            token_cost=0,
            compute_cost=0.01,
            wall_time=0.2,
            peak_memory=1024,
        )
        self.assertEqual(AttemptTelemetry.from_dict(telemetry.to_dict()), telemetry)


if __name__ == "__main__":
    unittest.main()
