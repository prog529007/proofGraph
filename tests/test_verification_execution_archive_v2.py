from __future__ import annotations

import copy
from dataclasses import replace
import json
import multiprocessing
import os
from pathlib import Path
import tempfile
from types import MappingProxyType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.closure_v2 import claim_status_v2
from proofgraph.models import ClaimStatus
from proofgraph.reproduction_v3 import issue_reproduction_v3
from proofgraph.verification_authority import (
    VerifierApprovalV3,
    VerifierAssuranceTier,
    VerifierAuthorityResolverV2,
    VerifierOperatingSystem,
    VerifierProfileV2,
)
from proofgraph.verification_deployment_review_v2 import (
    ReviewedVerifierDeploymentV4,
)
from proofgraph.verification_execution_archive_v2 import (
    EXECUTION_EVIDENCE_ARCHIVE_MAGIC,
    DurableValidationExecutionSnapshotV2,
    ExecutionEvidenceArchiveV2,
    VerificationExecutionArchiveV2Error,
    _historical_active,
    _raw_source_validation,
    _encode_archive,
    build_execution_evidence_archive_v2,
    parse_execution_evidence_archive_v2,
    reopen_execution_evidence_archive_v2,
    require_live_exported_execution_evidence_archive_v2,
    verification_execution_archive_v2_implementation_digest,
)
from proofgraph.verification_execution_journal_v2 import (
    TrustedExecutionEvidenceJournalStateV2,
    append_execution_evidence_archive_to_journal_v2,
    create_execution_evidence_journal_v2,
    parse_execution_evidence_journal_checkpoint_v2,
    serialize_execution_evidence_journal_checkpoint_v2,
    verify_execution_evidence_journal_v2,
)
from proofgraph.verification_execution_v2 import (
    VerificationExecutionV2Error,
    _require_raw_authority_context,
    issue_validation_execution_v2,
)
from proofgraph.verification_runtime_v2 import (
    LOCAL_LINUX_EXECUTION_ORIGIN_V2,
    MAC_HOSTED_LINUX_VM_EXECUTION_ORIGIN_V2,
    NATIVE_DARWIN_EXECUTION_ORIGIN_V2,
    VerifierRuntimeV2Error,
    _review_archived_raw_execution_v2,
    require_runtime_issued_raw_execution,
)
from tests.test_closure_v2 import make_fixture
from tests import test_verification_execution_v2 as execution_tests
from tests import test_verification_vm_runtime_v2 as vm_runtime_tests
from tests.verification_authority_state_v2_fixtures import (
    make_authority_state_store_v3,
)


def reopen_in_fresh_process(payload: dict[str, object], queue) -> None:
    """Spawn target: no live runtime, issuance, or snapshot registry survives."""

    try:
        resolver = VerifierAuthorityResolverV2(
            profiles=tuple(
                VerifierProfileV2.from_dict(item) for item in payload["profiles"]
            ),
            deployment_reviews=tuple(
                ReviewedVerifierDeploymentV4.from_dict(item)
                for item in payload["deployment_reviews"]
            ),
            approvals=tuple(
                VerifierApprovalV3.from_dict(item) for item in payload["approvals"]
            ),
            authority_state_store=make_authority_state_store_v3(
                enabled=tuple(payload["authority_enabled_approvals"]),
                label=f"execution-archive-child:{os.getpid()}",
            ),
        )
        checkpoint = parse_execution_evidence_journal_checkpoint_v2(
            payload["journal_checkpoint_bytes"],
            authentication_key=payload["journal_key"],
        )
        trusted_journal_state = verify_execution_evidence_journal_v2(
            Path(payload["journal_path"]),
            authentication_key=payload["journal_key"],
            trusted_checkpoint=checkpoint,
        )
        durable = reopen_execution_evidence_archive_v2(
            payload["archive_bytes"],
            trusted_journal_state=trusted_journal_state,
            authority_resolver=resolver,
        )
        validation = durable.validation_snapshot.executions_for(
            payload["validation_record_digest"]
        )
        audit = durable.audit_snapshot.execution_for(payload["audit_record_digest"])
        queue.put(
            (
                "ok",
                tuple(item.execution_digest for item in validation),
                audit.execution_digest if audit is not None else None,
            )
        )
    except BaseException as exc:  # pragma: no cover - reported to the parent
        queue.put(("error", type(exc).__name__, str(exc)))


def trusted_journal_for_live_archive(
    archive: ExecutionEvidenceArchiveV2,
) -> tuple[
    tempfile.TemporaryDirectory[str],
    Path,
    bytes,
    bytes,
    TrustedExecutionEvidenceJournalStateV2,
]:
    """Commit one live archive and reload its authenticated checkpoint/state."""

    temporary = tempfile.TemporaryDirectory(prefix="pg-execution-journal-test-")
    root = Path(temporary.name).resolve(strict=True)
    os.chmod(root, 0o700)
    path = root / "execution-evidence.journal"
    key = b"proofgraph-archive-test-journal-key" * 2
    initial = create_execution_evidence_journal_v2(
        path,
        authentication_key=key,
    )
    checkpoint = append_execution_evidence_archive_to_journal_v2(
        path,
        archive,
        authentication_key=key,
        expected_checkpoint=initial,
    )
    checkpoint_bytes = serialize_execution_evidence_journal_checkpoint_v2(
        checkpoint,
        authentication_key=key,
    )
    reloaded = parse_execution_evidence_journal_checkpoint_v2(
        checkpoint_bytes,
        authentication_key=key,
    )
    state = verify_execution_evidence_journal_v2(
        path,
        authentication_key=key,
        trusted_checkpoint=reloaded,
    )
    return temporary, path, key, checkpoint_bytes, state


class ExecutionEvidenceArchiveImplementationIdentityTests(unittest.TestCase):
    def test_digest_changes_for_every_declared_source(self) -> None:
        expected = {
            "bundle.py",
            "canonical.py",
            "executor_darwin_v2.py",
            "executor_v2.py",
            "errors.py",
            "graph.py",
            "interfaces.py",
            "models.py",
            "policy.py",
            "reproduction_v2.py",
            "reproduction_v3.py",
            "verification_authority.py",
            "verification_authority_state_v2.py",
            "verification_deployment_review_v2.py",
            "verification_environment_v2.py",
            "verification_execution_archive_v2.py",
            "verification_execution_journal_v2.py",
            "verification_execution_v2.py",
            "verification_native_darwin_deployment_v2.py",
            "verification_native_darwin_environment_v2.py",
            "verification_reproducer_binding_v2.py",
            "verification_runtime_v2.py",
            "verification_vm_runtime_v2.py",
        }
        original_read_bytes = Path.read_bytes
        observed: set[str] = set()

        def observe(path: Path) -> bytes:
            observed.add(path.name)
            return original_read_bytes(path)

        with patch.object(Path, "read_bytes", new=observe):
            baseline = verification_execution_archive_v2_implementation_digest()
        self.assertEqual(observed, expected)
        for target in expected:
            def altered(path: Path, selected: str = target) -> bytes:
                payload = original_read_bytes(path)
                return payload + b"\n# identity mutation\n" if path.name == selected else payload

            with self.subTest(source=target), patch.object(
                Path, "read_bytes", new=altered
            ):
                self.assertNotEqual(
                    verification_execution_archive_v2_implementation_digest(),
                    baseline,
                )


class ExecutionEvidenceArchiveOriginTests(unittest.TestCase):
    def test_each_origin_has_an_explicit_noninterchangeable_source_label(self) -> None:
        self.assertEqual(
            _raw_source_validation(LOCAL_LINUX_EXECUTION_ORIGIN_V2),
            "runtime-factory-live",
        )
        self.assertEqual(
            _raw_source_validation(MAC_HOSTED_LINUX_VM_EXECUTION_ORIGIN_V2),
            "mac-vm-runtime-factory-live-at-export",
        )
        self.assertEqual(
            _raw_source_validation(NATIVE_DARWIN_EXECUTION_ORIGIN_V2),
            "native-darwin-runtime-factory-live",
        )
        with self.assertRaisesRegex(
            VerificationExecutionArchiveV2Error, "unsupported source-validation"
        ):
            _raw_source_validation("unknown-origin")

    def test_native_darwin_historical_resolution_uses_direct_host_coordinates(
        self,
    ) -> None:
        raw = SimpleNamespace(
            execution_origin=NATIVE_DARWIN_EXECUTION_ORIGIN_V2,
            capability_report=SimpleNamespace(machine="arm64"),
            approval_digest=sha256_digest(b"darwin-approval"),
            authority_timestamp="2026-08-29T13:00:00Z",
            certification_scope_digest=sha256_digest(b"darwin-scope"),
            isolation_backend="darwin-seatbelt-rlimit-arm64/2",
            deployment_configuration_digest=sha256_digest(
                b"darwin-deployment-configuration"
            ),
            environment_manifest_digest=sha256_digest(b"darwin-environment"),
            run_configuration_digest=sha256_digest(b"darwin-run-configuration"),
        )
        resolver = Mock()
        active = object()
        resolver.resolve_historical.return_value = active

        self.assertIs(_historical_active(raw, resolver), active)
        resolver.resolve_historical.assert_called_once_with(
            raw.approval_digest,
            evidence_issued_at=raw.authority_timestamp,
            minimum_assurance_tier=VerifierAssuranceTier.BASELINE,
            certification_scope_digest=raw.certification_scope_digest,
            operating_system=VerifierOperatingSystem.DARWIN,
            architecture="arm64",
            isolation_backend=raw.isolation_backend,
            deployment_configuration_digest=raw.deployment_configuration_digest,
            environment_manifest_digest=raw.environment_manifest_digest,
            run_configuration_digest=raw.run_configuration_digest,
        )


def authority_resolver_for(*issuances: object) -> VerifierAuthorityResolverV2:
    actives = []
    for issuance in issuances:
        if hasattr(issuance, "active_verifiers"):
            actives.extend(issuance.active_verifiers)
        else:
            actives.append(issuance.active_verifier)
    profiles = {item.profile.profile_digest: item.profile for item in actives}
    deployment_reviews = {
        item.deployment_review.deployment_review_digest: item.deployment_review
        for item in actives
    }
    approvals = {item.approval.approval_digest: item.approval for item in actives}
    return VerifierAuthorityResolverV2(
        profiles=profiles.values(),
        deployment_reviews=deployment_reviews.values(),
        approvals=approvals.values(),
        authority_state_store=make_authority_state_store_v3(
            enabled=tuple(approvals),
            label=(
                "execution-archive-resolver:"
                + sha256_digest(":".join(sorted(approvals)).encode("utf-8"))
            ),
        ),
    )


def rewrite_record(
    archive: ExecutionEvidenceArchiveV2,
    path: str,
    mutate,
) -> bytes:
    entries = dict(archive.entries)
    value = json.loads(entries[path])
    mutate(value)
    entries[path] = canonical_json_bytes(value)
    inventory = tuple(
        replace(
            item,
            payload_digest=sha256_digest(entries[item.path]),
            size_bytes=len(entries[item.path]),
        )
        if item.path == path
        else item
        for item in archive.manifest.entries
    )
    manifest = replace(
        archive.manifest,
        manifest_digest="",
        entries=inventory,
    ).with_digest()
    return _encode_archive(manifest, entries)


def archive_with_manifest_bytes(manifest_bytes: bytes) -> bytes:
    return (
        EXECUTION_EVIDENCE_ARCHIVE_MAGIC
        + len(manifest_bytes).to_bytes(8, "big")
        + manifest_bytes
    )


class VerificationExecutionArchiveV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.case = execution_tests.VerificationExecutionV2Tests(
            "test_validator_factory_issues_canonical_record_and_deep_snapshot"
        )
        self.case.setUp()
        self.validation = self.case.validation_issuance()
        self.audit = self.case.audit_issuance()
        self.resolver = authority_resolver_for(self.validation, self.audit)
        self.archive = build_execution_evidence_archive_v2(
            validation_issuances=(self.validation,),
            audit_issuances=(self.audit,),
        )
        (
            self.journal_temporary,
            self.journal_path,
            self.journal_key,
            self.journal_checkpoint_bytes,
            self.trusted_journal_state,
        ) = trusted_journal_for_live_archive(self.archive)

    def tearDown(self) -> None:
        try:
            self.journal_temporary.cleanup()
        finally:
            self.case.tearDown()

    def reopen(self, archive_bytes: bytes | None = None, **kwargs):
        selected = self.archive.archive_bytes if archive_bytes is None else archive_bytes
        return reopen_execution_evidence_archive_v2(
            selected,
            trusted_journal_state=self.trusted_journal_state,
            authority_resolver=self.resolver,
            **kwargs,
        )

    def review_raw_identity(self, mutate):
        raw = self.validation.raw_executions[0]
        identity = copy.deepcopy(raw.identity_object())
        mutate(identity)
        return _review_archived_raw_execution_v2(
            snapshot_digest=sha256_digest(canonical_json_bytes(identity)),
            identity_object=identity,
            input_payloads=MappingProxyType(
                {item.relative_path: item.payload for item in raw.inputs}
            ),
            output_payloads=MappingProxyType(
                {item.relative_path: item.payload for item in raw.outputs}
            ),
            stdout=raw.stdout,
            stderr=raw.stderr,
        )

    def test_export_is_deterministic_and_parse_remains_authority_inert(self) -> None:
        repeated = build_execution_evidence_archive_v2(
            validation_issuances=(self.validation,),
            audit_issuances=(self.audit,),
        )
        self.assertEqual(repeated.archive_bytes, self.archive.archive_bytes)
        parsed = parse_execution_evidence_archive_v2(self.archive.archive_bytes)
        self.assertIs(type(parsed), ExecutionEvidenceArchiveV2)
        self.assertEqual(parsed.archive_digest, self.archive.archive_digest)
        self.assertFalse(hasattr(parsed, "validation_snapshot"))
        self.assertFalse(hasattr(parsed, "audit_snapshot"))
        self.assertIs(
            require_live_exported_execution_evidence_archive_v2(self.archive),
            self.archive,
        )
        self.assertIs(
            require_live_exported_execution_evidence_archive_v2(repeated),
            repeated,
        )
        with self.assertRaisesRegex(
            VerificationExecutionArchiveV2Error,
            "not exported from live execution issuances",
        ):
            require_live_exported_execution_evidence_archive_v2(parsed)

    def test_live_export_seal_rejects_low_level_mutation(self) -> None:
        original_digest = self.archive.archive_digest
        object.__setattr__(
            self.archive,
            "archive_digest",
            sha256_digest(b"forged-live-export"),
        )
        with self.assertRaisesRegex(
            VerificationExecutionArchiveV2Error,
            "process-local seal",
        ):
            require_live_exported_execution_evidence_archive_v2(self.archive)
        object.__setattr__(self.archive, "archive_digest", original_digest)
        self.assertIs(
            require_live_exported_execution_evidence_archive_v2(self.archive),
            self.archive,
        )

    def test_exact_external_journal_commitment_is_mandatory(self) -> None:
        forged = object.__new__(TrustedExecutionEvidenceJournalStateV2)
        for trusted in (None, forged):
            with self.subTest(trusted=type(trusted).__name__), self.assertRaisesRegex(
                VerificationExecutionArchiveV2Error,
                "authenticated journal state",
            ):
                reopen_execution_evidence_archive_v2(
                    self.archive.archive_bytes,
                    trusted_journal_state=trusted,  # type: ignore[arg-type]
                    authority_resolver=self.resolver,
                )
        with tempfile.TemporaryDirectory(prefix="pg-empty-journal-test-") as temporary:
            root = Path(temporary).resolve(strict=True)
            os.chmod(root, 0o700)
            path = root / "empty.journal"
            key = b"proofgraph-empty-journal-test-key" * 2
            checkpoint = create_execution_evidence_journal_v2(
                path,
                authentication_key=key,
            )
            state = verify_execution_evidence_journal_v2(
                path,
                authentication_key=key,
                trusted_checkpoint=checkpoint,
            )
            with self.assertRaisesRegex(
                VerificationExecutionArchiveV2Error,
                "absent from the authenticated execution-evidence journal",
            ):
                reopen_execution_evidence_archive_v2(
                    self.archive.archive_bytes,
                    trusted_journal_state=state,
                    authority_resolver=self.resolver,
                )

    def test_untrusted_bytes_are_rejected_before_structural_parsing(self) -> None:
        nested = b'{"x":' + b"[" * 80 + b"0" + b"]" * 80 + b"}"
        malformed = archive_with_manifest_bytes(nested)
        with self.assertRaisesRegex(
            VerificationExecutionArchiveV2Error,
            "absent from the authenticated execution-evidence journal",
        ):
            reopen_execution_evidence_archive_v2(
                malformed,
                trusted_journal_state=self.trusted_journal_state,
                authority_resolver=self.resolver,
            )

    def test_archive_parser_normalizes_depth_and_numeric_failures(self) -> None:
        cases = {
            "depth": b'{"x":' + b"[" * 80 + b"0" + b"]" * 80 + b"}",
            "nonfinite exponent": b'{"x":1e999}',
        }
        for label, manifest in cases.items():
            with self.subTest(label=label), self.assertRaises(
                VerificationExecutionArchiveV2Error
            ):
                parse_execution_evidence_archive_v2(
                    archive_with_manifest_bytes(manifest)
                )

    def test_reopen_rederives_receipts_without_live_raw_registration(self) -> None:
        with patch(
            "proofgraph.verification_execution_v2.require_runtime_issued_raw_execution",
            side_effect=AssertionError("live raw registry must not be consulted"),
        ):
            durable = self.reopen()
        validation_receipt = durable.validation_snapshot.executions_for(
            self.validation.validation_record.digest
        )
        self.assertEqual(validation_receipt, self.validation.execution_records)
        audit_receipt = durable.audit_snapshot.execution_for(
            self.audit.audit_record.digest
        )
        self.assertEqual(audit_receipt, self.audit.execution_record)
        self.assertEqual(
            durable.validation_snapshot.result_bytes(validation_receipt[0]),
            self.validation.semantic_result_bytes[0],
        )
        self.assertEqual(
            durable.audit_snapshot.result_bytes(audit_receipt),
            self.audit.semantic_result_bytes,
        )

    def test_archive_reopens_in_a_fresh_spawned_coordinator(self) -> None:
        actives = (*self.validation.active_verifiers, self.audit.active_verifier)
        profiles = {item.profile.profile_digest: item.profile for item in actives}
        deployment_reviews = {
            item.deployment_review.deployment_review_digest: item.deployment_review
            for item in actives
        }
        approvals = {item.approval.approval_digest: item.approval for item in actives}
        payload = {
            "archive_bytes": self.archive.archive_bytes,
            "profiles": tuple(item.to_dict() for item in profiles.values()),
            "deployment_reviews": tuple(
                item.to_dict() for item in deployment_reviews.values()
            ),
            "approvals": tuple(item.to_dict() for item in approvals.values()),
            "authority_enabled_approvals": tuple(approvals),
            "journal_path": self.journal_path.as_posix(),
            "journal_key": self.journal_key,
            "journal_checkpoint_bytes": self.journal_checkpoint_bytes,
            "validation_record_digest": self.validation.validation_record.digest,
            "audit_record_digest": self.audit.audit_record.digest,
        }
        context = multiprocessing.get_context("spawn")
        queue = context.Queue()
        process = context.Process(
            target=reopen_in_fresh_process,
            args=(payload, queue),
        )
        process.start()
        process.join(30)
        if process.is_alive():
            process.terminate()
            process.join(5)
            self.fail("spawned coordinator did not finish bounded archive review")
        self.assertEqual(process.exitcode, 0)
        observed = queue.get(timeout=5)
        self.assertEqual(observed[0], "ok", observed)
        self.assertEqual(
            observed[1],
            tuple(item.execution_digest for item in self.validation.execution_records),
        )
        self.assertEqual(observed[2], self.audit.execution_record.execution_digest)

    def test_reconstructed_raw_record_cannot_enter_live_factory(self) -> None:
        # The durable importer itself proves this invariant by patching the live
        # gate above.  A caller-authored exact RawVerifierExecutionV2 copy is
        # still rejected by the unchanged runtime issuance registry.
        raw = self.validation.raw_executions[0]
        forged = object.__new__(type(raw))
        for field in raw.__dataclass_fields__:
            if hasattr(raw, field):
                object.__setattr__(forged, field, getattr(raw, field))
        with self.assertRaisesRegex(
            VerifierRuntimeV2Error, "not issued by ProductionVerifierRuntimeV2"
        ):
            require_runtime_issued_raw_execution(forged)

    def test_archived_raw_rederives_capability_request_and_tree_invariants(self) -> None:
        mutations = {
            "enforceability": lambda identity: identity[
                "capability_report"
            ].__setitem__("enforceable", False),
            "capability digest": lambda identity: identity.__setitem__(
                "capability_report_digest", sha256_digest(b"substituted capability")
            ),
            "local deployment": lambda identity: identity.__setitem__(
                "executor_configuration_digest", sha256_digest(b"other executor")
            ),
            "request environment": lambda identity: identity.__setitem__(
                "effective_environment_digest", sha256_digest(b"other environment")
            ),
            "input tree": lambda identity: identity.__setitem__(
                "input_tree_digest_before", sha256_digest(b"other input tree")
            ),
        }
        for label, mutate in mutations.items():
            with self.subTest(label=label), self.assertRaises(VerifierRuntimeV2Error):
                self.review_raw_identity(mutate)

    def test_self_consistent_capability_substitution_differs_from_review(self) -> None:
        def substitute(identity: dict[str, object]) -> None:
            capability = identity["capability_report"]
            capability["kernel_release"] = "6.99.0-substituted"
            identity["capability_report_digest"] = sha256_digest(
                canonical_json_bytes(
                    {
                        **capability,
                        "executor_implementation_digest": identity[
                            "executor_implementation_digest"
                        ],
                        "executor_configuration_digest": identity[
                            "executor_configuration_digest"
                        ],
                    }
                )
            )

        reviewed = self.review_raw_identity(substitute)
        historical = _historical_active(reviewed, self.resolver)
        entry = next(
            item
            for item in self.validation.registry.validator_entries
            if item.capability == self.validation.capability
        )
        with self.assertRaisesRegex(
            VerificationExecutionV2Error,
            "capability_report_digest differs",
        ):
            _require_raw_authority_context(
                reviewed,
                historical,
                policy=self.validation.policy,
                registry=self.validation.registry,
                entry=entry,
                archived_review=True,
            )

    def test_historical_resolution_cannot_issue_new_live_semantic_evidence(self) -> None:
        raw = self.validation.raw_executions[0]
        live = self.validation.active_verifiers[0]
        historical = self.resolver.resolve_historical(
            raw.approval_digest,
            evidence_issued_at=raw.authority_timestamp,
            minimum_assurance_tier=VerifierAssuranceTier.BASELINE,
            certification_scope_digest=raw.certification_scope_digest,
            operating_system=live.profile.operating_system,
            architecture=live.profile.architecture,
            isolation_backend=raw.isolation_backend,
            deployment_configuration_digest=raw.deployment_configuration_digest,
            environment_manifest_digest=raw.environment_manifest_digest,
            run_configuration_digest=raw.run_configuration_digest,
        )
        with self.assertRaisesRegex(
            VerificationExecutionV2Error,
            "historical authority cannot issue new",
        ):
            issue_validation_execution_v2(
                raw_executions=(raw,),
                active_verifiers=(historical,),
                result_sources=self.validation.result_sources,
                artifact=self.validation.artifact,
                logical_scope=self.validation.logical_scope,
                policy=self.validation.policy,
                registry=self.validation.registry,
                capability=self.validation.capability,
                workflow_spec=self.validation.workflow_spec,
                command_specs=self.validation.command_specs,
            )

    def test_self_consistent_archive_inventory_cannot_hide_semantic_substitution(self) -> None:
        path = self.archive.manifest.validation_record_paths[0]
        malicious = rewrite_record(
            self.archive,
            path,
            lambda value: value.__setitem__("capability", "tests.substituted"),
        )
        # Even if external state mistakenly lists the attacker's recomputed
        # archive digest, full semantic re-derivation still rejects the record.
        with self.assertRaises(VerificationExecutionArchiveV2Error):
            self.reopen(malicious)

    def test_payload_tampering_fails_before_reopen_authority(self) -> None:
        changed = bytearray(self.archive.archive_bytes)
        changed[-1] ^= 1
        payload = bytes(changed)
        with self.assertRaisesRegex(
            VerificationExecutionArchiveV2Error,
            "absent from the authenticated execution-evidence journal",
        ):
            self.reopen(payload)

    def test_historical_authority_is_revalidated_not_inferred_from_archive(self) -> None:
        actives = (*self.validation.active_verifiers, self.audit.active_verifier)
        profiles = {item.profile.profile_digest: item.profile for item in actives}
        deployment_reviews = {
            item.deployment_review.deployment_review_digest: item.deployment_review
            for item in actives
        }
        approvals = {item.approval.approval_digest: item.approval for item in actives}
        disabled = VerifierAuthorityResolverV2(
            profiles=profiles.values(),
            deployment_reviews=deployment_reviews.values(),
            approvals=approvals.values(),
            authority_state_store=make_authority_state_store_v3(
                enabled=(),
                label=(
                    "execution-archive-disabled:"
                    + sha256_digest(
                        ":".join(sorted(approvals)).encode("utf-8")
                    )
                ),
            ),
        )
        with self.assertRaisesRegex(
            VerificationExecutionArchiveV2Error,
            "external historical authority",
        ):
            reopen_execution_evidence_archive_v2(
                self.archive.archive_bytes,
                trusted_journal_state=self.trusted_journal_state,
                authority_resolver=disabled,
            )

    def test_object_new_durable_snapshot_has_no_authority(self) -> None:
        forged = object.__new__(DurableValidationExecutionSnapshotV2)
        object.__setattr__(forged, "archive_digest", self.archive.archive_digest)
        object.__setattr__(
            forged, "manifest_digest", self.archive.manifest.manifest_digest
        )
        object.__setattr__(
            forged,
            "reviewer_implementation_digest",
            self.archive.manifest.reviewer_implementation_digest,
        )
        object.__setattr__(forged, "_entries", MappingProxyType({}))
        with self.assertRaisesRegex(
            VerificationExecutionArchiveV2Error,
            "not issued by the journal reviewer",
        ):
            forged.executions_for(self.validation.validation_record.digest)

    def test_post_reopen_snapshot_provenance_mutation_is_rejected(self) -> None:
        probes = {
            "validation": lambda durable: durable.validation_snapshot.executions_for(
                self.validation.validation_record.digest
            ),
            "audit": lambda durable: durable.audit_snapshot.execution_for(
                self.audit.audit_record.digest
            ),
            "reproduction": lambda durable: durable.reproduction_snapshot.receipts_for(
                sha256_digest(b"absent reproduction record")
            ),
        }
        for field in ("manifest_digest", "reviewer_implementation_digest"):
            for kind, probe in probes.items():
                with self.subTest(field=field, kind=kind):
                    durable = self.reopen()
                    snapshot = getattr(durable, f"{kind}_snapshot")
                    object.__setattr__(
                        snapshot,
                        field,
                        sha256_digest(f"mutated {field}".encode("utf-8")),
                    )
                    with self.assertRaisesRegex(
                        VerificationExecutionArchiveV2Error,
                        "snapshot was mutated",
                    ):
                        probe(durable)

    def test_durable_wrapper_cross_checks_reviewer_identity(self) -> None:
        durable = self.reopen()
        with self.assertRaisesRegex(
            VerificationExecutionArchiveV2Error,
            "one exact archive",
        ):
            replace(
                durable,
                reviewer_implementation_digest=sha256_digest(b"other reviewer"),
            )


class MacExecutionEvidenceArchiveV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.case = vm_runtime_tests.MacHostedLinuxVerifierRuntimeV2Tests(
            "test_reproduction_v3_issues_and_replays_across_factory_sealed_mac_vm_bridge"
        )
        self.case.setUp()

    def tearDown(self) -> None:
        self.case.tearDown()

    def test_mac_hosted_linux_reproduction_reopens_from_archive(self) -> None:
        context = self.case._mac_reproduction_context()
        raw = require_runtime_issued_raw_execution(
            self.case._execute_mac_reproduction(context)
        )
        issuance = issue_reproduction_v3(
            active_verifier=self.case.active,
            raw_execution=raw,
            bundle=context["bundle"],
            command=context["command"],
            route_subject=context["route"],
            problem_manifest_digest=context["problem_manifest_digest"],
            policy=context["policy"],
            registry=context["registry"],
            entry=context["entry"],
        )
        archive = build_execution_evidence_archive_v2(
            reproduction_issuances=(issuance,)
        )
        journal_temporary, _path, _key, _checkpoint, state = (
            trusted_journal_for_live_archive(archive)
        )
        try:
            with patch(
                "proofgraph.verification_deployment_review_v2."
                "_reviewed_mac_build_chain",
                return_value=self.case.reviewed_build_chain,
            ):
                durable = reopen_execution_evidence_archive_v2(
                    archive.archive_bytes,
                    trusted_journal_state=state,
                    authority_resolver=authority_resolver_for(issuance),
                )
        finally:
            journal_temporary.cleanup()
        self.assertEqual(
            durable.reproduction_snapshot.lookup(
                issuance.reproduction_record.digest
            ),
            issuance.execution_record,
        )
        self.assertEqual(
            archive.manifest.mac_vm_source_revalidation,
            "live-export-attestation-only",
        )


class DurableClosureV2Tests(unittest.TestCase):
    def test_full_v2_closure_survives_archive_reopen(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(strict=True)
            with patch(
                "proofgraph.verification_environment_v2._native_linux_identity",
                return_value=("linux", "x86_64", "6.12.0-qualified"),
            ):
                fixture = make_fixture(root, require_reproduction=True)
                validation_issuances = tuple(
                    fixture.validation_snapshot._issuances.values()
                )
                audit_issuances = tuple(fixture.audit_snapshot._issuances.values())
                reproduction_issuances = tuple(
                    fixture.reproduction_snapshot._issuances_by_record.values()
                )
                archive = build_execution_evidence_archive_v2(
                    validation_issuances=validation_issuances,
                    audit_issuances=audit_issuances,
                    reproduction_issuances=reproduction_issuances,
                )
                journal_temporary, _path, _key, _checkpoint, state = (
                    trusted_journal_for_live_archive(archive)
                )
                try:
                    durable = reopen_execution_evidence_archive_v2(
                        archive.archive_bytes,
                        trusted_journal_state=state,
                        authority_resolver=fixture.authority_resolver,
                    )
                finally:
                    journal_temporary.cleanup()
                repository = fixture.repository(
                    validation_snapshot=durable.validation_snapshot,
                    audit_snapshot=durable.audit_snapshot,
                )
                repository = replace(
                    repository,
                    reproduction_execution_resolver=durable.reproduction_snapshot,
                )
                self.assertEqual(
                    repository.require_eligible(fixture.closure), fixture.closure
                )
                self.assertIs(
                    claim_status_v2(
                        fixture.claim,
                        fixture.claim.logical_scope,
                        fixture.policy,
                        repository,
                    ),
                    ClaimStatus.PROVED,
                )


if __name__ == "__main__":
    unittest.main()
