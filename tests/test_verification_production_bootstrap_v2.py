from __future__ import annotations

from contextlib import nullcontext
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
import sys
import tempfile
import unittest
from unittest import mock


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.executor_v2 import LocalExecutorV2, LocalExecutorV2Policy
from proofgraph.executor_darwin_v2 import (
    NativeDarwinExecutorV2Arm64,
    NativeDarwinExecutorV2Policy,
)
from proofgraph.verification_authority import (
    VerifierAuthorityResolverV2,
)
from proofgraph.verification_authority_controller_v2 import (
    issue_verifier_approval_v3,
    issue_verifier_revocation_v3,
)
from proofgraph.verification_authority_state_v2 import (
    author_verifier_authority_state_v3,
    parse_verifier_authority_state_checkpoint_v3,
)
from proofgraph.verification_runtime_v2 import (
    ProductionVerifierRuntimeV2,
    VerifierRunConfigurationV2,
)
import proofgraph.verification_production_bootstrap_v2 as bootstrap_v2
from proofgraph.verification_production_bootstrap_v2 import (
    VerificationProductionBootstrapV2Error,
    bootstrap_production_verifier_authority_v2,
)
from proofgraph.verification_vm_runtime_v2 import (
    MacHostedLinuxVerifierRuntimeV2,
)
from proofgraph.verifier_vm import VerifierVMRunStage
from tests.verification_deployment_review_v2_fixtures import (
    make_fixture_native_candidate_v2,
    make_reviewed_native_deployment_v2,
)
from tests.test_verification_native_darwin_deployment_v2 import (
    NativeDarwinDeploymentV2Tests,
)


def _digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class _OneShotIterable:
    def __init__(self, values) -> None:
        self._values = tuple(values)
        self._iterated = False

    def __iter__(self):
        if self._iterated:
            raise AssertionError("bootstrap iterated an external input twice")
        self._iterated = True
        return iter(self._values)


class VerificationProductionBootstrapV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        # Every live approval and authenticated state assembled below must
        # have an overlapping interval independent of the calendar date.
        now = datetime.now(timezone.utc)
        reviewed_at = cls._timestamp(now - timedelta(hours=3))
        approved_at = cls._timestamp(now - timedelta(hours=2))
        valid_from = cls._timestamp(now - timedelta(hours=1))
        valid_until = cls._timestamp(now + timedelta(days=1))
        candidate = make_fixture_native_candidate_v2(
            operational_case_namespace="production-bootstrap-native",
        )
        review = make_reviewed_native_deployment_v2(
            candidate=candidate,
            capability_report_digest=_digest("bootstrap-native-capability"),
            qualification_suite_digest=_digest("bootstrap-native-suite"),
            evidence_digests=(_digest("bootstrap-native-evidence"),),
            label="production-bootstrap-native",
            reviewed_by="bootstrap-deployment-reviewer",
            reviewed_at=reviewed_at,
        )
        configuration = candidate.deployment_configuration.configuration
        executor = object.__new__(LocalExecutorV2)
        executor.policy = LocalExecutorV2Policy(**dict(configuration["policy"]))
        run = VerifierRunConfigurationV2.for_executor(
            executor,
            command=("checker", "candidate.json"),
            timeout_seconds=5,
            memory_bytes=128 * 1024 * 1024,
            request_environment={"MODE": "strict"},
        )
        approval = issue_verifier_approval_v3(
            review,
            run,
            certification_scope_digest=_digest("bootstrap-native-scope"),
            approved_by="bootstrap-approval-certifier",
            approved_at=approved_at,
            valid_from=valid_from,
            valid_until=valid_until,
        )
        cls.native_review = review
        cls.native_executor = executor
        cls.native_run = run
        cls.native_records = (
            candidate.profile,
            approval,
        )
        cls.native_approval = approval

        NativeDarwinDeploymentV2Tests.setUpClass()
        darwin_review = replace(
            NativeDarwinDeploymentV2Tests.review,
            deployment_review_digest="",
            reviewed_at=reviewed_at,
        ).with_digest()
        darwin_configuration = (
            darwin_review.candidate.deployment_configuration.executor_configuration
        )
        darwin_executor = object.__new__(NativeDarwinExecutorV2Arm64)
        darwin_executor.policy = NativeDarwinExecutorV2Policy(
            **dict(darwin_configuration["policy"])
        )
        darwin_run = VerifierRunConfigurationV2.for_executor(
            darwin_executor,
            command=("checker", "candidate.json"),
            timeout_seconds=5,
            memory_bytes=128 * 1024 * 1024,
            request_environment={"MODE": "strict"},
        )
        darwin_approval = issue_verifier_approval_v3(
            darwin_review,
            darwin_run,
            certification_scope_digest=_digest("bootstrap-darwin-scope"),
            approved_by="bootstrap-approval-certifier",
            approved_at=approved_at,
            valid_from=valid_from,
            valid_until=valid_until,
        )
        cls.darwin_review = darwin_review
        cls.darwin_executor = darwin_executor
        cls.darwin_run = darwin_run
        cls.darwin_records = (
            darwin_review.candidate.profile,
            darwin_approval,
        )
        cls.darwin_approval = darwin_approval

        from tests.test_verification_vm_runtime_v2 import (
            MacHostedLinuxVerifierRuntimeV2Tests,
        )

        mac = MacHostedLinuxVerifierRuntimeV2Tests(methodName="runTest")
        mac.setUp()
        cls.addClassCleanup(mac.tearDown)
        active = mac.active
        cls.mac_review = active.deployment_review
        cls.mac_records = (
            active.profile,
            active.approval,
        )
        cls.mac_approval = active.approval
        cls.mac_run = mac.run_configuration
        cls.mac_command = mac.command
        cls.mac_reviewed_build_chain = mac.reviewed_build_chain

    def setUp(self) -> None:
        now = datetime.now(timezone.utc).replace(microsecond=0)
        self.issued_at = self._timestamp(now - timedelta(minutes=1))
        self.valid_from = self.issued_at
        self.valid_until = self._timestamp(now + timedelta(hours=1))
        self.temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-production-bootstrap-"
        )
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve(strict=True)
        self.root.chmod(0o700)

    @staticmethod
    def _timestamp(value: datetime) -> str:
        return value.isoformat().replace("+00:00", "Z")

    def _key(self, label: str) -> bytes:
        return b"proofgraph-production-bootstrap-key:" + _digest(
            f"{self.id()}:{label}"
        ).encode("ascii")

    def _authority_id(self, label: str) -> str:
        return _digest(f"{self.id()}:{label}:authority").removeprefix("sha256:")

    def _author_genesis(
        self,
        *,
        key: bytes,
        authority_id: str,
        approval_digest: str,
    ) -> tuple[bytes, bytes]:
        return author_verifier_authority_state_v3(
            authentication_key=key,
            authority_id=authority_id,
            issued_at=self.issued_at,
            valid_from=self.valid_from,
            valid_until=self.valid_until,
            enabled_approval_digests=(approval_digest,),
            trusted_revocation_digests=(),
        )

    def _author_successor(
        self,
        snapshot: bytes,
        checkpoint: bytes,
        *,
        key: bytes,
        approval_digest: str,
        issued_at: str | None = None,
        valid_from: str | None = None,
    ) -> tuple[bytes, bytes]:
        return author_verifier_authority_state_v3(
            authentication_key=key,
            previous_snapshot_bytes=snapshot,
            previous_checkpoint_bytes=checkpoint,
            issued_at=self.issued_at if issued_at is None else issued_at,
            valid_from=self.valid_from if valid_from is None else valid_from,
            valid_until=self.valid_until,
            enabled_approval_digests=(approval_digest,),
            trusted_revocation_digests=(),
        )

    def _checkpoint_digest(self, checkpoint: bytes, key: bytes) -> str:
        return parse_verifier_authority_state_checkpoint_v3(
            checkpoint,
            authentication_key=key,
        ).checkpoint_digest

    def _bootstrap(
        self,
        *,
        label: str,
        records,
        reviews,
        approval_digest: str,
        mac_chain=None,
        one_shot: bool = False,
    ):
        key = self._key(label)
        authority_id = self._authority_id(label)
        snapshot, checkpoint = self._author_genesis(
            key=key,
            authority_id=authority_id,
            approval_digest=approval_digest,
        )
        selected_records = _OneShotIterable(records) if one_shot else records
        selected_reviews = _OneShotIterable(reviews) if one_shot else reviews
        context = (
            mock.patch(
                "proofgraph.verification_deployment_review_v2."
                "_reviewed_mac_build_chain",
                return_value=mac_chain,
            )
            if mac_chain is not None
            else nullcontext()
        )
        with context:
            bootstrap = bootstrap_production_verifier_authority_v2(
                records=selected_records,
                deployment_reviews=selected_reviews,
                snapshot_bytes=snapshot,
                checkpoint_bytes=checkpoint,
                authentication_key=key,
                expected_newest_checkpoint_digest=self._checkpoint_digest(
                    checkpoint,
                    key,
                ),
            )
        return bootstrap, key, authority_id, snapshot, checkpoint

    def _native_bootstrap(self, label: str, *, one_shot: bool = False):
        return self._bootstrap(
            label=label,
            records=self.native_records,
            reviews=(self.native_review,),
            approval_digest=self.native_approval.approval_digest,
            one_shot=one_shot,
        )

    def _mac_bootstrap(self, label: str):
        return self._bootstrap(
            label=label,
            records=self.mac_records,
            reviews=(self.mac_review,),
            approval_digest=self.mac_approval.approval_digest,
            mac_chain=self.mac_reviewed_build_chain,
        )

    def _darwin_bootstrap(self, label: str):
        return self._bootstrap(
            label=label,
            records=self.darwin_records,
            reviews=(self.darwin_review,),
            approval_digest=self.darwin_approval.approval_digest,
        )

    @staticmethod
    def _resolver_spy():
        calls: list[tuple[object, str, dict[str, object]]] = []
        real = VerifierAuthorityResolverV2.resolve_for_issuance

        def capture(resolver, approval_digest, **fields):
            calls.append((resolver, approval_digest, fields))
            return real(resolver, approval_digest, **fields)

        patcher = mock.patch.object(
            VerifierAuthorityResolverV2,
            "resolve_for_issuance",
            autospec=True,
            side_effect=capture,
        )
        return patcher, calls

    def _assert_resolver_fields(self, call, approval, review, run) -> None:
        _resolver, approval_digest, fields = call
        self.assertEqual(approval_digest, approval.approval_digest)
        self.assertEqual(
            fields,
            {
                "minimum_assurance_tier": review.assurance_tier,
                "certification_scope_digest": (
                    approval.certification_scope_digest
                ),
                "operating_system": review.operating_system,
                "architecture": review.architecture,
                "isolation_backend": review.isolation_backend,
                "deployment_configuration_digest": (
                    review.deployment_configuration_digest
                ),
                "environment_manifest_digest": review.environment_manifest_digest,
                "run_configuration_digest": run.digest,
            },
        )

    def test_newest_checkpoint_digest_mismatch_fails_closed(self) -> None:
        key = self._key("newest-mismatch")
        snapshot, checkpoint = self._author_genesis(
            key=key,
            authority_id=self._authority_id("newest-mismatch"),
            approval_digest=self.native_approval.approval_digest,
        )
        with self.assertRaisesRegex(
            VerificationProductionBootstrapV2Error,
            "rollback-independent newest head",
        ):
            bootstrap_production_verifier_authority_v2(
                records=self.native_records,
                deployment_reviews=(self.native_review,),
                snapshot_bytes=snapshot,
                checkpoint_bytes=checkpoint,
                authentication_key=key,
                expected_newest_checkpoint_digest=_digest("not-the-newest-head"),
            )

    def test_authenticated_bootstrap_materializes_chain_once_and_retains_no_key(
        self,
    ) -> None:
        bootstrap, key, authority_id, _snapshot, _checkpoint = (
            self._native_bootstrap("exact-materialized", one_shot=True)
        )
        self.assertEqual(bootstrap.authority_id, authority_id)
        self.assertEqual(bootstrap.current_sequence, 0)
        self.assertEqual(
            bootstrap._record_digests,
            frozenset(
                getattr(record, type(record).IDENTITY_FIELD)
                for record in self.native_records
            ),
        )
        self.assertEqual(
            set(bootstrap._review_by_digest),
            {self.native_review.deployment_review_digest},
        )
        self.assertFalse(hasattr(bootstrap, "__dict__"))
        self.assertNotIn("key", " ".join(bootstrap.__slots__))
        self.assertNotIn(key, repr(bootstrap).encode("utf-8"))
        for slot in bootstrap.__slots__:
            value = getattr(bootstrap, slot)
            self.assertIsNot(value, key)
            self.assertNotIn(key, repr(value).encode("utf-8"))

    def test_bootstrap_requires_factory_and_one_exact_resolver_store_pair(
        self,
    ) -> None:
        first, _key, _authority, _snapshot, _checkpoint = self._native_bootstrap(
            "sealed-construction-first"
        )
        second, _key, _authority, _snapshot, _checkpoint = self._native_bootstrap(
            "sealed-construction-second"
        )
        with self.assertRaisesRegex(TypeError, "factory construction"):
            bootstrap_v2.ProductionVerifierAuthorityBootstrapV2(
                records=self.native_records,
                reviews=(self.native_review,),
                state_store=first._state_store,
                resolver=first._resolver,
            )
        with self.assertRaisesRegex(
            VerificationProductionBootstrapV2Error,
            "not bound to its authority-state store",
        ):
            bootstrap_v2.ProductionVerifierAuthorityBootstrapV2(
                records=self.native_records,
                reviews=(self.native_review,),
                state_store=second._state_store,
                resolver=first._resolver,
                _factory_token=bootstrap_v2._PRODUCTION_BOOTSTRAP_FACTORY_TOKEN,
            )

    def test_bootstrap_detects_internal_identity_substitution(self) -> None:
        other, _key, _authority, _snapshot, _checkpoint = self._native_bootstrap(
            "sealed-substitution-other"
        )
        substitutions = (
            ("_resolver", other._resolver),
            ("_state_store", other._state_store),
            ("_approval_by_digest", other._approval_by_digest),
        )
        for index, (field, replacement) in enumerate(substitutions):
            bootstrap, _key, _authority, _snapshot, _checkpoint = (
                self._native_bootstrap(f"sealed-substitution-{index}")
            )
            object.__setattr__(bootstrap, field, replacement)
            with self.subTest(field=field), self.assertRaisesRegex(
                VerificationProductionBootstrapV2Error,
                "was substituted",
            ):
                _ = bootstrap.current_sequence

    def test_bootstrap_record_maps_are_immutable(self) -> None:
        bootstrap, _key, _authority, _snapshot, _checkpoint = (
            self._native_bootstrap("sealed-mapping")
        )
        with self.assertRaises(TypeError):
            bootstrap._approval_by_digest[  # type: ignore[index]
                self.native_approval.approval_digest
            ] = self.native_approval

    def test_bootstrap_detects_resolver_internal_store_substitution(self) -> None:
        bootstrap, _key, _authority, _snapshot, _checkpoint = (
            self._native_bootstrap("sealed-resolver-store")
        )
        other, _key, _authority, _snapshot, _checkpoint = self._native_bootstrap(
            "sealed-resolver-store-other"
        )
        object.__setattr__(
            bootstrap._resolver,
            "_authority_state_store",
            other._state_store,
        )
        with self.assertRaisesRegex(
            VerificationProductionBootstrapV2Error,
            "resolver/state-store binding is invalid",
        ):
            _ = bootstrap.authority_id

    def test_missing_selected_records_fail_bootstrap_closed(self) -> None:
        cases = (
            (
                "approval",
                tuple(
                    item
                    for item in self.native_records
                    if item is not self.native_approval
                ),
                (self.native_review,),
            ),
            (
                "profile",
                tuple(
                    item
                    for item in self.native_records
                    if item is not self.native_review.candidate.profile
                ),
                (self.native_review,),
            ),
            ("review", self.native_records, ()),
        )
        for label, records, reviews in cases:
            with self.subTest(missing=label), self.assertRaises(
                VerificationProductionBootstrapV2Error
            ):
                self._bootstrap(
                    label=f"missing-{label}",
                    records=records,
                    reviews=reviews,
                    approval_digest=self.native_approval.approval_digest,
                )

    def test_revocation_target_requires_its_transitive_chain(self) -> None:
        revocation = issue_verifier_revocation_v3(
            self.native_review,
            self.native_approval,
            reason="retire never-enabled approval",
            revoked_by="bootstrap-owner",
            revoked_at=self.valid_from,
            effective_at=self.valid_from,
        )

        def bootstrap_with(records, reviews, *, label: str):
            key = self._key(label)
            snapshot, checkpoint = author_verifier_authority_state_v3(
                authentication_key=key,
                authority_id=self._authority_id(label),
                issued_at=self.issued_at,
                valid_from=self.valid_from,
                valid_until=self.valid_until,
                enabled_approval_digests=(),
                trusted_revocation_digests=(revocation.revocation_digest,),
            )
            return bootstrap_production_verifier_authority_v2(
                records=records,
                deployment_reviews=reviews,
                snapshot_bytes=snapshot,
                checkpoint_bytes=checkpoint,
                authentication_key=key,
                expected_newest_checkpoint_digest=self._checkpoint_digest(
                    checkpoint,
                    key,
                ),
            )

        full_records = (*self.native_records, revocation)
        complete = bootstrap_with(
            full_records,
            (self.native_review,),
            label="revocation-complete-chain",
        )
        self.assertEqual(complete.current_sequence, 0)

        missing_cases = (
            (
                "profile",
                tuple(
                    record
                    for record in full_records
                    if record is not self.native_review.candidate.profile
                ),
                (self.native_review,),
            ),
            ("review", full_records, ()),
        )
        for label, records, reviews in missing_cases:
            with self.subTest(missing=label), self.assertRaisesRegex(
                VerificationProductionBootstrapV2Error,
                "record chain is not fully materialized",
            ):
                bootstrap_with(
                    records,
                    reviews,
                    label=f"revocation-missing-{label}",
                )

    def test_refresh_accepts_successor_and_rejects_rollback_or_other_lineage(
        self,
    ) -> None:
        bootstrap, key, authority_id, genesis, genesis_checkpoint = (
            self._native_bootstrap("refresh-lineage")
        )
        successor, successor_checkpoint = self._author_successor(
            genesis,
            genesis_checkpoint,
            key=key,
            approval_digest=self.native_approval.approval_digest,
        )
        self.assertEqual(
            bootstrap.refresh_authority_state(
                successor,
                successor_checkpoint,
                authentication_key=key,
                expected_newest_checkpoint_digest=self._checkpoint_digest(
                    successor_checkpoint,
                    key,
                ),
            ),
            1,
        )
        self.assertEqual(bootstrap.current_sequence, 1)

        with self.assertRaises(VerificationProductionBootstrapV2Error):
            bootstrap.refresh_authority_state(
                genesis,
                genesis_checkpoint,
                authentication_key=key,
                expected_newest_checkpoint_digest=self._checkpoint_digest(
                    genesis_checkpoint,
                    key,
                ),
            )
        self.assertEqual(bootstrap.current_sequence, 1)

        shifted = datetime.fromisoformat(
            self.issued_at.removesuffix("Z") + "+00:00"
        ) + timedelta(seconds=1)
        alternate_genesis, alternate_checkpoint = (
            author_verifier_authority_state_v3(
                authentication_key=key,
                authority_id=authority_id,
                issued_at=self._timestamp(shifted),
                valid_from=self._timestamp(shifted),
                valid_until=self.valid_until,
                enabled_approval_digests=(self.native_approval.approval_digest,),
                trusted_revocation_digests=(),
            )
        )
        alternate_successor, alternate_successor_checkpoint = (
            self._author_successor(
                alternate_genesis,
                alternate_checkpoint,
                key=key,
                approval_digest=self.native_approval.approval_digest,
                issued_at=self._timestamp(shifted),
                valid_from=self._timestamp(shifted),
            )
        )
        with self.assertRaises(VerificationProductionBootstrapV2Error):
            bootstrap.refresh_authority_state(
                alternate_successor,
                alternate_successor_checkpoint,
                authentication_key=key,
                expected_newest_checkpoint_digest=self._checkpoint_digest(
                    alternate_successor_checkpoint,
                    key,
                ),
            )
        self.assertEqual(bootstrap.current_sequence, 1)

    def test_refresh_rejects_newly_selected_unmaterialized_record(self) -> None:
        bootstrap, key, _authority_id, genesis, genesis_checkpoint = (
            self._native_bootstrap("refresh-unmaterialized")
        )
        missing_approval = _digest("refresh-missing-approval")
        successor, checkpoint = author_verifier_authority_state_v3(
            authentication_key=key,
            previous_snapshot_bytes=genesis,
            previous_checkpoint_bytes=genesis_checkpoint,
            issued_at=self.issued_at,
            valid_from=self.valid_from,
            valid_until=self.valid_until,
            enabled_approval_digests=tuple(
                sorted((self.native_approval.approval_digest, missing_approval))
            ),
            trusted_revocation_digests=(),
        )
        with self.assertRaisesRegex(
            VerificationProductionBootstrapV2Error,
            "unavailable approval",
        ):
            bootstrap.refresh_authority_state(
                successor,
                checkpoint,
                authentication_key=key,
                expected_newest_checkpoint_digest=self._checkpoint_digest(
                    checkpoint,
                    key,
                ),
            )
        self.assertEqual(bootstrap.current_sequence, 0)

    def test_native_plan_derives_resolution_and_rejects_run_substitution(self) -> None:
        bootstrap, _key, _authority_id, _snapshot, _checkpoint = (
            self._native_bootstrap("native-plan")
        )
        runtime = mock.Mock(spec=ProductionVerifierRuntimeV2)
        runtime.execute.return_value = object()
        resolver_patch, resolver_calls = self._resolver_spy()
        with (
            mock.patch.object(
                bootstrap_v2,
                "reconstruct_native_linux_executor_v2",
                return_value=self.native_executor,
            ) as reconstruct,
            mock.patch.object(
                bootstrap_v2,
                "ProductionVerifierRuntimeV2",
                return_value=runtime,
            ) as runtime_constructor,
            resolver_patch,
        ):
            plan = bootstrap.prepare_native_execution(
                self.native_approval.approval_digest,
                authority_root=self.root,
                command=self.native_run.command,
                timeout_seconds=self.native_run.timeout_seconds,
                memory_bytes=self.native_run.memory_bytes,
                request_environment=dict(self.native_run.request_environment),
            )
        reconstruct.assert_called_once_with(
            self.native_review.candidate.deployment_configuration
        )
        runtime_constructor.assert_called_once_with(
            authority_root=self.root,
            executor=self.native_executor,
            environment_manifest=self.native_review.candidate.environment_manifest,
        )
        self.assertEqual(len(resolver_calls), 1)
        self._assert_resolver_fields(
            resolver_calls[0],
            self.native_approval,
            self.native_review,
            self.native_run,
        )
        self.assertEqual(plan.run_configuration, self.native_run)

        substituted = replace(
            plan.run_configuration,
            timeout_seconds=plan.run_configuration.timeout_seconds + 1,
        )
        object.__setattr__(plan, "run_configuration", substituted)
        with self.assertRaisesRegex(
            VerificationProductionBootstrapV2Error,
            "differs from the resolved approval",
        ):
            plan.execute(
                subject_digest=_digest("native-plan-subject"),
                stage="validation",
                inputs=(("candidate.json", b"candidate", "ordinary"),),
            )
        runtime.execute.assert_not_called()

    def test_native_darwin_plan_derives_resolution_and_keeps_native_paths_distinct(
        self,
    ) -> None:
        bootstrap, _key, _authority_id, _snapshot, _checkpoint = (
            self._darwin_bootstrap("native-darwin-plan")
        )
        runtime = mock.Mock(spec=ProductionVerifierRuntimeV2)
        runtime.execute.return_value = object()
        resolver_patch, resolver_calls = self._resolver_spy()
        with (
            mock.patch.object(
                bootstrap_v2,
                "reconstruct_native_darwin_executor_v2",
                return_value=self.darwin_executor,
            ) as reconstruct,
            mock.patch.object(
                bootstrap_v2,
                "ProductionVerifierRuntimeV2",
                return_value=runtime,
            ) as runtime_constructor,
            resolver_patch,
        ):
            plan = bootstrap.prepare_native_darwin_execution(
                self.darwin_approval.approval_digest,
                authority_root=self.root,
                command=self.darwin_run.command,
                timeout_seconds=self.darwin_run.timeout_seconds,
                memory_bytes=self.darwin_run.memory_bytes,
                request_environment=dict(self.darwin_run.request_environment),
            )
        reconstruct.assert_called_once_with(
            self.darwin_review.candidate.deployment_configuration
        )
        runtime_constructor.assert_called_once_with(
            authority_root=self.root,
            executor=self.darwin_executor,
            environment_manifest=(
                self.darwin_review.candidate.environment_manifest
            ),
        )
        self.assertEqual(len(resolver_calls), 1)
        self._assert_resolver_fields(
            resolver_calls[0],
            self.darwin_approval,
            self.darwin_review,
            self.darwin_run,
        )
        self.assertEqual(plan.run_configuration, self.darwin_run)

        subject_digest = _digest("native-darwin-plan-subject")
        inputs = (("candidate.json", b"candidate", "ordinary"),)
        result = plan.execute(
            subject_digest=subject_digest,
            stage="validation",
            inputs=inputs,
        )
        self.assertIs(result.raw_execution, runtime.execute.return_value)
        self.assertIs(result.active_verifier, plan.active_verifier)
        runtime.execute.assert_called_once_with(
            plan.active_verifier,
            subject_digest=subject_digest,
            stage="validation",
            command=self.darwin_run.command,
            inputs=inputs,
            timeout_seconds=self.darwin_run.timeout_seconds,
            memory_bytes=self.darwin_run.memory_bytes,
            request_environment=dict(self.darwin_run.request_environment),
        )
        runtime.reset_mock()

        with self.assertRaisesRegex(
            VerificationProductionBootstrapV2Error,
            "not a native Linux deployment",
        ):
            bootstrap.prepare_native_execution(
                self.darwin_approval.approval_digest,
                authority_root=self.root,
                command=self.darwin_run.command,
                timeout_seconds=self.darwin_run.timeout_seconds,
                memory_bytes=self.darwin_run.memory_bytes,
            )

        substituted = replace(
            plan.run_configuration,
            timeout_seconds=plan.run_configuration.timeout_seconds + 1,
        )
        object.__setattr__(plan, "run_configuration", substituted)
        with self.assertRaisesRegex(
            VerificationProductionBootstrapV2Error,
            "differs from the resolved approval",
        ):
            plan.execute(
                subject_digest=subject_digest,
                stage="validation",
                inputs=inputs,
            )
        runtime.execute.assert_not_called()

    def test_macos_plan_derives_host_and_resolution_and_rejects_substitution(
        self,
    ) -> None:
        bootstrap, _key, _authority_id, _snapshot, _checkpoint = (
            self._mac_bootstrap("mac-plan")
        )
        candidate = self.mac_review.candidate
        host = candidate.host_configuration
        adapter = SimpleNamespace(
            configuration_digest=candidate.host_configuration_digest,
            configuration_bytes=canonical_json_bytes(dict(host)),
        )
        runtime = mock.Mock(spec=MacHostedLinuxVerifierRuntimeV2)
        runtime.run_configuration_for.return_value = self.mac_run
        resolver_patch, resolver_calls = self._resolver_spy()
        with (
            mock.patch.object(
                bootstrap_v2,
                "MacOSLinuxVerifierVMHostAdapter",
                return_value=adapter,
            ) as adapter_constructor,
            mock.patch.object(
                bootstrap_v2,
                "MacHostedLinuxVerifierRuntimeV2",
                return_value=runtime,
            ) as runtime_constructor,
            resolver_patch,
        ):
            plan = bootstrap.prepare_macos_vm_execution(
                self.mac_approval.approval_digest,
                vm_stage=VerifierVMRunStage.VALIDATION,
                command_spec_digest=self.mac_command.command_spec_digest,
                timeout_seconds=self.mac_run.timeout_seconds,
                memory_bytes=self.mac_run.memory_bytes,
            )
        adapter_constructor.assert_called_once()
        adapter_call = adapter_constructor.call_args
        self.assertIs(adapter_call.args[0], candidate.image_manifest)
        paths = adapter_call.kwargs["paths"]
        self.assertEqual(paths.runner, Path(host["runner"]["path"]))
        self.assertEqual(paths.kernel, Path(host["kernel"]["path"]))
        self.assertEqual(
            paths.initial_ramdisk,
            Path(host["initial_ramdisk"]["path"]),
        )
        self.assertEqual(
            paths.root_filesystem,
            Path(host["root_filesystem"]["path"]),
        )
        self.assertEqual(
            adapter_call.kwargs["maximum_response_bytes"],
            host["maximum_response_bytes"],
        )
        self.assertEqual(
            adapter_call.kwargs["temporary_parent"],
            Path(host["temporary_parent"]["path"]),
        )
        runtime_constructor.assert_called_once_with(
            host_adapter=adapter,
            guest_bootstrap=candidate.guest_bootstrap,
        )
        runtime.run_configuration_for.assert_called_once_with(
            command_spec_digest=self.mac_command.command_spec_digest,
            vm_stage=VerifierVMRunStage.VALIDATION,
            timeout_seconds=self.mac_run.timeout_seconds,
            memory_bytes=self.mac_run.memory_bytes,
        )
        self.assertEqual(len(resolver_calls), 1)
        self._assert_resolver_fields(
            resolver_calls[0],
            self.mac_approval,
            self.mac_review,
            self.mac_run,
        )
        self.assertEqual(plan.run_configuration, self.mac_run)
        self.assertEqual(
            plan.command_spec_digest,
            self.mac_command.command_spec_digest,
        )

        substituted = replace(
            plan.run_configuration,
            memory_bytes=plan.run_configuration.memory_bytes + 1024 * 1024,
        )
        object.__setattr__(plan, "run_configuration", substituted)
        with self.assertRaisesRegex(
            VerificationProductionBootstrapV2Error,
            "differs from the resolved approval",
        ):
            plan.execute(
                subject_digest=_digest("mac-plan-subject"),
                stage="validation",
                inputs=(("candidate.json", b"candidate", "ordinary"),),
            )
        runtime.execute.assert_not_called()


if __name__ == "__main__":
    unittest.main()
