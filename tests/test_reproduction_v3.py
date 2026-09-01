from __future__ import annotations

from dataclasses import fields, replace
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from proofgraph.bundle import (
    BundleCommand,
    BundleFile,
    ReproductionBundleManifest,
    VerifiedReproductionBundle,
    build_bundle,
    verify_bundle,
)
from proofgraph.canonical import SchemaValidationError, sha256_digest
from proofgraph.executor_v2 import LocalExecutorV2
from proofgraph.interfaces import ExecutionRequest, ExecutionResult
from proofgraph.models import (
    AcceptancePolicy,
    ClaimStatus,
    ClosureRouteSubject,
    NativeDecidePolicy,
    ReproducerEntry,
    ReproductionExecutionRecord,
    ReproductionLevel,
    ScopeRef,
    TrustClassification,
    ValidatorCommandSpec,
    ValidatorEntry,
    ValidatorRegistry,
    ValidatorResultChannel,
    ValidatorResultProtocol,
    ValidatorWorkflowSpec,
)
from proofgraph.verification_reproducer_binding_v2 import (
    ReproducerExecutableBindingV2,
)
from proofgraph.reproduction_v2 import (
    BundleCommandV2,
    ReproductionExecutionSnapshotV2,
    ReproductionOutputSpecV2,
)
from proofgraph.reproduction_v3 import (
    REPRODUCTION_V3_ARTIFACT_PREFIX,
    REPRODUCTION_V3_BUNDLE_INPUT_PATH,
    REPRODUCTION_V3_COMMAND_PROVENANCE_KEY,
    REPRODUCTION_V3_GENERATION,
    REPRODUCTION_V3_REQUEST_INPUT_PATH,
    REPRODUCTION_V3_RESULT_OUTPUT_PATH,
    REPRODUCTION_V3_STAGE,
    REPRODUCTION_V3_STDERR_OUTPUT_PATH,
    REPRODUCTION_V3_STDOUT_OUTPUT_PATH,
    ReproductionExecutionErrorV3,
    ReproductionExecutionRecordV4,
    ReproductionExecutionSnapshotV4,
    ReproductionIssuanceV3,
    _qualified_execution_platform_v3,
    _reproduction_semantic_equivalence_digest,
    canonical_reproduction_request_v3,
    canonical_reproduction_result_v3,
    issue_reproduction_v3,
    replay_and_resolve_v3,
    reproduction_v3_issuer_implementation_digest,
    reproduction_v3_runtime_command,
    require_reproduction_v3_eligible,
)
from proofgraph.verification_authority import (
    ActiveVerifierV2,
    BASELINE_VERIFIER_CAPABILITIES,
    VerifierAssuranceTier,
    VerifierAuthorityResolverV2,
    VerifierOperatingSystem,
    VerifierProfileV2,
)
from proofgraph.verification_authority_controller_v2 import (
    issue_verifier_approval_v3,
)
from proofgraph.verification_runtime_v2 import (
    LOCAL_LINUX_EXECUTION_ORIGIN_V2,
    MAC_HOSTED_LINUX_VM_EXECUTION_ORIGIN_V2,
    NATIVE_DARWIN_EXECUTION_ORIGIN_V2,
    ProductionVerifierRuntimeV2,
    RawVerifierExecutionV2,
    VerifierRunConfigurationV2,
    local_executor_v2_capability_report_digest,
    local_executor_v2_interface_digest,
    local_linux_v2_isolation_policy_digest,
    local_linux_v2_network_policy_digest,
    local_linux_v2_required_profile_component_digests,
    local_linux_v2_resource_policy_digest,
    verification_runtime_v2_implementation_digest,
)
from proofgraph.verification_execution_v2 import (
    verification_execution_v2_implementation_digest,
)
from tests.test_verification_runtime_v2 import (
    PortableRuntimeFixture,
    capability_report,
)
from tests.verification_deployment_review_v2_fixtures import (
    compose_review_candidate_for_native_deployment_v2,
    make_fixture_operational_corpus_bundle_v2,
    make_reviewed_native_deployment_v2,
)
from tests.verification_authority_state_v2_fixtures import (
    make_authority_state_store_v3,
)


TIMESTAMP = "2026-01-05T00:00:00Z"
SEMANTIC_STDOUT = b"s UNSATISFIABLE\n"
SEMANTIC_STDERR = b""
SEMANTIC_OUTPUT = b"exact-lrat"


def digest(label: str | bytes) -> str:
    payload = label.encode("utf-8") if isinstance(label, str) else label
    return sha256_digest(payload)


class ReproductionImplementationIdentityTests(unittest.TestCase):
    def test_digest_covers_authority_state_and_deployment_review(self) -> None:
        original_read_bytes = Path.read_bytes
        baseline = reproduction_v3_issuer_implementation_digest()

        for target in (
            "verification_authority_state_v2.py",
            "verification_deployment_review_v2.py",
            "verification_native_darwin_deployment_v2.py",
            "verification_reproducer_binding_v2.py",
        ):
            def altered(path: Path, selected: str = target) -> bytes:
                payload = original_read_bytes(path)
                if path.name == selected:
                    return payload + b"\n# authority identity mutation\n"
                return payload

            with self.subTest(source=target), patch.object(
                Path,
                "read_bytes",
                new=altered,
            ):
                self.assertNotEqual(
                    reproduction_v3_issuer_implementation_digest(),
                    baseline,
                )


class ReproductionV3ExecutionPlatformTests(unittest.TestCase):
    def test_native_darwin_uses_the_native_host_bundle_platform(self) -> None:
        configuration_digest = digest("native-darwin-configuration")
        active = SimpleNamespace(
            profile=SimpleNamespace(
                operating_system=VerifierOperatingSystem.DARWIN,
                architecture="arm64",
            )
        )
        raw = SimpleNamespace(
            execution_origin=NATIVE_DARWIN_EXECUTION_ORIGIN_V2,
            capability_report=SimpleNamespace(machine="arm64"),
            executor_configuration_digest=configuration_digest,
            deployment_configuration_digest=configuration_digest,
        )
        self.assertEqual(
            _qualified_execution_platform_v3(active, raw),
            ("Darwin", "arm64"),
        )

        raw.capability_report.machine = "x86_64"
        with self.assertRaisesRegex(
            ReproductionExecutionErrorV3, "inconsistent execution boundary"
        ):
            _qualified_execution_platform_v3(active, raw)

    def test_existing_linux_and_mac_vm_platforms_remain_linux(self) -> None:
        configuration_digest = digest("linux-configuration")
        linux_active = SimpleNamespace(
            profile=SimpleNamespace(
                operating_system=VerifierOperatingSystem.LINUX,
                architecture="x86_64",
            )
        )
        linux_raw = SimpleNamespace(
            execution_origin=LOCAL_LINUX_EXECUTION_ORIGIN_V2,
            executor_configuration_digest=configuration_digest,
            deployment_configuration_digest=configuration_digest,
        )
        self.assertEqual(
            _qualified_execution_platform_v3(linux_active, linux_raw),
            ("Linux", "x86_64"),
        )

        host_configuration_digest = digest("mac-vm-host-configuration")
        mac_active = SimpleNamespace(
            profile=SimpleNamespace(
                operating_system=VerifierOperatingSystem.DARWIN,
                architecture="arm64",
            ),
            deployment_review=SimpleNamespace(
                deployment_configuration_digest=host_configuration_digest
            ),
        )
        mac_raw = SimpleNamespace(
            execution_origin=MAC_HOSTED_LINUX_VM_EXECUTION_ORIGIN_V2,
            host_operating_system="darwin",
            host_architecture="arm64",
            host_configuration_digest=host_configuration_digest,
            guest_operating_system="linux",
            guest_architecture="aarch64",
            guest_isolation_backend="linux-landlock-seccomp-v2",
        )
        self.assertEqual(
            _qualified_execution_platform_v3(mac_active, mac_raw),
            ("Linux", "aarch64"),
        )


class ReproductionV3Fixture(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name).resolve(strict=True)
        os.chmod(root, 0o700)
        self.platform_patch = patch(
            "proofgraph.verification_environment_v2._native_linux_identity",
            return_value=("linux", "x86_64", "6.8.0-qualified"),
        )
        self.platform_patch.start()
        self.fixture = PortableRuntimeFixture(root)

    def tearDown(self) -> None:
        self.platform_patch.stop()
        self.temporary.cleanup()

    def context(
        self,
        *,
        expected_exit_code: int = 20,
        command_environment: dict[str, str] | None = None,
        provenance_digest: str | None = None,
        output_payload: bytes = SEMANTIC_OUTPUT,
        logical_runner_digest: str | None = None,
    ) -> dict[str, object]:
        carrier = BundleCommand.create(
            level=ReproductionLevel.BUILD_REPRODUCTION,
            argv=("checker", "payload.txt", "{output:proof}"),
            executable_digest=self.fixture.checker_digest,
            expected_exit_code=expected_exit_code,
            timeout_seconds=3,
            memory_bytes=128 * 1024 * 1024,
            process_limit=1,
        )
        output = ReproductionOutputSpecV2(
            role="proof",
            relative_path="candidate.lrat",
            media_type="application/vnd.proofgraph.lrat",
            size_bytes=len(output_payload),
            payload_digest=digest(output_payload),
        )
        command = BundleCommandV2.create(
            level=carrier.level,
            carrier_command_digest=carrier.command_digest,
            executable_alias="checker",
            executable_digest=self.fixture.checker_digest,
            argv_template=carrier.argv,
            environment={} if command_environment is None else command_environment,
            expected_exit_code=expected_exit_code,
            expected_stdout_digest=digest(SEMANTIC_STDOUT),
            expected_stderr_digest=digest(SEMANTIC_STDERR),
            outputs=(output,),
            timeout_seconds=carrier.timeout_seconds,
            memory_bytes=carrier.memory_bytes,
            process_limit=1,
            max_stdout_bytes=128,
            max_stderr_bytes=128,
            max_output_file_bytes=1024,
            max_aggregate_output_bytes=1024,
            max_output_entries=2,
        )
        entry = ReproducerEntry(
            level=command.level,
            runner_digest=(
                self.fixture.checker_digest
                if logical_runner_digest is None
                else logical_runner_digest
            ),
            allowed_command_digests=(command.command_digest,),
            implementation_digest=reproduction_v3_issuer_implementation_digest(),
            toolchain_digest=(
                self.fixture.environment_manifest.toolchain_manifest_digest
            ),
        )
        operational_command = ValidatorCommandSpec(
            stage="verify",
            stage_implementation_digest=digest("reproduction-fixture-validator-stage"),
            stage_toolchain_digest=entry.toolchain_digest,
            executable_alias="checker",
            executable_digest=self.fixture.checker_digest,
            argv_template=("checker", "{candidate}"),
            input_layout={"candidate": "input.bin"},
            fixed_input_digests={},
            dynamic_input_roles=("candidate",),
            required_upstream_bindings={},
            passive_input_roles=(),
            result_channel=ValidatorResultChannel.STDOUT,
            result_protocol=ValidatorResultProtocol.CANONICAL_JSON_ACCEPTED,
            expected_exit_code=0,
            environment={},
            resource_limits={
                "timeout_seconds": 2,
                "memory_bytes": 64 * 1024 * 1024,
                "process_limit": 1,
            },
            network_policy={"mode": "disabled"},
        ).with_digest()
        operational_workflow = ValidatorWorkflowSpec(
            validator_digest=digest("reproduction-fixture-validator"),
            toolchain_digest=entry.toolchain_digest,
            command_spec_digests=(operational_command.digest,),
        ).with_digest()
        operational_entry = ValidatorEntry(
            capability="test.reproduction-fixture-validator",
            validator_digest=operational_workflow.validator_digest,
            implementation_digest=operational_workflow.digest,
            toolchain_digest=operational_workflow.toolchain_digest,
            supported_trust_classification=TrustClassification.EXTERNAL_CHECKED,
        )
        registry = ValidatorRegistry(
            validator_entries=(operational_entry,), reproducer_entries=(entry,)
        ).with_digest()
        policy = AcceptancePolicy(
            version="reproduction-v3-test",
            validator_registry_digest=registry.digest,
            required_validation_capabilities=(),
            artifact_validation_requirements=(),
            minimum_trust_classification=TrustClassification.UNVERIFIED,
            allowed_axioms=(),
            native_decide=NativeDecidePolicy.FORBIDDEN,
            lean_version="not-used",
            mathlib_revision="not-used",
            result_verification_required=False,
            build_reproduction_required=True,
            independent_second_check_required=False,
        ).with_digest()
        problem_manifest_digest = digest("problem-manifest")
        route = ClosureRouteSubject(
            problem_manifest_digest=problem_manifest_digest,
            claim_digest=digest("claim"),
            logical_scope=ScopeRef(
                domain_pack_and_version="test.reproduction-v3@1",
                normalized_scope_digest=digest("scope"),
                scope_payload={"pigeonholes": 5, "holes": 4},
            ),
            derived_status=ClaimStatus.DISPROVED,
            supporting_edge_digest=digest("supporting-edge"),
            dependency_closure_digest=digest("dependency-closure"),
            acceptance_policy_digest=policy.digest,
            closure_validator_digest=digest("closure-validator"),
        ).with_digest()
        payload = b"canonical reproduction input"
        declared = BundleFile.from_bytes(
            path="payload.txt", payload=payload, media_type="text/plain"
        )
        manifest = ReproductionBundleManifest(
            subject_digest=route.digest,
            problem_id="test.reproduction-v3",
            problem_version="1",
            problem_manifest_digest=problem_manifest_digest,
            problem_specification_hash=digest("problem-specification"),
            acceptance_policy_digest=policy.digest,
            toolchain_digest=entry.toolchain_digest,
            required_platform={"machine": "x86_64", "system": "Linux"},
            files=(declared,),
            commands=(carrier,),
            provenance={
                REPRODUCTION_V3_COMMAND_PROVENANCE_KEY: (
                    command.command_digest
                    if provenance_digest is None
                    else provenance_digest
                )
            },
            citation={"title": "reproduction-v3 test"},
            license={"spdx": "MIT"},
        ).with_digest()
        archive = build_bundle(manifest, {"payload.txt": payload})
        return {
            "bundle": verify_bundle(archive),
            "carrier": carrier,
            "command": command,
            "entry": entry,
            "operational_command": operational_command,
            "operational_workflow": operational_workflow,
            "registry": registry,
            "policy": policy,
            "route": route,
            "problem_manifest_digest": problem_manifest_digest,
            "semantic_output": output_payload,
        }

    def active(
        self,
        context: dict[str, object],
        run: VerifierRunConfigurationV2,
        *,
        registry_digest: str | None = None,
        policy_digest: str | None = None,
    ) -> ActiveVerifierV2:
        registry = context["registry"]
        policy = context["policy"]
        assert isinstance(registry, ValidatorRegistry)
        assert isinstance(policy, AcceptancePolicy)
        issuer_digest = reproduction_v3_issuer_implementation_digest()
        operational_command = context["operational_command"]
        operational_workflow = context["operational_workflow"]
        assert isinstance(operational_command, ValidatorCommandSpec)
        assert isinstance(operational_workflow, ValidatorWorkflowSpec)
        profile = VerifierProfileV2(
            profile_id="linux-reproduction-v3-x86-64",
            profile_version=1,
            assurance_tier=VerifierAssuranceTier.BASELINE,
            operating_system=VerifierOperatingSystem.LINUX,
            architecture="x86_64",
            isolation_backend=LocalExecutorV2.isolation_backend,
            executor_interface_digest=local_executor_v2_interface_digest(),
            executor_implementation_digest=LocalExecutorV2.implementation_digest(),
            runner_implementation_digest=verification_runtime_v2_implementation_digest(),
            critical_component_digests=tuple(
                sorted(
                    (
                        issuer_digest,
                        verification_execution_v2_implementation_digest(),
                        self.fixture.checker_digest,
                        operational_command.digest,
                        operational_workflow.digest,
                        *local_linux_v2_required_profile_component_digests(
                            self.fixture.executor
                        ),
                    )
                )
            ),
            toolchain_manifest_digest=(
                self.fixture.environment_manifest.toolchain_manifest_digest
            ),
            checker_identity_digests=(self.fixture.checker_digest,),
            validator_registry_digest=(
                registry.digest if registry_digest is None else registry_digest
            ),
            verification_policy_digest=(
                policy.digest if policy_digest is None else policy_digest
            ),
            isolation_policy_digest=local_linux_v2_isolation_policy_digest(
                self.fixture.executor
            ),
            resource_policy_digest=local_linux_v2_resource_policy_digest(
                self.fixture.executor
            ),
            network_policy_digest=local_linux_v2_network_policy_digest(
                self.fixture.executor
            ),
            required_capabilities=BASELINE_VERIFIER_CAPABILITIES,
        ).with_digest()
        report_digest = local_executor_v2_capability_report_digest(
            self.fixture.executor, capability_report(LocalExecutorV2)
        )
        operational_corpus = make_fixture_operational_corpus_bundle_v2(
            validator_registry=registry,
            acceptance_policy=policy,
            workflow_specs=(operational_workflow,),
            command_specs=(operational_command,),
            checker_bindings={"checker": self.fixture.checker_digest},
            reproducer_executable_bindings=(
                None
                if context["entry"].runner_digest == self.fixture.checker_digest
                else (
                    ReproducerExecutableBindingV2(
                        runner_digest=context["entry"].runner_digest,
                        executable_alias="checker",
                        executable_digest=self.fixture.checker_digest,
                    ),
                )
            ),
        )
        candidate = compose_review_candidate_for_native_deployment_v2(
            profile=profile,
            executor=self.fixture.executor,
            environment_manifest=self.fixture.environment_manifest,
            validator_registry=registry,
            acceptance_policy=policy,
            operational_corpus_bundle=operational_corpus,
            checker_executable_aliases=("checker",),
            qualification_probe_alias="checker",
        )
        review = make_reviewed_native_deployment_v2(
            candidate=candidate,
            capability_report_digest=report_digest,
            qualification_suite_digest=digest("qualification-suite"),
            evidence_digests=(digest("qualification-evidence"),),
            label="reproduction-v3",
            reviewed_by="test-deployment-reviewer",
            reviewed_at="2025-12-31T00:00:00Z",
        )
        approval = issue_verifier_approval_v3(
            review,
            run,
            certification_scope_digest=digest("certification-scope"),
            approved_by="test-owner",
            approved_at="2026-01-01T00:00:00Z",
            valid_from="2026-01-01T00:00:00Z",
            valid_until="2027-01-01T00:00:00Z",
        )
        resolver = VerifierAuthorityResolverV2(
            profiles=(profile,),
            deployment_reviews=(review,),
            approvals=(approval,),
            authority_state_store=make_authority_state_store_v3(
                enabled=(approval.approval_digest,),
                label=f"reproduction-v3:{approval.approval_digest}",
            ),
        )
        return resolver.resolve_for_issuance(
            approval.approval_digest,
            minimum_assurance_tier=VerifierAssuranceTier.BASELINE,
            certification_scope_digest=approval.certification_scope_digest,
            operating_system=profile.operating_system,
            architecture=profile.architecture,
            isolation_backend=profile.isolation_backend,
            deployment_configuration_digest=review.deployment_configuration_digest,
            environment_manifest_digest=review.environment_manifest_digest,
            run_configuration_digest=approval.run_configuration_digest,
        )

    def raw(
        self,
        context: dict[str, object],
        *,
        active: ActiveVerifierV2 | None = None,
        semantic_stdout: bytes = SEMANTIC_STDOUT,
        semantic_stderr: bytes = SEMANTIC_STDERR,
        semantic_output: bytes | None = None,
        extra_output: bool = False,
        corrupt_result: bool = False,
        wrong_request: bool = False,
    ) -> tuple[ActiveVerifierV2, RawVerifierExecutionV2]:
        bundle = context["bundle"]
        command = context["command"]
        route = context["route"]
        policy = context["policy"]
        registry = context["registry"]
        entry = context["entry"]
        problem_manifest_digest = context["problem_manifest_digest"]
        assert isinstance(bundle, VerifiedReproductionBundle)
        assert isinstance(command, BundleCommandV2)
        assert isinstance(route, ClosureRouteSubject)
        assert isinstance(policy, AcceptancePolicy)
        assert isinstance(registry, ValidatorRegistry)
        assert isinstance(entry, ReproducerEntry)
        assert isinstance(problem_manifest_digest, str)
        run = VerifierRunConfigurationV2.for_executor(
            self.fixture.executor,
            command=reproduction_v3_runtime_command(command),
            timeout_seconds=command.timeout_seconds,
            memory_bytes=command.memory_bytes,
            request_environment=command.environment,
        )
        selected_active = self.active(context, run) if active is None else active
        request_bytes = canonical_reproduction_request_v3(
            bundle=bundle,
            command=command,
            route_subject=route,
            problem_manifest_digest=problem_manifest_digest,
            policy=policy,
            registry=registry,
            entry=entry,
        )
        staged_request = b"{}" if wrong_request else request_bytes
        selected_output = (
            context["semantic_output"]
            if semantic_output is None
            else semantic_output
        )
        assert isinstance(selected_output, bytes)

        def execute(request: ExecutionRequest) -> ExecutionResult:
            output_payloads = {
                REPRODUCTION_V3_STDOUT_OUTPUT_PATH: semantic_stdout,
                REPRODUCTION_V3_STDERR_OUTPUT_PATH: semantic_stderr,
                f"{REPRODUCTION_V3_ARTIFACT_PREFIX}candidate.lrat": selected_output,
            }
            result = canonical_reproduction_result_v3(
                request_bytes=request_bytes,
                command=command,
                semantic_exit_code=command.expected_exit_code,
                semantic_stdout=SEMANTIC_STDOUT,
                semantic_stderr=SEMANTIC_STDERR,
                output_items=(("proof", context["semantic_output"]),),
            )
            if corrupt_result:
                result = result + b"\n"
            output_payloads[REPRODUCTION_V3_RESULT_OUTPUT_PATH] = result
            if extra_output:
                output_payloads["undeclared.bin"] = b"surprise"
            paths: list[Path] = []
            for relative_path, payload in output_payloads.items():
                target = request.output_directory.joinpath(*relative_path.split("/"))
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(payload)
                paths.append(target)
            return ExecutionResult(
                exit_code=0,
                exit_status="succeeded",
                stdout=b"",
                stderr=b"",
                wall_time_seconds=0.25,
                timed_out=False,
                peak_memory_bytes=None,
                isolation_backend=LocalExecutorV2.isolation_backend,
                output_paths=tuple(sorted(paths)),
            )

        self.fixture.executor.execute = execute
        runtime = ProductionVerifierRuntimeV2(
            authority_root=self.fixture.root,
            executor=self.fixture.executor,
            environment_manifest=self.fixture.environment_manifest,
        )
        inputs = tuple(
            sorted(
                (
                    (
                        REPRODUCTION_V3_BUNDLE_INPUT_PATH,
                        bundle.archive_bytes,
                        digest(bundle.archive_bytes),
                    ),
                    (
                        REPRODUCTION_V3_REQUEST_INPUT_PATH,
                        staged_request,
                        digest(staged_request),
                    ),
                )
            )
        )
        with patch.object(
            LocalExecutorV2,
            "capability_report",
            return_value=capability_report(LocalExecutorV2),
        ):
            raw = runtime.execute(
                selected_active,
                subject_digest=route.digest,
                stage=REPRODUCTION_V3_STAGE,
                command=reproduction_v3_runtime_command(command),
                inputs=inputs,
                timeout_seconds=command.timeout_seconds,
                memory_bytes=command.memory_bytes,
                request_environment=command.environment,
            )
        return selected_active, raw

    def issue(
        self,
        context: dict[str, object],
        *,
        active: ActiveVerifierV2 | None = None,
        raw: RawVerifierExecutionV2 | None = None,
    ) -> ReproductionIssuanceV3:
        if raw is None:
            selected_active, selected_raw = self.raw(context, active=active)
        else:
            assert active is not None
            selected_active, selected_raw = active, raw
        return issue_reproduction_v3(
            active_verifier=selected_active,
            raw_execution=selected_raw,
            bundle=context["bundle"],
            command=context["command"],
            route_subject=context["route"],
            problem_manifest_digest=context["problem_manifest_digest"],
            policy=context["policy"],
            registry=context["registry"],
            entry=context["entry"],
        )


class ReproductionV3Tests(ReproductionV3Fixture):
    def test_logical_runner_uses_explicit_qualified_executable_binding(self) -> None:
        logical_runner = digest("logical-reproduction-runner")
        context = self.context(logical_runner_digest=logical_runner)
        issuance = self.issue(context)
        self.assertEqual(issuance.reproduction_record.runner_digest, logical_runner)
        self.assertEqual(
            issuance.execution_record.executable_digest,
            self.fixture.checker_digest,
        )
        candidate = issuance.active_verifier.deployment_review.candidate
        self.assertEqual(
            candidate.reproducer_executable_bindings,
            (
                ReproducerExecutableBindingV2(
                    runner_digest=logical_runner,
                    executable_alias="checker",
                    executable_digest=self.fixture.checker_digest,
                ),
            ),
        )

    def test_nonzero_semantic_exit_issues_v3_from_outer_success(self) -> None:
        context = self.context(expected_exit_code=20)
        issuance = self.issue(context)
        self.assertEqual(issuance.raw_execution.exit_code, 0)
        self.assertEqual(issuance.reproduction_record.exit_code, 20)
        self.assertEqual(issuance.execution_record.semantic_exit_code, 20)
        self.assertEqual(issuance.execution_record.semantic_exit_status, "failed")
        self.assertEqual(issuance.execution_record.generation, REPRODUCTION_V3_GENERATION)
        self.assertEqual(
            issuance.execution_record.runtime_execution_digest,
            issuance.raw_execution.snapshot_digest,
        )
        self.assertEqual(
            issuance.execution_record.environment_manifest_digest,
            issuance.raw_execution.environment_manifest_digest,
        )
        self.assertEqual(issuance.semantic_stdout, SEMANTIC_STDOUT)
        self.assertEqual(issuance.output_items, (("proof", SEMANTIC_OUTPUT),))
        issuance.execution_record.require_valid_digest()
        self.assertEqual(
            ReproductionExecutionRecordV4.from_dict(
                issuance.execution_record.to_dict()
            ),
            issuance.execution_record,
        )

        snapshot = issuance.snapshot()
        selected = require_reproduction_v3_eligible(
            issuance.reproduction_record,
            route_subject=context["route"],
            problem_manifest_digest=context["problem_manifest_digest"],
            bundle=context["bundle"],
            command=context["command"],
            policy=context["policy"],
            registry=context["registry"],
            execution_resolver=snapshot,
        )
        self.assertIs(selected, context["entry"])
        self.assertEqual(
            snapshot.lookup(issuance.reproduction_record.digest),
            issuance.execution_record,
        )

    def test_exact_input_and_output_layout_is_fail_closed(self) -> None:
        context = self.context()
        active, raw = self.raw(context, wrong_request=True)
        with self.assertRaisesRegex(ReproductionExecutionErrorV3, "input bytes"):
            self.issue(context, active=active, raw=raw)

        active, raw = self.raw(context, extra_output=True)
        with self.assertRaisesRegex(ReproductionExecutionErrorV3, "output layout"):
            self.issue(context, active=active, raw=raw)

    def test_result_and_semantic_payload_must_match_exact_bytes(self) -> None:
        context = self.context()
        active, raw = self.raw(context, corrupt_result=True)
        with self.assertRaisesRegex(ReproductionExecutionErrorV3, "canonical"):
            self.issue(context, active=active, raw=raw)

        active, raw = self.raw(context, semantic_output=b"different")
        with self.assertRaisesRegex(ReproductionExecutionErrorV3, "payload differs"):
            self.issue(context, active=active, raw=raw)

    def test_active_profile_must_bind_registry_policy_and_issuer(self) -> None:
        context = self.context()
        command = context["command"]
        assert isinstance(command, BundleCommandV2)
        run = VerifierRunConfigurationV2.for_executor(
            self.fixture.executor,
            command=reproduction_v3_runtime_command(command),
            timeout_seconds=command.timeout_seconds,
            memory_bytes=command.memory_bytes,
        )
        # The reviewed-deployment chain now rejects this substitution before an
        # ActiveVerifierV2 can be issued at all.
        with self.assertRaisesRegex(AssertionError, "candidate"):
            self.active(
                context,
                run,
                registry_digest=digest("wrong-registry"),
            )

    def test_legacy_or_forged_generation_inputs_are_rejected(self) -> None:
        context = self.context()
        active, raw = self.raw(context)
        forged_raw = object.__new__(RawVerifierExecutionV2)
        for field in fields(RawVerifierExecutionV2):
            object.__setattr__(forged_raw, field.name, getattr(raw, field.name))
        with self.assertRaisesRegex(ReproductionExecutionErrorV3, "runtime-issued"):
            self.issue(context, active=active, raw=forged_raw)

        with self.assertRaisesRegex(ReproductionExecutionErrorV3, "Verified"):
            issue_reproduction_v3(
                active_verifier=active,
                raw_execution=raw,
                bundle=context["bundle"].archive_bytes,
                command=context["command"],
                route_subject=context["route"],
                problem_manifest_digest=context["problem_manifest_digest"],
                policy=context["policy"],
                registry=context["registry"],
                entry=context["entry"],
            )
        with self.assertRaisesRegex(
            ReproductionExecutionErrorV3,
            "generation",
        ):
            ReproductionExecutionSnapshotV4.from_issuances((object(),))
        with self.assertRaisesRegex(ReproductionExecutionErrorV3, "exact"):
            replay_and_resolve_v3(
                self.issue(context).reproduction_record,
                object.__new__(ReproductionExecutionRecord),
                active_verifier=active,
                fresh_raw_execution=raw,
                bundle=context["bundle"],
                command=context["command"],
                route_subject=context["route"],
                problem_manifest_digest=context["problem_manifest_digest"],
                policy=context["policy"],
                registry=context["registry"],
                entry=context["entry"],
            )

    def test_nonempty_declared_environment_and_non_opt_in_bundle(self) -> None:
        context = self.context(command_environment={"MODE": "x"})
        request = canonical_reproduction_request_v3(
            bundle=context["bundle"],
            command=context["command"],
            route_subject=context["route"],
            problem_manifest_digest=context["problem_manifest_digest"],
            policy=context["policy"],
            registry=context["registry"],
            entry=context["entry"],
        )
        self.assertTrue(request)
        active, raw = self.raw(context)
        self.assertEqual(dict(raw.run_configuration.request_environment), {"MODE": "x"})
        self.assertNotEqual(
            raw.declared_environment_digest,
            raw.effective_environment_digest,
        )
        self.assertEqual(self.issue(context, active=active, raw=raw).reproduction_record.level, context["entry"].level)

        context = self.context(provenance_digest=digest("legacy-v2-only"))
        with self.assertRaisesRegex(ReproductionExecutionErrorV3, "opt in"):
            canonical_reproduction_request_v3(
                bundle=context["bundle"],
                command=context["command"],
                route_subject=context["route"],
                problem_manifest_digest=context["problem_manifest_digest"],
                policy=context["policy"],
                registry=context["registry"],
                entry=context["entry"],
            )

    def test_issuance_and_snapshot_identity_seals_reject_copies_and_mutation(self) -> None:
        context = self.context()
        issuance = self.issue(context)
        forged = object.__new__(ReproductionIssuanceV3)
        for field in fields(ReproductionIssuanceV3):
            object.__setattr__(forged, field.name, getattr(issuance, field.name))
        with self.assertRaisesRegex(ReproductionExecutionErrorV3, "factory"):
            ReproductionExecutionSnapshotV4.from_issuances((forged,))

        mutated = self.issue(context)
        object.__setattr__(mutated, "result_bytes", bytes(bytearray(mutated.result_bytes)))
        with self.assertRaisesRegex(ReproductionExecutionErrorV3, "mutated"):
            ReproductionExecutionSnapshotV4.from_issuances((mutated,))

        snapshot = issuance.snapshot()
        forged_snapshot = object.__new__(ReproductionExecutionSnapshotV4)
        object.__setattr__(
            forged_snapshot,
            "_issuances_by_record",
            snapshot._issuances_by_record,
        )
        with self.assertRaisesRegex(ReproductionExecutionErrorV3, "factory"):
            forged_snapshot.lookup(issuance.reproduction_record.digest)

    def test_fresh_replay_preserves_semantics_but_has_new_run_identity(self) -> None:
        context = self.context(
            command_environment={
                "LEAN_NUM_THREADS": "1",
                "LEAN_PATH": "/qualified/lean",
            }
        )
        first_active, first_raw = self.raw(context)
        first = self.issue(context, active=first_active, raw=first_raw)
        second_active, second_raw = self.raw(context)
        self.assertNotEqual(first_raw.snapshot_digest, second_raw.snapshot_digest)
        self.assertNotEqual(first_raw.nonce, second_raw.nonce)
        self.assertNotEqual(
            first_raw.authority_timestamp,
            second_raw.authority_timestamp,
        )
        self.assertEqual(
            first_raw.declared_environment_digest,
            second_raw.declared_environment_digest,
        )
        self.assertNotEqual(
            first_raw.effective_environment_digest,
            second_raw.effective_environment_digest,
        )
        snapshot = replay_and_resolve_v3(
            first.reproduction_record,
            first.execution_record,
            active_verifier=second_active,
            fresh_raw_execution=second_raw,
            bundle=context["bundle"],
            command=context["command"],
            route_subject=context["route"],
            problem_manifest_digest=context["problem_manifest_digest"],
            policy=context["policy"],
            registry=context["registry"],
            entry=context["entry"],
        )
        replayed = snapshot.lookup(first.reproduction_record.digest)
        self.assertIs(
            require_reproduction_v3_eligible(
                first.reproduction_record,
                route_subject=context["route"],
                problem_manifest_digest=context["problem_manifest_digest"],
                bundle=context["bundle"],
                command=context["command"],
                policy=context["policy"],
                registry=context["registry"],
                execution_resolver=snapshot,
            ),
            context["entry"],
        )
        self.assertEqual(replayed.timestamp, second_raw.authority_timestamp)
        self.assertNotEqual(
            replayed.reproduction_record_digest,
            first.reproduction_record.digest,
        )
        self.assertNotEqual(
            replayed.runtime_execution_digest,
            first.execution_record.runtime_execution_digest,
        )
        self.assertEqual(
            replayed.replay_equivalence_digest,
            first.execution_record.replay_equivalence_digest,
        )

        later_occurrence = replace(
            first.reproduction_record,
            digest="",
            timestamp=second_raw.authority_timestamp,
        ).with_digest()
        self.assertEqual(
            _reproduction_semantic_equivalence_digest(later_occurrence),
            _reproduction_semantic_equivalence_digest(
                first.reproduction_record
            ),
        )
        semantic_drift = replace(
            later_occurrence,
            digest="",
            log_digest=digest("semantic-log-drift"),
        ).with_digest()
        self.assertNotEqual(
            _reproduction_semantic_equivalence_digest(semantic_drift),
            _reproduction_semantic_equivalence_digest(
                first.reproduction_record
            ),
        )

        with self.assertRaisesRegex(ReproductionExecutionErrorV3, "distinct fresh"):
            replay_and_resolve_v3(
                first.reproduction_record,
                first.execution_record,
                active_verifier=first_active,
                fresh_raw_execution=first_raw,
                bundle=context["bundle"],
                command=context["command"],
                route_subject=context["route"],
                problem_manifest_digest=context["problem_manifest_digest"],
                policy=context["policy"],
                registry=context["registry"],
                entry=context["entry"],
            )

    def test_v3_receipt_generation_is_exact_and_content_addressed(self) -> None:
        receipt = self.issue(self.context()).execution_record
        with self.assertRaises(SchemaValidationError):
            ReproductionExecutionRecordV4.from_dict(
                {**receipt.to_dict(), "generation": "proofgraph.reproduction/2"}
            )
        with self.assertRaises(SchemaValidationError):
            replace(receipt, runtime_output_tree_digest=digest("tampered"))

        # Earlier-generation resolver classes are intentionally distinct and
        # cannot satisfy the exact V4 execution-snapshot gate.
        legacy = object.__new__(ReproductionExecutionSnapshotV2)
        with self.assertRaisesRegex(
            ReproductionExecutionErrorV3,
            "V4 execution snapshot",
        ):
            require_reproduction_v3_eligible(
                self.issue(self.context()).reproduction_record,
                route_subject=self.context()["route"],
                problem_manifest_digest=self.context()["problem_manifest_digest"],
                bundle=self.context()["bundle"],
                command=self.context()["command"],
                policy=self.context()["policy"],
                registry=self.context()["registry"],
                execution_resolver=legacy,
            )


if __name__ == "__main__":
    unittest.main()
