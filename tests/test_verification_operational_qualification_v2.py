from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import re
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import proofgraph.verification_operational_qualification_v2 as operational_module

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.executor_v2 import (
    ExecutableBindingV2,
    LocalExecutorV2,
    LocalExecutorV2CapabilityReport,
    LocalExecutorV2Policy,
)
from proofgraph.executor_darwin_v2 import NativeDarwinExecutorV2Arm64
from proofgraph.interfaces import ExecutionRequest, ExecutionResult
from proofgraph.models import (
    AcceptancePolicy,
    NativeDecidePolicy,
    ReproducerEntry,
    ReproductionLevel,
    TrustClassification,
    ValidatorCommandSpec,
    ValidatorEntry,
    ValidatorRegistry,
    ValidatorResultChannel,
    ValidatorResultProtocol,
    ValidatorUpstreamBinding,
    ValidatorUpstreamChannel,
    ValidatorWorkflowSpec,
)
from proofgraph.verification_authority import (
    BASELINE_VERIFIER_CAPABILITIES,
    VerifierAssuranceTier,
    VerifierOperatingSystem,
    VerifierProfileV2,
)
from proofgraph.verification_environment_v2 import (
    CriticalToolchainFileV2,
    VerificationEnvironmentManifestV2,
    critical_toolchain_manifest_digest,
)
from proofgraph.verification_operational_qualification_v2 import (
    OperationalInputSourceV2,
    OperationalQualificationArchiveV2,
    OperationalQualificationCaseKindV2,
    OperationalQualificationCaseV2,
    OperationalQualificationCorpusInputArchiveV2 as OperationalQualificationCorpusArchiveV2,
    OperationalQualificationCorpusBundleV2,
    OperationalQualificationCorpusV2,
    OperationalQualificationInputV2,
    OperationalQualificationV2Error,
    OperationalSemanticOutcomeV2,
    export_operational_qualification_archive_v2,
    export_operational_qualification_corpus_input_archive_v2 as export_operational_qualification_corpus_archive_v2,
    import_operational_qualification_archive_v2,
    import_operational_qualification_corpus_input_archive_v2 as import_operational_qualification_corpus_archive_v2,
    load_operational_qualification_corpus_input_archive_v2 as load_operational_qualification_corpus_archive_v2,
    parse_operational_qualification_corpus_input_archive_v2 as parse_operational_qualification_corpus_archive_v2,
    read_operational_qualification_corpus_input_archive_v2 as read_operational_qualification_corpus_archive_v2,
    require_harness_issued_operational_qualification_bundle_v2,
    review_operational_qualification_bundle_v2,
    review_operational_qualification_corpus_v2,
    run_operational_qualification_v2,
    write_operational_qualification_corpus_input_archive_v2 as write_operational_qualification_corpus_archive_v2,
)
from proofgraph.verification_qualification_v2 import QualificationEvidenceBlobV2
from proofgraph.verification_runtime_v2 import (
    local_executor_v2_interface_digest,
    verification_runtime_v2_implementation_digest,
)
from proofgraph.verification_execution_v2 import (
    VALIDATOR_RESULT_RECORD_V2,
    VERIFICATION_EXECUTION_GENERATION_V2,
)


def digest(label: str | bytes) -> str:
    payload = label.encode("utf-8") if type(label) is str else label
    return sha256_digest(payload)


class OperationalQualificationV2Fixture(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        base = Path(self.temporary.name).resolve(strict=True)
        os.chmod(base, 0o700)
        self.root = base / "qualification"
        self.root.mkdir(mode=0o700)
        self.toolchain = base / "toolchain"
        self.toolchain.mkdir(mode=0o700)
        self.checker_path = self.toolchain / "checker"
        self.checker_path.write_bytes(b"operational-checker-v2")
        self.checker_path.chmod(0o500)
        self.checker_digest = digest(self.checker_path.read_bytes())
        self.configuration_digest = digest("operational-executor-configuration")

        self.executor = object.__new__(LocalExecutorV2)
        self.executor.policy = LocalExecutorV2Policy(
            max_stdout_bytes=16 * 1024,
            max_stderr_bytes=16 * 1024,
            max_output_file_bytes=16 * 1024,
            max_aggregate_output_bytes=32 * 1024,
            max_output_entries=8,
            max_output_depth=4,
            max_timeout_seconds=4,
            min_memory_bytes=64 * 1024 * 1024,
            max_memory_bytes=512 * 1024 * 1024,
            open_files=64,
            max_input_paths=16,
        )
        self.executor._configuration_digest = self.configuration_digest
        self.executor._execution_roots = (
            SimpleNamespace(path=self.root.resolve(strict=True)),
        )
        binding = ExecutableBindingV2(
            path=self.checker_path.resolve(strict=True),
            digest=self.checker_digest,
        )
        self.executor._bindings = {
            "checker": (binding, SimpleNamespace(digest=self.checker_digest), (), ())
        }
        self.requests: list[ExecutionRequest] = []
        self.accept_malformed = False
        self.disable_timeout = False
        self.misreport_output_paths = False
        self.executor.execute = self._execute

        self.capability_report = LocalExecutorV2CapabilityReport(
            machine="x86_64",
            kernel_release="6.12.0-operational",
            landlock_abi=6,
            libseccomp_argument_filtering=True,
            seccomp_filter_probe_passed=True,
            descriptor_execve=True,
            known_qemu_user_indicators_absent=True,
            stable_unprivileged_identity=True,
            capability_sets_empty=True,
        )
        metadata = self.checker_path.stat(follow_symlinks=False)
        critical = CriticalToolchainFileV2(
            role="checker.operational",
            absolute_path=self.checker_path.resolve(strict=True).as_posix(),
            content_digest=self.checker_digest,
            size_bytes=metadata.st_size,
            mode=stat.S_IMODE(metadata.st_mode),
            owner_uid=metadata.st_uid,
            owner_gid=metadata.st_gid,
            device=metadata.st_dev,
            inode=metadata.st_ino,
            link_count=metadata.st_nlink,
            mtime_ns=metadata.st_mtime_ns,
            ctime_ns=metadata.st_ctime_ns,
            executable=True,
        )
        toolchain_manifest = critical_toolchain_manifest_digest((critical,))
        self.manifest = VerificationEnvironmentManifestV2(
            operating_system="linux",
            architecture="x86_64",
            kernel_release="6.12.0-operational",
            isolation_backend=LocalExecutorV2.isolation_backend,
            executor_interface_digest=local_executor_v2_interface_digest(),
            executor_implementation_digest=LocalExecutorV2.implementation_digest(),
            executor_configuration_digest=self.configuration_digest,
            coordinator_runtime_implementation_digest=(
                verification_runtime_v2_implementation_digest()
            ),
            toolchain_manifest_digest=toolchain_manifest,
            critical_files=(critical,),
        ).with_digest()

        self.subject_digest = digest("operational-subject")
        self.blobs: dict[str, QualificationEvidenceBlobV2] = {}
        config_digest = self._capture(b"strict=true\n")
        self.prepare_spec = ValidatorCommandSpec(
            stage="prepare",
            stage_implementation_digest=digest("prepare-implementation"),
            stage_toolchain_digest=digest("prepare-toolchain"),
            executable_alias="checker",
            executable_digest=self.checker_digest,
            argv_template=("checker", "{candidate}", "{configuration}"),
            input_layout={
                "candidate": "candidate.bin",
                "configuration": "configuration.txt",
            },
            fixed_input_digests={"configuration": config_digest},
            dynamic_input_roles=("candidate",),
            required_upstream_bindings={},
            passive_input_roles=(),
            result_channel=ValidatorResultChannel.STDOUT,
            result_protocol=ValidatorResultProtocol.OPAQUE_SUCCESS,
            expected_exit_code=0,
            environment={"LEAN_NUM_THREADS": "1"},
            resource_limits={
                "timeout_seconds": 2,
                "memory_bytes": 64 * 1024 * 1024,
                "process_limit": 1,
            },
            network_policy={"mode": "disabled"},
        ).with_digest()
        self.final_spec = ValidatorCommandSpec(
            stage="artifact_binding",
            stage_implementation_digest=digest("binding-implementation"),
            stage_toolchain_digest=digest("binding-toolchain"),
            executable_alias="checker",
            executable_digest=self.checker_digest,
            argv_template=("checker", "{artifact_payload}", "{prepared_result}"),
            input_layout={
                "artifact_envelope": "artifact.json",
                "artifact_payload": "input.bin",
                "prepared_result": "prepared.txt",
            },
            fixed_input_digests={},
            dynamic_input_roles=("artifact_envelope", "artifact_payload"),
            required_upstream_bindings={
                "prepared_result": ValidatorUpstreamBinding(
                    stage="prepare",
                    channel=ValidatorUpstreamChannel.RESULT,
                )
            },
            passive_input_roles=("artifact_envelope",),
            result_channel=ValidatorResultChannel.OUTPUT,
            result_protocol=ValidatorResultProtocol.CANONICAL_JSON_ACCEPTED,
            expected_exit_code=0,
            environment={"LEAN_PATH": "/qualified/lean"},
            resource_limits={
                "timeout_seconds": 2,
                "memory_bytes": 64 * 1024 * 1024,
                "process_limit": 1,
            },
            network_policy={"mode": "disabled"},
        ).with_digest()
        self.workflow = ValidatorWorkflowSpec(
            validator_digest=digest("operational-validator"),
            toolchain_digest=digest("operational-validator-toolchain"),
            command_spec_digests=(self.prepare_spec.digest, self.final_spec.digest),
        ).with_digest()
        self.registry = ValidatorRegistry(
            validator_entries=(
                ValidatorEntry(
                    capability="tests.operational-validator",
                    validator_digest=self.workflow.validator_digest,
                    implementation_digest=self.workflow.digest,
                    toolchain_digest=self.workflow.toolchain_digest,
                    supported_trust_classification=(
                        TrustClassification.EXTERNAL_CHECKED
                    ),
                ),
            ),
            reproducer_entries=(),
        ).with_digest()
        self.policy = AcceptancePolicy(
            version="operational-qualification-v2-test/1",
            validator_registry_digest=self.registry.digest,
            required_validation_capabilities=("tests.operational-validator",),
            artifact_validation_requirements=(),
            minimum_trust_classification=TrustClassification.EXTERNAL_CHECKED,
            allowed_axioms=(),
            native_decide=NativeDecidePolicy.FORBIDDEN,
            lean_version="4.24.0",
            mathlib_revision="none",
            result_verification_required=False,
            build_reproduction_required=False,
            independent_second_check_required=False,
        ).with_digest()
        self.profile = VerifierProfileV2(
            profile_id="operational-linux-v2",
            profile_version=2,
            assurance_tier=VerifierAssuranceTier.BASELINE,
            operating_system=VerifierOperatingSystem.LINUX,
            architecture="x86_64",
            isolation_backend=LocalExecutorV2.isolation_backend,
            executor_interface_digest=local_executor_v2_interface_digest(),
            executor_implementation_digest=LocalExecutorV2.implementation_digest(),
            runner_implementation_digest=verification_runtime_v2_implementation_digest(),
            critical_component_digests=(digest("operational-component"),),
            toolchain_manifest_digest=toolchain_manifest,
            checker_identity_digests=(self.checker_digest,),
            validator_registry_digest=self.registry.digest,
            verification_policy_digest=self.policy.digest,
            isolation_policy_digest=digest("operational-isolation-policy"),
            resource_policy_digest=digest("operational-resource-policy"),
            network_policy_digest=digest("operational-network-policy"),
            required_capabilities=BASELINE_VERIFIER_CAPABILITIES,
        ).with_digest()

        cases = [
            self._prepare_case(
                OperationalQualificationCaseKindV2.ACCEPTED,
                b"accept",
                0,
                "succeeded",
                OperationalSemanticOutcomeV2.OPAQUE_SUCCESS,
            ),
            self._prepare_case(
                OperationalQualificationCaseKindV2.ORDINARY_REJECTED,
                b"reject",
                7,
                "failed",
                OperationalSemanticOutcomeV2.PROCESS_REJECTED,
            ),
            self._prepare_case(
                OperationalQualificationCaseKindV2.MALFORMED_FAIL_CLOSED,
                b"malformed",
                8,
                "failed",
                OperationalSemanticOutcomeV2.PROCESS_REJECTED,
            ),
            self._final_case(
                OperationalQualificationCaseKindV2.ACCEPTED,
                b"accept",
                OperationalSemanticOutcomeV2.ACCEPTED_TRUE,
                self._capture(canonical_json_bytes(True)),
            ),
            self._final_case(
                OperationalQualificationCaseKindV2.ORDINARY_REJECTED,
                b"reject",
                OperationalSemanticOutcomeV2.REJECTED_FALSE,
                self._capture(canonical_json_bytes(False)),
            ),
            self._final_case(
                OperationalQualificationCaseKindV2.MALFORMED_FAIL_CLOSED,
                b"malformed",
                OperationalSemanticOutcomeV2.DECODER_REJECTED,
                None,
            ),
        ]
        cases.sort(
            key=lambda item: (
                item.workflow_spec_digest,
                item.command_spec_digest,
                item.case_kind.value,
            )
        )
        self.corpus = OperationalQualificationCorpusV2(
            validator_registry=self.registry,
            acceptance_policy=self.policy,
            workflow_specs=(self.workflow,),
            command_specs=tuple(
                sorted((self.prepare_spec, self.final_spec), key=lambda item: item.digest)
            ),
            reproduction_only_checker_bindings={},
            cases=tuple(cases),
            timeout_control_executable_alias="checker",
            timeout_control_executable_digest=self.checker_digest,
            timeout_control_argv_template=("checker", "{timeout_driver}"),
            timeout_control_seconds=1,
            timeout_control_memory_bytes=64 * 1024 * 1024,
        ).with_digest()
        self.corpus_bundle = OperationalQualificationCorpusBundleV2(
            corpus=self.corpus,
            blobs=tuple(self.blobs[digest_] for digest_ in sorted(self.blobs)),
        )

    def _capture(self, payload: bytes) -> str:
        blob = QualificationEvidenceBlobV2.capture(payload)
        self.blobs[blob.payload_digest] = blob
        return blob.payload_digest

    def _input(
        self,
        role: str,
        relative_path: str,
        source: OperationalInputSourceV2,
        payload: bytes,
    ) -> OperationalQualificationInputV2:
        return OperationalQualificationInputV2(
            role=role,
            relative_path=relative_path,
            source=source,
            payload_digest=self._capture(payload),
            size_bytes=len(payload),
        )

    def _prepare_case(
        self,
        kind: OperationalQualificationCaseKindV2,
        payload: bytes,
        exit_code: int,
        exit_status: str,
        outcome: OperationalSemanticOutcomeV2,
    ) -> OperationalQualificationCaseV2:
        inputs = (
            self._input(
                "candidate", "candidate.bin", OperationalInputSourceV2.DYNAMIC, payload
            ),
            self._input(
                "configuration",
                "configuration.txt",
                OperationalInputSourceV2.FIXED,
                b"strict=true\n",
            ),
        )
        return OperationalQualificationCaseV2(
            case_id=f"prepare.{kind.value}",
            case_kind=kind,
            workflow_spec_digest=self.workflow.digest,
            command_spec_digest=self.prepare_spec.digest,
            subject_digest=self.subject_digest,
            inputs=inputs,
            result_relative_path=None,
            expected_exit_code=exit_code,
            expected_exit_status=exit_status,
            expected_timed_out=False,
            expected_semantic_outcome=outcome,
            expected_semantic_result_blob_digest=None,
        ).with_digest()

    def _final_case(
        self,
        kind: OperationalQualificationCaseKindV2,
        payload: bytes,
        outcome: OperationalSemanticOutcomeV2,
        semantic_digest: str | None,
    ) -> OperationalQualificationCaseV2:
        inputs = tuple(
            sorted(
                (
                    self._input(
                        "artifact_envelope",
                        "artifact.json",
                        OperationalInputSourceV2.DYNAMIC,
                        b"{}",
                    ),
                    self._input(
                        "artifact_payload",
                        "input.bin",
                        OperationalInputSourceV2.DYNAMIC,
                        payload,
                    ),
                    self._input(
                        "prepared_result",
                        "prepared.txt",
                        OperationalInputSourceV2.UPSTREAM,
                        b"prepared\n",
                    ),
                ),
                key=lambda item: item.role,
            )
        )
        return OperationalQualificationCaseV2(
            case_id=f"artifact-binding.{kind.value}",
            case_kind=kind,
            workflow_spec_digest=self.workflow.digest,
            command_spec_digest=self.final_spec.digest,
            subject_digest=self.subject_digest,
            inputs=inputs,
            result_relative_path="result.json",
            expected_exit_code=0,
            expected_exit_status="succeeded",
            expected_timed_out=False,
            expected_semantic_outcome=outcome,
            expected_semantic_result_blob_digest=semantic_digest,
        ).with_digest()

    def _execute(self, request: ExecutionRequest) -> ExecutionResult:
        self.requests.append(request)
        if request.node_spec_digest == self.corpus.corpus_digest:
            if self.disable_timeout:
                return self._result()
            return self._result(
                exit_code=-9,
                exit_status="timed_out",
                timed_out=True,
            )
        if request.node_spec_digest == self.prepare_spec.digest:
            payload = (request.working_directory / "candidate.bin").read_bytes()
            if payload == b"accept":
                return self._result(stdout=b"prepared\n")
            return self._result(
                exit_code=7 if payload == b"reject" else 8,
                exit_status="failed",
            )
        if request.node_spec_digest != self.final_spec.digest:
            raise AssertionError("unexpected operational command")
        payload = (request.working_directory / "input.bin").read_bytes()
        if payload == b"malformed" and not self.accept_malformed:
            result_payload = b"{malformed\n"
        else:
            accepted = payload != b"reject"
            result_payload = canonical_json_bytes(
                {
                    "schema_version": 1,
                    "record_type": VALIDATOR_RESULT_RECORD_V2,
                    "generation": VERIFICATION_EXECUTION_GENERATION_V2,
                    "subject_digest": self.subject_digest,
                    "stage": self.final_spec.stage,
                    "run_nonce": request.attempt_id,
                    "accepted": accepted,
                }
            ) + b"\n"
        result_path = request.output_directory / "result.json"
        result_path.write_bytes(result_payload)
        outputs = () if self.misreport_output_paths else (result_path,)
        return self._result(output_paths=outputs)

    @staticmethod
    def _result(
        *,
        exit_code: int = 0,
        exit_status: str = "succeeded",
        stdout: bytes = b"",
        stderr: bytes = b"",
        timed_out: bool = False,
        output_paths: tuple[Path, ...] = (),
    ) -> ExecutionResult:
        return ExecutionResult(
            exit_code=exit_code,
            exit_status=exit_status,
            stdout=stdout,
            stderr=stderr,
            wall_time_seconds=0.01,
            timed_out=timed_out,
            peak_memory_bytes=1024,
            isolation_backend=LocalExecutorV2.isolation_backend,
            output_paths=output_paths,
        )

    def run_qualification(self):
        with (
            patch.object(
                LocalExecutorV2,
                "capability_report",
                return_value=self.capability_report,
            ),
            patch(
                "proofgraph.verification_operational_qualification_v2."
                "require_current_verification_environment_v2",
                return_value=self.manifest,
            ),
        ):
            return run_operational_qualification_v2(
                corpus_bundle=self.corpus_bundle,
                profile=self.profile,
                environment_manifest=self.manifest,
                executor=self.executor,
                qualification_root=self.root,
            )


class OperationalQualificationV2Tests(OperationalQualificationV2Fixture):
    def test_linux_root_does_not_invoke_darwin_acl_boundary(self) -> None:
        with patch.object(
            operational_module,
            "require_no_extended_darwin_acl_v2",
            side_effect=AssertionError("Linux touched the Darwin ACL boundary"),
        ) as acl_check:
            self.assertEqual(
                operational_module._require_root(self.root, self.executor),
                self.root,
            )
        acl_check.assert_not_called()

    def test_native_darwin_root_rejects_unprovable_extended_acl_custody(self) -> None:
        executor = object.__new__(NativeDarwinExecutorV2Arm64)
        executor._execution_roots = (self.root,)
        with (
            patch.object(
                operational_module,
                "require_no_extended_darwin_acl_v2",
                side_effect=OSError("unsafe ACL"),
            ),
            self.assertRaisesRegex(
                OperationalQualificationV2Error,
                "extended-ACL custody",
            ),
        ):
            operational_module._require_root(self.root, executor)

    @staticmethod
    def _rewrap_archive(
        source: OperationalQualificationArchiveV2,
        decoded: dict[str, object],
    ) -> OperationalQualificationArchiveV2:
        payload = canonical_json_bytes(decoded)
        return OperationalQualificationArchiveV2(
            archive_bytes=payload,
            archive_digest=sha256_digest(payload),
            report_digest=source.report_digest,
            corpus_digest=source.corpus_digest,
            size_bytes=len(payload),
        )

    @staticmethod
    def _rewrap_corpus_archive(
        source: OperationalQualificationCorpusArchiveV2,
        decoded: dict[str, object],
    ) -> OperationalQualificationCorpusArchiveV2:
        payload = canonical_json_bytes(decoded)
        return OperationalQualificationCorpusArchiveV2(
            archive_bytes=payload,
            archive_digest=sha256_digest(payload),
            corpus_digest=source.corpus_digest,
            size_bytes=len(payload),
        )

    def test_corpus_archive_round_trips_canonical_authority_inert_bytes(self) -> None:
        reordered = OperationalQualificationCorpusBundleV2(
            corpus=self.corpus_bundle.corpus,
            blobs=tuple(reversed(self.corpus_bundle.blobs)),
        )
        archive = export_operational_qualification_corpus_archive_v2(reordered)
        canonical_archive = export_operational_qualification_corpus_archive_v2(
            self.corpus_bundle
        )
        self.assertEqual(archive.archive_bytes, canonical_archive.archive_bytes)
        self.assertEqual(archive.archive_digest, canonical_archive.archive_digest)
        self.assertEqual(archive.corpus_digest, self.corpus.corpus_digest)

        decoded = json.loads(archive.archive_bytes)
        blob_digests = tuple(
            item["payload_digest"] for item in decoded["blobs"]
        )
        self.assertEqual(blob_digests, tuple(sorted(set(blob_digests))))
        self.assertEqual(decoded["authority_effect"], "none")
        self.assertIs(decoded["qualification_created"], False)
        self.assertIs(decoded["approval_created"], False)
        self.assertIs(decoded["activation_created"], False)

        restored = import_operational_qualification_corpus_archive_v2(archive)
        parsed = parse_operational_qualification_corpus_archive_v2(
            archive.archive_bytes
        )
        self.assertEqual(parsed.archive_bytes, archive.archive_bytes)
        self.assertEqual(parsed.archive_digest, archive.archive_digest)
        self.assertEqual(parsed.corpus_digest, archive.corpus_digest)
        self.assertEqual(restored.corpus, self.corpus_bundle.corpus)
        self.assertEqual(
            tuple(item.payload_digest for item in restored.blobs),
            tuple(sorted(item.payload_digest for item in self.corpus_bundle.blobs)),
        )
        self.assertEqual(
            {item.payload_digest: item.payload for item in restored.blobs},
            {
                item.payload_digest: item.payload
                for item in self.corpus_bundle.blobs
            },
        )
        self.assertEqual(
            review_operational_qualification_corpus_v2(restored),
            self.corpus,
        )

    def test_corpus_archive_loader_returns_wrapper_and_bundle_in_one_pass(self) -> None:
        archive = export_operational_qualification_corpus_archive_v2(
            self.corpus_bundle
        )
        original_decode = (
            operational_module._decode_operational_qualification_corpus_input_archive_v2
        )
        original_base64_decode = operational_module.base64.b64decode
        original_review = operational_module.review_operational_qualification_corpus_v2
        with (
            patch.object(
                operational_module,
                "_decode_operational_qualification_corpus_input_archive_v2",
                wraps=original_decode,
            ) as decode,
            patch.object(
                operational_module.base64,
                "b64decode",
                wraps=original_base64_decode,
            ) as base64_decode,
            patch.object(
                operational_module,
                "review_operational_qualification_corpus_v2",
                wraps=original_review,
            ) as review,
        ):
            loaded_archive, loaded_bundle = (
                load_operational_qualification_corpus_archive_v2(
                    archive.archive_bytes
                )
            )

        decode.assert_called_once_with(
            archive.archive_bytes,
            expected_corpus_digest=None,
        )
        self.assertEqual(base64_decode.call_count, len(self.corpus_bundle.blobs))
        review.assert_called_once_with(loaded_bundle)
        self.assertEqual(loaded_archive.archive_bytes, archive.archive_bytes)
        self.assertEqual(loaded_archive.archive_digest, archive.archive_digest)
        self.assertEqual(loaded_archive.corpus_digest, archive.corpus_digest)
        self.assertEqual(loaded_archive.size_bytes, archive.size_bytes)
        self.assertEqual(loaded_bundle.corpus, self.corpus_bundle.corpus)
        self.assertEqual(
            {item.payload_digest: item.payload for item in loaded_bundle.blobs},
            {
                item.payload_digest: item.payload
                for item in self.corpus_bundle.blobs
            },
        )

    def test_corpus_archive_parser_delegates_to_single_pass_loader(self) -> None:
        archive = export_operational_qualification_corpus_archive_v2(
            self.corpus_bundle
        )
        with patch.object(
            operational_module,
            "load_operational_qualification_corpus_input_archive_v2",
            wraps=load_operational_qualification_corpus_archive_v2,
        ) as load:
            parsed = parse_operational_qualification_corpus_archive_v2(
                archive.archive_bytes
            )

        load.assert_called_once_with(archive.archive_bytes)
        self.assertEqual(parsed.archive_bytes, archive.archive_bytes)
        self.assertEqual(parsed.archive_digest, archive.archive_digest)
        self.assertEqual(parsed.corpus_digest, archive.corpus_digest)
        self.assertEqual(parsed.size_bytes, archive.size_bytes)

    def test_corpus_archive_tampering_and_noncanonical_forms_fail_closed(self) -> None:
        archive = export_operational_qualification_corpus_archive_v2(
            self.corpus_bundle
        )
        with self.assertRaises(OperationalQualificationV2Error):
            OperationalQualificationCorpusArchiveV2(
                archive_bytes=archive.archive_bytes + b" ",
                archive_digest=archive.archive_digest,
                corpus_digest=archive.corpus_digest,
                size_bytes=archive.size_bytes + 1,
            )

        noncanonical = archive.archive_bytes + b"\n"
        with self.assertRaises(OperationalQualificationV2Error):
            import_operational_qualification_corpus_archive_v2(
                OperationalQualificationCorpusArchiveV2(
                    archive_bytes=noncanonical,
                    archive_digest=sha256_digest(noncanonical),
                    corpus_digest=archive.corpus_digest,
                    size_bytes=len(noncanonical),
                )
            )

        wrong_root = replace(
            archive,
            corpus_digest=digest("another-operational-corpus"),
        )
        with self.assertRaisesRegex(
            OperationalQualificationV2Error,
            "root identity differs",
        ):
            import_operational_qualification_corpus_archive_v2(wrong_root)

        wrong_authority = json.loads(archive.archive_bytes)
        wrong_authority["qualification_created"] = True
        with self.assertRaises(OperationalQualificationV2Error):
            import_operational_qualification_corpus_archive_v2(
                self._rewrap_corpus_archive(archive, wrong_authority)
            )

        for inexact_schema_version in (True, 1.0):
            wrong_schema = json.loads(archive.archive_bytes)
            wrong_schema["schema_version"] = inexact_schema_version
            with self.assertRaisesRegex(
                OperationalQualificationV2Error,
                "shape is invalid",
            ):
                import_operational_qualification_corpus_archive_v2(
                    self._rewrap_corpus_archive(archive, wrong_schema)
                )

        reordered = json.loads(archive.archive_bytes)
        self.assertGreater(len(reordered["blobs"]), 1)
        reordered["blobs"].reverse()
        with self.assertRaises(OperationalQualificationV2Error):
            import_operational_qualification_corpus_archive_v2(
                self._rewrap_corpus_archive(archive, reordered)
            )

        substituted = json.loads(archive.archive_bytes)
        raw_blob = next(
            item for item in substituted["blobs"] if item["size_bytes"] > 0
        )
        original = operational_module.base64.b64decode(
            raw_blob["payload_base64"], validate=True
        )
        replacement = bytes((original[0] ^ 1,)) + original[1:]
        raw_blob["payload_base64"] = operational_module.base64.b64encode(
            replacement
        ).decode("ascii")
        with self.assertRaises(OperationalQualificationV2Error):
            import_operational_qualification_corpus_archive_v2(
                self._rewrap_corpus_archive(archive, substituted)
            )

    def test_corpus_archive_bounds_before_blob_decode(self) -> None:
        archive = export_operational_qualification_corpus_archive_v2(
            self.corpus_bundle
        )
        decoded = json.loads(archive.archive_bytes)

        encoded_bomb = json.loads(archive.archive_bytes)
        encoded_bomb["blobs"][0]["size_bytes"] = 1
        encoded_bomb["blobs"][0]["payload_base64"] = "AAAA" * 1024
        with patch.object(
            operational_module.base64,
            "b64decode",
            side_effect=AssertionError("base64 decoder must not run"),
        ) as decoder:
            with self.assertRaises(OperationalQualificationV2Error):
                import_operational_qualification_corpus_archive_v2(
                    self._rewrap_corpus_archive(archive, encoded_bomb)
                )
            decoder.assert_not_called()

        too_many_blobs = json.loads(archive.archive_bytes)
        too_many_blobs["blobs"].append(too_many_blobs["blobs"][-1])
        with (
            patch.object(
                operational_module,
                "_MAX_BLOBS",
                len(decoded["blobs"]),
            ),
            self.assertRaises(OperationalQualificationV2Error),
        ):
            import_operational_qualification_corpus_archive_v2(
                self._rewrap_corpus_archive(archive, too_many_blobs)
            )

        decoded_size = sum(item["size_bytes"] for item in decoded["blobs"])
        self.assertGreater(decoded_size, 0)
        with (
            patch.object(
                operational_module,
                "_MAX_DECODED_BLOB_BYTES",
                decoded_size - 1,
            ),
            self.assertRaises(OperationalQualificationV2Error),
        ):
            import_operational_qualification_corpus_archive_v2(archive)

        largest_blob_size = max(
            item.size_bytes for item in self.corpus_bundle.blobs
        )
        self.assertGreater(largest_blob_size, 0)
        with (
            patch.object(
                operational_module,
                "_MAX_SINGLE_BLOB_BYTES",
                largest_blob_size - 1,
            ),
            self.assertRaises(OperationalQualificationV2Error),
        ):
            export_operational_qualification_corpus_archive_v2(
                self.corpus_bundle
            )

    def test_corpus_archive_file_helpers_are_exclusive_and_fail_closed(self) -> None:
        archive = export_operational_qualification_corpus_archive_v2(
            self.corpus_bundle
        )
        target = self.root / "operational-corpus.json"
        written = write_operational_qualification_corpus_archive_v2(
            target,
            archive,
        )
        self.assertEqual(written, target)
        self.assertEqual(target.read_bytes(), archive.archive_bytes)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o400)

        loaded = read_operational_qualification_corpus_archive_v2(target)
        self.assertEqual(loaded.archive_bytes, archive.archive_bytes)
        self.assertEqual(loaded.archive_digest, archive.archive_digest)
        self.assertEqual(loaded.corpus_digest, archive.corpus_digest)
        self.assertEqual(
            import_operational_qualification_corpus_archive_v2(loaded).corpus,
            self.corpus,
        )
        with self.assertRaisesRegex(
            OperationalQualificationV2Error,
            "already exists",
        ):
            write_operational_qualification_corpus_archive_v2(target, archive)
        self.assertEqual(target.read_bytes(), archive.archive_bytes)

        link = self.root / "operational-corpus-link.json"
        link.symlink_to(target)
        with self.assertRaises(OperationalQualificationV2Error):
            read_operational_qualification_corpus_archive_v2(link)
        with self.assertRaises(OperationalQualificationV2Error):
            read_operational_qualification_corpus_archive_v2(self.root)
        with self.assertRaises(OperationalQualificationV2Error):
            read_operational_qualification_corpus_archive_v2(
                Path("relative-corpus.json")
            )

        failed = self.root / "failed-operational-corpus.json"
        with patch.object(
            operational_module.os,
            "write",
            side_effect=OSError("simulated corpus write failure"),
        ):
            with self.assertRaisesRegex(
                OperationalQualificationV2Error,
                "failed before commit",
            ):
                write_operational_qualification_corpus_archive_v2(
                    failed,
                    archive,
                )
        self.assertTrue(failed.exists())
        self.assertEqual(stat.S_IMODE(failed.stat().st_mode), 0o600)
        with self.assertRaisesRegex(
            OperationalQualificationV2Error,
            "one trusted-owner 0400 regular inode",
        ):
            read_operational_qualification_corpus_archive_v2(failed)

        with patch.object(
            operational_module,
            "MAX_OPERATIONAL_QUALIFICATION_CORPUS_INPUT_ARCHIVE_V2_BYTES",
            archive.size_bytes - 1,
        ):
            with self.assertRaisesRegex(
                OperationalQualificationV2Error,
                "within bounds",
            ):
                read_operational_qualification_corpus_archive_v2(target)

        with patch.object(
            operational_module,
            "_operational_corpus_archive_file_identity",
            side_effect=((1,), (2,)),
        ):
            with self.assertRaisesRegex(
                OperationalQualificationV2Error,
                "changed while being read",
            ):
                read_operational_qualification_corpus_archive_v2(target)

    def test_corpus_archive_file_helpers_reject_unsafe_parent_and_leaf(self) -> None:
        archive = export_operational_qualification_corpus_archive_v2(
            self.corpus_bundle
        )
        double_slash = Path(
            "//" + (self.root / "double-slash.json").as_posix().lstrip("/")
        )
        with self.assertRaisesRegex(
            OperationalQualificationV2Error,
            "exact absolute Path",
        ):
            write_operational_qualification_corpus_archive_v2(
                double_slash,
                archive,
            )
        with self.assertRaisesRegex(
            OperationalQualificationV2Error,
            "exact absolute Path",
        ):
            read_operational_qualification_corpus_archive_v2(double_slash)

        shared_parent = self.root / "shared-parent"
        shared_parent.mkdir(mode=0o700)
        shared_parent.chmod(0o777)
        with self.assertRaisesRegex(
            OperationalQualificationV2Error,
            "not shared-writable",
        ):
            write_operational_qualification_corpus_archive_v2(
                shared_parent / "corpus.json",
                archive,
            )

        private_parent = self.root / "private-parent"
        private_parent.mkdir(mode=0o700)
        parent_alias = self.root / "parent-alias"
        parent_alias.symlink_to(private_parent, target_is_directory=True)
        with self.assertRaisesRegex(
            OperationalQualificationV2Error,
            "symbolic link",
        ):
            write_operational_qualification_corpus_archive_v2(
                parent_alias / "corpus.json",
                archive,
            )

        target = self.root / "unsafe-leaf-corpus.json"
        write_operational_qualification_corpus_archive_v2(target, archive)
        hardlink = self.root / "unsafe-leaf-hardlink.json"
        os.link(target, hardlink)
        with self.assertRaisesRegex(
            OperationalQualificationV2Error,
            "one trusted-owner 0400 regular inode",
        ):
            read_operational_qualification_corpus_archive_v2(target)
        hardlink.unlink()

        target.chmod(0o600)
        with self.assertRaisesRegex(
            OperationalQualificationV2Error,
            "one trusted-owner 0400 regular inode",
        ):
            read_operational_qualification_corpus_archive_v2(target)

    def test_corpus_archive_writer_detects_named_leaf_substitution(self) -> None:
        archive = export_operational_qualification_corpus_archive_v2(
            self.corpus_bundle
        )
        target = self.root / "writer-substitution-corpus.json"
        original_parent_check = (
            operational_module._require_operational_corpus_archive_parent_stable
        )
        substituted = False

        def substitute_then_check(*arguments):
            nonlocal substituted
            if not substituted and target.exists():
                substituted = True
                target.unlink()
                target.write_bytes(b"same-user-substitution")
                target.chmod(0o400)
            return original_parent_check(*arguments)

        with patch.object(
            operational_module,
            "_require_operational_corpus_archive_parent_stable",
            side_effect=substitute_then_check,
        ):
            with self.assertRaisesRegex(
                OperationalQualificationV2Error,
                "failed before commit",
            ):
                write_operational_qualification_corpus_archive_v2(target, archive)
        self.assertEqual(target.read_bytes(), b"same-user-substitution")

    def test_corpus_archive_reader_detects_named_leaf_substitution(self) -> None:
        archive = export_operational_qualification_corpus_archive_v2(
            self.corpus_bundle
        )
        target = self.root / "reader-substitution-corpus.json"
        write_operational_qualification_corpus_archive_v2(target, archive)
        original_decode = (
            operational_module._decode_operational_qualification_corpus_input_archive_v2
        )

        def decode_then_substitute(*arguments, **keywords):
            bundle = original_decode(*arguments, **keywords)
            target.unlink()
            target.write_bytes(archive.archive_bytes)
            target.chmod(0o400)
            return bundle

        with patch.object(
            operational_module,
            "_decode_operational_qualification_corpus_input_archive_v2",
            side_effect=decode_then_substitute,
        ):
            with self.assertRaisesRegex(
                OperationalQualificationV2Error,
                "changed while being parsed",
            ):
                read_operational_qualification_corpus_archive_v2(target)

    def test_complete_corpus_runs_and_round_trips_authority_inert_archive(self) -> None:
        bundle = self.run_qualification()
        self.assertIs(
            require_harness_issued_operational_qualification_bundle_v2(bundle),
            bundle,
        )
        report = review_operational_qualification_bundle_v2(bundle)
        self.assertEqual(len(bundle.case_evidence), 6)
        self.assertEqual(len(self.requests), 7)
        self.assertEqual(report.corpus_digest, self.corpus.corpus_digest)
        self.assertEqual(report.authority_effect, "none")
        self.assertFalse(report.qualification_created)
        self.assertFalse(report.approval_created)
        self.assertFalse(report.activation_created)
        self.assertEqual(
            {
                evidence.semantic_outcome
                for evidence in bundle.case_evidence
            },
            {
                OperationalSemanticOutcomeV2.ACCEPTED_TRUE,
                OperationalSemanticOutcomeV2.REJECTED_FALSE,
                OperationalSemanticOutcomeV2.OPAQUE_SUCCESS,
                OperationalSemanticOutcomeV2.PROCESS_REJECTED,
                OperationalSemanticOutcomeV2.DECODER_REJECTED,
            },
        )
        nonces = {request.attempt_id for request in self.requests}
        self.assertEqual(len(nonces), 7)
        self.assertTrue(all(re.fullmatch(r"[0-9a-f]{64}", nonce) for nonce in nonces))
        for request in self.requests[:-1]:
            spec = (
                self.prepare_spec
                if request.node_spec_digest == self.prepare_spec.digest
                else self.final_spec
            )
            self.assertEqual(dict(request.environment), dict(spec.environment))
            self.assertNotIn("PROOFGRAPH_RUN_NONCE", request.environment)

        archive = export_operational_qualification_archive_v2(bundle)
        restored = import_operational_qualification_archive_v2(archive)
        self.assertEqual(
            review_operational_qualification_bundle_v2(restored), report
        )
        decoded = json.loads(archive.archive_bytes)
        self.assertEqual(decoded["authority_effect"], "none")
        self.assertIs(decoded["qualification_created"], False)
        self.assertIs(decoded["approval_created"], False)
        self.assertIs(decoded["activation_created"], False)
        with self.assertRaisesRegex(
            OperationalQualificationV2Error,
            "not issued",
        ):
            require_harness_issued_operational_qualification_bundle_v2(restored)

    def test_corpus_requires_all_three_cases_for_every_command(self) -> None:
        missing = tuple(
            case
            for case in self.corpus.cases
            if not (
                case.command_spec_digest == self.prepare_spec.digest
                and case.case_kind
                is OperationalQualificationCaseKindV2.MALFORMED_FAIL_CLOSED
            )
        )
        with self.assertRaises(OperationalQualificationV2Error):
            replace(self.corpus, corpus_digest="", cases=missing).with_digest()

    def test_malformed_case_must_fail_closed_at_production_decoder(self) -> None:
        self.accept_malformed = True
        with self.assertRaises(OperationalQualificationV2Error):
            self.run_qualification()

    def test_generic_timeout_control_is_mandatory(self) -> None:
        self.disable_timeout = True
        with self.assertRaises(OperationalQualificationV2Error):
            self.run_qualification()

    def test_executor_output_paths_must_match_retained_output_tree(self) -> None:
        self.misreport_output_paths = True
        with self.assertRaises(OperationalQualificationV2Error):
            self.run_qualification()

    def test_archive_digest_tampering_is_rejected(self) -> None:
        archive = export_operational_qualification_archive_v2(
            self.run_qualification()
        )
        with self.assertRaises(OperationalQualificationV2Error):
            OperationalQualificationArchiveV2(
                archive_bytes=archive.archive_bytes + b" ",
                archive_digest=archive.archive_digest,
                report_digest=archive.report_digest,
                corpus_digest=archive.corpus_digest,
                size_bytes=archive.size_bytes + 1,
            )
        for inexact_schema_version in (True, 1.0):
            decoded = json.loads(archive.archive_bytes)
            decoded["schema_version"] = inexact_schema_version
            with self.assertRaisesRegex(
                OperationalQualificationV2Error,
                "shape is invalid",
            ):
                import_operational_qualification_archive_v2(
                    self._rewrap_archive(archive, decoded)
                )

    def test_archive_parser_rejects_adversarial_json_before_model_decode(self) -> None:
        bundle = self.run_qualification()
        hostile_payloads = {
            "duplicate-key": b'{"schema_version":1,"schema_version":1}',
            "excessive-depth": b"[" * 65 + b"0" + b"]" * 65,
            "huge-integer": b'{"value":999999999999999999999999999999}',
            "nonfinite": b'{"value":NaN}',
        }
        for label, payload in hostile_payloads.items():
            with self.subTest(label=label):
                archive = OperationalQualificationArchiveV2(
                    archive_bytes=payload,
                    archive_digest=sha256_digest(payload),
                    report_digest=bundle.report.report_digest,
                    corpus_digest=bundle.corpus.corpus_digest,
                    size_bytes=len(payload),
                )
                with self.assertRaises(OperationalQualificationV2Error):
                    import_operational_qualification_archive_v2(archive)

    def test_vm_host_configuration_accepts_unsigned_filesystem_identity(self) -> None:
        maximum = (1 << 64) - 1
        read = operational_module._retained_json_object
        payload = canonical_json_bytes({"temporary_parent": {"filesystem_id": maximum}})
        with self.assertRaises(OperationalQualificationV2Error):
            read(payload, label="ordinary retained evidence")
        decoded = read(
            payload,
            label="VM host configuration",
            maximum_integer=operational_module._MAX_HOST_CONFIGURATION_INTEGER,
        )
        self.assertEqual(decoded["temporary_parent"], {"filesystem_id": maximum})
        with self.assertRaises(OperationalQualificationV2Error):
            read(
                canonical_json_bytes({"filesystem_id": maximum + 1}),
                label="VM host configuration",
                maximum_integer=operational_module._MAX_HOST_CONFIGURATION_INTEGER,
            )

    def test_archive_parser_bounds_base64_before_decoding(self) -> None:
        archive = export_operational_qualification_archive_v2(
            self.run_qualification()
        )
        decoded = json.loads(archive.archive_bytes)
        encoded_bomb = json.loads(archive.archive_bytes)
        encoded_bomb["blobs"][0]["size_bytes"] = 1
        encoded_bomb["blobs"][0]["payload_base64"] = "AAAA" * 1024
        with patch.object(
            operational_module.base64,
            "b64decode",
            side_effect=AssertionError("base64 decoder must not run"),
        ) as decoder:
            with self.assertRaises(OperationalQualificationV2Error):
                import_operational_qualification_archive_v2(
                    self._rewrap_archive(archive, encoded_bomb)
                )
            decoder.assert_not_called()

        wrong_type = json.loads(archive.archive_bytes)
        wrong_type["blobs"][0]["payload_base64"] = ["AAAA"]
        with patch.object(
            operational_module.base64,
            "b64decode",
            side_effect=AssertionError("base64 decoder must not run"),
        ) as decoder:
            with self.assertRaises(OperationalQualificationV2Error):
                import_operational_qualification_archive_v2(
                    self._rewrap_archive(archive, wrong_type)
                )
            decoder.assert_not_called()

        size_mismatch = json.loads(archive.archive_bytes)
        size_mismatch["blobs"][0] = {
            "payload_digest": digest("abc"),
            "size_bytes": 2,
            "payload_base64": "YWJj",
        }
        with self.assertRaises(OperationalQualificationV2Error):
            import_operational_qualification_archive_v2(
                self._rewrap_archive(archive, size_mismatch)
            )

        decoded_size = sum(item["size_bytes"] for item in decoded["blobs"])
        self.assertGreater(decoded_size, 0)
        with (
            patch.object(
                operational_module,
                "_MAX_DECODED_BLOB_BYTES",
                decoded_size - 1,
            ),
            self.assertRaises(OperationalQualificationV2Error),
        ):
            import_operational_qualification_archive_v2(archive)

    def test_archive_parser_bounds_blob_and_case_counts(self) -> None:
        archive = export_operational_qualification_archive_v2(
            self.run_qualification()
        )
        decoded = json.loads(archive.archive_bytes)

        too_many_blobs = json.loads(archive.archive_bytes)
        too_many_blobs["blobs"].append(too_many_blobs["blobs"][0])
        with (
            patch.object(
                operational_module,
                "_MAX_BLOBS",
                len(decoded["blobs"]),
            ),
            self.assertRaises(OperationalQualificationV2Error),
        ):
            import_operational_qualification_archive_v2(
                self._rewrap_archive(archive, too_many_blobs)
            )

        too_many_cases = json.loads(archive.archive_bytes)
        too_many_cases["case_evidence"].append(
            too_many_cases["case_evidence"][0]
        )
        with (
            patch.object(
                operational_module,
                "_MAX_CASES",
                len(decoded["case_evidence"]),
            ),
            self.assertRaises(OperationalQualificationV2Error),
        ):
            import_operational_qualification_archive_v2(
                self._rewrap_archive(archive, too_many_cases)
            )

    def test_corpus_review_rejects_unreferenced_bytes(self) -> None:
        extra = QualificationEvidenceBlobV2.capture(b"unreferenced")
        with self.assertRaises(OperationalQualificationV2Error):
            review_operational_qualification_corpus_v2(
                OperationalQualificationCorpusBundleV2(
                    corpus=self.corpus,
                    blobs=(*self.corpus_bundle.blobs, extra),
                )
            )

    def test_distinct_reproduction_only_checker_is_exactly_partitioned(self) -> None:
        reproducer_path = self.toolchain / "reproducer"
        reproducer_path.write_bytes(b"distinct-reproducer-v3")
        reproducer_path.chmod(0o500)
        reproducer_digest = digest(reproducer_path.read_bytes())
        self.executor._bindings["reproducer"] = (
            ExecutableBindingV2(
                path=reproducer_path.resolve(strict=True),
                digest=reproducer_digest,
            ),
            SimpleNamespace(digest=reproducer_digest),
            (),
            (),
        )
        reproducer = ReproducerEntry(
            level=ReproductionLevel.BUILD_REPRODUCTION,
            runner_digest=reproducer_digest,
            allowed_command_digests=(digest("allowed-reproduction-command"),),
            implementation_digest=digest("reproduction-v3-implementation"),
            toolchain_digest=digest("reproduction-toolchain"),
        )
        registry = replace(
            self.registry,
            digest="",
            reproducer_entries=(reproducer,),
        ).with_digest()
        policy = replace(
            self.policy,
            digest="",
            validator_registry_digest=registry.digest,
        ).with_digest()
        self.corpus = replace(
            self.corpus,
            corpus_digest="",
            validator_registry=registry,
            acceptance_policy=policy,
            reproduction_only_checker_bindings={
                "reproducer": reproducer_digest
            },
        ).with_digest()
        self.corpus_bundle = OperationalQualificationCorpusBundleV2(
            corpus=self.corpus,
            blobs=self.corpus_bundle.blobs,
        )
        self.profile = replace(
            self.profile,
            profile_digest="",
            checker_identity_digests=tuple(
                sorted((self.checker_digest, reproducer_digest))
            ),
            validator_registry_digest=registry.digest,
            verification_policy_digest=policy.digest,
        ).with_digest()
        report = self.run_qualification().report
        self.assertEqual(
            report.operational_validator_checker_identity_digests,
            (self.checker_digest,),
        )
        self.assertEqual(
            report.reproduction_only_checker_identity_digests,
            (reproducer_digest,),
        )
        self.assertEqual(
            report.checker_identity_digests,
            self.profile.checker_identity_digests,
        )

    def test_unclassified_profile_checker_is_rejected(self) -> None:
        self.profile = replace(
            self.profile,
            profile_digest="",
            checker_identity_digests=tuple(
                sorted((self.checker_digest, digest("unclassified-checker")))
            ),
        ).with_digest()
        with self.assertRaisesRegex(
            OperationalQualificationV2Error,
            "partition",
        ):
            self.run_qualification()


if __name__ == "__main__":
    unittest.main()
