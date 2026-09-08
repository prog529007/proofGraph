from __future__ import annotations

from dataclasses import asdict, replace
from pathlib import Path
from types import SimpleNamespace
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from proofgraph import _verification_mode_gated_publication_v2 as publication_v2
import proofgraph.verification_deployment_v2 as deployment_v2
from proofgraph.canonical import SchemaValidationError, canonical_json_bytes, sha256_digest
from proofgraph.executor_v2 import (
    ExecutableBindingV2,
    ExecutorCriticalFileV2,
    LocalExecutorV2,
    LocalExecutorV2Arm64,
    LocalExecutorV2Policy,
)
from proofgraph.models import (
    AcceptancePolicy,
    NativeDecidePolicy,
    TrustClassification,
    ValidatorCommandSpec,
    ValidatorEntry,
    ValidatorRegistry,
    ValidatorResultChannel,
    ValidatorResultProtocol,
    ValidatorWorkflowSpec,
)
from proofgraph.verification_deployment_v2 import (
    MacHostedLinuxVMVerifierCandidateV2,
    NativeLinuxVerifierCandidateV2,
    VerificationDeploymentV2Error,
    compose_mac_hosted_linux_vm_verifier_candidate_v2,
    compose_native_linux_verifier_candidate_v2,
    parse_verifier_candidate_v2,
    read_verifier_candidate_v2,
    reconstruct_native_linux_executor_v2,
    run_and_export_mac_hosted_linux_vm_qualification_evidence_v2,
    run_and_export_native_linux_qualification_evidence_v2,
    verifier_candidate_v2_bytes,
    write_verifier_candidate_v2,
)
from proofgraph.verification_environment_v2 import (
    CriticalToolchainFileV2,
    VerificationEnvironmentManifestV2,
    critical_toolchain_manifest_digest,
)
from proofgraph.verification_operational_qualification_v2 import (
    OperationalInputSourceV2,
    OperationalQualificationCaseKindV2,
    OperationalQualificationCaseV2,
    OperationalQualificationCorpusBundleV2,
    OperationalQualificationCorpusV2,
    OperationalQualificationInputV2,
    OperationalSemanticOutcomeV2,
)
from proofgraph.verification_qualification_v2 import (
    QualificationEvidenceBlobV2,
    VerificationQualificationBundleV2,
)
from proofgraph.verification_runtime_v2 import (
    local_executor_v2_interface_digest,
    verification_runtime_v2_implementation_digest,
)
from proofgraph.verification_vm_qualification_v2 import (
    MAC_VM_QUALIFICATION_PROBE_DRIVER_PATH,
    mac_hosted_linux_vm_qualification_command_specs_v2,
    mac_hosted_linux_vm_qualification_probe_driver_bytes_v2,
)
from proofgraph.verification_vm_runtime_v2 import (
    mac_hosted_linux_verifier_runtime_v2_implementation_digest,
)
from proofgraph.verifier_vm import (
    APPLE_VIRTUALIZATION_BACKEND,
    LINUX_VERIFIER_VM_KERNEL_COMMAND_LINE,
    MAX_VM_PROTOCOL_GUEST_OVERHEAD_BYTES,
    VIRTIO_SOCKET_TRANSPORT,
    LinuxVerifierVMImageManifest,
    VerifierVMRunStage,
)
from proofgraph.verifier_vm_protocol import (
    MAX_VM_PROTOCOL_RESPONSE_BYTES,
    LinuxVerifierVMCommandRegistry,
    LinuxVerifierVMCommandSpec,
    LinuxVerifierVMExecutableBootstrap,
    LinuxVerifierVMGuestBootstrap,
    guest_agent_implementation_digest,
)
from proofgraph.verifier_vm_runner import (
    MACOS_LINUX_VERIFIER_VM_ARTIFACT_CUSTODY_POLICY,
    MACOS_LINUX_VERIFIER_VM_FILESYSTEM_IDENTITY_SOURCE,
    MACOS_LINUX_VERIFIER_VM_HOST_CONTAINMENT_PROFILE,
    MACOS_LINUX_VERIFIER_VM_HOST_CONFIGURATION_PROFILE,
    MACOS_LINUX_VERIFIER_VM_RUNNER_CLEANUP_GRACE_SECONDS,
    MACOS_LINUX_VERIFIER_VM_RUNNER_PROFILE,
    MACOS_LINUX_VERIFIER_VM_RUNNER_RESPONSE_GRACE_SECONDS,
    MACOS_LINUX_VERIFIER_VM_RUNNER_STARTUP_TIMEOUT_SECONDS,
    MACOS_LINUX_VERIFIER_VM_SAME_UID_PROCESS_POLICY,
    MACOS_LINUX_VERIFIER_VM_TEMPORARY_PARENT_POLICY,
    MacOSLinuxVerifierVMHostAdapter,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def operational_contract(
    *, executable_alias: str, executable_digest: str
) -> tuple[
    AcceptancePolicy,
    ValidatorRegistry,
    OperationalQualificationCorpusBundleV2,
    ValidatorCommandSpec,
]:
    command = ValidatorCommandSpec(
        stage="verify",
        stage_implementation_digest=digest("validator-stage"),
        stage_toolchain_digest=digest("semantic-toolchain"),
        executable_alias=executable_alias,
        executable_digest=executable_digest,
        argv_template=(executable_alias, "{candidate}"),
        input_layout={"candidate": "input.bin"},
        fixed_input_digests={},
        dynamic_input_roles=("candidate",),
        required_upstream_bindings={},
        passive_input_roles=(),
        result_channel=ValidatorResultChannel.STDOUT,
        result_protocol=ValidatorResultProtocol.CANONICAL_JSON_ACCEPTED,
        expected_exit_code=0,
        environment={"LEAN_NUM_THREADS": "1"},
        resource_limits={
            "timeout_seconds": 2,
            "memory_bytes": 64 * 1024 * 1024,
            "process_limit": 1,
        },
        network_policy={"mode": "disabled"},
    ).with_digest()
    workflow = ValidatorWorkflowSpec(
        validator_digest=digest("logical-validator"),
        toolchain_digest=digest("semantic-toolchain"),
        command_spec_digests=(command.digest,),
    ).with_digest()
    entry = ValidatorEntry(
        capability="test.validate",
        validator_digest=workflow.validator_digest,
        implementation_digest=workflow.digest,
        toolchain_digest=workflow.toolchain_digest,
        supported_trust_classification=TrustClassification.EXTERNAL_CHECKED,
    )
    registry = ValidatorRegistry(
        validator_entries=(entry,),
        reproducer_entries=(),
    ).with_digest()
    policy = AcceptancePolicy(
        version="test-verifier-candidate/1",
        validator_registry_digest=registry.digest,
        required_validation_capabilities=(entry.capability,),
        artifact_validation_requirements=(),
        minimum_trust_classification=TrustClassification.EXTERNAL_CHECKED,
        allowed_axioms=(),
        native_decide=NativeDecidePolicy.FORBIDDEN,
        lean_version="4.24.0",
        mathlib_revision="test",
        result_verification_required=True,
        build_reproduction_required=False,
        independent_second_check_required=False,
    ).with_digest()
    subject_digest = digest("operational-subject")
    blobs: dict[str, QualificationEvidenceBlobV2] = {}

    def capture(payload: bytes) -> str:
        blob = QualificationEvidenceBlobV2.capture(payload)
        blobs[blob.payload_digest] = blob
        return blob.payload_digest

    cases: list[OperationalQualificationCaseV2] = []
    for kind, payload, outcome, semantic in (
        (
            OperationalQualificationCaseKindV2.ACCEPTED,
            b"accept",
            OperationalSemanticOutcomeV2.ACCEPTED_TRUE,
            canonical_json_bytes(True),
        ),
        (
            OperationalQualificationCaseKindV2.ORDINARY_REJECTED,
            b"reject",
            OperationalSemanticOutcomeV2.REJECTED_FALSE,
            canonical_json_bytes(False),
        ),
        (
            OperationalQualificationCaseKindV2.MALFORMED_FAIL_CLOSED,
            b"malformed",
            OperationalSemanticOutcomeV2.DECODER_REJECTED,
            None,
        ),
    ):
        input_digest = capture(payload)
        cases.append(
            OperationalQualificationCaseV2(
                case_id=f"verify.{kind.value}",
                case_kind=kind,
                workflow_spec_digest=workflow.digest,
                command_spec_digest=command.digest,
                subject_digest=subject_digest,
                inputs=(
                    OperationalQualificationInputV2(
                        role="candidate",
                        relative_path="input.bin",
                        source=OperationalInputSourceV2.DYNAMIC,
                        payload_digest=input_digest,
                        size_bytes=len(payload),
                    ),
                ),
                expected_exit_code=0,
                expected_exit_status="succeeded",
                expected_timed_out=False,
                expected_semantic_outcome=outcome,
                expected_semantic_result_blob_digest=(
                    capture(semantic) if semantic is not None else None
                ),
            ).with_digest()
        )
    cases.sort(
        key=lambda item: (
            item.workflow_spec_digest,
            item.command_spec_digest,
            item.case_kind.value,
        )
    )
    corpus = OperationalQualificationCorpusV2(
        validator_registry=registry,
        acceptance_policy=policy,
        workflow_specs=(workflow,),
        command_specs=(command,),
        reproduction_only_checker_bindings={},
        cases=tuple(cases),
        timeout_control_executable_alias=executable_alias,
        timeout_control_executable_digest=executable_digest,
        timeout_control_argv_template=(executable_alias, "{timeout_driver}"),
        timeout_control_seconds=1,
        timeout_control_memory_bytes=64 * 1024 * 1024,
    ).with_digest()
    return (
        policy,
        registry,
        OperationalQualificationCorpusBundleV2(
            corpus=corpus,
            blobs=tuple(blobs[item] for item in sorted(blobs)),
        ),
        command,
    )


def critical_file(
    *,
    role: str,
    path: str,
    content_digest: str,
    inode: int,
    executable: bool,
    size_bytes: int = 64,
) -> CriticalToolchainFileV2:
    return CriticalToolchainFileV2(
        role=role,
        absolute_path=path,
        content_digest=content_digest,
        size_bytes=size_bytes,
        mode=0o500 if executable else 0o400,
        owner_uid=1000,
        owner_gid=1000,
        device=7,
        inode=inode,
        link_count=1,
        mtime_ns=10,
        ctime_ns=11,
        executable=executable,
    )


class NativeLinuxCandidateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="pg-deployment-v2-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.checker_path = Path("/qualified/bin/checker")
        self.checker_digest = digest("checker")
        (
            self.policy,
            self.registry,
            self.operational_corpus_bundle,
            self.validator_command,
        ) = operational_contract(
            executable_alias="checker",
            executable_digest=self.checker_digest,
        )
        self.launcher_path = Path("/qualified/bin/python")
        self.launcher_digest = digest("launcher-python")
        self.worker_path = Path("/qualified/lib/executor-worker.py")
        self.worker_digest = digest("executor-worker")
        retained = tuple(
            sorted(
                (
                    critical_file(
                        role="checker",
                        path=self.checker_path.as_posix(),
                        content_digest=self.checker_digest,
                        inode=1,
                        executable=True,
                    ),
                    critical_file(
                        role="launcher-python",
                        path=self.launcher_path.as_posix(),
                        content_digest=self.launcher_digest,
                        inode=2,
                        executable=True,
                    ),
                    critical_file(
                        role="executor-worker",
                        path=self.worker_path.as_posix(),
                        content_digest=self.worker_digest,
                        inode=3,
                        executable=False,
                    ),
                ),
                key=lambda item: (item.role, item.absolute_path),
            )
        )
        self.executor = object.__new__(LocalExecutorV2)
        self.executor.policy = LocalExecutorV2Policy(
            max_stdout_bytes=128,
            max_stderr_bytes=128,
            max_output_file_bytes=128,
            max_aggregate_output_bytes=256,
            max_timeout_seconds=10,
        )
        self.executor._execution_roots = (
            SimpleNamespace(path=self.root.resolve()),
        )
        def file_identity(path: Path, payload_digest: str, inode: int, mode: int):
            return {
                "path": path.as_posix(),
                "digest": payload_digest,
                "device": 7,
                "inode": inode,
                "mode": mode,
                "size": 64,
                "uid": 1000,
                "gid": 1000,
                "nlink": 1,
                "mtime_ns": 10,
                "ctime_ns": 11,
            }

        configuration = {
            "schema_version": 1,
            "profile": LocalExecutorV2.configuration_profile,
            "architecture": LocalExecutorV2.native_machine,
            "implementation_digest": LocalExecutorV2.implementation_digest(),
            "interface_version": LocalExecutorV2.interface_version,
            "isolation_backend": LocalExecutorV2.isolation_backend,
            "memory_semantics": LocalExecutorV2.memory_semantics,
            "policy": self.executor.policy.as_identity_object(),
            "policy_digest": self.executor.policy.digest,
            "launcher_python": file_identity(
                self.launcher_path, self.launcher_digest, 2, 0o100500
            ),
            "worker": file_identity(
                self.worker_path, self.worker_digest, 3, 0o100400
            ),
            "system_read_paths": [],
            "execution_roots": [
                {
                    "path": self.root.resolve().as_posix(),
                    "device": 8,
                    "inode": 4,
                    "mode": 0o40700,
                    "uid": 1000,
                    "gid": 1000,
                }
            ],
            "executable_bindings": {
                "checker": {
                    "declared_digest": self.checker_digest,
                    "executable": file_identity(
                        self.checker_path, self.checker_digest, 1, 0o100500
                    ),
                    "runtime_read_paths": [],
                    "runtime_list_paths": [],
                    "runtime_execute_paths": [],
                }
            },
        }
        self.executor._configuration_digest = sha256_digest(
            canonical_json_bytes(configuration)
        )
        self.executor._require_sealed_configuration = lambda: None
        self.executor._configuration_identity_object = lambda: configuration
        binding = ExecutableBindingV2(
            path=self.checker_path,
            digest=self.checker_digest,
        )
        self.executor.executable_binding = lambda alias: (
            binding if alias == "checker" else (_ for _ in ()).throw(KeyError(alias))
        )
        inventory = (
            ExecutorCriticalFileV2(
                path=self.checker_path,
                digest=self.checker_digest,
                executable=True,
                execute_permitted=True,
            ),
        )
        self.executor.critical_file_inventory = lambda alias: (
            inventory if alias == "checker" else (_ for _ in ()).throw(KeyError(alias))
        )
        self.manifest = VerificationEnvironmentManifestV2(
            operating_system="linux",
            architecture="x86_64",
            kernel_release="6.17.0-proofgraph",
            isolation_backend=LocalExecutorV2.isolation_backend,
            executor_interface_digest=local_executor_v2_interface_digest(),
            executor_implementation_digest=LocalExecutorV2.implementation_digest(),
            executor_configuration_digest=self.executor.configuration_digest,
            coordinator_runtime_implementation_digest=(
                verification_runtime_v2_implementation_digest()
            ),
            toolchain_manifest_digest=critical_toolchain_manifest_digest(retained),
            critical_files=retained,
        ).with_digest()

    def compose(self) -> NativeLinuxVerifierCandidateV2:
        with mock.patch(
            "proofgraph.verification_deployment_v2."
            "require_current_verification_environment_v2",
            return_value=self.manifest,
        ):
            return compose_native_linux_verifier_candidate_v2(
                profile_id="linux-x86-64-test",
                profile_version=1,
                executor=self.executor,
                environment_manifest=self.manifest,
                checker_executable_aliases=("checker",),
                qualification_probe_alias="checker",
                validator_registry=self.registry,
                acceptance_policy=self.policy,
                operational_corpus_bundle=self.operational_corpus_bundle,
                additional_component_digests=(digest("reviewed-domain-component"),),
            )

    def test_composition_derives_exact_baseline_profile_without_authority(self) -> None:
        candidate = self.compose()

        candidate.require_valid_digest()
        self.assertEqual(candidate.authority_effect, "none")
        self.assertFalse(candidate.qualification_created)
        self.assertFalse(candidate.approval_created)
        self.assertFalse(candidate.activation_created)
        self.assertFalse(candidate.trust_allowlist_modified)
        self.assertEqual(
            candidate.profile.checker_identity_digests,
            (self.checker_digest,),
        )
        self.assertEqual(
            candidate.profile.validator_registry_digest,
            self.registry.digest,
        )
        self.assertEqual(
            candidate.profile.verification_policy_digest,
            self.policy.digest,
        )
        self.assertEqual(
            set(candidate.profile.critical_component_digests),
            {*candidate.core_component_digests, *candidate.domain_component_digests},
        )
        configuration = candidate.deployment_configuration
        configuration.require_valid_digest()
        self.assertEqual(
            configuration.executor_configuration_digest,
            self.executor.configuration_digest,
        )
        self.assertEqual(
            set(configuration.configuration["executable_bindings"]),
            {"checker"},
        )

    def test_persisted_configuration_is_sufficient_for_exact_reconstruction(self) -> None:
        candidate = self.compose()
        configuration = candidate.deployment_configuration
        rebuilt = SimpleNamespace(
            configuration_bytes=canonical_json_bytes(
                dict(configuration.configuration)
            ),
            configuration_digest=configuration.executor_configuration_digest,
        )
        with (
            mock.patch(
                "proofgraph.verification_deployment_v2.LocalExecutorV2",
                return_value=rebuilt,
            ) as constructor,
            mock.patch(
                "proofgraph.verification_deployment_v2."
                "_deployment_configuration_from_executor",
                return_value=configuration,
            ),
        ):
            observed = reconstruct_native_linux_executor_v2(configuration)
        self.assertIs(observed, rebuilt)
        kwargs = constructor.call_args.kwargs
        self.assertEqual(set(kwargs["executable_bindings"]), {"checker"})
        self.assertEqual(
            kwargs["executable_bindings"]["checker"].path,
            self.checker_path,
        )
        self.assertEqual(
            kwargs["execution_roots"],
            (self.root.resolve(),),
        )

    def test_canonical_round_trip_and_exclusive_file_io(self) -> None:
        candidate = self.compose()
        payload = verifier_candidate_v2_bytes(candidate)
        self.assertEqual(parse_verifier_candidate_v2(payload), candidate)

        target = (self.root / "candidate.json").absolute()
        self.assertEqual(
            write_verifier_candidate_v2(target, candidate),
            target.parent.resolve() / target.name,
        )
        self.assertEqual(target.stat().st_mode & 0o777, 0o400)
        self.assertEqual(read_verifier_candidate_v2(target), candidate)
        with self.assertRaisesRegex(
            VerificationDeploymentV2Error, "already exists"
        ):
            write_verifier_candidate_v2(target, candidate)

    def test_precommit_failure_preserves_unreadable_mode_0600_residue(self) -> None:
        candidate = self.compose()
        target = (self.root / "incomplete-candidate.json").absolute()

        with (
            mock.patch.object(
                publication_v2,
                "durable_sync_v2",
                side_effect=OSError("injected precommit sync failure"),
            ),
            mock.patch.object(
                publication_v2.os,
                "unlink",
                side_effect=AssertionError("candidate publication must never unlink"),
                create=True,
            ),
            self.assertRaisesRegex(
                VerificationDeploymentV2Error,
                "failed before commit.*mode-0600 incomplete target was preserved",
            ),
        ):
            write_verifier_candidate_v2(target, candidate)

        self.assertTrue(target.exists())
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        self.assertEqual(target.read_bytes(), verifier_candidate_v2_bytes(candidate))
        with self.assertRaisesRegex(
            VerificationDeploymentV2Error,
            "trusted-owner mode-0400 single-link",
        ):
            read_verifier_candidate_v2(target)

    def test_postcommit_failure_is_ambiguous_and_target_is_preserved(self) -> None:
        candidate = self.compose()
        target = (self.root / "ambiguous-candidate.json").absolute()
        real_fchmod = publication_v2.os.fchmod
        real_sync = publication_v2.durable_sync_v2
        commit_started = False

        def tracked_fchmod(descriptor: int, mode: int) -> None:
            nonlocal commit_started
            real_fchmod(descriptor, mode)
            if mode == 0o400:
                commit_started = True

        def fail_postcommit_sync(descriptor: int) -> None:
            if commit_started:
                raise OSError("injected postcommit sync failure")
            real_sync(descriptor)

        with (
            mock.patch.object(
                publication_v2.os,
                "fchmod",
                side_effect=tracked_fchmod,
            ),
            mock.patch.object(
                publication_v2,
                "durable_sync_v2",
                side_effect=fail_postcommit_sync,
            ),
            mock.patch.object(
                publication_v2.os,
                "unlink",
                side_effect=AssertionError("candidate publication must never unlink"),
                create=True,
            ),
            self.assertRaisesRegex(
                VerificationDeploymentV2Error,
                "commit outcome is ambiguous.*requires independent verification",
            ),
        ):
            write_verifier_candidate_v2(target, candidate)

        self.assertTrue(target.exists())
        self.assertEqual(target.stat().st_mode & 0o777, 0o400)
        self.assertEqual(target.read_bytes(), verifier_candidate_v2_bytes(candidate))

    def test_reader_accepts_only_committed_single_link_candidates(self) -> None:
        candidate = self.compose()
        target = (self.root / "committed-candidate.json").absolute()
        alias = self.root / "candidate-hardlink.json"
        write_verifier_candidate_v2(target, candidate)
        os.link(target, alias)

        with self.assertRaisesRegex(
            VerificationDeploymentV2Error,
            "trusted-owner mode-0400 single-link",
        ):
            read_verifier_candidate_v2(target)
        alias.unlink()

        target.chmod(0o600)
        with self.assertRaisesRegex(
            VerificationDeploymentV2Error,
            "trusted-owner mode-0400 single-link",
        ):
            read_verifier_candidate_v2(target)

    def test_parser_rejects_noncanonical_and_authority_mutation(self) -> None:
        candidate = self.compose()
        decoded = candidate.to_dict()
        decoded["approval_created"] = True
        hostile = canonical_json_bytes(decoded)
        with self.assertRaises(VerificationDeploymentV2Error):
            parse_verifier_candidate_v2(hostile)
        with self.assertRaises(VerificationDeploymentV2Error):
            parse_verifier_candidate_v2(
                json.dumps(candidate.to_dict(), indent=2).encode("utf-8")
            )

    def test_persisted_native_profile_cannot_substitute_policy_digests(self) -> None:
        candidate = self.compose()
        for field in (
            "isolation_policy_digest",
            "resource_policy_digest",
            "network_policy_digest",
        ):
            forged_profile = replace(
                candidate.profile,
                profile_digest="",
                **{field: digest(f"forged-{field}")},
            ).with_digest()
            with self.assertRaisesRegex(
                SchemaValidationError,
                "differs from the exact deployment environment",
            ):
                replace(candidate, candidate_digest="", profile=forged_profile)

    def test_parser_rejects_excessive_raw_depth_and_serialization_is_bounded(self) -> None:
        with self.assertRaisesRegex(
            VerificationDeploymentV2Error, "depth boundary"
        ):
            parse_verifier_candidate_v2(b"[" * 1024 + b"]" * 1024)
        candidate = self.compose()
        with mock.patch(
            "proofgraph.verification_deployment_v2._MAX_JSON_ITEMS", 1
        ):
            with self.assertRaisesRegex(
                VerificationDeploymentV2Error, "serialized safely"
            ):
                verifier_candidate_v2_bytes(candidate)

    def test_candidate_parent_and_final_path_identity_are_enforced(self) -> None:
        candidate = self.compose()
        shared = self.root / "shared"
        shared.mkdir(mode=0o700)
        shared.chmod(0o777)
        with self.assertRaisesRegex(
            VerificationDeploymentV2Error, "not shared-writable"
        ):
            write_verifier_candidate_v2(
                (shared / "candidate.json").absolute(), candidate
            )

        target = (self.root / "raced-candidate.json").absolute()
        moved = self.root / "original-candidate.json"
        real_fsync = os.fsync
        calls = 0

        def racing_fsync(descriptor: int) -> None:
            nonlocal calls
            calls += 1
            if calls == 3:
                target.rename(moved)
                target.write_bytes(b"replacement")
            real_fsync(descriptor)

        with mock.patch(
            "proofgraph.verification_deployment_v2.os.fsync",
            side_effect=racing_fsync,
        ):
            with self.assertRaisesRegex(
                VerificationDeploymentV2Error, "commit outcome is ambiguous"
            ):
                write_verifier_candidate_v2(target, candidate)
        self.assertEqual(target.read_bytes(), b"replacement")

    def test_parent_substitution_preserves_incomplete_candidate(self) -> None:
        candidate = self.compose()
        publication_parent = self.root / "publication-parent"
        publication_parent.mkdir(mode=0o700)
        moved_parent = self.root / "original-publication-parent"
        target = (publication_parent / "candidate.json").absolute()
        real_sync = publication_v2.durable_sync_v2
        calls = 0

        def substitute_after_initial_sync(descriptor: int) -> None:
            nonlocal calls
            real_sync(descriptor)
            calls += 1
            if calls == 1:
                publication_parent.rename(moved_parent)
                publication_parent.mkdir(mode=0o700)

        with mock.patch.object(
            publication_v2,
            "durable_sync_v2",
            side_effect=substitute_after_initial_sync,
        ):
            with self.assertRaisesRegex(
                VerificationDeploymentV2Error,
                "failed before commit.*mode-0600 incomplete target was preserved",
            ):
                write_verifier_candidate_v2(target, candidate)

        residue = moved_parent / target.name
        self.assertTrue(residue.exists())
        self.assertEqual(residue.stat().st_mode & 0o777, 0o600)
        self.assertFalse(target.exists())

    def test_reader_rejects_extended_acl_custody_failure(self) -> None:
        candidate = self.compose()
        target = (self.root / "acl-candidate.json").absolute()
        write_verifier_candidate_v2(target, candidate)

        def reject_file_acl(_descriptor: int, *, label: str) -> None:
            if label == "verifier candidate":
                raise OSError("injected extended ACL")

        with mock.patch(
            "proofgraph.verification_deployment_v2."
            "require_no_extended_darwin_acl_v2",
            side_effect=reject_file_acl,
        ):
            with self.assertRaisesRegex(
                VerificationDeploymentV2Error,
                "cannot be read safely",
            ):
                read_verifier_candidate_v2(target)

    def test_reader_cleanup_failure_does_not_mask_custody_error(self) -> None:
        candidate = self.compose()
        target = (self.root / "incomplete-candidate.json").absolute()
        write_verifier_candidate_v2(target, candidate)
        real_close = os.close

        def close_then_report(descriptor: int) -> None:
            real_close(descriptor)
            raise OSError("injected read-only close failure")

        with mock.patch.object(
            deployment_v2.os,
            "close",
            side_effect=close_then_report,
        ):
            self.assertEqual(read_verifier_candidate_v2(target), candidate)

        target.chmod(0o600)
        with mock.patch.object(
            deployment_v2.os,
            "close",
            side_effect=close_then_report,
        ), self.assertRaisesRegex(
            VerificationDeploymentV2Error,
            "mode-0400",
        ):
            read_verifier_candidate_v2(target)

    def test_reader_rejects_name_substitution_during_parse(self) -> None:
        candidate = self.compose()
        target = (self.root / "read-race.json").absolute()
        moved = self.root / "read-race-original.json"
        write_verifier_candidate_v2(target, candidate)
        original_parse = parse_verifier_candidate_v2

        def swapping_parse(payload: bytes):
            parsed = original_parse(payload)
            target.rename(moved)
            target.write_bytes(payload)
            target.chmod(0o400)
            return parsed

        with mock.patch(
            "proofgraph.verification_deployment_v2.parse_verifier_candidate_v2",
            side_effect=swapping_parse,
        ):
            with self.assertRaisesRegex(
                VerificationDeploymentV2Error, "changed while being parsed"
            ):
                read_verifier_candidate_v2(target)

    def test_read_only_inspection_tool_surfaces_non_authority_and_review_gate(self) -> None:
        candidate = self.compose()
        target = (self.root / "inspect-candidate.json").absolute()
        write_verifier_candidate_v2(target, candidate)
        repository = Path(__file__).resolve().parents[1]
        completed = subprocess.run(
            (
                sys.executable,
                (repository / "tools/inspect_proofgraph_verifier_v2.py").as_posix(),
                "candidate",
                target.as_posix(),
            ),
            cwd=repository,
            env={"PYTHONPATH": (repository / "src").as_posix()},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=10,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        summary = json.loads(completed.stdout.decode("utf-8"))
        self.assertEqual(summary["candidate_digest"], candidate.candidate_digest)
        self.assertEqual(summary["authority_effect"], "none")
        self.assertFalse(summary["critical_closure_completeness_proven"])
        self.assertTrue(summary["critical_closure_review_required"])
        self.assertFalse(summary["qualification_created"])
        self.assertFalse(summary["approval_created"])
        self.assertFalse(summary["activation_created"])
        self.assertEqual(
            summary["resource_policy_digest"], candidate.profile.resource_policy_digest
        )
        self.assertEqual(
            canonical_json_bytes(summary["deployment_configuration"]),
            canonical_json_bytes(candidate.deployment_configuration.configuration),
        )
        self.assertEqual(len(summary["critical_files"]), 3)

    def test_qualification_wrapper_recomposes_before_running(self) -> None:
        candidate = self.compose()
        fake_bundle = mock.create_autospec(
            VerificationQualificationBundleV2,
            instance=True,
        )
        fake_operational_bundle = object()
        fake_archive = object()
        with (
            mock.patch(
                "proofgraph.verification_deployment_v2."
                "require_current_verification_environment_v2",
                return_value=self.manifest,
            ),
            mock.patch(
                "proofgraph.verification_deployment_v2."
                "run_operational_qualification_v2",
                return_value=fake_operational_bundle,
            ) as run_operational,
            mock.patch(
                "proofgraph.verification_deployment_v2."
                "run_verification_qualification_v2",
                return_value=fake_bundle,
            ) as run,
            mock.patch(
                "proofgraph.verification_deployment_v2."
                "export_qualification_bundle_archive_v2",
                return_value=fake_archive,
            ) as export,
        ):
            result = run_and_export_native_linux_qualification_evidence_v2(
                candidate=candidate,
                executor=self.executor,
                qualification_root=self.root,
                operational_corpus_bundle=self.operational_corpus_bundle,
            )
        self.assertIs(result, fake_archive)
        run_operational.assert_called_once()
        run.assert_called_once()
        self.assertIs(
            run.call_args.kwargs["operational_qualification_bundle"],
            fake_operational_bundle,
        )
        export.assert_called_once_with(fake_bundle)

        self.executor._configuration_digest = digest("drifted-configuration")
        with (
            mock.patch(
                "proofgraph.verification_deployment_v2."
                "require_current_verification_environment_v2",
                return_value=self.manifest,
            ),
            mock.patch(
                "proofgraph.verification_deployment_v2."
                "run_verification_qualification_v2"
            ) as forbidden,
        ):
            with self.assertRaises(VerificationDeploymentV2Error):
                run_and_export_native_linux_qualification_evidence_v2(
                    candidate=candidate,
                    executor=self.executor,
                    qualification_root=self.root,
                    operational_corpus_bundle=self.operational_corpus_bundle,
                )
        forbidden.assert_not_called()


class MacHostedLinuxVMCandidateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.executor_policy = LocalExecutorV2Policy(
            max_stdout_bytes=64,
            max_stderr_bytes=64,
            max_output_file_bytes=64,
            max_aggregate_output_bytes=128,
            max_output_entries=8,
            max_output_depth=4,
            max_timeout_seconds=30,
            min_memory_bytes=64 * 1024 * 1024,
            max_memory_bytes=1024 * 1024 * 1024,
            open_files=32,
            max_input_paths=8,
            max_read_tree_entries=64,
            max_read_tree_depth=8,
            max_read_tree_path_bytes=4096,
            max_command_parts=16,
            max_command_bytes=4096,
            max_environment_keys=16,
            max_environment_bytes=4096,
            max_path_bytes=4096,
        )
        self.probe_digest = digest("vm-probe")
        self.checker_digest = digest("vm-checker")
        (
            self.policy,
            self.registry,
            self.operational_corpus_bundle,
            self.validator_command,
        ) = operational_contract(
            executable_alias="verify",
            executable_digest=self.checker_digest,
        )
        self.configuration_digest = digest("vm-executor-configuration")
        probe_driver = mac_hosted_linux_vm_qualification_probe_driver_bytes_v2()
        critical = tuple(
            sorted(
                (
                    critical_file(
                        role="qualification-probe",
                        path="/usr/lib/proofgraph/qualify",
                        content_digest=self.probe_digest,
                        inode=1,
                        executable=True,
                    ),
                    critical_file(
                        role="qualification-probe-driver",
                        path=MAC_VM_QUALIFICATION_PROBE_DRIVER_PATH,
                        content_digest=sha256_digest(probe_driver),
                        inode=2,
                        executable=False,
                        size_bytes=len(probe_driver),
                    ),
                    critical_file(
                        role="checker",
                        path="/usr/lib/proofgraph/verify",
                        content_digest=self.checker_digest,
                        inode=3,
                        executable=True,
                    ),
                ),
                key=lambda item: (item.role, item.absolute_path),
            )
        )
        self.environment = VerificationEnvironmentManifestV2(
            operating_system="linux",
            architecture="aarch64",
            kernel_release="6.17.0-proofgraph",
            isolation_backend=LocalExecutorV2Arm64.isolation_backend,
            executor_interface_digest=local_executor_v2_interface_digest(),
            executor_implementation_digest=LocalExecutorV2Arm64.implementation_digest(),
            executor_configuration_digest=self.configuration_digest,
            coordinator_runtime_implementation_digest=guest_agent_implementation_digest(),
            toolchain_manifest_digest=critical_toolchain_manifest_digest(critical),
            critical_files=critical,
        ).with_digest()
        qualification = mac_hosted_linux_vm_qualification_command_specs_v2(
            executable_alias="qualify",
            executor_policy=self.executor_policy,
        )
        validation = LinuxVerifierVMCommandSpec(
            stage=VerifierVMRunStage.VALIDATION,
            command=("verify", "input.bin"),
            declared_environment={"LEAN_NUM_THREADS": "1"},
            validator_command_spec_digest=self.validator_command.digest,
        ).with_digest()
        timeout = LinuxVerifierVMCommandSpec(
            stage=VerifierVMRunStage.QUALIFICATION_PROBE,
            command=("verify", "timeout_control.py"),
            declared_environment={},
        ).with_digest()
        registry = LinuxVerifierVMCommandRegistry(
            commands=tuple(
                sorted(
                    (*qualification, validation, timeout),
                    key=lambda item: item.command_spec_digest,
                )
            )
        ).with_digest()
        self.bootstrap = LinuxVerifierVMGuestBootstrap(
            architecture="aarch64",
            command_registry=registry,
            environment_manifest=self.environment,
            expected_executor_configuration_digest=self.configuration_digest,
            executable_bindings=(
                LinuxVerifierVMExecutableBootstrap(
                    alias="qualify",
                    path="/usr/lib/proofgraph/qualify",
                    digest=self.probe_digest,
                    runtime_read_paths=(MAC_VM_QUALIFICATION_PROBE_DRIVER_PATH,),
                ),
                LinuxVerifierVMExecutableBootstrap(
                    alias="verify",
                    path="/usr/lib/proofgraph/verify",
                    digest=self.checker_digest,
                    runtime_read_paths=(),
                ),
            ),
            system_read_paths=(),
            execution_roots=("/run/proofgraph",),
            scratch_root="/run/proofgraph",
            executor_policy=asdict(self.executor_policy),
            guest_port=4050,
        ).with_digest()
        self.image = LinuxVerifierVMImageManifest(
            host_operating_system="darwin",
            guest_operating_system="linux",
            linux_distribution="ubuntu",
            linux_release="26.04",
            kernel_release=self.environment.kernel_release,
            host_architecture="arm64",
            architecture="aarch64",
            virtualization_backend=APPLE_VIRTUALIZATION_BACKEND,
            management_transport=VIRTIO_SOCKET_TRANSPORT,
            image_build_recipe_digest=digest("image-recipe"),
            init_lifecycle_digest=digest("init-lifecycle"),
            vm_runner_implementation_digest=digest("swift-runner-source"),
            vm_runner_executable_digest=digest("swift-runner-executable"),
            kernel_image_digest=digest("kernel"),
            initial_ramdisk_digest=digest("ramdisk"),
            root_filesystem_digest=digest("rootfs"),
            guest_agent_implementation_digest=guest_agent_implementation_digest(),
            executor_implementation_digest=LocalExecutorV2Arm64.implementation_digest(),
            executor_configuration_digest=self.configuration_digest,
            runtime_manifest_digest=self.bootstrap.bootstrap_digest,
            environment_manifest_digest=self.environment.environment_manifest_digest,
            toolchain_manifest_digest=self.environment.toolchain_manifest_digest,
            command_registry_digest=registry.command_registry_digest,
            guest_port=self.bootstrap.guest_port,
            kernel_command_line=LINUX_VERIFIER_VM_KERNEL_COMMAND_LINE,
            virtual_cpu_count=2,
            memory_bytes=4 * 1024 * 1024 * 1024,
            scratch_disk_bytes=256 * 1024 * 1024,
            root_filesystem_read_only=True,
            disposable_scratch=True,
            network_device_present=False,
            directory_sharing_device_present=False,
            rosetta_enabled=False,
            snapshot_resume_enabled=False,
        ).with_digest()
        self.adapter = object.__new__(MacOSLinuxVerifierVMHostAdapter)
        self.adapter.image_manifest = self.image
        self.adapter.maximum_response_bytes = MAX_VM_PROTOCOL_RESPONSE_BYTES
        self.adapter.guest_port = self.image.guest_port
        self.adapter.kernel_command_line = self.image.kernel_command_line
        self.adapter.adapter_implementation_digest = digest("host-adapter")
        host_uid = 1000
        host_gid = 20
        host_filesystem_id = 9

        def host_directory_identity(
            path: str,
            inode: int,
            *,
            owner: int = 0,
            group: int = 0,
            mode: int = 0o040755,
        ):
            return {
                "path": path,
                "device": 9,
                "inode": inode,
                "mode": mode,
                "owner": owner,
                "group": group,
                "filesystem_id": host_filesystem_id,
            }

        def host_parent_chain(path: str):
            parent = Path(path).parent
            parents: list[Path] = []
            while True:
                parents.append(parent)
                if parent == parent.parent:
                    break
                parent = parent.parent
            return [
                host_directory_identity(item.as_posix(), 100 + index)
                for index, item in enumerate(reversed(parents))
            ]

        def host_file_identity(path: str, payload_digest: str, inode: int, mode: int):
            return {
                "path": path,
                "digest": payload_digest,
                "device": 9,
                "inode": inode,
                "mode": mode,
                "owner": host_uid,
                "group": host_gid,
                "link_count": 1,
                "size": 64,
                "mtime_ns": 10,
                "ctime_ns": 11,
                "filesystem_id": host_filesystem_id,
                "parent_chain": host_parent_chain(path),
            }

        host_configuration = {
            "schema_version": 1,
            "profile": MACOS_LINUX_VERIFIER_VM_HOST_CONFIGURATION_PROFILE,
            "authority_effect": "none",
            "qualification_created": False,
            "closure_created": False,
            "authoritative_status_created": False,
            "image_manifest_digest": self.image.manifest_digest,
            "environment_manifest_digest": self.image.environment_manifest_digest,
            "toolchain_manifest_digest": self.image.toolchain_manifest_digest,
            "darwin_host_identity": {
                "operating_system": "darwin",
                "architecture": "arm64",
                "kernel_release": "25.0.0",
                "product_version": "26.0",
                "build_version": "25A000",
            },
            "host_containment": {
                "profile": MACOS_LINUX_VERIFIER_VM_HOST_CONTAINMENT_PROFILE,
                "credential_identity": {
                    "real_uid": host_uid,
                    "effective_uid": host_uid,
                    "real_gid": host_gid,
                    "effective_gid": host_gid,
                },
                "filesystem_identity_source": (
                    MACOS_LINUX_VERIFIER_VM_FILESYSTEM_IDENTITY_SOURCE
                ),
                "temporary_parent_policy": (
                    MACOS_LINUX_VERIFIER_VM_TEMPORARY_PARENT_POLICY
                ),
                "artifact_custody_policy": (
                    MACOS_LINUX_VERIFIER_VM_ARTIFACT_CUSTODY_POLICY
                ),
                "same_uid_process_policy": (
                    MACOS_LINUX_VERIFIER_VM_SAME_UID_PROCESS_POLICY
                ),
                "dedicated_account_credential_custody": (
                    "external-evidence-required"
                ),
                "adapter_package_custody": "external-evidence-required",
            },
            "adapter_implementation": host_file_identity(
                "/qualified/proofgraph/verifier_vm_runner.py",
                self.adapter.adapter_implementation_digest,
                10,
                0o100400,
            ),
            "runner": host_file_identity(
                "/qualified/bin/verifier-vm-runner",
                self.image.vm_runner_executable_digest,
                11,
                0o100500,
            ),
            "kernel": host_file_identity(
                "/qualified/share/kernel",
                self.image.kernel_image_digest,
                12,
                0o100400,
            ),
            "initial_ramdisk": host_file_identity(
                "/qualified/share/initramfs",
                self.image.initial_ramdisk_digest,
                13,
                0o100400,
            ),
            "root_filesystem": host_file_identity(
                "/qualified/share/rootfs",
                self.image.root_filesystem_digest,
                14,
                0o100400,
            ),
            "temporary_parent": {
                "path": "/private/proofgraph-tmp",
                "device": 9,
                "inode": 15,
                "mode": 0o040700,
                "owner": host_uid,
                "group": host_gid,
                "filesystem_id": host_filesystem_id,
                "parent_chain": host_parent_chain(
                    "/private/proofgraph-tmp"
                ),
            },
            "guest_port": self.image.guest_port,
            "kernel_command_line": self.image.kernel_command_line,
            "vm_memory_bytes": self.image.memory_bytes,
            "maximum_response_bytes": MAX_VM_PROTOCOL_RESPONSE_BYTES,
            "runner_startup_timeout_seconds": (
                MACOS_LINUX_VERIFIER_VM_RUNNER_STARTUP_TIMEOUT_SECONDS
            ),
            "runner_response_grace_seconds": (
                MACOS_LINUX_VERIFIER_VM_RUNNER_RESPONSE_GRACE_SECONDS
            ),
            "runner_cleanup_grace_seconds": (
                MACOS_LINUX_VERIFIER_VM_RUNNER_CLEANUP_GRACE_SECONDS
            ),
            "runner_process_containment": (
                "hard-rlimit-nproc-zero-and-same-uid-process-exclusion"
            ),
            "runner_profile": MACOS_LINUX_VERIFIER_VM_RUNNER_PROFILE,
        }
        self.adapter.configuration_bytes = canonical_json_bytes(host_configuration)
        self.adapter.configuration_digest = sha256_digest(
            self.adapter.configuration_bytes
        )
        self.adapter._require_stable_configuration = lambda: None
        self.build_review = SimpleNamespace(
            bundle_digest=digest("vm-build-review-bundle"),
            image_manifest_digest=self.image.manifest_digest,
        )

    def compose(self) -> MacHostedLinuxVMVerifierCandidateV2:
        with mock.patch(
            "proofgraph.verification_deployment_v2._require_build_review_bundle",
            return_value=self.build_review,
        ):
            return compose_mac_hosted_linux_vm_verifier_candidate_v2(
                profile_id="darwin-arm64-linux-vm-test",
                profile_version=1,
                host_adapter=self.adapter,
                guest_bootstrap=self.bootstrap,
                build_review_bundle=self.build_review,
                qualification_probe_alias="qualify",
                qualification_memory_bytes=128 * 1024 * 1024,
                validator_registry=self.registry,
                acceptance_policy=self.policy,
                operational_corpus_bundle=self.operational_corpus_bundle,
            )

    def test_mac_candidate_binds_host_image_guest_and_is_round_trippable(self) -> None:
        candidate = self.compose()

        candidate.require_valid_digest()
        self.assertEqual(
            candidate.host_configuration_digest,
            self.adapter.configuration_digest,
        )
        self.assertEqual(candidate.image_manifest, self.image)
        self.assertEqual(candidate.guest_bootstrap, self.bootstrap)
        self.assertEqual(
            candidate.build_review_bundle_digest,
            self.build_review.bundle_digest,
        )
        self.assertEqual(candidate.profile.checker_identity_digests, (self.checker_digest,))
        self.assertEqual(
            candidate.profile.runner_implementation_digest,
            mac_hosted_linux_verifier_runtime_v2_implementation_digest(),
        )
        self.assertEqual(
            parse_verifier_candidate_v2(verifier_candidate_v2_bytes(candidate)),
            candidate,
        )

    def test_mac_candidate_rejects_qualification_memory_inside_reserved_overhead(
        self,
    ) -> None:
        candidate = self.compose()
        above_target_ceiling = (
            candidate.image_manifest.memory_bytes
            - MAX_VM_PROTOCOL_GUEST_OVERHEAD_BYTES
            + 1024 * 1024
        )

        with self.assertRaisesRegex(
            SchemaValidationError, "fixed guest protocol overhead"
        ):
            replace(
                candidate,
                candidate_digest="",
                qualification_memory_bytes=above_target_ceiling,
            )

    def test_mac_candidate_rejects_host_and_runtime_substitution(self) -> None:
        candidate = self.compose()
        changed_host = json.loads(
            canonical_json_bytes(dict(candidate.host_configuration)).decode("utf-8")
        )
        changed_host["adapter_implementation"]["digest"] = digest(
            "substituted-host-adapter"
        )
        with self.assertRaisesRegex(
            SchemaValidationError, "mandatory Mac/VM runtime components"
        ):
            replace(
                candidate,
                candidate_digest="",
                host_configuration=changed_host,
                host_configuration_digest=sha256_digest(
                    canonical_json_bytes(changed_host)
                ),
            )

        substituted_runner = digest("substituted-mac-runtime")
        old_runner = candidate.profile.runner_implementation_digest
        changed_core = tuple(
            sorted(
                {
                    *(item for item in candidate.core_component_digests if item != old_runner),
                    substituted_runner,
                }
            )
        )
        changed_profile = replace(
            candidate.profile,
            profile_digest="",
            runner_implementation_digest=substituted_runner,
            critical_component_digests=tuple(
                sorted({*changed_core, *candidate.domain_component_digests})
            ),
        ).with_digest()
        with self.assertRaisesRegex(
            SchemaValidationError, "runner_implementation_digest"
        ):
            replace(
                candidate,
                candidate_digest="",
                profile=changed_profile,
                core_component_digests=changed_core,
            )

    def test_mac_candidate_rejects_weakened_host_containment_facts(self) -> None:
        candidate = self.compose()

        def changed_configuration():
            return json.loads(
                canonical_json_bytes(dict(candidate.host_configuration)).decode(
                    "utf-8"
                )
            )

        mutations = {
            "old-host-profile": lambda host: host.__setitem__(
                "profile",
                "proofgraph.macos-linux-verifier-vm-host-configuration/1",
            ),
            "root-credential": lambda host: host["host_containment"][
                "credential_identity"
            ].__setitem__("effective_uid", 0),
            "weakened-process-policy": lambda host: host[
                "host_containment"
            ].__setitem__("same_uid_process_policy", "none"),
            "weakened-artifact-custody-policy": lambda host: host[
                "host_containment"
            ].__setitem__(
                "artifact_custody_policy",
                "symlink-free-root-or-current-euid-owned-no-group-world-write",
            ),
            "missing-adapter-package-custody": lambda host: host[
                "host_containment"
            ].pop("adapter_package_custody"),
            "shared-temporary-parent": lambda host: host[
                "temporary_parent"
            ].__setitem__("mode", 0o041777),
            "untrusted-parent-owner": lambda host: host["runner"][
                "parent_chain"
            ][-1].__setitem__("owner", 2000),
            "writable-parent": lambda host: host["kernel"]["parent_chain"][
                -1
            ].__setitem__("mode", 0o040775),
            "filesystem-substitution": lambda host: host[
                "root_filesystem"
            ].__setitem__("filesystem_id", 10),
        }
        for label, mutate in mutations.items():
            with self.subTest(case=label):
                changed = changed_configuration()
                mutate(changed)
                with self.assertRaises(SchemaValidationError):
                    replace(
                        candidate,
                        candidate_digest="",
                        host_configuration=changed,
                        host_configuration_digest=sha256_digest(
                            canonical_json_bytes(changed)
                        ),
                    )

    def test_mac_qualification_rejects_host_configuration_drift_before_run(self) -> None:
        candidate = self.compose()
        changed = json.loads(self.adapter.configuration_bytes.decode("utf-8"))
        changed["darwin_host_identity"]["build_version"] = "25A001"
        self.adapter.configuration_bytes = canonical_json_bytes(changed)
        self.adapter.configuration_digest = sha256_digest(
            self.adapter.configuration_bytes
        )
        with (
            mock.patch(
                "proofgraph.verification_deployment_v2."
                "_require_build_review_bundle",
                return_value=self.build_review,
            ),
            mock.patch(
                "proofgraph.verification_deployment_v2."
                "run_mac_hosted_linux_vm_qualification_v2"
            ) as forbidden,
        ):
            with self.assertRaisesRegex(
                VerificationDeploymentV2Error, "differs from the frozen candidate"
            ):
                run_and_export_mac_hosted_linux_vm_qualification_evidence_v2(
                    candidate=candidate,
                    host_adapter=self.adapter,
                    build_review_bundle=self.build_review,
                    operational_corpus_bundle=self.operational_corpus_bundle,
                )
        forbidden.assert_not_called()


if __name__ == "__main__":
    unittest.main()
