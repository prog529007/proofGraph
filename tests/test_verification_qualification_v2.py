from __future__ import annotations

from dataclasses import replace
import fcntl
import os
from pathlib import Path
from types import SimpleNamespace
import json
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.executor_v2 import (
    ExecutableBindingV2,
    ExecutorCriticalFileV2,
    LINUX_V2_CPU_LIMIT_SEMANTICS,
    LINUX_V2_CPU_HARD_LIMIT_EXIT_CODE,
    LINUX_V2_CPU_WALL_MARGIN_SECONDS,
    LocalExecutorV2,
    LocalExecutorV2Arm64,
    LocalExecutorV2Arm64CapabilityReport,
    LocalExecutorV2CapabilityReport,
    LocalExecutorV2Policy,
    local_executor_v2_cpu_limit_seconds,
)
from proofgraph.interfaces import ExecutionResult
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
from proofgraph.verification_authority import (
    BASELINE_VERIFIER_CAPABILITIES,
    HIGH_ASSURANCE_VERIFIER_CAPABILITIES,
    VerifierAssuranceTier,
    VerifierOperatingSystem,
    VerifierProfileV2,
    VerifierQualificationV2,
)
from proofgraph.verification_environment_v2 import (
    CriticalToolchainFileV2,
    VerificationEnvironmentManifestV2,
    VerificationEnvironmentV2Error,
    critical_toolchain_manifest_digest,
)
from proofgraph.verification_execution_v2 import (
    VALIDATOR_RESULT_RECORD_V2,
    VERIFICATION_EXECUTION_GENERATION_V2,
)
from proofgraph.verification_operational_qualification_v2 import (
    OperationalInputSourceV2,
    OperationalQualificationCaseKindV2,
    OperationalQualificationCaseV2,
    OperationalQualificationCorpusBundleV2,
    OperationalQualificationCorpusV2,
    OperationalQualificationInputV2,
    OperationalSemanticOutcomeV2,
    run_operational_qualification_v2,
)
from proofgraph.verification_qualification_v2 import (
    QualificationEvidenceBlobV2,
    QualificationProbeEvidenceV2,
    QualificationStructuralEvidenceV2,
    VerificationQualificationBundleV2,
    VerificationQualificationReportV2,
    VerificationQualificationV2Error,
    require_harness_issued_qualification_bundle_v2,
    review_qualification_bundle_v2,
    run_verification_qualification_v2,
)
from proofgraph.verification_runtime_v2 import (
    local_linux_v2_isolation_policy_digest,
    local_linux_v2_network_policy_digest,
    local_linux_v2_required_profile_component_digests,
    local_linux_v2_resource_policy_digest,
    local_executor_v2_interface_digest,
    verification_runtime_v2_implementation_digest,
)
import proofgraph.verification_qualification_v2 as qualification_v2


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class VerificationQualificationV2Fixture(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "qualification"
        self.root.mkdir(mode=0o700)
        self.root.chmod(0o700)
        self.probe_digest = digest("qualified-python")
        self.binding_path = Path("/qualified/toolchain/python3.14")
        critical = CriticalToolchainFileV2(
            role="checker.python",
            absolute_path=self.binding_path.as_posix(),
            content_digest=self.probe_digest,
            size_bytes=1234,
            mode=0o555,
            owner_uid=1000,
            owner_gid=1000,
            device=7,
            inode=11,
            link_count=1,
            mtime_ns=100,
            ctime_ns=101,
            executable=True,
        )
        toolchain_digest = critical_toolchain_manifest_digest((critical,))
        self.configuration_digest = digest("executor-configuration")
        self.executor = object.__new__(LocalExecutorV2)
        self.executor.policy = LocalExecutorV2Policy(
            max_stdout_bytes=128,
            max_stderr_bytes=127,
            max_output_file_bytes=64,
            max_aggregate_output_bytes=128,
            max_timeout_seconds=3,
        )
        self.executor._configuration_digest = self.configuration_digest
        self.executor._execution_roots = (SimpleNamespace(path=self.root.resolve()),)
        binding = ExecutableBindingV2(
            path=self.binding_path,
            digest=self.probe_digest,
        )
        self.executor._bindings = {
            "qualification-python": (
                binding,
                SimpleNamespace(digest=self.probe_digest),
                (),
                (),
            )
        }
        self.executor.critical_file_inventory = lambda _alias: (
            ExecutorCriticalFileV2(
                path=self.binding_path,
                digest=self.probe_digest,
                executable=True,
                execute_permitted=True,
            ),
        )
        self.capability_report = LocalExecutorV2CapabilityReport(
            machine="x86_64",
            kernel_release="6.12.0-proofgraph",
            landlock_abi=6,
            libseccomp_argument_filtering=True,
            seccomp_filter_probe_passed=True,
            descriptor_execve=True,
            known_qemu_user_indicators_absent=True,
            stable_unprivileged_identity=True,
            capability_sets_empty=True,
        )
        self.executor.capability_report = lambda: self.capability_report
        self.executor._require_sealed_configuration = lambda: None
        self.failed_action: str | None = None
        self.requests = []
        self.executor.execute = self._execute

        self.manifest = VerificationEnvironmentManifestV2(
            operating_system="linux",
            architecture="x86_64",
            kernel_release="6.12.0-proofgraph",
            isolation_backend=LocalExecutorV2.isolation_backend,
            executor_interface_digest=local_executor_v2_interface_digest(),
            executor_implementation_digest=LocalExecutorV2.implementation_digest(),
            executor_configuration_digest=self.configuration_digest,
            coordinator_runtime_implementation_digest=(
                verification_runtime_v2_implementation_digest()
            ),
            toolchain_manifest_digest=toolchain_digest,
            critical_files=(critical,),
        ).with_digest()
        self.operational_subject_digest = digest("operational-subject")
        self.operational_command_spec = ValidatorCommandSpec(
            stage="artifact_binding",
            stage_implementation_digest=digest("operational-stage"),
            stage_toolchain_digest=digest("operational-stage-toolchain"),
            executable_alias="qualification-python",
            executable_digest=self.probe_digest,
            argv_template=("qualification-python", "{artifact_payload}"),
            input_layout={
                "artifact_envelope": "artifact.json",
                "artifact_payload": "input.bin",
            },
            fixed_input_digests={},
            dynamic_input_roles=("artifact_envelope", "artifact_payload"),
            required_upstream_bindings={},
            passive_input_roles=("artifact_envelope",),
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
        self.operational_workflow = ValidatorWorkflowSpec(
            validator_digest=digest("operational-validator"),
            toolchain_digest=digest("operational-validator-toolchain"),
            command_spec_digests=(self.operational_command_spec.digest,),
        ).with_digest()
        self.registry = ValidatorRegistry(
            validator_entries=(
                ValidatorEntry(
                    capability="tests.operational",
                    validator_digest=self.operational_workflow.validator_digest,
                    implementation_digest=self.operational_workflow.digest,
                    toolchain_digest=self.operational_workflow.toolchain_digest,
                    supported_trust_classification=(
                        TrustClassification.EXTERNAL_CHECKED
                    ),
                ),
            ),
            reproducer_entries=(),
        ).with_digest()
        self.acceptance_policy = AcceptancePolicy(
            version="qualification-operational-test/1",
            validator_registry_digest=self.registry.digest,
            required_validation_capabilities=("tests.operational",),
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
            profile_id="proofgraph-linux-v2",
            profile_version=2,
            assurance_tier=VerifierAssuranceTier.BASELINE,
            operating_system=VerifierOperatingSystem.LINUX,
            architecture="x86_64",
            isolation_backend=LocalExecutorV2.isolation_backend,
            executor_interface_digest=local_executor_v2_interface_digest(),
            executor_implementation_digest=LocalExecutorV2.implementation_digest(),
            runner_implementation_digest=verification_runtime_v2_implementation_digest(),
            critical_component_digests=tuple(
                sorted(
                    {
                        digest("critical-component"),
                        *local_linux_v2_required_profile_component_digests(
                            self.executor
                        ),
                    }
                )
            ),
            toolchain_manifest_digest=toolchain_digest,
            checker_identity_digests=(self.probe_digest,),
            validator_registry_digest=self.registry.digest,
            verification_policy_digest=self.acceptance_policy.digest,
            isolation_policy_digest=local_linux_v2_isolation_policy_digest(
                self.executor
            ),
            resource_policy_digest=local_linux_v2_resource_policy_digest(
                self.executor
            ),
            network_policy_digest=local_linux_v2_network_policy_digest(
                self.executor
            ),
            required_capabilities=BASELINE_VERIFIER_CAPABILITIES,
        ).with_digest()
        operational_blobs: dict[str, QualificationEvidenceBlobV2] = {}

        def retained(payload: bytes) -> str:
            blob = QualificationEvidenceBlobV2.capture(payload)
            operational_blobs[blob.payload_digest] = blob
            return blob.payload_digest

        cases = []
        for kind, payload, outcome, semantic in (
            (
                OperationalQualificationCaseKindV2.ACCEPTED,
                b"accept",
                OperationalSemanticOutcomeV2.ACCEPTED_TRUE,
                retained(canonical_json_bytes(True)),
            ),
            (
                OperationalQualificationCaseKindV2.ORDINARY_REJECTED,
                b"reject",
                OperationalSemanticOutcomeV2.REJECTED_FALSE,
                retained(canonical_json_bytes(False)),
            ),
            (
                OperationalQualificationCaseKindV2.MALFORMED_FAIL_CLOSED,
                b"malformed",
                OperationalSemanticOutcomeV2.DECODER_REJECTED,
                None,
            ),
        ):
            inputs = (
                OperationalQualificationInputV2(
                    role="artifact_envelope",
                    relative_path="artifact.json",
                    source=OperationalInputSourceV2.DYNAMIC,
                    payload_digest=retained(b"{}"),
                    size_bytes=2,
                ),
                OperationalQualificationInputV2(
                    role="artifact_payload",
                    relative_path="input.bin",
                    source=OperationalInputSourceV2.DYNAMIC,
                    payload_digest=retained(payload),
                    size_bytes=len(payload),
                ),
            )
            cases.append(
                OperationalQualificationCaseV2(
                    case_id=f"artifact-binding.{kind.value}",
                    case_kind=kind,
                    workflow_spec_digest=self.operational_workflow.digest,
                    command_spec_digest=self.operational_command_spec.digest,
                    subject_digest=self.operational_subject_digest,
                    inputs=inputs,
                    expected_exit_code=0,
                    expected_exit_status="succeeded",
                    expected_timed_out=False,
                    expected_semantic_outcome=outcome,
                    expected_semantic_result_blob_digest=semantic,
                ).with_digest()
            )
        cases.sort(
            key=lambda item: (
                item.workflow_spec_digest,
                item.command_spec_digest,
                item.case_kind.value,
            )
        )
        self.operational_corpus = OperationalQualificationCorpusV2(
            validator_registry=self.registry,
            acceptance_policy=self.acceptance_policy,
            workflow_specs=(self.operational_workflow,),
            command_specs=(self.operational_command_spec,),
            reproduction_only_checker_bindings={},
            cases=tuple(cases),
            timeout_control_executable_alias="qualification-python",
            timeout_control_executable_digest=self.probe_digest,
            timeout_control_argv_template=(
                "qualification-python",
                "{timeout_driver}",
            ),
            timeout_control_seconds=1,
            timeout_control_memory_bytes=64 * 1024 * 1024,
        ).with_digest()
        self.operational_corpus_bundle = OperationalQualificationCorpusBundleV2(
            corpus=self.operational_corpus,
            blobs=tuple(
                operational_blobs[digest_]
                for digest_ in sorted(operational_blobs)
            ),
        )
        self.operational_bundle = self._make_operational_bundle(
            profile=self.profile,
            manifest=self.manifest,
            executor=self.executor,
        )
        self.requests.clear()

    def _make_operational_bundle(self, *, profile, manifest, executor):
        with (
            patch.object(
                type(executor),
                "capability_report",
                return_value=executor.capability_report(),
            ),
            patch(
                "proofgraph.verification_operational_qualification_v2."
                "require_current_verification_environment_v2",
                return_value=manifest,
            ),
        ):
            return run_operational_qualification_v2(
                corpus_bundle=self.operational_corpus_bundle,
                profile=profile,
                environment_manifest=manifest,
                executor=executor,
                qualification_root=self.root,
            )

    def _execute(self, request):
        self.requests.append(request)
        if request.node_spec_digest == self.operational_corpus.corpus_digest:
            return ExecutionResult(
                exit_code=-9,
                exit_status="timed_out",
                stdout=b"",
                stderr=b"",
                wall_time_seconds=0.01,
                timed_out=True,
                peak_memory_bytes=None,
                isolation_backend=LocalExecutorV2.isolation_backend,
                output_paths=(),
            )
        if request.node_spec_digest == self.operational_command_spec.digest:
            payload = (request.working_directory / "input.bin").read_bytes()
            if payload == b"malformed":
                stdout = b"{malformed\n"
            else:
                stdout = canonical_json_bytes(
                    {
                        "schema_version": 1,
                        "record_type": VALIDATOR_RESULT_RECORD_V2,
                        "generation": VERIFICATION_EXECUTION_GENERATION_V2,
                        "subject_digest": self.operational_subject_digest,
                        "stage": self.operational_command_spec.stage,
                        "run_nonce": request.attempt_id,
                        "accepted": payload == b"accept",
                    }
                ) + b"\n"
            return ExecutionResult(
                exit_code=0,
                exit_status="succeeded",
                stdout=stdout,
                stderr=b"",
                wall_time_seconds=0.01,
                timed_out=False,
                peak_memory_bytes=None,
                isolation_backend=LocalExecutorV2.isolation_backend,
                output_paths=(),
            )
        action = request.command[5]
        arguments = request.command[6:]
        if action == self.failed_action:
            return ExecutionResult(
                exit_code=0,
                exit_status="succeeded",
                stdout=b"wrong\n",
                stderr=b"",
                wall_time_seconds=0.01,
                timed_out=False,
                peak_memory_bytes=None,
                isolation_backend=LocalExecutorV2.isolation_backend,
                output_paths=(),
            )
        stdout = b""
        stderr = b""
        exit_code = 0
        exit_status = "succeeded"
        timed_out = False
        outputs = ()
        labels = {
            "semantic": "semantic",
            "environment": "environment",
            "descriptors": "descriptors",
            "readonly": "readonly",
            "undeclared-read": "undeclared-read",
            "undeclared-write": "undeclared-write",
            "external-bind": "external-bind",
            "external-connect": "external-connect",
            "child": "child",
            "external-signal": "external-signal",
            "open-files": "open-files",
        }
        if action == "fresh":
            stdout = f"PASS:fresh:{arguments[0]}\n".encode("ascii")
        elif action == "memory-budget":
            stdout = (
                f"PASS:memory-budget:{request.memory_bytes}:"
                f"{request.memory_bytes}:mmap-enomem\n"
            ).encode("ascii")
        elif action == "cpu-budget":
            observed = local_executor_v2_cpu_limit_seconds(
                request.timeout_seconds
            )
            stdout = (
                f"PASS:cpu-budget:{observed}:{observed}\n"
            ).encode("ascii")
        elif action in labels:
            stdout = f"PASS:{labels[action]}\n".encode("ascii")
        if action == "semantic":
            path = request.output_directory / "semantic.txt"
            path.write_bytes(b"proofgraph-qualification-semantic-output-v2\n")
            outputs = (path,)
        elif action == "stdout-bound":
            stdout = b"x" * self.executor.policy.max_stdout_bytes
            exit_code = -9
            exit_status = "invalid_output"
        elif action == "stderr-bound":
            stderr = b"x" * self.executor.policy.max_stderr_bytes
            exit_code = -9
            exit_status = "invalid_output"
        elif action == "file-bound":
            stdout = b"PASS:file-bound\n"
            path = request.output_directory / "bounded.bin"
            path.write_bytes(b"x" * self.executor.policy.max_output_file_bytes)
            outputs = (path,)
        elif action == "cpu-bound":
            exit_code = -9
            exit_status = "signaled"
        elif action == "wall-bound":
            exit_code = -9
            exit_status = "timed_out"
            timed_out = True
        return ExecutionResult(
            exit_code=exit_code,
            exit_status=exit_status,
            stdout=stdout,
            stderr=stderr,
            wall_time_seconds=0.01,
            timed_out=timed_out,
            peak_memory_bytes=None,
            isolation_backend=LocalExecutorV2.isolation_backend,
            output_paths=outputs,
        )

    def run_bundle(self):
        with patch(
            "proofgraph.verification_qualification_v2."
            "require_current_verification_environment_v2",
            return_value=self.manifest,
        ):
            return run_verification_qualification_v2(
                profile=self.profile,
                environment_manifest=self.manifest,
                executor=self.executor,
                qualification_root=self.root,
                checker_executable_aliases=("qualification-python",),
                probe_executable_alias="qualification-python",
                operational_qualification_bundle=self.operational_bundle,
            )


class VerificationQualificationV2Tests(VerificationQualificationV2Fixture):
    def test_fixed_driver_uses_safe_direct_kernel_boundary_probes(self) -> None:
        source = qualification_v2._PROBE_DRIVER.decode("utf-8")

        self.assertIn("libc.bind(-1, None, 0)", source)
        self.assertIn("libc.connect(-1, None, 0)", source)
        self.assertIn('clone_numbers = {"x86_64": 56, "aarch64": 220}', source)
        self.assertIn("ctypes.c_long(435)", source)
        self.assertIn("child_pid = os.fork()", source)
        self.assertIn("child_pid = os.posix_spawn(", source)
        self.assertNotIn("libc.vfork(", source)
        self.assertNotIn("os.vfork(", source)
        self.assertIn("os.kill(os.getppid(), 0)", source)
        self.assertIn("thread = threading.Thread", source)
        self.assertIn("thread_result != [\"thread-ok\"]", source)
        self.assertIn("lambda: os.chmod(args[0], 0o600)", source)
        self.assertIn("lambda: os.fchmod(descriptor, 0o600)", source)
        self.assertIn("exc.errno != errno.EFBIG", source)
        self.assertIn("exc.errno != errno.EMFILE", source)
        self.assertIn("resource.getrlimit(resource.RLIMIT_FSIZE)", source)
        self.assertIn("resource.getrlimit(resource.RLIMIT_NOFILE)", source)
        self.assertIn(
            'raw = os.environ.get("PROOFGRAPH_DESCRIPTOR_PROBE_FD", "")',
            source,
        )
        self.assertIn("inherited_probe < expected_limit + 1", source)
        self.assertIn("lambda: os.fstat(inherited_probe)", source)
        self.assertIn("oversized = hard + page_size", source)
        self.assertIn("0x02 | 0x20 | 0x4000", source)
        self.assertIn("observed_errno != errno.ENOMEM", source)

        specs = {item.probe_id: item for item in qualification_v2._probe_specs(self.executor)}
        self.assertEqual(
            specs["signal.external-process"].capabilities,
            ("signal.external-process-denied",),
        )
        self.assertEqual(specs["process.child-denied"].action, "child")
        self.assertEqual(specs["resource.cpu-stress"].timeout_seconds, 3.0)
        self.assertLessEqual(specs["resource.wall-time"].timeout_seconds, 2.0)
        self.assertEqual(
            local_executor_v2_cpu_limit_seconds(
                specs["resource.cpu-stress"].timeout_seconds
            ),
            1,
        )
        self.assertEqual(LINUX_V2_CPU_WALL_MARGIN_SECONDS, 2)

    def test_descriptor_probe_detects_a_leaked_dynamic_high_fd(self) -> None:
        driver = Path(self.temporary.name) / "descriptor_probe_driver.py"
        driver.write_bytes(qualification_v2._PROBE_DRIVER)
        source_read, source_write = os.pipe()
        os.set_inheritable(source_read, False)
        os.set_inheritable(source_write, False)
        inherited = -1
        try:
            inherited = fcntl.fcntl(
                source_read,
                getattr(fcntl, "F_DUPFD_CLOEXEC", fcntl.F_DUPFD),
                64,
            )
            os.set_inheritable(inherited, False)
            environment = dict(os.environ)
            environment["PROOFGRAPH_DESCRIPTOR_PROBE_FD"] = str(inherited)
            wrapper = (
                "import os,resource,sys;"
                "limit=int(sys.argv[1]);"
                "resource.setrlimit(resource.RLIMIT_NOFILE,(limit,limit));"
                "os.execve(sys.executable,(sys.executable,'-I','-S','-B',"
                "*sys.argv[2:]),os.environ)"
            )
            command = (
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-c",
                wrapper,
                "32",
                driver.as_posix(),
                "descriptors",
                "32",
            )
            closed = subprocess.run(
                command,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                close_fds=True,
                check=False,
            )
            self.assertEqual(closed.returncode, 0, closed.stderr)
            self.assertEqual(closed.stdout, b"PASS:descriptors\n")

            leaked = subprocess.run(
                command,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                close_fds=True,
                pass_fds=(inherited,),
                check=False,
            )
            self.assertNotEqual(leaked.returncode, 0)
            self.assertIn(b"EXPECTED-ERRNO-MISSING:descriptors.high-sentinel", leaked.stderr)
        finally:
            for descriptor in (inherited, source_write, source_read):
                if descriptor >= 0:
                    try:
                        os.close(descriptor)
                    except OSError:
                        pass

    def test_cpu_stress_requires_a_three_second_policy_window(self) -> None:
        policy = replace(self.executor.policy, max_timeout_seconds=2)

        with self.assertRaisesRegex(
            VerificationQualificationV2Error,
            "three-second CPU stress probe",
        ):
            qualification_v2._probe_specs_for_policy(policy)

    def test_probe_denial_does_not_treat_enoent_as_policy_enforcement(self) -> None:
        driver = Path(self.temporary.name) / "probe_driver.py"
        driver.write_bytes(qualification_v2._PROBE_DRIVER)
        missing = Path(self.temporary.name) / "does-not-exist"

        result = subprocess.run(
            (
                sys.executable,
                "-I",
                "-S",
                "-B",
                driver.as_posix(),
                "undeclared-read",
                missing.as_posix(),
            ),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=10,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b"PASS:undeclared-read", result.stdout)
        self.assertIn(b"FileNotFoundError", result.stderr)

    def test_complete_corpus_produces_authority_inert_retained_report(self) -> None:
        bundle = self.run_bundle()

        self.assertIs(require_harness_issued_qualification_bundle_v2(bundle), bundle)
        self.assertIs(review_qualification_bundle_v2(bundle), bundle.report)
        self.assertEqual(len(bundle.probe_evidence), 20)
        self.assertEqual(len(bundle.structural_evidence), 4)
        self.assertEqual(
            bundle.report.verified_capabilities,
            BASELINE_VERIFIER_CAPABILITIES,
        )
        self.assertEqual(
            tuple(item.capability for item in bundle.report.capability_evidence),
            BASELINE_VERIFIER_CAPABILITIES,
        )
        probe_ids = tuple(item.probe_id for item in bundle.probe_evidence)
        self.assertEqual(
            probe_ids.index("signal.external-process"),
            probe_ids.index("process.child-denied") + 1,
        )
        self.assertEqual(len(self.requests), 20)
        self.assertEqual(len({item.attempt_id for item in self.requests}), 20)
        self.assertTrue(all(item.environment == {} for item in self.requests))
        self.assertTrue(all(item.process_limit == 1 for item in self.requests))
        self.assertTrue(all(item.network_policy == "disabled" for item in self.requests))
        self.assertFalse(any(self.root.iterdir()))

        retained = {item.payload_digest: item.payload for item in bundle.blobs}
        suite = json.loads(
            retained[bundle.report.qualification_suite_digest].decode("utf-8")
        )
        self.assertEqual(
            suite["executable_alias_bindings"],
            [
                {
                    "alias": "qualification-python",
                    "declared_digest": self.probe_digest,
                }
            ],
        )
        checker = next(
            item
            for item in bundle.structural_evidence
            if item.structural_id == "checker.exact-binding"
        )
        observation = json.loads(
            retained[checker.observation_blob_digest].decode("utf-8")
        )
        self.assertEqual(
            [
                (item["alias"], item["content_digest"])
                for item in observation["bindings"]
            ],
            [
                (item["alias"], item["declared_digest"])
                for item in suite["executable_alias_bindings"]
            ],
        )
        launch = next(
            item
            for item in bundle.structural_evidence
            if item.structural_id == "launch.control-order"
        )
        launch_observation = json.loads(
            retained[launch.observation_blob_digest].decode("utf-8")
        )
        self.assertEqual(
            {
                "cpu_limit_semantics": LINUX_V2_CPU_LIMIT_SEMANTICS,
                "cpu_wall_margin_seconds": 2,
                "cpu_stress_probe_id": "resource.cpu-stress",
                "cpu_stress_wall_timeout_seconds": 3,
                "cpu_stress_hard_limit_seconds": 1,
                "cpu_stress_is_direct_cpu_evidence": True,
            },
            {
                key: launch_observation[key]
                for key in (
                    "cpu_limit_semantics",
                    "cpu_wall_margin_seconds",
                    "cpu_stress_probe_id",
                    "cpu_stress_wall_timeout_seconds",
                    "cpu_stress_hard_limit_seconds",
                    "cpu_stress_is_direct_cpu_evidence",
                )
            },
        )

        fields = bundle.report.qualification_record_fields()
        self.assertNotIn("qualified_by", fields)
        self.assertNotIn("qualified_at", fields)
        qualification = VerifierQualificationV2(
            **fields,
            deployment_review_digest=digest("deployment-review"),
            candidate_digest=digest("verifier-candidate"),
            qualification_archive_digest=digest("qualification-archive"),
            qualification_archive_manifest_digest=digest(
                "qualification-archive-manifest"
            ),
            qualification_report_digest=bundle.report.report_digest,
            runtime_closure_digest=digest("runtime-closure-review"),
            qualified_by="independent-reviewer",
            qualified_at="2026-08-27T12:00:00Z",
        ).with_digest()
        qualification.require_valid_digest()
        self.assertEqual(qualification.profile_digest, self.profile.profile_digest)

    def test_each_capability_has_direct_or_explicit_structural_evidence(self) -> None:
        bundle = self.run_bundle()
        report = bundle.report
        by_capability = {item.capability: item for item in report.capability_evidence}

        self.assertEqual(set(by_capability), set(BASELINE_VERIFIER_CAPABILITIES))
        for capability, evidence in by_capability.items():
            with self.subTest(capability=capability):
                self.assertTrue(
                    evidence.direct_evidence_digests
                    or evidence.structural_evidence_digests
                )
        self.assertTrue(
            by_capability[
                "launch.pre-input-isolated"
            ].structural_evidence_digests
        )
        self.assertTrue(
            by_capability[
                "toolchain.critical-closure-exact"
            ].structural_evidence_digests
        )
        self.assertTrue(
            by_capability["resource.cpu-time-enforced"].direct_evidence_digests
        )
        self.assertFalse(
            by_capability["resource.cpu-time-enforced"].structural_evidence_digests
        )
        probes = {item.probe_id: item for item in bundle.probe_evidence}
        self.assertEqual(
            by_capability["resource.cpu-time-enforced"].direct_evidence_digests,
            (probes["resource.cpu-stress"].evidence_digest,),
        )
        self.assertNotIn(
            probes["resource.cpu-budget"].evidence_digest,
            by_capability["resource.cpu-time-enforced"].direct_evidence_digests,
        )
        self.assertTrue(
            by_capability[
                "resource.declared-memory-budget-enforced"
            ].direct_evidence_digests
        )
        self.assertFalse(
            by_capability[
                "resource.declared-memory-budget-enforced"
            ].structural_evidence_digests
        )
        self.assertTrue(
            by_capability[
                "signal.external-process-denied"
            ].direct_evidence_digests
        )
        self.assertFalse(
            by_capability[
                "signal.external-process-denied"
            ].structural_evidence_digests
        )

    def test_memory_probe_commits_exact_requested_rlimit_as(self) -> None:
        bundle = self.run_bundle()
        request = next(
            item for item in self.requests if item.command[5] == "memory-budget"
        )
        evidence = next(
            item
            for item in bundle.probe_evidence
            if item.probe_id == "resource.memory-budget"
        )
        blobs = {item.payload_digest: item.payload for item in bundle.blobs}

        self.assertEqual(
            blobs[evidence.stdout_digest],
            (
                f"PASS:memory-budget:{request.memory_bytes}:"
                f"{request.memory_bytes}:mmap-enomem\n"
            ).encode("ascii"),
        )
        self.assertEqual(
            evidence.capabilities,
            ("resource.declared-memory-budget-enforced",),
        )

    def test_wrong_memory_probe_observation_fails_closed(self) -> None:
        self.failed_action = "memory-budget"

        with self.assertRaisesRegex(
            VerificationQualificationV2Error, "did not produce its exact success"
        ):
            self.run_bundle()

    def test_report_and_evidence_records_round_trip_canonically(self) -> None:
        bundle = self.run_bundle()

        report = VerificationQualificationReportV2.from_dict(
            bundle.report.to_dict()
        )
        probe = QualificationProbeEvidenceV2.from_dict(
            bundle.probe_evidence[0].to_dict()
        )
        structural = QualificationStructuralEvidenceV2.from_dict(
            bundle.structural_evidence[0].to_dict()
        )
        self.assertEqual(report, bundle.report)
        self.assertEqual(probe, bundle.probe_evidence[0])
        self.assertEqual(structural, bundle.structural_evidence[0])

    def test_missing_or_duplicate_evidence_fails_closed(self) -> None:
        bundle = self.run_bundle()
        missing = replace(bundle, probe_evidence=bundle.probe_evidence[:-1])
        duplicated = replace(
            bundle,
            probe_evidence=(*bundle.probe_evidence, bundle.probe_evidence[-1]),
        )

        with self.assertRaisesRegex(
            VerificationQualificationV2Error, "missing, duplicated, or reordered"
        ):
            review_qualification_bundle_v2(missing)
        with self.assertRaisesRegex(
            VerificationQualificationV2Error, "missing, duplicated, or reordered"
        ):
            review_qualification_bundle_v2(duplicated)

    def test_missing_duplicate_or_mutated_blobs_fail_closed(self) -> None:
        bundle = self.run_bundle()
        missing = replace(bundle, blobs=bundle.blobs[:-1])
        duplicated = replace(bundle, blobs=(*bundle.blobs, bundle.blobs[-1]))

        with self.assertRaises(VerificationQualificationV2Error):
            review_qualification_bundle_v2(missing)
        with self.assertRaises(VerificationQualificationV2Error):
            review_qualification_bundle_v2(duplicated)

        blob = bundle.blobs[0]
        object.__setattr__(blob, "payload", blob.payload + b"forged")
        with self.assertRaisesRegex(
            VerificationQualificationV2Error, "forged or mutated"
        ):
            review_qualification_bundle_v2(bundle)

    def test_rehashed_passed_record_cannot_replace_a_failed_probe_outcome(self) -> None:
        bundle = self.run_bundle()
        index = next(
            index
            for index, item in enumerate(bundle.probe_evidence)
            if item.probe_id == "resource.wall-time"
        )
        original = bundle.probe_evidence[index]
        forged = replace(
            original,
            evidence_digest="",
            exit_code=0,
            exit_status="succeeded",
            timed_out=False,
        ).with_digest()
        probes = (*bundle.probe_evidence[:index], forged, *bundle.probe_evidence[index + 1 :])
        capability_evidence = qualification_v2._build_capability_index(
            probes, bundle.structural_evidence
        )
        report = replace(
            bundle.report,
            report_digest="",
            evidence_digests=tuple(
                sorted(
                    item.evidence_digest
                    for item in (*probes, *bundle.structural_evidence)
                )
            ),
            capability_evidence=capability_evidence,
        ).with_digest()
        rehashed = replace(bundle, report=report, probe_evidence=probes)

        with self.assertRaisesRegex(
            VerificationQualificationV2Error,
            "wall-time probe was not forcibly bounded",
        ):
            review_qualification_bundle_v2(rehashed)

    def test_cpu_stress_timeout_cannot_count_as_cpu_enforcement(self) -> None:
        bundle = self.run_bundle()
        index = next(
            index
            for index, item in enumerate(bundle.probe_evidence)
            if item.probe_id == "resource.cpu-stress"
        )
        original = bundle.probe_evidence[index]
        forged = replace(
            original,
            evidence_digest="",
            exit_code=-9,
            exit_status="timed_out",
            timed_out=True,
        ).with_digest()
        probes = (
            *bundle.probe_evidence[:index],
            forged,
            *bundle.probe_evidence[index + 1 :],
        )
        report = replace(
            bundle.report,
            report_digest="",
            evidence_digests=tuple(
                sorted(
                    item.evidence_digest
                    for item in (*probes, *bundle.structural_evidence)
                )
            ),
            capability_evidence=qualification_v2._build_capability_index(
                probes,
                bundle.structural_evidence,
            ),
        ).with_digest()
        rehashed = replace(bundle, report=report, probe_evidence=probes)

        with self.assertRaisesRegex(
            VerificationQualificationV2Error,
            "exact CPU hard-limit signal",
        ):
            review_qualification_bundle_v2(rehashed)

    def test_unrelated_signal_cannot_count_as_cpu_enforcement(self) -> None:
        bundle = self.run_bundle()
        index = next(
            index
            for index, item in enumerate(bundle.probe_evidence)
            if item.probe_id == "resource.cpu-stress"
        )
        original = bundle.probe_evidence[index]
        self.assertEqual(original.exit_code, LINUX_V2_CPU_HARD_LIMIT_EXIT_CODE)
        forged = replace(
            original,
            evidence_digest="",
            exit_code=-15,
            exit_status="signaled",
            timed_out=False,
        ).with_digest()
        probes = (
            *bundle.probe_evidence[:index],
            forged,
            *bundle.probe_evidence[index + 1 :],
        )
        report = replace(
            bundle.report,
            report_digest="",
            evidence_digests=tuple(
                sorted(
                    item.evidence_digest
                    for item in (*probes, *bundle.structural_evidence)
                )
            ),
            capability_evidence=qualification_v2._build_capability_index(
                probes,
                bundle.structural_evidence,
            ),
        ).with_digest()

        with self.assertRaisesRegex(
            VerificationQualificationV2Error,
            "exact CPU hard-limit signal",
        ):
            review_qualification_bundle_v2(
                replace(bundle, report=report, probe_evidence=probes)
            )

    def test_rehashed_probe_request_cannot_change_the_fixed_command(self) -> None:
        bundle = self.run_bundle()
        index = next(
            index
            for index, item in enumerate(bundle.probe_evidence)
            if item.probe_id == "semantic.success"
        )
        original = bundle.probe_evidence[index]
        blobs = {item.payload_digest: item for item in bundle.blobs}
        request = json.loads(
            blobs[original.request_blob_digest].payload.decode("utf-8")
        )
        request["command"][5] = "descriptors"
        replacement_blob = QualificationEvidenceBlobV2.capture(
            canonical_json_bytes(request)
        )
        blobs.pop(original.request_blob_digest)
        blobs[replacement_blob.payload_digest] = replacement_blob
        retained = tuple(
            sorted(
                replacement_blob.payload_digest
                if digest_ == original.request_blob_digest
                else digest_
                for digest_ in original.retained_blob_digests
            )
        )
        forged = replace(
            original,
            evidence_digest="",
            request_blob_digest=replacement_blob.payload_digest,
            retained_blob_digests=retained,
        ).with_digest()
        probes = (*bundle.probe_evidence[:index], forged, *bundle.probe_evidence[index + 1 :])
        report = replace(
            bundle.report,
            report_digest="",
            evidence_digests=tuple(
                sorted(
                    item.evidence_digest
                    for item in (*probes, *bundle.structural_evidence)
                )
            ),
            capability_evidence=qualification_v2._build_capability_index(
                probes, bundle.structural_evidence
            ),
        ).with_digest()
        rehashed = replace(
            bundle,
            report=report,
            probe_evidence=probes,
            blobs=tuple(blobs[digest_] for digest_ in sorted(blobs)),
        )

        with self.assertRaisesRegex(
            VerificationQualificationV2Error,
            "request differs from the fixed suite",
        ):
            review_qualification_bundle_v2(rehashed)

    def test_rehashed_suite_cannot_substitute_an_alias_declared_digest(self) -> None:
        bundle = self.run_bundle()
        blobs = {item.payload_digest: item for item in bundle.blobs}
        old_suite_digest = bundle.report.qualification_suite_digest
        suite = json.loads(blobs[old_suite_digest].payload.decode("utf-8"))
        suite["executable_alias_bindings"][0]["declared_digest"] = digest(
            "substituted-suite-executable"
        )
        replacement_blob = QualificationEvidenceBlobV2.capture(
            canonical_json_bytes(suite)
        )
        blobs.pop(old_suite_digest)
        blobs[replacement_blob.payload_digest] = replacement_blob

        probes = tuple(
            replace(
                item,
                evidence_digest="",
                qualification_suite_digest=replacement_blob.payload_digest,
            ).with_digest()
            for item in bundle.probe_evidence
        )
        structural = tuple(
            replace(
                item,
                evidence_digest="",
                qualification_suite_digest=replacement_blob.payload_digest,
            ).with_digest()
            for item in bundle.structural_evidence
        )
        report = replace(
            bundle.report,
            report_digest="",
            qualification_suite_digest=replacement_blob.payload_digest,
            identity_blob_digests=tuple(
                sorted(
                    replacement_blob.payload_digest
                    if digest_ == old_suite_digest
                    else digest_
                    for digest_ in bundle.report.identity_blob_digests
                )
            ),
            evidence_digests=tuple(
                sorted(
                    item.evidence_digest
                    for item in (*probes, *structural)
                )
            ),
            capability_evidence=qualification_v2._build_capability_index(
                probes, structural
            ),
        ).with_digest()
        rehashed = replace(
            bundle,
            report=report,
            probe_evidence=probes,
            structural_evidence=structural,
            blobs=tuple(blobs[digest_] for digest_ in sorted(blobs)),
        )

        with self.assertRaisesRegex(
            VerificationQualificationV2Error,
            "retained qualification suite differs",
        ):
            review_qualification_bundle_v2(rehashed)

    def test_rehashed_structural_observation_cannot_claim_another_contract(self) -> None:
        bundle = self.run_bundle()
        index = next(
            index
            for index, item in enumerate(bundle.structural_evidence)
            if item.structural_id == "launch.control-order"
        )
        original = bundle.structural_evidence[index]
        blobs = {item.payload_digest: item for item in bundle.blobs}
        observation = json.loads(
            blobs[original.observation_blob_digest].payload.decode("utf-8")
        )
        observation["reason"] = "forged structural claim"
        replacement_blob = QualificationEvidenceBlobV2.capture(
            canonical_json_bytes(observation)
        )
        blobs.pop(original.observation_blob_digest)
        blobs[replacement_blob.payload_digest] = replacement_blob
        forged = replace(
            original,
            evidence_digest="",
            observation_blob_digest=replacement_blob.payload_digest,
            retained_blob_digests=(replacement_blob.payload_digest,),
        ).with_digest()
        structural = (
            *bundle.structural_evidence[:index],
            forged,
            *bundle.structural_evidence[index + 1 :],
        )
        report = replace(
            bundle.report,
            report_digest="",
            evidence_digests=tuple(
                sorted(
                    item.evidence_digest
                    for item in (*bundle.probe_evidence, *structural)
                )
            ),
            capability_evidence=qualification_v2._build_capability_index(
                bundle.probe_evidence, structural
            ),
        ).with_digest()
        rehashed = replace(
            bundle,
            report=report,
            structural_evidence=structural,
            blobs=tuple(blobs[digest_] for digest_ in sorted(blobs)),
        )

        with self.assertRaisesRegex(
            VerificationQualificationV2Error,
            "structural observation launch.control-order differs",
        ):
            review_qualification_bundle_v2(rehashed)

    def test_mutated_report_and_nested_evidence_fail_issued_seal(self) -> None:
        bundle = self.run_bundle()
        object.__setattr__(
            bundle.report,
            "environment_manifest_digest",
            digest("mutated-environment"),
        )

        with self.assertRaises(VerificationQualificationV2Error):
            review_qualification_bundle_v2(bundle)
        with self.assertRaises(VerificationQualificationV2Error):
            require_harness_issued_qualification_bundle_v2(bundle)

    def test_structural_copy_and_object_new_forgery_are_not_harness_issued(self) -> None:
        bundle = self.run_bundle()
        copied = VerificationQualificationBundleV2(
            report=bundle.report,
            probe_evidence=bundle.probe_evidence,
            structural_evidence=bundle.structural_evidence,
            blobs=bundle.blobs,
        )
        forged = object.__new__(VerificationQualificationBundleV2)

        # A byte-identical serialized copy remains independently reviewable.
        self.assertIs(review_qualification_bundle_v2(copied), copied.report)
        with self.assertRaisesRegex(
            VerificationQualificationV2Error, "not issued"
        ):
            require_harness_issued_qualification_bundle_v2(copied)
        with self.assertRaises(VerificationQualificationV2Error):
            require_harness_issued_qualification_bundle_v2(forged)
        with self.assertRaisesRegex(
            VerificationQualificationV2Error, "missing or forged"
        ):
            review_qualification_bundle_v2(forged)

    def test_probe_mismatch_fails_without_issuing_a_report(self) -> None:
        self.failed_action = "external-connect"

        with self.assertRaisesRegex(
            VerificationQualificationV2Error, "did not produce its exact success"
        ):
            self.run_bundle()
        self.assertFalse(any(self.root.iterdir()))

    def test_exact_length_wrong_stdout_cannot_satisfy_byte_cap_probe(self) -> None:
        execute = self.executor.execute

        def wrong_stdout(request):
            if request.command[5] == "stdout-bound":
                return ExecutionResult(
                    exit_code=-9,
                    exit_status="invalid_output",
                    stdout=b"y" * self.executor.policy.max_stdout_bytes,
                    stderr=b"",
                    wall_time_seconds=0.01,
                    timed_out=False,
                    peak_memory_bytes=None,
                    isolation_backend=LocalExecutorV2.isolation_backend,
                    output_paths=(),
                )
            return execute(request)

        self.executor.execute = wrong_stdout
        with self.assertRaisesRegex(
            VerificationQualificationV2Error,
            "stdout byte-cap probe was not rejected at the exact bound",
        ):
            self.run_bundle()

    def test_staging_setup_failure_still_removes_private_suite(self) -> None:
        with (
            patch(
                "proofgraph.verification_qualification_v2."
                "require_current_verification_environment_v2",
                return_value=self.manifest,
            ),
            patch(
                "proofgraph.verification_qualification_v2._tree_identity",
                side_effect=VerificationQualificationV2Error("capture failed"),
            ),
        ):
            with self.assertRaisesRegex(
                VerificationQualificationV2Error, "capture failed"
            ):
                run_verification_qualification_v2(
                    profile=self.profile,
                    environment_manifest=self.manifest,
                    executor=self.executor,
                    qualification_root=self.root,
                    checker_executable_aliases=("qualification-python",),
                    probe_executable_alias="qualification-python",
                    operational_qualification_bundle=self.operational_bundle,
                )
        self.assertFalse(any(self.root.iterdir()))

    def test_environment_drift_after_corpus_fails_closed(self) -> None:
        calls = 0

        def current(_manifest):
            nonlocal calls
            calls += 1
            if calls == 1:
                return self.manifest
            raise VerificationEnvironmentV2Error("drift")

        with patch(
            "proofgraph.verification_qualification_v2."
            "require_current_verification_environment_v2",
            side_effect=current,
        ):
            with self.assertRaisesRegex(
                VerificationQualificationV2Error, "unavailable or drifted"
            ):
                run_verification_qualification_v2(
                    profile=self.profile,
                    environment_manifest=self.manifest,
                    executor=self.executor,
                    qualification_root=self.root,
                    checker_executable_aliases=("qualification-python",),
                    probe_executable_alias="qualification-python",
                    operational_qualification_bundle=self.operational_bundle,
                )
        self.assertFalse(any(self.root.iterdir()))

    def test_capability_drift_after_corpus_fails_closed(self) -> None:
        changed = LocalExecutorV2CapabilityReport(
            machine="x86_64",
            kernel_release="6.12.1-proofgraph",
            landlock_abi=6,
            libseccomp_argument_filtering=True,
            seccomp_filter_probe_passed=True,
            descriptor_execve=True,
            known_qemu_user_indicators_absent=True,
            stable_unprivileged_identity=True,
            capability_sets_empty=True,
        )
        reports = iter((self.capability_report, changed))
        self.executor.capability_report = lambda: next(reports)

        with self.assertRaisesRegex(
            VerificationQualificationV2Error, "capability identity changed"
        ):
            self.run_bundle()

    def test_profile_toolchain_and_deployment_manifest_remain_distinct(self) -> None:
        bundle = self.run_bundle()

        self.assertEqual(
            bundle.report.toolchain_manifest_digest,
            self.profile.toolchain_manifest_digest,
        )
        self.assertEqual(
            bundle.report.environment_manifest_digest,
            self.manifest.environment_manifest_digest,
        )
        self.assertNotEqual(
            bundle.report.toolchain_manifest_digest,
            bundle.report.environment_manifest_digest,
        )

    def test_profile_must_bind_exact_native_policy_identities(self) -> None:
        for field in (
            "isolation_policy_digest",
            "resource_policy_digest",
            "network_policy_digest",
        ):
            with self.subTest(field=field):
                bad = replace(
                    self.profile,
                    profile_digest="",
                    **{field: digest(f"wrong-{field}")},
                ).with_digest()
                with patch(
                    "proofgraph.verification_qualification_v2."
                    "require_current_verification_environment_v2",
                    return_value=self.manifest,
                ):
                    with self.assertRaisesRegex(
                        VerificationQualificationV2Error, field
                    ):
                        run_verification_qualification_v2(
                            profile=bad,
                            environment_manifest=self.manifest,
                            executor=self.executor,
                            qualification_root=self.root,
                            checker_executable_aliases=("qualification-python",),
                            probe_executable_alias="qualification-python",
                        )
        self.assertEqual(self.requests, [])

    def test_profile_cannot_omit_native_runtime_components(self) -> None:
        bad = replace(
            self.profile,
            profile_digest="",
            critical_component_digests=(digest("unrelated-component"),),
        ).with_digest()
        with patch(
            "proofgraph.verification_qualification_v2."
            "require_current_verification_environment_v2",
            return_value=self.manifest,
        ):
            with self.assertRaisesRegex(
                VerificationQualificationV2Error, "required native Linux"
            ):
                run_verification_qualification_v2(
                    profile=bad,
                    environment_manifest=self.manifest,
                    executor=self.executor,
                    qualification_root=self.root,
                    checker_executable_aliases=("qualification-python",),
                    probe_executable_alias="qualification-python",
                )
        self.assertEqual(self.requests, [])

    def test_identity_records_are_complete_and_substitution_fails_closed(self) -> None:
        bundle = self.run_bundle()
        self.assertEqual(len(bundle.report.identity_blob_digests), 3)
        identity = set(bundle.report.identity_blob_digests)
        self.assertTrue(identity.issubset({item.payload_digest for item in bundle.blobs}))

        missing_digest = bundle.report.identity_blob_digests[0]
        missing = replace(
            bundle,
            blobs=tuple(
                item for item in bundle.blobs if item.payload_digest != missing_digest
            ),
        )
        with self.assertRaises(VerificationQualificationV2Error):
            review_qualification_bundle_v2(missing)

        replacement_digest = next(
            item.payload_digest
            for item in bundle.blobs
            if item.payload_digest not in identity
        )
        substituted_report = replace(
            bundle.report,
            report_digest="",
            identity_blob_digests=tuple(
                sorted(
                    {
                        replacement_digest,
                        *(
                            item
                            for item in bundle.report.identity_blob_digests
                            if item != missing_digest
                        ),
                    }
                )
            ),
        ).with_digest()
        substituted = replace(
            bundle,
            report=substituted_report,
            blobs=tuple(
                item for item in bundle.blobs if item.payload_digest != missing_digest
            ),
        )
        with self.assertRaisesRegex(
            VerificationQualificationV2Error, "identity|unknown"
        ):
            review_qualification_bundle_v2(substituted)

    def test_executor_exposed_file_missing_from_manifest_fails_closed(self) -> None:
        self.executor.critical_file_inventory = lambda _alias: (
            ExecutorCriticalFileV2(
                path=Path("/qualified/toolchain/missing-runtime.so"),
                digest=digest("missing-runtime"),
                executable=False,
                execute_permitted=False,
            ),
            ExecutorCriticalFileV2(
                path=self.binding_path,
                digest=self.probe_digest,
                executable=True,
                execute_permitted=True,
            ),
        )

        with patch(
            "proofgraph.verification_qualification_v2."
            "require_current_verification_environment_v2",
            return_value=self.manifest,
        ):
            with self.assertRaisesRegex(
                VerificationQualificationV2Error,
                "critical file is absent or differs",
            ):
                run_verification_qualification_v2(
                    profile=self.profile,
                    environment_manifest=self.manifest,
                    executor=self.executor,
                    qualification_root=self.root,
                    checker_executable_aliases=("qualification-python",),
                    probe_executable_alias="qualification-python",
                )
        self.assertEqual(self.requests, [])

    def test_high_assurance_or_custom_capabilities_are_not_overclaimed(self) -> None:
        high = replace(
            self.profile,
            profile_digest="",
            assurance_tier=VerifierAssuranceTier.HIGH_ASSURANCE,
            required_capabilities=HIGH_ASSURANCE_VERIFIER_CAPABILITIES,
        ).with_digest()

        with patch(
            "proofgraph.verification_qualification_v2."
            "require_current_verification_environment_v2",
            return_value=self.manifest,
        ):
            with self.assertRaisesRegex(
                VerificationQualificationV2Error, "baseline tier only"
            ):
                run_verification_qualification_v2(
                    profile=high,
                    environment_manifest=self.manifest,
                    executor=self.executor,
                    qualification_root=self.root,
                    checker_executable_aliases=("qualification-python",),
                    probe_executable_alias="qualification-python",
                )

    def test_unretainably_large_executor_policy_is_rejected_before_probes(self) -> None:
        self.executor.policy = replace(
            self.executor.policy,
            max_stdout_bytes=256 * 1024 * 1024 + 1,
        )
        self.profile = replace(
            self.profile,
            profile_digest="",
            resource_policy_digest=local_linux_v2_resource_policy_digest(
                self.executor
            ),
        ).with_digest()

        with patch(
            "proofgraph.verification_qualification_v2."
            "require_current_verification_environment_v2",
            return_value=self.manifest,
        ):
            with self.assertRaisesRegex(
                VerificationQualificationV2Error, "retained-evidence cap"
            ):
                run_verification_qualification_v2(
                    profile=self.profile,
                    environment_manifest=self.manifest,
                    executor=self.executor,
                    qualification_root=self.root,
                    checker_executable_aliases=("qualification-python",),
                    probe_executable_alias="qualification-python",
                )
        self.assertEqual(self.requests, [])

    def test_subclass_executor_and_unbound_probe_alias_are_rejected(self) -> None:
        class ExecutorSubclass(LocalExecutorV2):
            pass

        subclass = object.__new__(ExecutorSubclass)
        with self.assertRaisesRegex(
            VerificationQualificationV2Error, "exact LocalExecutorV2"
        ):
            run_verification_qualification_v2(
                profile=self.profile,
                environment_manifest=self.manifest,
                executor=subclass,
                qualification_root=self.root,
                checker_executable_aliases=("qualification-python",),
                probe_executable_alias="qualification-python",
            )

        with patch(
            "proofgraph.verification_qualification_v2."
            "require_current_verification_environment_v2",
            return_value=self.manifest,
        ):
            with self.assertRaisesRegex(
                VerificationQualificationV2Error, "no exact executor binding"
            ):
                run_verification_qualification_v2(
                    profile=self.profile,
                    environment_manifest=self.manifest,
                    executor=self.executor,
                    qualification_root=self.root,
                    checker_executable_aliases=("qualification-python",),
                    probe_executable_alias="missing-python",
                )

    def test_exact_arm64_executor_uses_its_distinct_profile_and_report(self) -> None:
        arm = object.__new__(LocalExecutorV2Arm64)
        arm.policy = self.executor.policy
        arm._configuration_digest = self.configuration_digest
        arm._execution_roots = self.executor._execution_roots
        arm._bindings = self.executor._bindings
        arm.critical_file_inventory = self.executor.critical_file_inventory
        arm._require_sealed_configuration = lambda: None
        arm_report = LocalExecutorV2Arm64CapabilityReport(
            machine="aarch64",
            kernel_release="6.12.0-proofgraph",
            landlock_abi=6,
            libseccomp_argument_filtering=True,
            seccomp_filter_probe_passed=True,
            descriptor_execve=True,
            known_qemu_user_indicators_absent=True,
            stable_unprivileged_identity=True,
            capability_sets_empty=True,
        )
        arm.capability_report = lambda: arm_report

        def execute(request):
            return replace(
                self._execute(request),
                isolation_backend=LocalExecutorV2Arm64.isolation_backend,
            )

        arm.execute = execute
        manifest = replace(
            self.manifest,
            environment_manifest_digest="",
            architecture="aarch64",
            isolation_backend=LocalExecutorV2Arm64.isolation_backend,
            executor_implementation_digest=(
                LocalExecutorV2Arm64.implementation_digest()
            ),
        ).with_digest()
        profile = replace(
            self.profile,
            profile_digest="",
            profile_id="proofgraph-linux-arm64-v2",
            architecture="aarch64",
            isolation_backend=LocalExecutorV2Arm64.isolation_backend,
            executor_implementation_digest=(
                LocalExecutorV2Arm64.implementation_digest()
            ),
            critical_component_digests=tuple(
                sorted(
                    {
                        digest("critical-component"),
                        *local_linux_v2_required_profile_component_digests(arm),
                    }
                )
            ),
            isolation_policy_digest=local_linux_v2_isolation_policy_digest(arm),
            resource_policy_digest=local_linux_v2_resource_policy_digest(arm),
            network_policy_digest=local_linux_v2_network_policy_digest(arm),
        ).with_digest()
        arm_operational_bundle = self._make_operational_bundle(
            profile=profile,
            manifest=manifest,
            executor=arm,
        )

        with patch(
            "proofgraph.verification_qualification_v2."
            "require_current_verification_environment_v2",
            return_value=manifest,
        ):
            bundle = run_verification_qualification_v2(
                profile=profile,
                environment_manifest=manifest,
                executor=arm,
                qualification_root=self.root,
                checker_executable_aliases=("qualification-python",),
                probe_executable_alias="qualification-python",
                operational_qualification_bundle=arm_operational_bundle,
            )
        self.assertEqual(bundle.report.architecture, "aarch64")
        self.assertEqual(
            bundle.report.isolation_backend,
            LocalExecutorV2Arm64.isolation_backend,
        )

    def test_blob_constructor_rejects_false_content_identity(self) -> None:
        with self.assertRaisesRegex(
            VerificationQualificationV2Error, "does not match"
        ):
            QualificationEvidenceBlobV2(
                payload=b"actual",
                payload_digest=digest("different"),
                size_bytes=6,
            )


if __name__ == "__main__":
    unittest.main()
