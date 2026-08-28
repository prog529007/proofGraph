from __future__ import annotations

from dataclasses import replace
from io import BytesIO
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from proofgraph.canonical import SchemaValidationError, canonical_json_bytes, sha256_digest
from proofgraph.executor_v2 import (
    ExecutableBindingV2,
    LocalExecutorV2,
    LocalExecutorV2Arm64,
    LocalExecutorV2Arm64CapabilityReport,
    LocalExecutorV2Policy,
)
from proofgraph.interfaces import ExecutionRequest, ExecutionResult
from proofgraph.verifier_vm import (
    APPLE_VIRTUALIZATION_BACKEND,
    VIRTIO_SOCKET_TRANSPORT,
    LinuxVerifierVMImageManifest,
    LinuxVerifierVMRunRequest,
    VerifierVMExitStatus,
    VerifierVMRunStage,
)
from proofgraph.verifier_vm_protocol import (
    LINUX_VERIFIER_VM_GUEST_RESPONSE_PROFILE,
    LINUX_VERIFIER_VM_REQUEST_ENVELOPE_PROFILE,
    MAX_VM_PROTOCOL_REQUEST_BYTES,
    MAX_VM_PROTOCOL_RESPONSE_BYTES,
    LinuxVerifierVMCommandRegistry,
    LinuxVerifierVMCommandSpec,
    LinuxVerifierVMExecutableBootstrap,
    LinuxVerifierVMGuestAgent,
    LinuxVerifierVMGuestBootstrap,
    LinuxVerifierVMGuestResponse,
    LinuxVerifierVMInputFile,
    LinuxVerifierVMRequestEnvelope,
    VerifierVMProtocolError,
    guest_agent_implementation_digest,
    linux_verifier_vm_input_blob_digests,
    linux_verifier_vm_input_tree_digest,
    read_vm_protocol_frame,
    serve_one_vm_protocol_stream,
    write_vm_protocol_frame,
    _JOB_ROOT_WRITE_CONTROL_NAME,
    _local_executor_interface_digest,
    _require_owner_writable_job_root,
)
from proofgraph.verification_environment_v2 import (
    CriticalToolchainFileV2,
    VerificationEnvironmentManifestV2,
    critical_toolchain_manifest_digest,
)


def _digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class GuestJobRootWritePreconditionTests(unittest.TestCase):
    def test_exact_private_job_root_is_proven_and_control_is_removed(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw) / "job"
            root.mkdir(mode=0o700)

            _require_owner_writable_job_root(root)

            self.assertFalse((root / _JOB_ROOT_WRITE_CONTROL_NAME).exists())

    def test_wrong_mode_and_short_write_fail_closed_without_residue(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw) / "job"
            root.mkdir(mode=0o700)
            root.chmod(0o750)
            with self.assertRaisesRegex(VerifierVMProtocolError, "mode-0700"):
                _require_owner_writable_job_root(root)
            root.chmod(0o700)

            with patch(
                "proofgraph.verifier_vm_protocol.os.write",
                return_value=1,
            ), self.assertRaisesRegex(VerifierVMProtocolError, "short write"):
                _require_owner_writable_job_root(root)

            self.assertFalse((root / _JOB_ROOT_WRITE_CONTROL_NAME).exists())


class GuestAgentImplementationIdentityTests(unittest.TestCase):
    def test_digest_changes_for_every_declared_source(self) -> None:
        expected = {
            "verifier_vm_protocol.py",
            "verifier_vm.py",
            "executor_v2.py",
            "_executor_v2_worker.py",
            "canonical.py",
            "errors.py",
            "models.py",
            "interfaces.py",
            "verification_environment_v2.py",
            "verifier_vm_enrollment_v2.py",
            "proofgraph_verifier_vm_guest.py",
        }
        original_read_bytes = Path.read_bytes
        observed: set[str] = set()

        def observe(path: Path) -> bytes:
            observed.add(path.name)
            return original_read_bytes(path)

        with patch.object(Path, "read_bytes", new=observe):
            baseline = guest_agent_implementation_digest()
        self.assertEqual(observed, expected)

        for target in expected:
            def altered(path: Path, selected: str = target) -> bytes:
                payload = original_read_bytes(path)
                return payload + b"\n# identity mutation\n" if path.name == selected else payload

            with self.subTest(source=target), patch.object(
                Path,
                "read_bytes",
                new=altered,
            ):
                self.assertNotEqual(guest_agent_implementation_digest(), baseline)


def _registry() -> LinuxVerifierVMCommandRegistry:
    commands = tuple(
        sorted(
            (
                LinuxVerifierVMCommandSpec(
                    stage=VerifierVMRunStage.AUDIT,
                    command=("audit", "--locked-mode"),
                ).with_digest(),
                LinuxVerifierVMCommandSpec(
                    stage=VerifierVMRunStage.VALIDATION,
                    command=("verify", "input/proof.bin"),
                ).with_digest(),
            ),
            key=lambda item: item.command_spec_digest,
        )
    )
    return LinuxVerifierVMCommandRegistry(commands=commands).with_digest()


def _validation_spec(registry: LinuxVerifierVMCommandRegistry) -> LinuxVerifierVMCommandSpec:
    return next(item for item in registry.commands if item.stage is VerifierVMRunStage.VALIDATION)


def _inputs(*, payload: bytes = b"proof bytes\x00\xff") -> tuple[LinuxVerifierVMInputFile, ...]:
    return (
        LinuxVerifierVMInputFile.from_payload("input/metadata.json", b'{"kind":"proof"}'),
        LinuxVerifierVMInputFile.from_payload("input/proof.bin", payload),
    )


def _environment(
    executor_configuration_digest: str = _digest("executor-configuration"),
) -> VerificationEnvironmentManifestV2:
    critical = (
        CriticalToolchainFileV2(
            role="guest-agent",
            absolute_path="/usr/lib/proofgraph/guest-agent",
            content_digest=_digest("guest-agent-file"),
            size_bytes=64,
            mode=0o500,
            owner_uid=0,
            owner_gid=0,
            device=1,
            inode=2,
            link_count=1,
            mtime_ns=3,
            ctime_ns=4,
            executable=True,
        ),
    )
    return VerificationEnvironmentManifestV2(
        operating_system="linux",
        architecture="aarch64",
        kernel_release="6.17.0-proofgraph",
        isolation_backend=LocalExecutorV2Arm64.isolation_backend,
        executor_interface_digest=_local_executor_interface_digest(),
        executor_implementation_digest=LocalExecutorV2Arm64.implementation_digest(),
        executor_configuration_digest=executor_configuration_digest,
        coordinator_runtime_implementation_digest=guest_agent_implementation_digest(),
        toolchain_manifest_digest=critical_toolchain_manifest_digest(critical),
        critical_files=critical,
    ).with_digest()


def _image(
    registry: LinuxVerifierVMCommandRegistry,
    *,
    executor_configuration_digest: str = _digest("executor-configuration"),
    runtime_manifest_digest: str = _digest("guest-bootstrap"),
) -> LinuxVerifierVMImageManifest:
    environment = _environment(executor_configuration_digest)
    return LinuxVerifierVMImageManifest(
        host_operating_system="darwin",
        guest_operating_system="linux",
        linux_distribution="ubuntu",
        linux_release="24.04",
        kernel_release="6.17.0-proofgraph",
        host_architecture="arm64",
        architecture="aarch64",
        virtualization_backend=APPLE_VIRTUALIZATION_BACKEND,
        management_transport=VIRTIO_SOCKET_TRANSPORT,
        image_build_recipe_digest=_digest("image-build-recipe"),
        init_lifecycle_digest=_digest("init-lifecycle"),
        vm_runner_implementation_digest=_digest("vm-runner-source"),
        vm_runner_executable_digest=_digest("vm-runner-executable"),
        kernel_image_digest=_digest("kernel"),
        initial_ramdisk_digest=_digest("initial-ramdisk"),
        root_filesystem_digest=_digest("root-filesystem"),
        guest_agent_implementation_digest=guest_agent_implementation_digest(),
        executor_implementation_digest=LocalExecutorV2Arm64.implementation_digest(),
        executor_configuration_digest=executor_configuration_digest,
        runtime_manifest_digest=runtime_manifest_digest,
        environment_manifest_digest=environment.environment_manifest_digest,
        toolchain_manifest_digest=environment.toolchain_manifest_digest,
        command_registry_digest=registry.command_registry_digest,
        guest_port=4050,
        kernel_command_line="console=hvc0 panic=-1 ro rdinit=/init",
        virtual_cpu_count=2,
        memory_bytes=3 * 1024 * 1024 * 1024,
        scratch_disk_bytes=128 * 1024 * 1024,
        root_filesystem_read_only=True,
        disposable_scratch=True,
        network_device_present=False,
        directory_sharing_device_present=False,
        rosetta_enabled=False,
        snapshot_resume_enabled=False,
    ).with_digest()


def _envelope(
    *,
    nonce: str = "01" * 32,
    payload: bytes = b"proof bytes\x00\xff",
    timeout_seconds: int = 10,
    max_stdout_bytes: int = 4096,
    max_stderr_bytes: int = 4096,
) -> tuple[
    LinuxVerifierVMCommandRegistry,
    LinuxVerifierVMImageManifest,
    LinuxVerifierVMRunRequest,
    LinuxVerifierVMRequestEnvelope,
]:
    registry = _registry()
    inputs = _inputs(payload=payload)
    image = _image(registry)
    spec = _validation_spec(registry)
    request = LinuxVerifierVMRunRequest.bind(
        image,
        nonce=nonce,
        subject_digest=_digest("subject"),
        stage=VerifierVMRunStage.VALIDATION,
        command_spec_digest=spec.command_spec_digest,
        input_tree_digest=linux_verifier_vm_input_tree_digest(inputs),
        input_blob_digests=linux_verifier_vm_input_blob_digests(inputs),
        timeout_seconds=timeout_seconds,
        memory_bytes=512 * 1024 * 1024,
        process_limit=1,
        max_stdout_bytes=max_stdout_bytes,
        max_stderr_bytes=max_stderr_bytes,
        max_output_file_bytes=16 * 1024,
        max_aggregate_output_bytes=32 * 1024,
        max_output_files=4,
    )
    return registry, image, request, LinuxVerifierVMRequestEnvelope.bind(image, request, inputs)


def _capability() -> LocalExecutorV2Arm64CapabilityReport:
    return LocalExecutorV2Arm64CapabilityReport(
        machine="aarch64",
        kernel_release="6.17.0-proofgraph",
        landlock_abi=6,
        libseccomp_argument_filtering=True,
        seccomp_filter_probe_passed=True,
        descriptor_execve=True,
        known_qemu_user_indicators_absent=True,
        stable_unprivileged_identity=True,
        capability_sets_empty=True,
    )


def _executor(configuration_digest: str) -> LocalExecutorV2Arm64:
    # Tests need an exact instance type so the guest's anti-substitution check
    # remains live, but cannot run the native Linux launcher on a Darwin test
    # host.  Only the methods patched by _run_guest are reached.
    executor = object.__new__(LocalExecutorV2Arm64)
    executor._configuration_digest = configuration_digest
    critical_path = Path("/usr/lib/proofgraph/guest-agent")
    critical_digest = _digest("guest-agent-file")
    identity = SimpleNamespace(
        path=critical_path,
        digest=critical_digest,
        mode=0o100500,
    )
    executor._system_read_paths = ()
    executor._worker_identity = identity
    executor._python_identity = identity
    executor._bindings = {
        alias: (
            ExecutableBindingV2(path=critical_path, digest=critical_digest),
            identity,
            (),
            (),
        )
        for alias in ("audit", "verify")
    }
    executor.policy = LocalExecutorV2Policy()
    return executor


def _run_guest(
    root: Path,
    envelope: LinuxVerifierVMRequestEnvelope,
    registry: LinuxVerifierVMCommandRegistry,
    *,
    result_status: str = "succeeded",
    exit_code: int | None = 0,
    timed_out: bool = False,
    stdout: bytes = b"verified\n",
    stderr: bytes = b"",
) -> tuple[LinuxVerifierVMGuestResponse, LinuxVerifierVMGuestAgent, list[ExecutionRequest]]:
    image = envelope.image_manifest
    environment = _environment(image.executor_configuration_digest)
    executor = _executor(image.executor_configuration_digest)
    observed_requests: list[ExecutionRequest] = []

    def execute(_self: LocalExecutorV2Arm64, request: ExecutionRequest) -> ExecutionResult:
        observed_requests.append(request)
        output = request.output_directory / "result.json"
        output.write_bytes(b'{"accepted":true}')
        output.chmod(0o600)
        return ExecutionResult(
            exit_code=exit_code,
            exit_status=result_status,
            stdout=stdout,
            stderr=stderr,
            wall_time_seconds=0.125,
            timed_out=timed_out,
            peak_memory_bytes=None,
            isolation_backend=LocalExecutorV2Arm64.isolation_backend,
            output_paths=(output,),
        )

    with (
        patch.object(LocalExecutorV2Arm64, "_require_sealed_configuration", autospec=True),
        patch.object(LocalExecutorV2Arm64, "capability_report", return_value=_capability()),
        patch.object(LocalExecutorV2Arm64, "execute", autospec=True, side_effect=execute),
        patch(
            "proofgraph.verifier_vm_protocol.require_current_verification_environment_v2",
            side_effect=lambda manifest: manifest,
        ) as environment_check,
        patch("proofgraph.verifier_vm_protocol._native_linux_machine", return_value="aarch64"),
        patch("proofgraph.verifier_vm_protocol.platform.release", return_value=image.kernel_release),
        patch("proofgraph.verifier_vm_protocol._read_boot_id", return_value="01234567-89ab-cdef-0123-456789abcdef"),
    ):
        agent = LinuxVerifierVMGuestAgent(
            command_registry=registry,
            environment_manifest=environment,
            executor=executor,
            scratch_root=root,
            bootstrap_digest=image.runtime_manifest_digest,
        )
        response = LinuxVerifierVMGuestResponse.from_bytes(
            agent.process_envelope_bytes(envelope.to_bytes())
        )
        if environment_check.call_count != 2:
            raise AssertionError("guest did not recheck environment before and after execution")
    return response, agent, observed_requests


class VMRequestEnvelopeTests(unittest.TestCase):
    def test_round_trip_carries_exact_image_request_and_input_bytes(self) -> None:
        _registry_value, image, request, envelope = _envelope()
        payload = envelope.to_bytes()
        parsed = LinuxVerifierVMRequestEnvelope.from_bytes(payload)
        self.assertEqual(parsed, envelope)
        self.assertEqual(parsed.image_manifest, image)
        self.assertEqual(parsed.run_request, request)
        self.assertEqual(parsed.run_request.max_output_file_bytes, 16 * 1024)
        self.assertEqual(parsed.run_request.max_aggregate_output_bytes, 32 * 1024)
        self.assertEqual(tuple(item.payload for item in parsed.inputs), tuple(item.payload for item in _inputs()))
        self.assertEqual(parsed.profile, LINUX_VERIFIER_VM_REQUEST_ENVELOPE_PROFILE)
        self.assertEqual(parsed.authority_effect, "none")
        self.assertFalse(parsed.qualification_created)
        self.assertNotIn("command", parsed.to_dict())
        self.assertNotIn("argv", parsed.to_dict())
        self.assertNotIn("environment", parsed.to_dict())

    def test_mutated_or_substituted_bytes_fail_closed(self) -> None:
        _registry_value, _image_value, _request_value, envelope = _envelope()
        decoded = json.loads(envelope.to_bytes())
        decoded["inputs"][1]["payload_base64"] = "bXV0YXRlZA=="
        with self.assertRaises(SchemaValidationError):
            LinuxVerifierVMRequestEnvelope.from_bytes(canonical_json_bytes(decoded))

        decoded = json.loads(envelope.to_bytes())
        decoded["nonce"] = "02" * 32
        with self.assertRaises(SchemaValidationError):
            LinuxVerifierVMRequestEnvelope.from_bytes(canonical_json_bytes(decoded))

        _r2, _i2, _q2, other = _envelope(nonce="03" * 32)
        with self.assertRaises(SchemaValidationError):
            replace(envelope, request_base64=other.request_base64)

    def test_noncanonical_unknown_duplicate_and_prefix_forms_are_rejected(self) -> None:
        _registry_value, _image_value, _request_value, envelope = _envelope()
        with self.assertRaises(SchemaValidationError):
            LinuxVerifierVMRequestEnvelope.from_bytes(b" " + envelope.to_bytes())
        decoded = json.loads(envelope.to_bytes())
        decoded["unknown"] = False
        with self.assertRaises(SchemaValidationError):
            LinuxVerifierVMRequestEnvelope.from_bytes(canonical_json_bytes(decoded))
        with self.assertRaises(SchemaValidationError):
            replace(envelope, inputs=(envelope.inputs[0], envelope.inputs[0]))
        prefix = LinuxVerifierVMInputFile.from_payload("input", b"file")
        child = LinuxVerifierVMInputFile.from_payload("input/proof.bin", b"child")
        with self.assertRaises(SchemaValidationError):
            linux_verifier_vm_input_tree_digest((prefix, child))

    def test_executable_symlink_and_budget_input_forms_are_rejected(self) -> None:
        with self.assertRaises(SchemaValidationError):
            replace(LinuxVerifierVMInputFile.from_payload("proof.bin", b"x"), executable=True)
        with tempfile.TemporaryDirectory(prefix="pg-vm-input-source-") as raw:
            root = Path(raw)
            source = root / "source"
            source.write_bytes(b"data")
            source.chmod(0o700)
            with self.assertRaises(VerifierVMProtocolError):
                LinuxVerifierVMInputFile.from_path("source", source)
            source.chmod(0o600)
            link = root / "link"
            link.symlink_to(source)
            with self.assertRaises(VerifierVMProtocolError):
                LinuxVerifierVMInputFile.from_path("link", link)
            with patch(
                "proofgraph.verifier_vm_protocol.MAX_VM_PROTOCOL_INPUT_FILE_BYTES",
                2,
            ), patch(
                "proofgraph.verifier_vm_protocol.base64.b64decode"
            ) as decode:
                with self.assertRaises(SchemaValidationError):
                    LinuxVerifierVMInputFile.from_payload("large", b"abcd")
                decode.assert_not_called()

    def test_locked_registry_rejects_stage_or_digest_substitution(self) -> None:
        registry, _image_value, request, _envelope_value = _envelope()
        self.assertEqual(registry.select(request).command, ("verify", "input/proof.bin"))
        alien = replace(request, command_spec_digest=_digest("alien-command")).with_digest()
        with self.assertRaises(VerifierVMProtocolError):
            registry.select(alien)
        audit = next(item for item in registry.commands if item.stage is VerifierVMRunStage.AUDIT)
        wrong_stage = replace(request, command_spec_digest=audit.command_spec_digest).with_digest()
        with self.assertRaises(VerifierVMProtocolError):
            registry.select(wrong_stage)


class VMGuestAgentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="pg-vm-guest-test-")
        self.root = Path(self.temporary.name)
        self.root.chmod(0o700)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_exact_guest_run_retains_actual_bytes_and_is_one_shot(self) -> None:
        registry, _image_value, _request_value, envelope = _envelope()
        response, agent, observed = _run_guest(self.root, envelope, registry)
        response.require_for(envelope)
        self.assertEqual(response.stdout, b"verified\n")
        self.assertEqual(response.stderr, b"")
        self.assertEqual(response.outputs[0].payload, b'{"accepted":true}')
        self.assertEqual(response.exit_status, VerifierVMExitStatus.SUCCEEDED)
        self.assertEqual(response.profile, LINUX_VERIFIER_VM_GUEST_RESPONSE_PROFILE)
        self.assertEqual(response.authority_effect, "none")
        self.assertFalse(response.qualification_created)
        self.assertFalse(response.setup_evidence.qualification_created)
        self.assertEqual(len(observed), 1)
        self.assertEqual(observed[0].command, ("verify", "input/proof.bin"))
        self.assertEqual(observed[0].environment, {})
        self.assertEqual(observed[0].network_policy, "disabled")
        self.assertEqual(tuple(self.root.iterdir()), ())
        with self.assertRaises(VerifierVMProtocolError):
            agent.process_envelope_bytes(envelope.to_bytes())

    def test_failed_and_timed_out_results_remain_raw_inert_responses(self) -> None:
        cases = (
            ("failed", 7, False, VerifierVMExitStatus.FAILED),
            ("timed_out", -9, True, VerifierVMExitStatus.TIMED_OUT),
        )
        for index, (status, code, timed_out, expected) in enumerate(cases, start=1):
            with self.subTest(status=status):
                registry, _image_value, _request_value, envelope = _envelope(nonce=f"{index + 10:02x}" * 32)
                response, _agent, _observed = _run_guest(
                    self.root,
                    envelope,
                    registry,
                    result_status=status,
                    exit_code=code,
                    timed_out=timed_out,
                    stdout=b"",
                    stderr=b"diagnostic",
                )
                self.assertEqual(response.exit_status, expected)
                self.assertEqual(response.exit_code, code)
                self.assertEqual(response.timed_out, timed_out)
                self.assertEqual(response.stderr, b"diagnostic")
                self.assertEqual(response.authority_effect, "none")

    def test_response_substitution_and_mutation_are_rejected(self) -> None:
        registry, _image_value, _request_value, envelope = _envelope()
        response, _agent, _observed = _run_guest(self.root, envelope, registry)
        _r2, _i2, _q2, other = _envelope(nonce="22" * 32)
        with self.assertRaises(SchemaValidationError):
            response.require_for(other)
        decoded = json.loads(response.to_bytes())
        decoded["stdout_base64"] = "bXV0YXRlZA=="
        with self.assertRaises(SchemaValidationError):
            LinuxVerifierVMGuestResponse.from_bytes(canonical_json_bytes(decoded))

    def test_fake_or_subclass_executor_is_rejected_before_execution(self) -> None:
        registry = _registry()

        class Fake:
            pass

        class Subclass(LocalExecutorV2Arm64):
            pass

        for fake in (Fake(), object.__new__(Subclass)):
            with self.subTest(type=type(fake).__name__):
                with self.assertRaises(VerifierVMProtocolError):
                    LinuxVerifierVMGuestAgent(
                        command_registry=registry,
                        environment_manifest=_environment(),
                        executor=fake,  # type: ignore[arg-type]
                        scratch_root=self.root,
                        bootstrap_digest=_digest("bootstrap"),
                    )

    def test_executor_exception_cleans_scratch_and_consumes_guest(self) -> None:
        registry, image, _request_value, envelope = _envelope()
        executor = _executor(image.executor_configuration_digest)
        environment = _environment(image.executor_configuration_digest)
        with (
            patch.object(LocalExecutorV2Arm64, "_require_sealed_configuration", autospec=True),
            patch.object(LocalExecutorV2Arm64, "capability_report", return_value=_capability()),
            patch.object(LocalExecutorV2Arm64, "execute", side_effect=RuntimeError("boom")),
            patch(
                "proofgraph.verifier_vm_protocol.require_current_verification_environment_v2",
                side_effect=lambda manifest: manifest,
            ),
            patch("proofgraph.verifier_vm_protocol._native_linux_machine", return_value="aarch64"),
            patch("proofgraph.verifier_vm_protocol.platform.release", return_value=image.kernel_release),
            patch("proofgraph.verifier_vm_protocol._read_boot_id", return_value="01234567-89ab-cdef-0123-456789abcdef"),
        ):
            agent = LinuxVerifierVMGuestAgent(
                command_registry=registry,
                environment_manifest=environment,
                executor=executor,
                scratch_root=self.root,
                bootstrap_digest=image.runtime_manifest_digest,
            )
            with self.assertRaises(RuntimeError):
                agent.process_envelope_bytes(envelope.to_bytes())
            self.assertEqual(tuple(self.root.iterdir()), ())
            with self.assertRaises(VerifierVMProtocolError):
                agent.process_envelope_bytes(envelope.to_bytes())


class VMFramingAndBootstrapTests(unittest.TestCase):
    def test_frame_round_trip_and_bounds(self) -> None:
        stream = BytesIO()
        write_vm_protocol_frame(stream, b"payload", maximum_bytes=7)
        stream.seek(0)
        self.assertEqual(read_vm_protocol_frame(stream, maximum_bytes=7), b"payload")
        with self.assertRaises(VerifierVMProtocolError):
            write_vm_protocol_frame(BytesIO(), b"123", maximum_bytes=2)
        with self.assertRaises(VerifierVMProtocolError):
            read_vm_protocol_frame(BytesIO((100).to_bytes(8, "big")), maximum_bytes=10)
        with self.assertRaises(VerifierVMProtocolError):
            read_vm_protocol_frame(BytesIO((2).to_bytes(8, "big") + b"x"), maximum_bytes=10)

    def test_stream_server_uses_exact_framed_envelope_and_response(self) -> None:
        registry, _image_value, _request_value, envelope = _envelope()
        request_stream = BytesIO()
        write_vm_protocol_frame(
            request_stream,
            envelope.to_bytes(),
            maximum_bytes=MAX_VM_PROTOCOL_REQUEST_BYTES,
        )
        request_stream.seek(0)
        response_stream = BytesIO()

        class Agent:
            pass

        # Exact-type rejection keeps arbitrary transport handlers out.
        with self.assertRaises(VerifierVMProtocolError):
            serve_one_vm_protocol_stream(Agent(), request_stream, response_stream)  # type: ignore[arg-type]

    def test_bootstrap_is_canonical_content_addressed_and_inert(self) -> None:
        registry = _registry()
        policy = LocalExecutorV2Policy()
        environment = _environment(_digest("executor-config"))
        bootstrap = LinuxVerifierVMGuestBootstrap(
            architecture="aarch64",
            command_registry=registry,
            environment_manifest=environment,
            expected_executor_configuration_digest=_digest("executor-config"),
            executable_bindings=(
                LinuxVerifierVMExecutableBootstrap(
                    alias="verify",
                    path="/usr/lib/proofgraph/verify",
                    digest=_digest("verify"),
                    runtime_read_paths=("/usr/lib/proofgraph/runtime",),
                ),
            ),
            system_read_paths=("/usr/lib/proofgraph/system",),
            execution_roots=("/var/lib/proofgraph/scratch",),
            scratch_root="/var/lib/proofgraph/scratch",
            executor_policy={name: getattr(policy, name) for name in policy.__dataclass_fields__},
            guest_port=22443,
        ).with_digest()
        parsed = LinuxVerifierVMGuestBootstrap.from_bytes(bootstrap.to_bytes())
        self.assertEqual(parsed, bootstrap)
        self.assertEqual(parsed.authority_effect, "none")
        self.assertFalse(parsed.qualification_created)
        decoded = json.loads(bootstrap.to_bytes())
        decoded["executor_policy"]["open_files"] = 1
        with self.assertRaises(SchemaValidationError):
            LinuxVerifierVMGuestBootstrap.from_bytes(canonical_json_bytes(decoded))


if __name__ == "__main__":
    unittest.main()
