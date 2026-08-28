from __future__ import annotations

import json
from dataclasses import asdict
from dataclasses import replace
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from proofgraph import verifier_vm_runner as vm_runner
from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.executor_v2 import LocalExecutorV2Arm64, LocalExecutorV2Policy
from proofgraph.verification_environment_v2 import (
    CriticalToolchainFileV2,
    VerificationEnvironmentManifestV2,
    critical_toolchain_manifest_digest,
)
from proofgraph.verifier_vm import (
    APPLE_VIRTUALIZATION_BACKEND,
    VIRTIO_SOCKET_TRANSPORT,
    LinuxVerifierVMImageManifest,
    LinuxVerifierVMRunRequest,
    VerifierVMRunStage,
)
from proofgraph.verifier_vm_runner import (
    LinuxVerifierVMHostPaths,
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
    VerifierVMArtifactDrift,
    VerifierVMRunnerError,
    VerifierVMRunnerTimeout,
    _DarwinHostIdentity,
    _observe_darwin_host_identity,
    candidate_host_adapter_implementation_digest_v2,
    run_candidate_enrollment_v2,
)
from proofgraph.verifier_vm_enrollment_v2 import (
    LinuxVerifierVMCandidateRequestV2,
    LinuxVerifierVMCandidateResponseV2,
)
from proofgraph.verifier_vm_image_build_v2 import (
    LinuxVerifierVMCandidateLaunchPlanV2,
)
from proofgraph.verifier_vm_protocol import (
    LinuxVerifierVMCommandRegistry,
    LinuxVerifierVMCommandSpec,
    LinuxVerifierVMExecutableBootstrap,
    LinuxVerifierVMGuestBootstrap,
    LinuxVerifierVMInputFile,
    LinuxVerifierVMRequestEnvelope,
    linux_verifier_vm_input_blob_digests,
    linux_verifier_vm_input_tree_digest,
)


_FAKE_RUNNER = r'''#!__PYTHON__
import hashlib
import json
import os
import pathlib
import stat
import sys
import time


def canonical(value):
    return json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def digest(payload):
    return "sha256:" + hashlib.sha256(payload).hexdigest()


if len(sys.argv) != 3 or sys.argv[1] != "run":
    raise SystemExit(91)
launch_path = pathlib.Path(sys.argv[2])
launch_bytes = launch_path.read_bytes()
launch = json.loads(launch_bytes.decode("utf-8"))
if canonical(launch) != launch_bytes:
    raise SystemExit(92)
if set(launch) != {
    "schema_version", "profile", "host_architecture", "guest_architecture",
    "kernel", "initial_ramdisk", "root_disk", "scratch_path",
    "scratch_bytes", "cpu_count", "memory_bytes", "guest_port",
    "kernel_command_line", "request_path", "response_path",
    "startup_timeout_seconds", "timeout_seconds", "response_grace_seconds",
    "maximum_response_bytes",
}:
    raise SystemExit(93)
for name in ("kernel", "initial_ramdisk", "root_disk"):
    if set(launch[name]) != {"path", "digest"}:
        raise SystemExit(94)
request_path = pathlib.Path(launch["request_path"])
response_path = pathlib.Path(launch["response_path"])
scratch_path = pathlib.Path(launch["scratch_path"])
if response_path.exists() or response_path.is_symlink():
    raise SystemExit(95)
if scratch_path.exists() or scratch_path.is_symlink():
    raise SystemExit(96)
if pathlib.Path.cwd().resolve() != launch_path.parent.resolve():
    raise SystemExit(97)
if stat.S_IMODE(launch_path.parent.stat().st_mode) != 0o700:
    raise SystemExit(98)
if stat.S_IMODE(request_path.stat().st_mode) != 0o600:
    raise SystemExit(99)
request_bytes = request_path.read_bytes()
request = json.loads(request_bytes.decode("utf-8"))
if canonical(request) != request_bytes:
    raise SystemExit(100)
expected_environment = {"HOME", "LANG", "LC_ALL", "PATH", "TMPDIR", "TZ"}
observed_environment = set(os.environ)
if (
    not expected_environment <= observed_environment
    or observed_environment - expected_environment > {"__CF_USER_TEXT_ENCODING"}
):
    raise SystemExit(101)

behavior = "__BEHAVIOR__"
if behavior == "phase-delay":
    # Exceed the target budget alone while remaining inside the fixed outer
    # startup/transport/cleanup envelope.
    time.sleep(launch["timeout_seconds"] + 0.25)
if behavior == "timeout":
    time.sleep(30)
if behavior == "nonzero":
    raise SystemExit(7)
if behavior == "mutate-kernel":
    with open(launch["kernel"]["path"], "ab") as stream:
        stream.write(b"mutation")
if behavior == "mutate-runner":
    runner_path = pathlib.Path(sys.argv[0])
    runner_path.chmod(0o700)
    with runner_path.open("ab") as stream:
        stream.write(b"# mutation\n")
    runner_path.chmod(0o500)

scratch_fd = os.open(scratch_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.close(scratch_fd)
if behavior != "residual-scratch":
    scratch_path.unlink()

response = canonical({
    "authority_effect": "none",
    "environment_keys": sorted(os.environ),
    "launch": launch,
    "request": request,
})
if behavior == "noncanonical":
    response = b'{"z": 1, "a": 2}'
if behavior == "duplicate-json":
    response = b'{"x":1,"x":2}'
if behavior == "deep-json":
    response = b'{"x":' + b'[' * 65 + b'0' + b']' * 65 + b'}'
if behavior == "unbounded-integer-json":
    response = b'{"x":9223372036854775808}'
if behavior == "oversized":
    response = b"x" * (launch["maximum_response_bytes"] + 1)
if behavior == "symlink-response":
    os.symlink(request_path, response_path)
else:
    response_fd = os.open(
        response_path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    with os.fdopen(response_fd, "wb") as stream:
        stream.write(response)

status = {
    "profile": "proofgraph.macos-linux-verifier-vm-runner/1",
    "response_digest": digest(response if behavior != "symlink-response" else request_bytes),
}
if behavior == "invalid-status":
    status["response_digest"] = digest(b"wrong-response")
sys.stdout.buffer.write(canonical(status) + b"\n")
sys.stdout.buffer.flush()
if behavior == "residual-process":
    child = os.fork()
    if child == 0:
        os.close(1)
        os.close(2)
        time.sleep(30)
        os._exit(0)
'''


def _digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def _write(path: Path, payload: bytes, *, executable: bool = False) -> str:
    path.write_bytes(payload)
    path.chmod(0o700 if executable else 0o600)
    return sha256_digest(payload)


class MacOSLinuxVerifierVMHostAdapterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="pg-vm-adapter-test-")
        self.root = Path(self.temporary.name).resolve()
        interpreter = Path(sys.executable).as_posix()
        if "\n" in interpreter or not interpreter.isascii():
            self.skipTest("test interpreter cannot be represented by a fake shebang")
        self.interpreter = interpreter
        runner_bytes = (
            _FAKE_RUNNER.replace("__PYTHON__", interpreter)
            .replace("__BEHAVIOR__", "success")
            .encode("utf-8")
        )
        self.runner_path = self.root / "fake-runner"
        self.kernel_path = self.root / "vmlinuz"
        self.ramdisk_path = self.root / "initramfs"
        self.rootfs_path = self.root / "rootfs.raw"
        runner_digest = _write(self.runner_path, runner_bytes, executable=True)
        kernel_digest = _write(self.kernel_path, b"kernel")
        ramdisk_digest = _write(self.ramdisk_path, b"ramdisk")
        rootfs_digest = _write(self.rootfs_path, b"rootfs")
        self.image = LinuxVerifierVMImageManifest(
            host_operating_system="darwin",
            guest_operating_system="linux",
            linux_distribution="ubuntu",
            linux_release="24.04",
            kernel_release="6.8.0-79-generic",
            host_architecture="arm64",
            architecture="aarch64",
            virtualization_backend=APPLE_VIRTUALIZATION_BACKEND,
            management_transport=VIRTIO_SOCKET_TRANSPORT,
            image_build_recipe_digest=_digest("image-build-recipe"),
            init_lifecycle_digest=_digest("init-lifecycle"),
            vm_runner_implementation_digest=_digest("runner-source"),
            vm_runner_executable_digest=runner_digest,
            kernel_image_digest=kernel_digest,
            initial_ramdisk_digest=ramdisk_digest,
            root_filesystem_digest=rootfs_digest,
            guest_agent_implementation_digest=_digest("guest-agent"),
            executor_implementation_digest=_digest("executor"),
            executor_configuration_digest=_digest("executor-config"),
            runtime_manifest_digest=_digest("runtime"),
            environment_manifest_digest=_digest("environment"),
            toolchain_manifest_digest=_digest("toolchain"),
            command_registry_digest=_digest("commands"),
            guest_port=22443,
            kernel_command_line="console=hvc0 panic=-1 ro rdinit=/init",
            virtual_cpu_count=2,
            memory_bytes=3 * 1024 * 1024 * 1024,
            scratch_disk_bytes=64 * 1024 * 1024,
            root_filesystem_read_only=True,
            disposable_scratch=True,
            network_device_present=False,
            directory_sharing_device_present=False,
            rosetta_enabled=False,
            snapshot_resume_enabled=False,
        ).with_digest()
        self.paths = LinuxVerifierVMHostPaths(
            runner=self.runner_path,
            kernel=self.kernel_path,
            initial_ramdisk=self.ramdisk_path,
            root_filesystem=self.rootfs_path,
        )
        self.host_identity = _DarwinHostIdentity(
            kernel_release="25.0.0",
            product_version="26.0",
            build_version="25A000",
            architecture="arm64",
        )
        self.host_observer = mock.patch(
            "proofgraph.verifier_vm_runner._observe_darwin_host_identity",
            return_value=self.host_identity,
        )
        self.observe_host = self.host_observer.start()
        self.process_custody = mock.patch(
            "proofgraph.verifier_vm_runner."
            "_require_no_unrelated_same_uid_processes"
        )
        self.require_process_custody = self.process_custody.start()

    def tearDown(self) -> None:
        self.process_custody.stop()
        self.host_observer.stop()
        self.temporary.cleanup()

    def request(
        self,
        *,
        timeout_seconds: int = 5,
        image: LinuxVerifierVMImageManifest | None = None,
    ) -> LinuxVerifierVMRunRequest:
        return LinuxVerifierVMRunRequest.bind(
            self.image if image is None else image,
            nonce="01" * 32,
            subject_digest=_digest("subject"),
            stage=VerifierVMRunStage.VALIDATION,
            command_spec_digest=_digest("command"),
            input_tree_digest=_digest("tree"),
            input_blob_digests=(_digest("blob"),),
            timeout_seconds=timeout_seconds,
            memory_bytes=512 * 1024 * 1024,
            process_limit=1,
            max_stdout_bytes=4096,
            max_stderr_bytes=4096,
            max_output_file_bytes=4096,
            max_aggregate_output_bytes=8192,
            max_output_files=4,
        )

    def adapter(
        self,
        behavior: str = "success",
        *,
        paths: LinuxVerifierVMHostPaths | None = None,
        maximum_response_bytes: int = 64 * 1024,
    ) -> MacOSLinuxVerifierVMHostAdapter:
        selected_image = self.image
        selected_paths = self.paths if paths is None else paths
        if behavior != "success":
            runner_path = self.root / f"fake-runner-{behavior}"
            runner_bytes = (
                _FAKE_RUNNER.replace("__PYTHON__", self.interpreter)
                .replace("__BEHAVIOR__", behavior)
                .encode("utf-8")
            )
            runner_digest = _write(runner_path, runner_bytes, executable=True)
            selected_image = replace(
                self.image,
                manifest_digest="",
                vm_runner_executable_digest=runner_digest,
            ).with_digest()
            selected_paths = replace(selected_paths, runner=runner_path)
        return MacOSLinuxVerifierVMHostAdapter(
            selected_image,
            paths=selected_paths,
            maximum_response_bytes=maximum_response_bytes,
            temporary_parent=self.root,
        )

    def assert_private_workspace_residue(self, *, prefix: str) -> Path:
        residues = tuple(self.root.glob(f"{prefix}*"))
        self.assertEqual(len(residues), 1)
        self.assertTrue(any(residues[0].iterdir()))
        return residues[0]

    def remove_private_workspace_residue(self, residue: Path) -> None:
        for child in residue.iterdir():
            child.unlink()
        residue.rmdir()

    def test_returns_only_raw_canonical_response_and_exact_launch_binding(self) -> None:
        adapter = self.adapter()
        request = self.request()
        response = adapter.run(request)
        self.assertIs(type(response), bytes)
        self.assertEqual(canonical_json_bytes(json.loads(response)), response)
        decoded = json.loads(response)
        launch = decoded["launch"]
        self.assertEqual(launch["profile"], MACOS_LINUX_VERIFIER_VM_RUNNER_PROFILE)
        self.assertEqual(launch["host_architecture"], "arm64")
        self.assertEqual(launch["guest_architecture"], "aarch64")
        self.assertNotIn("architecture", launch)
        self.assertEqual(
            launch["kernel"],
            {
                "digest": self.image.kernel_image_digest,
                "path": self.kernel_path.as_posix(),
            },
        )
        self.assertEqual(
            launch["initial_ramdisk"]["digest"],
            self.image.initial_ramdisk_digest,
        )
        self.assertEqual(
            launch["root_disk"]["digest"], self.image.root_filesystem_digest
        )
        self.assertEqual(launch["memory_bytes"], self.image.memory_bytes)
        self.assertNotEqual(launch["memory_bytes"], request.memory_bytes)
        self.assertEqual(
            launch["startup_timeout_seconds"],
            MACOS_LINUX_VERIFIER_VM_RUNNER_STARTUP_TIMEOUT_SECONDS,
        )
        self.assertEqual(launch["timeout_seconds"], request.timeout_seconds)
        self.assertEqual(
            launch["response_grace_seconds"],
            MACOS_LINUX_VERIFIER_VM_RUNNER_RESPONSE_GRACE_SECONDS,
        )
        self.assertEqual(decoded["request"], request.to_dict())
        self.assertEqual(adapter.authority_effect, "none")
        self.assertFalse(adapter.qualification_created)
        self.assertFalse(adapter.closure_created)
        self.assertFalse(adapter.authoritative_status_created)
        configuration = json.loads(adapter.configuration_bytes)
        self.assertEqual(
            configuration["profile"],
            MACOS_LINUX_VERIFIER_VM_HOST_CONFIGURATION_PROFILE,
        )
        self.assertEqual(
            configuration["adapter_implementation"]["digest"],
            adapter.adapter_implementation_digest,
        )
        self.assertEqual(
            configuration["darwin_host_identity"],
            self.host_identity.identity_object(),
        )
        self.assertEqual(
            configuration["environment_manifest_digest"],
            self.image.environment_manifest_digest,
        )
        self.assertEqual(configuration["vm_memory_bytes"], self.image.memory_bytes)
        self.assertEqual(
            configuration["runner_startup_timeout_seconds"],
            MACOS_LINUX_VERIFIER_VM_RUNNER_STARTUP_TIMEOUT_SECONDS,
        )
        self.assertEqual(
            configuration["runner_response_grace_seconds"],
            MACOS_LINUX_VERIFIER_VM_RUNNER_RESPONSE_GRACE_SECONDS,
        )
        self.assertEqual(
            configuration["runner_cleanup_grace_seconds"],
            MACOS_LINUX_VERIFIER_VM_RUNNER_CLEANUP_GRACE_SECONDS,
        )
        self.assertEqual(
            configuration["runner_process_containment"],
            "hard-rlimit-nproc-zero-and-same-uid-process-exclusion",
        )
        credential = configuration["host_containment"]["credential_identity"]
        self.assertEqual(
            configuration["host_containment"]["profile"],
            MACOS_LINUX_VERIFIER_VM_HOST_CONTAINMENT_PROFILE,
        )
        self.assertEqual(
            configuration["host_containment"]["filesystem_identity_source"],
            MACOS_LINUX_VERIFIER_VM_FILESYSTEM_IDENTITY_SOURCE,
        )
        self.assertEqual(
            configuration["host_containment"]["temporary_parent_policy"],
            MACOS_LINUX_VERIFIER_VM_TEMPORARY_PARENT_POLICY,
        )
        self.assertEqual(
            configuration["host_containment"]["artifact_custody_policy"],
            MACOS_LINUX_VERIFIER_VM_ARTIFACT_CUSTODY_POLICY,
        )
        self.assertEqual(
            configuration["host_containment"]["same_uid_process_policy"],
            MACOS_LINUX_VERIFIER_VM_SAME_UID_PROCESS_POLICY,
        )
        self.assertEqual(credential["real_uid"], os.getuid())
        self.assertEqual(credential["effective_uid"], os.geteuid())
        self.assertEqual(credential["real_gid"], os.getgid())
        self.assertEqual(credential["effective_gid"], os.getegid())
        self.assertEqual(
            configuration["host_containment"][
                "dedicated_account_credential_custody"
            ],
            "external-evidence-required",
        )
        self.assertEqual(
            configuration["host_containment"]["adapter_package_custody"],
            "external-evidence-required",
        )
        self.assertEqual(
            configuration["temporary_parent"]["filesystem_id"],
            os.statvfs(self.root).f_fsid,
        )
        for artifact in (
            "adapter_implementation",
            "runner",
            "kernel",
            "initial_ramdisk",
            "root_filesystem",
        ):
            self.assertEqual(
                configuration[artifact]["filesystem_id"],
                configuration[artifact]["parent_chain"][-1]["filesystem_id"],
            )
            self.assertEqual(configuration[artifact]["parent_chain"][0]["path"], "/")
        self.assertEqual(
            sha256_digest(adapter.configuration_bytes),
            adapter.configuration_digest,
        )
        self.assertEqual(
            tuple(self.root.glob("proofgraph-verifier-vm-*")),
            (),
        )

    def test_transports_the_exact_byte_carrying_envelope(self) -> None:
        inputs = (LinuxVerifierVMInputFile.from_payload("proof.bin", b"proof"),)
        request = LinuxVerifierVMRunRequest.bind(
            self.image,
            nonce="09" * 32,
            subject_digest=_digest("subject"),
            stage=VerifierVMRunStage.VALIDATION,
            command_spec_digest=_digest("command"),
            input_tree_digest=linux_verifier_vm_input_tree_digest(inputs),
            input_blob_digests=linux_verifier_vm_input_blob_digests(inputs),
            timeout_seconds=5,
            memory_bytes=512 * 1024 * 1024,
            process_limit=1,
            max_stdout_bytes=4096,
            max_stderr_bytes=4096,
            max_output_file_bytes=4096,
            max_aggregate_output_bytes=8192,
            max_output_files=4,
        )
        envelope = LinuxVerifierVMRequestEnvelope.bind(self.image, request, inputs)
        response = json.loads(self.adapter().run_envelope(envelope))
        self.assertEqual(response["request"], envelope.to_dict())
        self.assertEqual(response["request"]["inputs"][0]["payload_base64"], "cHJvb2Y=")

    def test_fails_on_actual_host_architecture_or_identity_drift(self) -> None:
        self.observe_host.return_value = replace(
            self.host_identity,
            architecture="x86_64",
        )
        with self.assertRaisesRegex(VerifierVMRunnerError, "architecture"):
            self.adapter()
        self.observe_host.return_value = self.host_identity
        adapter = self.adapter()
        self.observe_host.return_value = replace(
            self.host_identity,
            build_version="25A001",
        )
        with self.assertRaisesRegex(VerifierVMArtifactDrift, "host identity"):
            adapter.run(self.request())
        self.observe_host.return_value = self.host_identity

    def test_revalidates_bound_credential_and_filesystem_identity(self) -> None:
        adapter = self.adapter()
        credential = vm_runner._observe_host_credential_identity()
        with (
            mock.patch.object(
                vm_runner,
                "_observe_host_credential_identity",
                return_value=replace(
                    credential,
                    effective_gid=credential.effective_gid + 1,
                ),
            ),
            self.assertRaisesRegex(
                VerifierVMArtifactDrift,
                "credential identity drifted",
            ),
        ):
            adapter.run(self.request())

        descriptor_filesystem_id = vm_runner._descriptor_filesystem_id
        temporary_parent_identity = adapter._temporary_parent_identity

        def drift_temporary_parent_filesystem_id(
            descriptor: int,
            *,
            label: str,
        ) -> int:
            filesystem_id = descriptor_filesystem_id(descriptor, label=label)
            observed = os.fstat(descriptor)
            if (
                observed.st_dev,
                observed.st_ino,
            ) == (
                temporary_parent_identity.device,
                temporary_parent_identity.inode,
            ):
                return filesystem_id + 1
            return filesystem_id

        with (
            mock.patch.object(
                vm_runner,
                "_descriptor_filesystem_id",
                side_effect=drift_temporary_parent_filesystem_id,
            ),
            self.assertRaisesRegex(
                VerifierVMArtifactDrift,
                "temporary parent identity drifted",
            ),
        ):
            adapter.run(self.request())

    def test_host_observer_rejects_non_darwin(self) -> None:
        # Temporarily call through the real observer instead of the portable
        # fixture; no Darwin label from image JSON can bypass this check.
        with (
            mock.patch("proofgraph.verifier_vm_runner.sys.platform", "linux"),
            mock.patch("proofgraph.verifier_vm_runner.platform.system", return_value="Linux"),
        ):
            with self.assertRaisesRegex(VerifierVMRunnerError, "native Darwin"):
                _observe_darwin_host_identity()

    def test_containment_preflight_rejects_darwin_root_and_threaded_launch(
        self,
    ) -> None:
        root = vm_runner._HostCredentialIdentity(0, 0, 0, 0)
        with (
            mock.patch.object(vm_runner.sys, "platform", "darwin"),
            mock.patch.object(
                vm_runner,
                "_observe_host_credential_identity",
                return_value=root,
            ),
            self.assertRaisesRegex(VerifierVMRunnerError, "non-root"),
        ):
            vm_runner._require_runner_process_containment_preflight(
                expected_credential=root,
            )

        mismatched_uid = vm_runner._HostCredentialIdentity(501, 502, 20, 20)
        with (
            mock.patch.object(vm_runner.sys, "platform", "darwin"),
            mock.patch.object(
                vm_runner,
                "_observe_host_credential_identity",
                return_value=mismatched_uid,
            ),
            self.assertRaisesRegex(VerifierVMRunnerError, "matching real and effective"),
        ):
            vm_runner._require_runner_process_containment_preflight(
                expected_credential=mismatched_uid,
            )

        credential = vm_runner._HostCredentialIdentity(501, 501, 20, 20)
        with (
            mock.patch.object(vm_runner.sys, "platform", "darwin"),
            mock.patch.object(
                vm_runner,
                "_observe_host_credential_identity",
                return_value=credential,
            ),
            mock.patch.object(
                vm_runner.sys,
                "_current_frames",
                return_value={1: object(), 2: object()},
            ),
            self.assertRaisesRegex(VerifierVMRunnerError, "single-threaded"),
        ):
            vm_runner._require_runner_process_containment_preflight(
                expected_credential=credential,
            )

        self.require_process_custody.reset_mock()
        with (
            mock.patch.object(vm_runner.sys, "platform", "darwin"),
            mock.patch.object(
                vm_runner,
                "_observe_host_credential_identity",
                return_value=credential,
            ),
        ):
            vm_runner._require_runner_process_containment_preflight(
                expected_credential=credential,
            )
        self.require_process_custody.assert_called_once_with(credential)

    def test_same_uid_process_observation_rejects_unrelated_processes(self) -> None:
        credential = vm_runner._HostCredentialIdentity(501, 501, 20, 20)

        def process(pid: int, parent: int, *, uid: int = 501):
            return vm_runner._DarwinProcessIdentity(
                pid,
                parent,
                uid,
                uid,
                20,
                20,
            )

        related = (
            process(1, 0, uid=0),
            process(10, 1),
            process(20, 10),
            vm_runner._DarwinProcessIdentity(21, 20, 501, 0, 20, 20),
        )
        vm_runner._require_related_same_uid_process_snapshot(
            related,
            observer_pid=21,
            current_pid=20,
            credential=credential,
        )

        with self.assertRaisesRegex(VerifierVMRunnerError, "unrelated same-UID"):
            vm_runner._require_related_same_uid_process_snapshot(
                (*related, process(30, 10)),
                observer_pid=21,
                current_pid=20,
                credential=credential,
            )

    def test_same_uid_process_observation_requires_exact_observer_and_ancestry(
        self,
    ) -> None:
        credential = vm_runner._HostCredentialIdentity(501, 501, 20, 20)
        process = vm_runner._DarwinProcessIdentity
        incomplete = (
            process(20, 10, 501, 501, 20, 20),
            process(21, 20, 501, 501, 20, 20),
        )
        with self.assertRaisesRegex(VerifierVMRunnerError, "ancestry is incomplete"):
            vm_runner._require_related_same_uid_process_snapshot(
                incomplete,
                observer_pid=21,
                current_pid=20,
                credential=credential,
            )
        with self.assertRaisesRegex(VerifierVMRunnerError, "observer identity"):
            vm_runner._require_related_same_uid_process_snapshot(
                (
                    process(1, 0, 0, 0, 0, 0),
                    process(20, 1, 501, 501, 20, 20),
                    process(21, 1, 501, 501, 20, 20),
                ),
                observer_pid=21,
                current_pid=20,
                credential=credential,
            )

    def test_configuration_digest_covers_operational_inputs_and_fails_on_mutation(self) -> None:
        adapter = self.adapter()
        other_image = replace(
            self.image,
            manifest_digest="",
            guest_port=22444,
        ).with_digest()
        different_port = MacOSLinuxVerifierVMHostAdapter(
            other_image,
            paths=self.paths,
            maximum_response_bytes=64 * 1024,
            temporary_parent=self.root,
        )
        different_command = self.adapter("noncanonical")
        self.assertNotEqual(
            adapter.configuration_digest, different_port.configuration_digest
        )
        self.assertNotEqual(
            adapter.configuration_digest, different_command.configuration_digest
        )
        adapter.guest_port = 22445
        with self.assertRaisesRegex(VerifierVMArtifactDrift, "configuration"):
            adapter.run(self.request())

    def test_rejects_digest_mismatch_and_symlink_boundaries(self) -> None:
        wrong_image = replace(
            self.image,
            manifest_digest="",
            kernel_image_digest=_digest("not-the-kernel"),
        ).with_digest()
        with self.assertRaises(VerifierVMArtifactDrift):
            MacOSLinuxVerifierVMHostAdapter(
                wrong_image,
                paths=self.paths,
                temporary_parent=self.root,
            )

        kernel_link = self.root / "kernel-link"
        kernel_link.symlink_to(self.kernel_path)
        linked_paths = LinuxVerifierVMHostPaths(
            runner=self.runner_path,
            kernel=kernel_link,
            initial_ramdisk=self.ramdisk_path,
            root_filesystem=self.rootfs_path,
        )
        with self.assertRaises(VerifierVMRunnerError):
            self.adapter(paths=linked_paths)

    def test_requires_explicit_private_temporary_parent(self) -> None:
        with self.assertRaises(TypeError):
            MacOSLinuxVerifierVMHostAdapter(
                self.image,
                paths=self.paths,
            )

        self.root.chmod(0o750)
        try:
            with self.assertRaisesRegex(VerifierVMRunnerError, "mode exactly 0700"):
                MacOSLinuxVerifierVMHostAdapter(
                    self.image,
                    paths=self.paths,
                    temporary_parent=self.root,
                )
        finally:
            self.root.chmod(0o700)

    def test_rejects_symlinked_or_writable_artifact_parent_chain(self) -> None:
        artifact_parent = self.root / "artifact-custody"
        artifact_parent.mkdir(mode=0o700)
        runner = artifact_parent / "runner"
        kernel = artifact_parent / "kernel"
        ramdisk = artifact_parent / "ramdisk"
        rootfs = artifact_parent / "rootfs"
        _write(runner, self.runner_path.read_bytes(), executable=True)
        _write(kernel, self.kernel_path.read_bytes())
        _write(ramdisk, self.ramdisk_path.read_bytes())
        _write(rootfs, self.rootfs_path.read_bytes())
        safe_paths = LinuxVerifierVMHostPaths(
            runner=runner,
            kernel=kernel,
            initial_ramdisk=ramdisk,
            root_filesystem=rootfs,
        )
        MacOSLinuxVerifierVMHostAdapter(
            self.image,
            paths=safe_paths,
            temporary_parent=self.root,
        )

        alias = self.root / "artifact-custody-alias"
        alias.symlink_to(artifact_parent, target_is_directory=True)
        aliased_paths = LinuxVerifierVMHostPaths(
            runner=alias / "runner",
            kernel=alias / "kernel",
            initial_ramdisk=alias / "ramdisk",
            root_filesystem=alias / "rootfs",
        )
        with self.assertRaisesRegex(VerifierVMRunnerError, "contains a symlink"):
            MacOSLinuxVerifierVMHostAdapter(
                self.image,
                paths=aliased_paths,
                temporary_parent=self.root,
            )

        artifact_parent.chmod(0o770)
        try:
            with self.assertRaisesRegex(
                VerifierVMRunnerError,
                "group/world-writable directory",
            ):
                MacOSLinuxVerifierVMHostAdapter(
                    self.image,
                    paths=safe_paths,
                    temporary_parent=self.root,
                )
        finally:
            artifact_parent.chmod(0o700)

    @unittest.skipUnless(sys.platform == "darwin", "requires Darwin ACLs")
    def test_rejects_extended_acl_on_artifact_parent_chain(self) -> None:
        artifact_parent = self.root / "artifact-acl-custody"
        artifact_parent.mkdir(mode=0o700)
        runner = artifact_parent / "runner"
        kernel = artifact_parent / "kernel"
        ramdisk = artifact_parent / "ramdisk"
        rootfs = artifact_parent / "rootfs"
        _write(runner, self.runner_path.read_bytes(), executable=True)
        _write(kernel, self.kernel_path.read_bytes())
        _write(ramdisk, self.ramdisk_path.read_bytes())
        _write(rootfs, self.rootfs_path.read_bytes())
        subprocess.run(
            [
                "/bin/chmod",
                "+a",
                "everyone allow read,search",
                artifact_parent.as_posix(),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            with self.assertRaisesRegex(
                VerifierVMRunnerError,
                "extended-ACL custody",
            ):
                self.adapter(
                    paths=LinuxVerifierVMHostPaths(
                        runner=runner,
                        kernel=kernel,
                        initial_ramdisk=ramdisk,
                        root_filesystem=rootfs,
                    )
                )
        finally:
            subprocess.run(
                ["/bin/chmod", "-RN", artifact_parent.as_posix()],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

    def test_rejects_hardlinked_runner_and_every_vm_artifact(self) -> None:
        cases = (
            ("runner", self.runner_path, "runner executable"),
            ("kernel", self.kernel_path, "VM kernel"),
            ("initial-ramdisk", self.ramdisk_path, "initial ramdisk"),
            ("root-filesystem", self.rootfs_path, "root filesystem"),
        )
        for role, source, label in cases:
            alias = self.root / f"{role}-hardlink"
            os.link(source, alias)
            try:
                with self.subTest(role=role), self.assertRaisesRegex(
                    VerifierVMRunnerError,
                    f"{label}.*exactly one filesystem link",
                ):
                    self.adapter()
            finally:
                alias.unlink()

    def test_rejects_link_count_drift_after_adapter_construction(self) -> None:
        for role, source in (
            ("runner", self.runner_path),
            ("kernel", self.kernel_path),
            ("initial-ramdisk", self.ramdisk_path),
            ("root-filesystem", self.rootfs_path),
        ):
            adapter = self.adapter()
            alias = self.root / f"drift-{role}-hardlink"
            os.link(source, alias)
            try:
                with self.subTest(role=role), self.assertRaisesRegex(
                    VerifierVMArtifactDrift,
                    "bound VM artifact identity drifted",
                ):
                    adapter.run(self.request(image=adapter.image_manifest))
            finally:
                alias.unlink()

    def test_rejects_artifact_mutation_after_execution(self) -> None:
        adapter = self.adapter("mutate-kernel")
        with self.assertRaises(VerifierVMArtifactDrift):
            adapter.run(self.request(image=adapter.image_manifest))

    def test_rejects_staged_runner_mutation_after_execution(self) -> None:
        adapter = self.adapter("mutate-runner")
        with self.assertRaisesRegex(VerifierVMArtifactDrift, "staged VM runner"):
            adapter.run(self.request(image=adapter.image_manifest))

    def test_kills_a_timed_out_runner(self) -> None:
        started = __import__("time").monotonic()
        with (
            mock.patch(
                "proofgraph.verifier_vm_runner."
                "MACOS_LINUX_VERIFIER_VM_RUNNER_CLEANUP_GRACE_SECONDS",
                1,
            ),
            mock.patch(
                "proofgraph.verifier_vm_runner."
                "MACOS_LINUX_VERIFIER_VM_RUNNER_STARTUP_TIMEOUT_SECONDS",
                1,
            ),
            mock.patch(
                "proofgraph.verifier_vm_runner."
                "MACOS_LINUX_VERIFIER_VM_RUNNER_RESPONSE_GRACE_SECONDS",
                1,
            ),
            self.assertRaises(VerifierVMRunnerTimeout) as raised,
        ):
            adapter = self.adapter("timeout")
            adapter.run(self.request(timeout_seconds=1, image=adapter.image_manifest))
        self.assertLess(__import__("time").monotonic() - started, 5)
        residue = self.assert_private_workspace_residue(
            prefix="proofgraph-verifier-vm-"
        )
        self.assertIn(
            "workspace residue was preserved",
            "\n".join(getattr(raised.exception, "__notes__", ())),
        )
        self.remove_private_workspace_residue(residue)

    def test_fixed_host_phase_budgets_do_not_consume_target_timeout(self) -> None:
        adapter = self.adapter("phase-delay")
        request = self.request(timeout_seconds=1, image=adapter.image_manifest)
        started = __import__("time").monotonic()

        response = adapter.run(request)

        elapsed = __import__("time").monotonic() - started
        self.assertGreaterEqual(elapsed, 1.0)
        self.assertEqual(json.loads(response)["request"]["timeout_seconds"], 1)
        self.assertEqual(tuple(self.root.glob("proofgraph-verifier-vm-*")), ())

    def test_rejects_residual_scratch_and_runner_process_creation(self) -> None:
        cases = (
            ("residual-scratch", "scratch image after runner exit"),
            (
                "residual-process",
                "exited nonzero|residual process-group member",
            ),
        )
        for behavior, message in cases:
            adapter = self.adapter(behavior)
            with self.subTest(behavior=behavior), self.assertRaisesRegex(
                VerifierVMRunnerError,
                message,
            ):
                adapter.run(self.request(image=adapter.image_manifest))
            residue = self.assert_private_workspace_residue(
                prefix="proofgraph-verifier-vm-"
            )
            self.remove_private_workspace_residue(residue)

    def test_rejects_nonzero_runner(self) -> None:
        adapter = self.adapter("nonzero")
        with self.assertRaisesRegex(VerifierVMRunnerError, "exited nonzero") as raised:
            adapter.run(self.request(image=adapter.image_manifest))
        residue = self.assert_private_workspace_residue(
            prefix="proofgraph-verifier-vm-"
        )
        self.assertIn(
            "workspace residue was preserved",
            "\n".join(getattr(raised.exception, "__notes__", ())),
        )
        self.remove_private_workspace_residue(residue)

    def test_invalid_success_status_preserves_workspace(self) -> None:
        adapter = self.adapter("invalid-status")
        with self.assertRaisesRegex(VerifierVMRunnerError, "status") as raised:
            adapter.run(self.request(image=adapter.image_manifest))
        residue = self.assert_private_workspace_residue(
            prefix="proofgraph-verifier-vm-"
        )
        self.assertIn(
            "workspace residue was preserved",
            "\n".join(getattr(raised.exception, "__notes__", ())),
        )
        self.remove_private_workspace_residue(residue)

    def test_rejects_symlink_oversized_and_noncanonical_responses(self) -> None:
        cases = (
            ("symlink-response", 64 * 1024, "symlink"),
            ("oversized", 16 * 1024, "byte cap"),
            ("noncanonical", 64 * 1024, "canonical"),
            ("duplicate-json", 64 * 1024, "canonical"),
            ("deep-json", 64 * 1024, "canonical"),
            ("unbounded-integer-json", 64 * 1024, "canonical"),
        )
        for behavior, maximum, message in cases:
            adapter = self.adapter(
                behavior,
                maximum_response_bytes=maximum,
            )
            with self.subTest(behavior=behavior), self.assertRaisesRegex(
                VerifierVMRunnerError, message
            ):
                adapter.run(self.request(image=adapter.image_manifest))
            residue = self.assert_private_workspace_residue(
                prefix="proofgraph-verifier-vm-"
            )
            self.remove_private_workspace_residue(residue)

    def test_rejects_a_preexisting_response_before_launch(self) -> None:
        real_write = vm_runner._write_new_private

        def write_then_inject_response(path, payload, *, label):
            real_write(path, payload, label=label)
            if path.name == "request.json":
                response = path.parent / "response.json"
                response.write_bytes(b"preexisting")
                response.chmod(0o600)

        with mock.patch.object(
            vm_runner,
            "_write_new_private",
            side_effect=write_then_inject_response,
        ), self.assertRaisesRegex(VerifierVMRunnerError, "must not preexist"):
            self.adapter().run(self.request())

    def test_cleanup_failure_masks_an_otherwise_successful_run(self) -> None:
        with mock.patch.object(
            vm_runner,
            "_cleanup_private_workspace",
            side_effect=VerifierVMRunnerError("synthetic cleanup failure"),
        ), self.assertRaisesRegex(VerifierVMRunnerError, "cleanup failure"):
            self.adapter().run(self.request())

    def test_process_group_absence_is_proven_after_bounded_termination(self) -> None:
        lifecycle = vm_runner._ProcessGroupLifecycle()
        lifecycle.mark_launch_attempted()
        lifecycle.mark_started(descendant_creation_denied=True)
        process = mock.Mock()
        process.pid = 424242
        process.poll.return_value = None
        process.wait.return_value = -9

        with (
            mock.patch.object(
                vm_runner.os,
                "killpg",
                side_effect=(None, None, ProcessLookupError()),
            ) as killpg,
            mock.patch.object(vm_runner.time, "sleep"),
        ):
            vm_runner._kill_process_group(process, lifecycle=lifecycle)

        self.assertEqual(killpg.call_count, 3)
        self.assertTrue(lifecycle.runner_group_absence_proven)
        self.assertFalse(lifecycle.cleanup_safe)
        with self.assertRaisesRegex(VerifierVMRunnerError, "normal contained"):
            lifecycle.mark_successful_protocol(returncode=-9)

    def test_normal_protocol_is_required_in_addition_to_group_absence(self) -> None:
        lifecycle = vm_runner._ProcessGroupLifecycle()
        lifecycle.mark_launch_attempted()
        lifecycle.mark_started(descendant_creation_denied=True)
        lifecycle.mark_absent()
        self.assertFalse(lifecycle.cleanup_safe)

        lifecycle.mark_successful_protocol(returncode=0)

        self.assertTrue(lifecycle.cleanup_safe)

    @unittest.skipUnless(sys.platform == "darwin", "Darwin process test")
    def test_hard_process_limit_blocks_fork_and_posix_spawn_escape(self) -> None:
        probe = (
            "import os,sys\n"
            "try:\n"
            " child=os.fork()\n"
            "except OSError:\n"
            " sys.stdout.write('fork-blocked\\n')\n"
            "else:\n"
            " if child == 0:\n"
            "  os.setsid(); os._exit(0)\n"
            " os.waitpid(child,0); raise SystemExit(91)\n"
            "try:\n"
            " child=os.posix_spawn('/usr/bin/true',('true',),{})\n"
            "except OSError:\n"
            " sys.stdout.write('posix-spawn-blocked\\n')\n"
            "else:\n"
            " os.waitpid(child,0); raise SystemExit(92)\n"
        )
        observed = subprocess.run(
            [sys.executable, "-I", "-S", "-c", probe],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5,
            check=False,
            preexec_fn=vm_runner._deny_runner_descendant_creation,
        )
        self.assertEqual(observed.returncode, 0, observed.stderr)
        self.assertEqual(observed.stdout, b"fork-blocked\nposix-spawn-blocked\n")

    def test_swift_preserves_scratch_when_vm_execution_throws(self) -> None:
        source = (
            Path(__file__).resolve().parents[1]
            / "tools"
            / "macos_verifier_vm"
            / "Sources"
            / "ProofGraphVerifierVMRunner"
            / "main.swift"
        ).read_text(encoding="utf-8")
        run_body = source.split(
            "private func run(manifestPath: String) throws {",
            1,
        )[1].split("private func main() throws {", 1)[0]
        self.assertNotIn("Result<Data, Error>", run_body)
        self.assertLess(
            run_body.index("let response = try executeVM("),
            run_body.index("try removeScratch(path: manifest.scratchPath)"),
        )

    @unittest.skipUnless(sys.platform == "darwin", "Darwin process test")
    def test_process_group_only_cannot_prove_detached_descendant_absence(self) -> None:
        probe = (
            "import os,sys,time\n"
            "child=os.fork()\n"
            "if child == 0:\n"
            " os.setsid()\n"
            " sys.stdout.write(str(os.getpid())+'\\n'); sys.stdout.flush()\n"
            " os.close(1); os.close(2); time.sleep(30); os._exit(0)\n"
            "os._exit(0)\n"
        )
        process = subprocess.Popen(
            [sys.executable, "-I", "-S", "-c", probe],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            close_fds=True,
        )
        self.assertIsNotNone(process.stdout)
        detached_pid = -1
        try:
            detached_pid = int(process.stdout.readline())
            process.wait(timeout=5)
            lifecycle = vm_runner._ProcessGroupLifecycle()
            lifecycle.mark_launch_attempted()
            lifecycle.mark_started(descendant_creation_denied=False)

            with self.assertRaisesRegex(
                VerifierVMRunnerError,
                "descendant-creation denial",
            ):
                vm_runner._require_process_group_absent(
                    process,
                    lifecycle=lifecycle,
                )

            self.assertFalse(lifecycle.cleanup_safe)
            os.kill(detached_pid, 0)
        finally:
            if detached_pid > 0:
                try:
                    os.kill(detached_pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            if process.stdout is not None:
                process.stdout.close()
            if process.stderr is not None:
                process.stderr.close()

    def test_interrupted_launch_without_process_identity_preserves_workspace(
        self,
    ) -> None:
        adapter = self.adapter()
        primary = KeyboardInterrupt("synthetic launch interruption")

        with (
            mock.patch.object(vm_runner.subprocess, "Popen", side_effect=primary),
            mock.patch.object(
                vm_runner,
                "_cleanup_private_workspace",
                wraps=vm_runner._cleanup_private_workspace,
            ) as cleanup,
            self.assertRaises(KeyboardInterrupt) as raised,
        ):
            adapter.run(self.request(image=adapter.image_manifest))

        self.assertIs(raised.exception, primary)
        cleanup.assert_not_called()
        residues = tuple(self.root.glob("proofgraph-verifier-vm-*"))
        self.assertEqual(len(residues), 1)
        self.assertIn(
            "workspace residue was preserved",
            "\n".join(getattr(primary, "__notes__", ())),
        )
        for child in residues[0].iterdir():
            child.unlink()
        residues[0].rmdir()

    def test_preexec_failure_is_fail_closed_and_preserves_workspace(self) -> None:
        adapter = self.adapter()
        primary = subprocess.SubprocessError("synthetic preexec failure")

        with (
            mock.patch.object(vm_runner.subprocess, "Popen", side_effect=primary),
            mock.patch.object(
                vm_runner,
                "_cleanup_private_workspace",
                wraps=vm_runner._cleanup_private_workspace,
            ) as cleanup,
            self.assertRaisesRegex(VerifierVMRunnerError, "cannot launch"),
        ):
            adapter.run(self.request(image=adapter.image_manifest))

        cleanup.assert_not_called()
        residues = tuple(self.root.glob("proofgraph-verifier-vm-*"))
        self.assertEqual(len(residues), 1)
        for child in residues[0].iterdir():
            child.unlink()
        residues[0].rmdir()

    def test_uncertain_process_group_preserves_workspace_and_primary_failure(
        self,
    ) -> None:
        adapter = self.adapter()
        process = mock.Mock()
        process.pid = 424242
        primary = VerifierVMRunnerTimeout("synthetic invocation timeout")

        with (
            mock.patch.object(vm_runner.subprocess, "Popen", return_value=process),
            mock.patch.object(vm_runner, "_bounded_capture", side_effect=primary),
            mock.patch.object(
                vm_runner,
                "_kill_process_group",
                side_effect=VerifierVMRunnerError(
                    "synthetic process-group uncertainty"
                ),
            ),
            mock.patch.object(
                vm_runner,
                "_cleanup_private_workspace",
                wraps=vm_runner._cleanup_private_workspace,
            ) as cleanup,
            self.assertRaises(VerifierVMRunnerTimeout) as raised,
        ):
            adapter.run(self.request(image=adapter.image_manifest))

        self.assertIs(raised.exception, primary)
        cleanup.assert_not_called()
        residues = tuple(self.root.glob("proofgraph-verifier-vm-*"))
        self.assertEqual(len(residues), 1)
        self.assertTrue(any(residues[0].iterdir()))
        self.assertIn(
            "process-group termination/revalidation also failed",
            "\n".join(getattr(raised.exception, "__notes__", ())),
        )
        self.assertIn(
            "workspace residue was preserved",
            "\n".join(getattr(raised.exception, "__notes__", ())),
        )

        for child in residues[0].iterdir():
            child.unlink()
        residues[0].rmdir()

    def test_candidate_enrollment_invokes_exact_runner_and_retains_launch(self) -> None:
        command = LinuxVerifierVMCommandSpec(
            stage=VerifierVMRunStage.VALIDATION,
            command=("checker", "--locked"),
        ).with_digest()
        registry = LinuxVerifierVMCommandRegistry(commands=(command,)).with_digest()
        binding = LinuxVerifierVMExecutableBootstrap(
            alias="checker",
            path="/usr/bin/checker",
            digest=_digest("checker"),
            runtime_read_paths=("/usr/lib/runtime.dat",),
        )
        critical = (
            CriticalToolchainFileV2(
                role="checker",
                absolute_path="/usr/bin/checker",
                content_digest=_digest("checker"),
                size_bytes=7,
                mode=0o555,
                owner_uid=0,
                owner_gid=0,
                device=254,
                inode=11,
                link_count=1,
                mtime_ns=0,
                ctime_ns=0,
                executable=True,
            ),
        )
        environment = VerificationEnvironmentManifestV2(
            operating_system="linux",
            architecture="aarch64",
            kernel_release="6.8.0-79-generic",
            isolation_backend=LocalExecutorV2Arm64.isolation_backend,
            executor_interface_digest=_digest("executor-interface"),
            executor_implementation_digest=_digest("executor-implementation"),
            executor_configuration_digest=_digest("executor-configuration"),
            coordinator_runtime_implementation_digest=_digest("guest-agent"),
            toolchain_manifest_digest=critical_toolchain_manifest_digest(critical),
            critical_files=critical,
        ).with_digest()
        final_bootstrap = LinuxVerifierVMGuestBootstrap(
            architecture="aarch64",
            command_registry=registry,
            environment_manifest=environment,
            expected_executor_configuration_digest=_digest("executor-configuration"),
            executable_bindings=(binding,),
            system_read_paths=(),
            execution_roots=("/run/proofgraph-scratch/jobs",),
            scratch_root="/run/proofgraph-scratch/jobs",
            executor_policy=asdict(LocalExecutorV2Policy()),
            guest_port=self.image.guest_port,
        ).with_digest()
        candidate_bootstrap_digest = _digest("candidate-bootstrap")
        enrollment_digest = _digest("candidate-enrollment")
        request = LinuxVerifierVMCandidateRequestV2(
            enrollment_digest=enrollment_digest,
            candidate_bootstrap_digest=candidate_bootstrap_digest,
            nonce="ab" * 32,
            kernel_image_digest=self.image.kernel_image_digest,
            candidate_initial_ramdisk_digest=self.image.initial_ramdisk_digest,
            candidate_root_filesystem_digest=self.image.root_filesystem_digest,
        ).with_digest()
        response = LinuxVerifierVMCandidateResponseV2(
            request_digest=request.request_digest,
            enrollment_digest=enrollment_digest,
            candidate_bootstrap_digest=candidate_bootstrap_digest,
            nonce=request.nonce,
            boot_id="01234567-89ab-cdef-0123-456789abcdef",
            architecture="aarch64",
            kernel_release="6.8.0-79-generic",
            observer_implementation_digest=_digest("candidate-observer"),
            final_bootstrap=final_bootstrap,
        ).with_digest()
        candidate_runner_path = self.root / "candidate-runner"
        response_hex = response.to_bytes().hex()
        candidate_runner = f'''#!{self.interpreter}
import hashlib
import json
import os
import pathlib
import sys

def canonical(value):
    return json.dumps(value, allow_nan=False, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")

if len(sys.argv) != 3 or sys.argv[1] != "run":
    raise SystemExit(91)
launch_path = pathlib.Path(sys.argv[2])
launch_bytes = launch_path.read_bytes()
launch = json.loads(launch_bytes.decode("utf-8"))
if canonical(launch) != launch_bytes:
    raise SystemExit(92)
request_path = pathlib.Path(launch["request_path"])
request_bytes = request_path.read_bytes()
if canonical(json.loads(request_bytes.decode("utf-8"))) != request_bytes:
    raise SystemExit(93)
scratch_path = pathlib.Path(launch["scratch_path"])
scratch_fd = os.open(scratch_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.close(scratch_fd)
scratch_path.unlink()
response = bytes.fromhex("{response_hex}")
response_path = pathlib.Path(launch["response_path"])
response_fd = os.open(response_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(response_fd, "wb") as stream:
    stream.write(response)
status = {{
    "profile": "proofgraph.macos-linux-verifier-vm-runner/1",
    "response_digest": "sha256:" + hashlib.sha256(response).hexdigest(),
}}
sys.stdout.buffer.write(canonical(status) + b"\\n")
'''.encode("utf-8")
        candidate_runner_digest = _write(
            candidate_runner_path,
            candidate_runner,
            executable=True,
        )
        plan = LinuxVerifierVMCandidateLaunchPlanV2(
            enrollment_digest=enrollment_digest,
            request_digest=request.request_digest,
            candidate_bootstrap_digest=candidate_bootstrap_digest,
            host_architecture="arm64",
            architecture="aarch64",
            runner_path=candidate_runner_path.as_posix(),
            host_adapter_implementation_digest=(
                candidate_host_adapter_implementation_digest_v2()
            ),
            runner_implementation_digest=_digest("runner-source"),
            runner_executable_digest=candidate_runner_digest,
            kernel_path=self.kernel_path.as_posix(),
            kernel_image_digest=self.image.kernel_image_digest,
            initial_ramdisk_path=self.ramdisk_path.as_posix(),
            candidate_initial_ramdisk_digest=self.image.initial_ramdisk_digest,
            root_filesystem_path=self.rootfs_path.as_posix(),
            candidate_root_filesystem_digest=self.image.root_filesystem_digest,
            guest_port=self.image.guest_port,
            kernel_command_line=self.image.kernel_command_line,
            virtual_cpu_count=2,
            vm_memory_bytes=1024 * 1024 * 1024,
            scratch_disk_bytes=64 * 1024 * 1024,
            timeout_seconds=5,
        ).with_digest()
        receipt = run_candidate_enrollment_v2(
            plan,
            request,
            temporary_parent=self.root,
        )
        receipt.require_for(plan, request)
        self.assertEqual(receipt.response_bytes, response.to_bytes())
        launch = json.loads(receipt.launch_manifest_bytes)
        self.assertEqual(launch["memory_bytes"], plan.vm_memory_bytes)
        self.assertEqual(launch["kernel"]["digest"], plan.kernel_image_digest)
        self.assertFalse(receipt.transport_authenticated)
        self.assertFalse(receipt.qualification_created)

        real_bounded_capture = vm_runner._bounded_capture

        def corrupt_candidate_status(*args, **kwargs):
            _, stderr = real_bounded_capture(*args, **kwargs)
            return b"{}\n", stderr

        with (
            mock.patch.object(
                vm_runner,
                "_bounded_capture",
                side_effect=corrupt_candidate_status,
            ),
            self.assertRaisesRegex(VerifierVMRunnerError, "candidate Swift status")
            as invalid_status,
        ):
            run_candidate_enrollment_v2(
                plan,
                request,
                temporary_parent=self.root,
            )

        residue = self.assert_private_workspace_residue(
            prefix="proofgraph-vm-enrollment-"
        )
        self.assertIn(
            "workspace residue was preserved",
            "\n".join(getattr(invalid_status.exception, "__notes__", ())),
        )
        self.remove_private_workspace_residue(residue)

        primary = KeyboardInterrupt("synthetic candidate launch interruption")
        with (
            mock.patch.object(vm_runner.subprocess, "Popen", side_effect=primary),
            mock.patch.object(
                vm_runner,
                "_cleanup_private_workspace",
                wraps=vm_runner._cleanup_private_workspace,
            ) as cleanup,
            self.assertRaises(KeyboardInterrupt) as raised,
        ):
            run_candidate_enrollment_v2(
                plan,
                request,
                temporary_parent=self.root,
            )

        self.assertIs(raised.exception, primary)
        cleanup.assert_not_called()
        residues = tuple(self.root.glob("proofgraph-vm-enrollment-*"))
        self.assertEqual(len(residues), 1)
        self.assertIn(
            "workspace residue was preserved",
            "\n".join(getattr(primary, "__notes__", ())),
        )
        for child in residues[0].iterdir():
            child.unlink()
        residues[0].rmdir()


if __name__ == "__main__":
    unittest.main()
