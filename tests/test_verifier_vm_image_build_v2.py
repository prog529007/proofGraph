from __future__ import annotations

import base64
from dataclasses import replace
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import (
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
)
from proofgraph.verification_environment_v2 import (
    CriticalToolchainFileV2,
    VerificationEnvironmentManifestV2,
    critical_toolchain_manifest_digest,
)
from proofgraph.verifier_vm import VerifierVMRunStage
from proofgraph.verifier_vm_image_build_v2 import (
    LinuxVerifierVMArtifactVerificationV2,
    LinuxVerifierVMBuildReviewBundleV2,
    LinuxVerifierVMCandidateLaunchPlanV2,
    LinuxVerifierVMCandidateRunReceiptV2,
    LinuxVerifierVMImageBuildSpecV2,
    LinuxVerifierVMInitBuildContractV2,
    LinuxVerifierVMInitCompilePlanV2,
    LinuxVerifierVMInitLifecycleV2,
    LinuxVerifierVMRootAssemblyPlanV2,
    REVIEWED_INIT_SOURCE_DIGEST,
    VerifierVMImageBuildV2Error,
    build_initramfs_v2,
    candidate_enrollment_request_v2,
    capture_build_blob_v2,
    capture_init_build_contract_v2,
    capture_root_tree_v2,
    create_build_review_bundle_v2,
    create_candidate_bootstrap_v2,
    create_candidate_enrollment_v2,
    create_candidate_launch_plan_v2,
    create_final_build_binding_v2,
    create_image_manifest_v2,
    default_executor_policy_mapping_v2,
    deterministic_initramfs_bytes_v2,
    finalize_observed_image_build_spec_v2,
    init_compile_plan_v2,
    kernel_command_line_v2,
    preflight_image_build_v2,
    record_candidate_observation_v2,
    review_build_review_bundle_v2,
    root_filesystem_assembly_plan_v2,
    verify_image_artifacts_v2,
    verify_image_artifacts_record_v2,
)
from proofgraph.verifier_vm_enrollment_v2 import (
    LinuxVerifierVMCandidateCriticalPathV2,
    LinuxVerifierVMCandidateResponseV2,
)
from proofgraph.verifier_vm_protocol import (
    LinuxVerifierVMCommandRegistry,
    LinuxVerifierVMCommandSpec,
    LinuxVerifierVMExecutableBootstrap,
    LinuxVerifierVMGuestBootstrap,
)
from proofgraph.verifier_vm_runner import (
    MACOS_LINUX_VERIFIER_VM_RUNNER_PROFILE,
    candidate_host_adapter_implementation_digest_v2,
)


def _digest(label: str) -> str:
    return sha256_digest(label.encode("ascii"))


def _fake_static_elf(architecture: str, *, interpreter: bool = False) -> bytes:
    machine = {"x86_64": 62, "aarch64": 183}[architecture]
    count = 2 if interpreter else 1
    payload = bytearray(64 + 56 * count + (16 if interpreter else 0))
    payload[:4] = b"\x7fELF"
    payload[4] = 2
    payload[5] = 1
    payload[16:18] = (2).to_bytes(2, "little")
    payload[18:20] = machine.to_bytes(2, "little")
    payload[32:40] = (64).to_bytes(8, "little")
    payload[52:54] = (64).to_bytes(2, "little")
    payload[54:56] = (56).to_bytes(2, "little")
    payload[56:58] = count.to_bytes(2, "little")
    payload[64:68] = (1).to_bytes(4, "little")  # PT_LOAD
    if interpreter:
        header = 64 + 56
        offset = 64 + 56 * count
        loader = b"/lib/ld.so\x00"
        payload[header : header + 4] = (3).to_bytes(4, "little")
        payload[header + 8 : header + 16] = offset.to_bytes(8, "little")
        payload[header + 32 : header + 40] = len(loader).to_bytes(8, "little")
        payload[offset : offset + len(loader)] = loader
    return bytes(payload)


def _fake_arm64_kernel() -> bytes:
    payload = bytearray(64)
    payload[56:60] = b"ARM\x64"
    return bytes(payload)


class ImageFixture:
    def __init__(self, root: Path) -> None:
        self.source = root / "source"
        self.source.mkdir(mode=0o700)
        (self.source / "inputs").mkdir(mode=0o755)
        (self.source / "rootfs").mkdir(mode=0o755)
        self._write("inputs/kernel", _fake_arm64_kernel(), 0o444)
        self._write("inputs/init", _fake_static_elf("aarch64"), 0o555)
        self._write("inputs/mksquashfs", _fake_static_elf("aarch64"), 0o555)
        repository = Path(__file__).resolve().parents[1]
        init_source = (
            repository
            / "tools/macos_verifier_vm/guest_init/proofgraph_verifier_vm_init.c"
        ).read_bytes()
        self._write("inputs/proofgraph_verifier_vm_init.c", init_source, 0o444)
        self._write("init-toolchain/bin/zig", _fake_static_elf("aarch64"), 0o555)
        self._write("init-toolchain/lib/compiler-runtime.dat", b"locked-zig-runtime", 0o444)

        self.root_payloads = {
            "sbin/mkfs.ext4": b"locked-mkfs",
            "usr/bin/checker": b"locked-checker",
            "usr/bin/python3": b"locked-python",
            "usr/lib/proofgraph/proofgraph_verifier_vm_guest.py": b"locked-agent",
            "usr/lib/runtime.dat": b"locked-runtime",
        }
        for path, payload in self.root_payloads.items():
            mode = 0o555 if path in {
                "sbin/mkfs.ext4",
                "usr/bin/checker",
                "usr/bin/python3",
                "usr/lib/proofgraph/proofgraph_verifier_vm_guest.py",
            } else 0o444
            self._write(f"rootfs/{path}", payload, mode)
        for mountpoint in (
            "rootfs/dev",
            "rootfs/proc",
            "rootfs/sys",
            "rootfs/run/proofgraph-scratch",
        ):
            (self.source / mountpoint).mkdir(parents=True, exist_ok=True, mode=0o755)

        self.executor_configuration_digest = _digest("executor-configuration")
        self.kernel = capture_build_blob_v2(
            role="kernel",
            source_path="inputs/kernel",
            source_directory=self.source,
            architecture="aarch64",
        )
        self.static_init = capture_build_blob_v2(
            role="static-init",
            source_path="inputs/init",
            source_directory=self.source,
            architecture="aarch64",
        )
        self.packager = capture_build_blob_v2(
            role="root-packager",
            source_path="inputs/mksquashfs",
            source_directory=self.source,
            architecture="aarch64",
        )
        self.root_tree = capture_root_tree_v2(
            source_path="rootfs",
            source_directory=self.source,
        )
        self.lifecycle = LinuxVerifierVMInitLifecycleV2(
            architecture="aarch64"
        ).with_digest()
        self.init_build_contract = capture_init_build_contract_v2(
            source_path="inputs/proofgraph_verifier_vm_init.c",
            toolchain_source_path="init-toolchain",
            source_directory=self.source,
            architecture="aarch64",
            builder_architecture="aarch64",
            expected_static_init=self.static_init,
        )
        self.bootstrap = self._bootstrap()
        self.agent_digest = self.bootstrap.final_guest_agent_implementation_digest
        self.root_image = b"deterministic-squashfs-output"
        initramfs = deterministic_initramfs_bytes_v2(
            static_init_payload=_fake_static_elf("aarch64"),
            lifecycle=self.lifecycle,
            bootstrap=self.bootstrap,
        )
        self.spec = LinuxVerifierVMImageBuildSpecV2(
            host_architecture="arm64",
            architecture="aarch64",
            builder_architecture="aarch64",
            linux_distribution="proofgraph-linux",
            linux_release="2026.08",
            kernel_release="6.12.1-proofgraph",
            kernel=self.kernel,
            static_init=self.static_init,
            root_packager=self.packager,
            root_tree=self.root_tree,
            lifecycle=self.lifecycle,
            init_build_contract=self.init_build_contract,
            bootstrap=self.bootstrap,
            guest_agent_implementation_digest=self.agent_digest,
            expected_initial_ramdisk_digest=sha256_digest(initramfs),
            expected_initial_ramdisk_size=len(initramfs),
            expected_root_filesystem_digest=sha256_digest(self.root_image),
            expected_root_filesystem_size=len(self.root_image),
        ).with_digest()

    def _write(self, relative: str, payload: bytes, mode: int) -> None:
        path = self.source / relative
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        path.write_bytes(payload)
        path.chmod(mode)

    def _critical(self, role: str, absolute_path: str, inode: int) -> CriticalToolchainFileV2:
        relative = absolute_path.removeprefix("/")
        payload = self.root_payloads[relative]
        mode = stat.S_IMODE((self.source / "rootfs" / relative).stat().st_mode)
        return CriticalToolchainFileV2(
            role=role,
            absolute_path=absolute_path,
            content_digest=sha256_digest(payload),
            size_bytes=len(payload),
            mode=mode,
            owner_uid=0,
            owner_gid=0,
            device=254,
            inode=inode,
            link_count=1,
            mtime_ns=0,
            ctime_ns=0,
            executable=bool(mode & 0o111),
        )

    def _bootstrap(self):
        command = LinuxVerifierVMCommandSpec(
            stage=VerifierVMRunStage.VALIDATION,
            command=("checker", "--locked"),
        ).with_digest()
        self.registry = LinuxVerifierVMCommandRegistry(commands=(command,)).with_digest()
        self.binding = LinuxVerifierVMExecutableBootstrap(
            alias="checker",
            path="/usr/bin/checker",
            digest=sha256_digest(self.root_payloads["usr/bin/checker"]),
            runtime_read_paths=("/usr/lib/runtime.dat",),
        )
        critical_paths = tuple(
            sorted(
                (
                    LinuxVerifierVMCandidateCriticalPathV2(
                        role="checker", absolute_path="/usr/bin/checker"
                    ),
                    LinuxVerifierVMCandidateCriticalPathV2(
                        role="guest-agent",
                        absolute_path="/usr/lib/proofgraph/proofgraph_verifier_vm_guest.py",
                    ),
                    LinuxVerifierVMCandidateCriticalPathV2(
                        role="launcher-python", absolute_path="/usr/bin/python3"
                    ),
                    LinuxVerifierVMCandidateCriticalPathV2(
                        role="runtime-data", absolute_path="/usr/lib/runtime.dat"
                    ),
                    LinuxVerifierVMCandidateCriticalPathV2(
                        role="scratch-formatter", absolute_path="/sbin/mkfs.ext4"
                    ),
                ),
                key=lambda item: (item.role, item.absolute_path),
            )
        )
        return create_candidate_bootstrap_v2(
            nonce="1" * 64,
            architecture="aarch64",
            kernel_release="6.12.1-proofgraph",
            command_registry=self.registry,
            executable_bindings=(self.binding,),
            system_read_paths=(),
            execution_roots=(self.lifecycle.scratch_root,),
            scratch_root=self.lifecycle.scratch_root,
            executor_policy=default_executor_policy_mapping_v2(),
            critical_paths=critical_paths,
            guest_port=31337,
        )

    def final_bootstrap(self) -> LinuxVerifierVMGuestBootstrap:
        critical = tuple(
            sorted(
                (
                    self._critical("checker", "/usr/bin/checker", 11),
                    self._critical("guest-agent", "/usr/lib/proofgraph/proofgraph_verifier_vm_guest.py", 12),
                    self._critical("launcher-python", "/usr/bin/python3", 13),
                    self._critical("runtime-data", "/usr/lib/runtime.dat", 14),
                    self._critical("scratch-formatter", "/sbin/mkfs.ext4", 15),
                ),
                key=lambda item: (item.role, item.absolute_path),
            )
        )
        environment = VerificationEnvironmentManifestV2(
            operating_system="linux",
            architecture="aarch64",
            kernel_release="6.12.1-proofgraph",
            isolation_backend=self.bootstrap.expected_isolation_backend,
            executor_interface_digest=self.bootstrap.expected_executor_interface_digest,
            executor_implementation_digest=(
                self.bootstrap.expected_executor_implementation_digest
            ),
            executor_configuration_digest=self.executor_configuration_digest,
            coordinator_runtime_implementation_digest=self.agent_digest,
            toolchain_manifest_digest=critical_toolchain_manifest_digest(critical),
            critical_files=critical,
        ).with_digest()
        return LinuxVerifierVMGuestBootstrap(
            architecture="aarch64",
            command_registry=self.registry,
            environment_manifest=environment,
            expected_executor_configuration_digest=self.executor_configuration_digest,
            executable_bindings=(self.binding,),
            system_read_paths=(),
            execution_roots=(self.lifecycle.scratch_root,),
            scratch_root=self.lifecycle.scratch_root,
            executor_policy=default_executor_policy_mapping_v2(),
            guest_port=31337,
        ).with_digest()


class VerifierVMImageBuildV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary.name)
        self.fixture = ImageFixture(self.base)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _two_phase_build(self):
        candidate_initramfs = self.base / "candidate-initramfs.cpio"
        candidate_initramfs.write_bytes(
            build_initramfs_v2(
                self.fixture.spec,
                source_directory=self.fixture.source,
            )
        )
        candidate_initramfs.chmod(0o400)
        root_path = self.base / "root.squashfs"
        root_path.write_bytes(self.fixture.root_image)
        root_path.chmod(0o400)
        candidate_artifacts = verify_image_artifacts_record_v2(
            self.fixture.spec,
            source_directory=self.fixture.source,
            kernel_path=self.fixture.source / "inputs/kernel",
            initial_ramdisk_path=candidate_initramfs,
            root_filesystem_path=root_path,
        )
        enrollment = create_candidate_enrollment_v2(
            self.fixture.spec,
            artifacts=candidate_artifacts,
            nonce=self.fixture.bootstrap.nonce,
        )
        request = candidate_enrollment_request_v2(
            enrollment,
            provisional_spec=self.fixture.spec,
            candidate_artifacts=candidate_artifacts,
        )
        runner_path = self.base / "candidate-runner"
        runner_path.write_bytes(b"locked-swift-runner")
        runner_path.chmod(0o500)
        runner_digest = sha256_digest(runner_path.read_bytes())
        launch_plan = create_candidate_launch_plan_v2(
            enrollment,
            provisional_spec=self.fixture.spec,
            candidate_artifacts=candidate_artifacts,
            runner_path=runner_path,
            host_adapter_implementation_digest=(
                candidate_host_adapter_implementation_digest_v2()
            ),
            runner_implementation_digest=_digest("runner-source"),
            runner_executable_digest=runner_digest,
            kernel_path=self.fixture.source / "inputs/kernel",
            initial_ramdisk_path=candidate_initramfs,
            root_filesystem_path=root_path,
            virtual_cpu_count=2,
            vm_memory_bytes=1024 * 1024 * 1024,
            scratch_disk_bytes=512 * 1024 * 1024,
            timeout_seconds=60,
        )
        final_bootstrap = self.fixture.final_bootstrap()
        response = LinuxVerifierVMCandidateResponseV2(
            request_digest=request.request_digest,
            enrollment_digest=enrollment.enrollment_digest,
            candidate_bootstrap_digest=self.fixture.bootstrap.bootstrap_digest,
            nonce=self.fixture.bootstrap.nonce,
            boot_id="01234567-89ab-cdef-0123-456789abcdef",
            architecture="aarch64",
            kernel_release="6.12.1-proofgraph",
            observer_implementation_digest=(
                self.fixture.bootstrap.observer_implementation_digest
            ),
            final_bootstrap=final_bootstrap,
        ).with_digest()
        launch_manifest = canonical_json_bytes(
            {
                "schema_version": 1,
                "profile": MACOS_LINUX_VERIFIER_VM_RUNNER_PROFILE,
                "host_architecture": "arm64",
                "guest_architecture": "aarch64",
                "kernel": {
                    "path": (self.fixture.source / "inputs/kernel").as_posix(),
                    "digest": candidate_artifacts.kernel_image_digest,
                },
                "initial_ramdisk": {
                    "path": candidate_initramfs.as_posix(),
                    "digest": candidate_artifacts.initial_ramdisk_digest,
                },
                "root_disk": {
                    "path": root_path.as_posix(),
                    "digest": candidate_artifacts.root_filesystem_digest,
                },
                "scratch_path": "/private/tmp/proofgraph-candidate/scratch.raw",
                "scratch_bytes": 512 * 1024 * 1024,
                "cpu_count": 2,
                "memory_bytes": 1024 * 1024 * 1024,
                "guest_port": self.fixture.bootstrap.guest_port,
                "kernel_command_line": self.fixture.lifecycle.kernel_command_line,
                "request_path": "/private/tmp/proofgraph-candidate/request.json",
                "response_path": "/private/tmp/proofgraph-candidate/response.json",
                "startup_timeout_seconds": (
                    launch_plan.runner_startup_timeout_seconds
                ),
                "timeout_seconds": 60,
                "response_grace_seconds": (
                    launch_plan.runner_response_grace_seconds
                ),
                "maximum_response_bytes": 16 * 1024 * 1024,
            }
        )
        status = canonical_json_bytes(
            {
                "profile": MACOS_LINUX_VERIFIER_VM_RUNNER_PROFILE,
                "response_digest": sha256_digest(response.to_bytes()),
            }
        ) + b"\n"
        run_receipt = LinuxVerifierVMCandidateRunReceiptV2(
            launch_plan_digest=launch_plan.plan_digest,
            request_digest=request.request_digest,
            launch_manifest_base64=base64.b64encode(launch_manifest).decode("ascii"),
            launch_manifest_digest=sha256_digest(launch_manifest),
            launch_manifest_size=len(launch_manifest),
            runner_status_base64=base64.b64encode(status).decode("ascii"),
            runner_status_digest=sha256_digest(status),
            runner_status_size=len(status),
            response_base64=base64.b64encode(response.to_bytes()).decode("ascii"),
            response_digest=sha256_digest(response.to_bytes()),
            response_size=len(response.to_bytes()),
        ).with_digest()
        observation = record_candidate_observation_v2(
            enrollment,
            provisional_spec=self.fixture.spec,
            candidate_artifacts=candidate_artifacts,
            launch_plan=launch_plan,
            run_receipt=run_receipt,
        )
        final_spec = finalize_observed_image_build_spec_v2(
            self.fixture.spec,
            source_directory=self.fixture.source,
            candidate_artifacts=candidate_artifacts,
            enrollment=enrollment,
            launch_plan=launch_plan,
            observation=observation,
        )
        final_initramfs = self.base / "final-initramfs.cpio"
        final_initramfs.write_bytes(
            build_initramfs_v2(final_spec, source_directory=self.fixture.source)
        )
        final_initramfs.chmod(0o400)
        final_artifacts = verify_image_artifacts_record_v2(
            final_spec,
            source_directory=self.fixture.source,
            kernel_path=self.fixture.source / "inputs/kernel",
            initial_ramdisk_path=final_initramfs,
            root_filesystem_path=root_path,
        )
        binding = create_final_build_binding_v2(
            self.fixture.spec,
            candidate_artifacts=candidate_artifacts,
            enrollment=enrollment,
            launch_plan=launch_plan,
            observation=observation,
            final_spec=final_spec,
        )
        return {
            "binding": binding,
            "candidate_artifacts": candidate_artifacts,
            "candidate_initramfs": candidate_initramfs,
            "enrollment": enrollment,
            "launch_plan": launch_plan,
            "run_receipt": run_receipt,
            "final_artifacts": final_artifacts,
            "final_initramfs": final_initramfs,
            "final_spec": final_spec,
            "observation": observation,
            "request": request,
            "response": response,
            "root_path": root_path,
        }

    def _final_image(self, chain, *, memory_bytes=3 * 1024 * 1024 * 1024):
        return create_image_manifest_v2(
            chain["final_spec"],
            artifact_verification=chain["final_artifacts"],
            final_build_binding=chain["binding"],
            vm_runner_implementation_digest=(
                chain["launch_plan"].runner_implementation_digest
            ),
            vm_runner_executable_digest=(
                chain["launch_plan"].runner_executable_digest
            ),
            virtual_cpu_count=2,
            memory_bytes=memory_bytes,
            scratch_disk_bytes=512 * 1024 * 1024,
        )

    def test_preflight_builds_deterministic_locked_initramfs(self) -> None:
        checked = preflight_image_build_v2(
            self.fixture.spec,
            source_directory=self.fixture.source,
        )
        self.assertIs(checked, self.fixture.spec)
        first = build_initramfs_v2(
            self.fixture.spec,
            source_directory=self.fixture.source,
        )
        second = build_initramfs_v2(
            self.fixture.spec,
            source_directory=self.fixture.source,
        )
        self.assertEqual(first, second)
        self.assertEqual(sha256_digest(first), self.fixture.spec.expected_initial_ramdisk_digest)
        self.assertIn(b"070701", first)
        self.assertIn(b"proofgraph/bootstrap.json\x00", first)
        self.assertIn(b"proofgraph/lifecycle.json\x00", first)

    def test_lifecycle_encodes_required_guest_security_boundary(self) -> None:
        lifecycle = self.fixture.lifecycle
        self.assertEqual(lifecycle.root_block_device, "/dev/vda")
        self.assertTrue(lifecycle.root_mounted_read_only)
        self.assertEqual(lifecycle.scratch_block_device, "/dev/vdb")
        self.assertTrue(lifecycle.scratch_requires_blank_device)
        self.assertTrue(lifecycle.scratch_reformatted_every_boot)
        self.assertEqual(lifecycle.scratch_filesystem_type, "ext4")
        self.assertEqual(lifecycle.scratch_mount_options, ("nodev", "noexec", "nosuid"))
        self.assertEqual((lifecycle.verifier_uid, lifecycle.verifier_gid), (65532, 65532))
        self.assertTrue(lifecycle.supplementary_groups_empty)
        self.assertTrue(lifecycle.capability_sets_empty)
        self.assertTrue(lifecycle.capability_bounding_set_empty)
        self.assertTrue(lifecycle.no_new_privileges)
        self.assertEqual(lifecycle.management_transport, "virtio-socket/1")
        self.assertEqual(lifecycle.accepted_vsock_connections, 1)
        self.assertTrue(lifecycle.guest_agent_one_shot)
        self.assertFalse(lifecycle.network_device_present)
        self.assertFalse(lifecycle.directory_sharing_device_present)
        self.assertFalse(lifecycle.rosetta_enabled)
        self.assertFalse(lifecycle.snapshot_resume_enabled)
        self.assertEqual(
            kernel_command_line_v2(self.fixture.spec),
            "console=hvc0 panic=-1 ro rdinit=/init",
        )

    def test_recipe_binds_reviewed_pid1_source_and_complete_toolchain(self) -> None:
        contract = self.fixture.spec.init_build_contract
        self.assertIs(type(contract), LinuxVerifierVMInitBuildContractV2)
        self.assertEqual(contract.source_digest, REVIEWED_INIT_SOURCE_DIGEST)
        self.assertEqual(contract.compiler_relative_path, "bin/zig")
        self.assertEqual(contract.compiler_profile, "zig-cc-linux-musl-static/1")
        self.assertEqual(contract.target_triple, "aarch64-linux-musl")
        self.assertEqual(
            contract.expected_output_digest,
            self.fixture.spec.static_init.content_digest,
        )
        self.assertEqual(
            contract.expected_output_size,
            self.fixture.spec.static_init.size_bytes,
        )
        self.assertGreaterEqual(len(contract.toolchain.entries), 4)
        self.assertFalse(contract.qualification_created)
        self.assertFalse(contract.authoritative_status_created)

    def test_init_compile_plan_is_exact_inert_and_executes_nothing(self) -> None:
        output = self.base / "out/proofgraph-verifier-init"
        work = self.base / "init-work"
        plan = init_compile_plan_v2(
            self.fixture.spec,
            source_directory=self.fixture.source,
            output_path=output,
            work_directory=work,
        )
        self.assertIs(type(plan), LinuxVerifierVMInitCompilePlanV2)
        self.assertEqual(plan.contract_digest, self.fixture.init_build_contract.contract_digest)
        self.assertEqual(plan.argv[1:4], ("cc", "-target", "aarch64-linux-musl"))
        self.assertIn("-static", plan.argv)
        self.assertIn("-Wl,--build-id=none", plan.argv)
        self.assertEqual(plan.argv[-3:], ("-o", output.as_posix(), (
            self.fixture.source / "inputs/proofgraph_verifier_vm_init.c"
        ).resolve().as_posix()))
        self.assertEqual(plan.network_policy, "disabled")
        self.assertTrue(plan.requires_external_network_isolation)
        self.assertTrue(plan.requires_external_filesystem_isolation)
        self.assertFalse(plan.execution_performed)
        self.assertFalse(plan.output_observed)
        self.assertFalse(output.exists())
        self.assertFalse(work.exists())
        self.assertEqual(
            LinuxVerifierVMInitCompilePlanV2.from_bytes(plan.to_bytes()),
            plan,
        )

    def test_init_plan_rejects_symlink_alias_into_staged_inputs(self) -> None:
        source_alias = self.base / "source-alias"
        source_alias.symlink_to(self.fixture.source, target_is_directory=True)
        with self.assertRaisesRegex(
            VerifierVMImageBuildV2Error, "outside the staged input"
        ):
            init_compile_plan_v2(
                self.fixture.spec,
                source_directory=self.fixture.source,
                output_path=source_alias / "unexpected-output",
                work_directory=self.base / "outside-work",
            )

    def test_init_build_preflight_rejects_source_and_toolchain_drift(self) -> None:
        source = self.fixture.source / "inputs/proofgraph_verifier_vm_init.c"
        source.chmod(0o644)
        source.write_bytes(source.read_bytes() + b"\n")
        source.chmod(0o444)
        with self.assertRaisesRegex(VerifierVMImageBuildV2Error, "init source"):
            preflight_image_build_v2(
                self.fixture.spec, source_directory=self.fixture.source
            )

        self.tearDown()
        self.setUp()
        runtime = self.fixture.source / "init-toolchain/lib/compiler-runtime.dat"
        runtime.chmod(0o644)
        runtime.write_bytes(b"drifted-zig-runtime")
        runtime.chmod(0o444)
        with self.assertRaisesRegex(VerifierVMImageBuildV2Error, "toolchain"):
            preflight_image_build_v2(
                self.fixture.spec, source_directory=self.fixture.source
            )

    def test_spec_parser_rejects_noncanonical_json(self) -> None:
        payload = json.dumps(self.fixture.spec.to_dict(), indent=2).encode("utf-8")
        with self.assertRaisesRegex(SchemaValidationError, "not canonical"):
            LinuxVerifierVMImageBuildSpecV2.from_bytes(payload)
        parsed = LinuxVerifierVMImageBuildSpecV2.from_bytes(self.fixture.spec.to_bytes())
        self.assertEqual(parsed, self.fixture.spec)
        missing_bootstrap = self.fixture.spec.to_dict()
        del missing_bootstrap["bootstrap"]
        with self.assertRaisesRegex(SchemaValidationError, "missing fields: bootstrap"):
            LinuxVerifierVMImageBuildSpecV2.from_bytes(
                canonical_json_bytes(missing_bootstrap)
            )

    def test_preflight_rejects_content_mode_and_inventory_drift(self) -> None:
        runtime = self.fixture.source / "rootfs/usr/lib/runtime.dat"
        runtime.chmod(0o644)
        runtime.write_bytes(b"changed-runtime")
        runtime.chmod(0o444)
        with self.assertRaisesRegex(VerifierVMImageBuildV2Error, "root"):
            preflight_image_build_v2(self.fixture.spec, source_directory=self.fixture.source)

        self.tearDown()
        self.setUp()
        checker = self.fixture.source / "rootfs/usr/bin/checker"
        checker.chmod(0o500)
        with self.assertRaisesRegex(VerifierVMImageBuildV2Error, "metadata"):
            preflight_image_build_v2(self.fixture.spec, source_directory=self.fixture.source)

        self.tearDown()
        self.setUp()
        extra = self.fixture.source / "rootfs/usr/lib/unpinned.so"
        extra.write_bytes(b"undeclared")
        extra.chmod(0o444)
        with self.assertRaisesRegex(VerifierVMImageBuildV2Error, "root"):
            preflight_image_build_v2(self.fixture.spec, source_directory=self.fixture.source)

    def test_capture_rejects_symlink_hardlink_and_special_inputs(self) -> None:
        link = self.fixture.source / "rootfs/usr/lib/link"
        link.symlink_to("runtime.dat")
        with self.assertRaisesRegex(VerifierVMImageBuildV2Error, "symbolic"):
            capture_root_tree_v2(source_path="rootfs", source_directory=self.fixture.source)
        link.unlink()

        hard = self.fixture.source / "rootfs/usr/lib/runtime-copy"
        os.link(self.fixture.source / "rootfs/usr/lib/runtime.dat", hard)
        with self.assertRaisesRegex(VerifierVMImageBuildV2Error, "hard links"):
            capture_root_tree_v2(source_path="rootfs", source_directory=self.fixture.source)

    def test_capture_rejects_dynamic_or_wrong_architecture_init(self) -> None:
        dynamic = self.fixture.source / "inputs/dynamic-init"
        dynamic.write_bytes(_fake_static_elf("aarch64", interpreter=True))
        dynamic.chmod(0o555)
        with self.assertRaisesRegex(VerifierVMImageBuildV2Error, "PT_INTERP"):
            capture_build_blob_v2(
                role="static-init",
                source_path="inputs/dynamic-init",
                source_directory=self.fixture.source,
                architecture="aarch64",
            )
        with self.assertRaisesRegex(VerifierVMImageBuildV2Error, "ELF64"):
            capture_build_blob_v2(
                role="static-init",
                source_path="inputs/init",
                source_directory=self.fixture.source,
                architecture="x86_64",
            )
        with self.assertRaisesRegex(VerifierVMImageBuildV2Error, "x86_64"):
            capture_build_blob_v2(
                role="kernel",
                source_path="inputs/kernel",
                source_directory=self.fixture.source,
                architecture="x86_64",
            )

    def test_preflight_rejects_missing_bootstrap_runtime_file(self) -> None:
        runtime = self.fixture.source / "rootfs/usr/lib/runtime.dat"
        runtime.unlink()
        root_tree = capture_root_tree_v2(
            source_path="rootfs",
            source_directory=self.fixture.source,
        )
        draft = replace(self.fixture.spec, recipe_digest="", root_tree=root_tree)
        spec = draft.with_digest()
        with self.assertRaisesRegex(VerifierVMImageBuildV2Error, "runtime read"):
            preflight_image_build_v2(spec, source_directory=self.fixture.source)

    def test_preflight_rejects_missing_scratch_formatter(self) -> None:
        formatter = self.fixture.source / "rootfs/sbin/mkfs.ext4"
        formatter.unlink()
        root_tree = capture_root_tree_v2(
            source_path="rootfs",
            source_directory=self.fixture.source,
        )
        draft = replace(self.fixture.spec, recipe_digest="", root_tree=root_tree)
        spec = draft.with_digest()
        with self.assertRaisesRegex(VerifierVMImageBuildV2Error, "scratch format tool"):
            preflight_image_build_v2(spec, source_directory=self.fixture.source)

    def test_preflight_rejects_missing_guest_agent(self) -> None:
        agent = (
            self.fixture.source
            / "rootfs/usr/lib/proofgraph/proofgraph_verifier_vm_guest.py"
        )
        agent.unlink()
        root_tree = capture_root_tree_v2(
            source_path="rootfs",
            source_directory=self.fixture.source,
        )
        spec = replace(
            self.fixture.spec,
            recipe_digest="",
            root_tree=root_tree,
        ).with_digest()
        with self.assertRaisesRegex(VerifierVMImageBuildV2Error, "guest agent"):
            preflight_image_build_v2(spec, source_directory=self.fixture.source)

    def test_preflight_rejects_environment_content_mismatch(self) -> None:
        final_bootstrap = self.fixture.final_bootstrap()
        environment = final_bootstrap.environment_manifest
        critical = list(environment.critical_files)
        critical[0] = replace(critical[0], content_digest=_digest("wrong-critical"))
        critical_tuple = tuple(critical)
        changed_environment = replace(
            environment,
            environment_manifest_digest="",
            critical_files=critical_tuple,
            toolchain_manifest_digest=critical_toolchain_manifest_digest(critical_tuple),
        ).with_digest()
        bootstrap = replace(
            final_bootstrap,
            bootstrap_digest="",
            environment_manifest=changed_environment,
        ).with_digest()
        initramfs = deterministic_initramfs_bytes_v2(
            static_init_payload=_fake_static_elf("aarch64"),
            lifecycle=self.fixture.lifecycle,
            bootstrap=bootstrap,
        )
        spec = replace(
            self.fixture.spec,
            recipe_digest="",
            bootstrap=bootstrap,
            expected_initial_ramdisk_digest=sha256_digest(initramfs),
            expected_initial_ramdisk_size=len(initramfs),
            build_phase="final-observed",
            candidate_observation_digest=_digest("candidate-observation"),
            live_boot_observation_completed=True,
        ).with_digest()
        with self.assertRaisesRegex(VerifierVMImageBuildV2Error, "critical file role"):
            preflight_image_build_v2(spec, source_directory=self.fixture.source)

    def test_exact_root_plan_is_offline_and_executes_nothing(self) -> None:
        output = self.base / "out/root.squashfs"
        sort_file = self.base / "out/root.sort"
        plan = root_filesystem_assembly_plan_v2(
            self.fixture.spec,
            source_directory=self.fixture.source,
            output_path=output,
            sort_file_path=sort_file,
        )
        self.assertEqual(plan.network_policy, "disabled")
        self.assertTrue(plan.requires_external_network_isolation)
        self.assertTrue(plan.requires_external_filesystem_isolation)
        self.assertTrue(plan.requires_fresh_output_path)
        self.assertEqual(
            plan.argv[0],
            (self.fixture.source / "inputs/mksquashfs").resolve().as_posix(),
        )
        self.assertIn("-no-xattrs", plan.argv)
        self.assertIn("-all-time", plan.argv)
        self.assertEqual(plan.allowed_write_paths, (output.as_posix(),))
        self.assertFalse(output.exists())
        self.assertFalse(sort_file.exists())
        plan_payload = plan.to_bytes()
        self.assertEqual(
            LinuxVerifierVMRootAssemblyPlanV2.from_bytes(plan_payload),
            plan,
        )
        with mock.patch(
            "proofgraph.verifier_vm_image_build_v2.MAX_BUILD_SPEC_BYTES",
            len(plan_payload) - 1,
        ):
            with self.assertRaisesRegex(SchemaValidationError, "byte cap"):
                plan.to_bytes()

        with mock.patch(
            "proofgraph.verifier_vm_image_build_v2.MAX_ROOT_SORT_FILE_BYTES", 2
        ), mock.patch(
            "proofgraph.verifier_vm_image_build_v2.base64.b64decode"
        ) as decode:
            with self.assertRaisesRegex(SchemaValidationError, "canonical base64"):
                replace(plan, sort_file_base64="AAAAAAAA")
            decode.assert_not_called()

    def test_plan_rejects_preexisting_output_or_support_file(self) -> None:
        output = self.base / "root.squashfs"
        output.write_bytes(b"existing")
        with self.assertRaisesRegex(VerifierVMImageBuildV2Error, "must not preexist"):
            root_filesystem_assembly_plan_v2(
                self.fixture.spec,
                source_directory=self.fixture.source,
                output_path=output,
                sort_file_path=self.base / "root.sort",
            )
        with self.assertRaisesRegex(
            VerifierVMImageBuildV2Error, "outside the staged input"
        ):
            root_filesystem_assembly_plan_v2(
                self.fixture.spec,
                source_directory=self.fixture.source,
                output_path=self.fixture.source / "root.squashfs",
                sort_file_path=self.base / "outside.sort",
            )
        with self.assertRaisesRegex(
            VerifierVMImageBuildV2Error, "outside the staged input"
        ):
            root_filesystem_assembly_plan_v2(
                self.fixture.spec,
                source_directory=self.fixture.source,
                output_path=self.base / "outside.squashfs",
                sort_file_path=self.fixture.source / "root.sort",
            )
        real = self.base / "real-output-parent"
        real.mkdir()
        alias = self.base / "output-parent-alias"
        alias.symlink_to(real, target_is_directory=True)
        with self.assertRaisesRegex(
            VerifierVMImageBuildV2Error, "resolve to disjoint"
        ):
            root_filesystem_assembly_plan_v2(
                self.fixture.spec,
                source_directory=self.fixture.source,
                output_path=real / "same-path",
                sort_file_path=alias / "same-path",
            )

    def test_verify_artifacts_and_create_inert_image_manifest(self) -> None:
        chain = self._two_phase_build()
        final_spec = chain["final_spec"]
        self.assertNotEqual(
            chain["candidate_artifacts"].initial_ramdisk_digest,
            chain["final_artifacts"].initial_ramdisk_digest,
        )
        manifest = create_image_manifest_v2(
            final_spec,
            artifact_verification=chain["final_artifacts"],
            final_build_binding=chain["binding"],
            vm_runner_implementation_digest=_digest("runner-source"),
            vm_runner_executable_digest=_digest("runner-executable"),
            virtual_cpu_count=2,
            memory_bytes=3 * 1024 * 1024 * 1024,
            scratch_disk_bytes=512 * 1024 * 1024,
        )
        self.assertEqual(manifest.image_build_recipe_digest, final_spec.recipe_digest)
        self.assertEqual(
            manifest.init_lifecycle_digest,
            self.fixture.lifecycle.lifecycle_digest,
        )
        self.assertEqual(manifest.guest_port, self.fixture.bootstrap.guest_port)
        self.assertEqual(
            manifest.kernel_command_line,
            self.fixture.lifecycle.kernel_command_line,
        )
        self.assertEqual(manifest.runtime_manifest_digest, final_spec.bootstrap.bootstrap_digest)
        self.assertEqual(manifest.virtualization_backend, "apple-virtualization-framework/1")
        self.assertFalse(manifest.network_device_present)
        self.assertFalse(manifest.qualification_created)

    def test_artifact_digest_drift_fails_closed(self) -> None:
        initramfs_path = self.base / "initramfs.cpio"
        initramfs_path.write_bytes(b"wrong")
        initramfs_path.chmod(0o444)
        root_path = self.base / "root.squashfs"
        root_path.write_bytes(self.fixture.root_image)
        root_path.chmod(0o444)
        with self.assertRaisesRegex(VerifierVMImageBuildV2Error, "initial ramdisk"):
            verify_image_artifacts_v2(
                self.fixture.spec,
                source_directory=self.fixture.source,
                kernel_path=self.fixture.source / "inputs/kernel",
                initial_ramdisk_path=initramfs_path,
                root_filesystem_path=root_path,
            )

    def test_candidate_cannot_be_manifest_or_reuse_unobserved_facts(self) -> None:
        chain = self._two_phase_build()
        with self.assertRaisesRegex(VerifierVMImageBuildV2Error, "final observed"):
            create_image_manifest_v2(
                self.fixture.spec,
                artifact_verification=chain["candidate_artifacts"],
                final_build_binding=chain["binding"],
                vm_runner_implementation_digest=_digest("runner-source"),
                vm_runner_executable_digest=_digest("runner-executable"),
                virtual_cpu_count=2,
                memory_bytes=3 * 1024 * 1024 * 1024,
                scratch_disk_bytes=512 * 1024 * 1024,
            )
        fabricated = chain["run_receipt"].to_dict()
        fabricated["response_base64"] = base64.b64encode(b"{}").decode("ascii")
        with self.assertRaises(SchemaValidationError):
            LinuxVerifierVMCandidateRunReceiptV2.from_bytes(
                canonical_json_bytes(fabricated)
            )

        launch = json.loads(chain["run_receipt"].launch_manifest_bytes)
        launch["unexpected"] = True
        launch_bytes = canonical_json_bytes(launch)
        extra_field_receipt = replace(
            chain["run_receipt"],
            receipt_digest="",
            launch_manifest_base64=base64.b64encode(launch_bytes).decode("ascii"),
            launch_manifest_digest=sha256_digest(launch_bytes),
            launch_manifest_size=len(launch_bytes),
        ).with_digest()
        with self.assertRaisesRegex(
            VerifierVMImageBuildV2Error, "different field set"
        ):
            record_candidate_observation_v2(
                chain["enrollment"],
                provisional_spec=self.fixture.spec,
                candidate_artifacts=chain["candidate_artifacts"],
                launch_plan=chain["launch_plan"],
                run_receipt=extra_field_receipt,
            )

        for field in (
            "runner_startup_timeout_seconds",
            "runner_response_grace_seconds",
            "runner_cleanup_grace_seconds",
        ):
            with self.subTest(field=field), self.assertRaisesRegex(
                SchemaValidationError,
                "phase budgets",
            ):
                replace(
                    chain["launch_plan"],
                    plan_digest="",
                    **{field: getattr(chain["launch_plan"], field) + 1},
                )

    def test_image_memory_must_include_guest_protocol_reserve(self) -> None:
        chain = self._two_phase_build()
        with self.assertRaisesRegex(VerifierVMImageBuildV2Error, "protocol overhead"):
            self._final_image(chain, memory_bytes=512 * 1024 * 1024)

    def test_build_review_bundle_round_trip_and_tamper_rejection(self) -> None:
        chain = self._two_phase_build()
        final_spec = chain["final_spec"]
        image = self._final_image(chain)
        init_plan = init_compile_plan_v2(
            final_spec,
            source_directory=self.fixture.source,
            output_path=self.base / "review-init-output",
            work_directory=self.base / "review-init-work",
        )
        root_plan = root_filesystem_assembly_plan_v2(
            final_spec,
            source_directory=self.fixture.source,
            output_path=self.base / "review-root-output",
            sort_file_path=self.base / "review-root-sort",
        )
        bundle = create_build_review_bundle_v2(
            provisional_spec=self.fixture.spec,
            candidate_artifacts=chain["candidate_artifacts"],
            enrollment=chain["enrollment"],
            candidate_launch_plan=chain["launch_plan"],
            candidate_run_receipt=chain["run_receipt"],
            observation=chain["observation"],
            final_spec=final_spec,
            final_build_binding=chain["binding"],
            init_compile_plan=init_plan,
            root_assembly_plan=root_plan,
            final_artifacts=chain["final_artifacts"],
            image_manifest=image,
        )
        self.assertIs(type(bundle), LinuxVerifierVMBuildReviewBundleV2)
        self.assertEqual(review_build_review_bundle_v2(bundle.to_bytes()), bundle)
        self.assertFalse(bundle.approval_created)
        self.assertFalse(bundle.activation_created)
        mismatched_image = replace(
            image,
            manifest_digest="",
            vm_runner_executable_digest=_digest("different-final-runner"),
        ).with_digest()
        with self.assertRaisesRegex(SchemaValidationError, "image manifest"):
            create_build_review_bundle_v2(
                provisional_spec=self.fixture.spec,
                candidate_artifacts=chain["candidate_artifacts"],
                enrollment=chain["enrollment"],
                candidate_launch_plan=chain["launch_plan"],
                candidate_run_receipt=chain["run_receipt"],
                observation=chain["observation"],
                final_spec=final_spec,
                final_build_binding=chain["binding"],
                init_compile_plan=init_plan,
                root_assembly_plan=root_plan,
                final_artifacts=chain["final_artifacts"],
                image_manifest=mismatched_image,
            )
        tampered = bundle.to_dict()
        tampered["blobs"][0]["payload_digest"] = _digest("fabricated")
        with self.assertRaises(SchemaValidationError):
            review_build_review_bundle_v2(canonical_json_bytes(tampered))

    def test_paths_cannot_be_broad_or_escape_the_source_root(self) -> None:
        with self.assertRaises(SchemaValidationError):
            replace(self.fixture.kernel, source_path="../kernel")
        with self.assertRaises(SchemaValidationError):
            replace(self.fixture.root_tree, tree_digest="", source_path=".")

    def _run_cli(self, *arguments: str) -> subprocess.CompletedProcess[bytes]:
        repository = Path(__file__).resolve().parents[1]
        return subprocess.run(
            [
                sys.executable,
                (repository / "tools/build_proofgraph_verifier_vm_image.py").as_posix(),
                *arguments,
            ],
            cwd=repository,
            env={
                "LANG": "C",
                "LC_ALL": "C",
                "PATH": os.environ.get("PATH", ""),
                "PYTHONPATH": (repository / "src").as_posix(),
                "TZ": "UTC",
            },
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
            check=False,
        )

    def _load_builder_tool(self):
        repository = Path(__file__).resolve().parents[1]
        module_name = f"proofgraph_vm_builder_test_{id(self)}"
        spec = importlib.util.spec_from_file_location(
            module_name,
            repository / "tools/build_proofgraph_verifier_vm_image.py",
        )
        if spec is None or spec.loader is None:
            raise AssertionError("cannot load verifier VM image builder")
        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module
        self.addCleanup(sys.modules.pop, module_name, None)
        spec.loader.exec_module(module)
        return module

    def test_cli_malformed_spec_fails_without_masking_schema_error(self) -> None:
        malformed = self.base / "malformed.json"
        malformed.write_bytes(b"{}")
        malformed.chmod(0o400)
        result = self._run_cli(
            "preflight",
            "--spec",
            malformed.as_posix(),
            "--source-directory",
            self.fixture.source.as_posix(),
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"missing fields", result.stderr)
        self.assertNotIn(b"NameError", result.stderr)

        drifted_record = self.fixture.spec.to_dict()
        drifted_record["recipe_digest"] = _digest("forged-recipe")
        drifted = self.base / "drifted-spec.json"
        drifted.write_bytes(canonical_json_bytes(drifted_record))
        drifted.chmod(0o400)
        digest_result = self._run_cli(
            "preflight",
            "--spec",
            drifted.as_posix(),
            "--source-directory",
            self.fixture.source.as_posix(),
        )
        self.assertEqual(digest_result.returncode, 1)
        self.assertIn(b"digest", digest_result.stderr)
        self.assertNotIn(b"Traceback", digest_result.stderr)

    def test_cli_initramfs_refuses_and_preserves_preexisting_output(self) -> None:
        spec_path = self.base / "spec.json"
        spec_path.write_bytes(self.fixture.spec.to_bytes())
        spec_path.chmod(0o400)
        output = self.base / "existing.cpio"
        output.write_bytes(b"do-not-delete")
        output.chmod(0o400)
        result = self._run_cli(
            "write-initramfs",
            "--spec",
            spec_path.as_posix(),
            "--source-directory",
            self.fixture.source.as_posix(),
            "--output",
            output.as_posix(),
        )
        self.assertEqual(result.returncode, 1)
        self.assertEqual(output.read_bytes(), b"do-not-delete")

    def test_cli_plan_init_is_nonexecuting_and_binds_expected_output(self) -> None:
        spec_path = self.base / "spec.json"
        spec_path.write_bytes(self.fixture.spec.to_bytes())
        spec_path.chmod(0o400)
        output = self.base / "planned-init"
        work = self.base / "planned-work"
        record_output = self.base / "init-compile-plan.json"
        result = self._run_cli(
            "plan-init",
            "--spec",
            spec_path.as_posix(),
            "--source-directory",
            self.fixture.source.as_posix(),
            "--output",
            output.as_posix(),
            "--work-directory",
            work.as_posix(),
            "--record-output",
            record_output.as_posix(),
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8"))
        summary = json.loads(result.stdout)
        plan = LinuxVerifierVMInitCompilePlanV2.from_bytes(record_output.read_bytes())
        self.assertEqual(
            summary["profile"],
            "proofgraph.verifier-vm-init-compile-plan-output/2",
        )
        self.assertEqual(summary["authority_effect"], "none")
        self.assertFalse(summary["execution_performed"])
        self.assertEqual(summary["plan_digest"], plan.plan_digest)
        self.assertEqual(summary["record_path"], record_output.as_posix())
        self.assertEqual(stat.S_IMODE(record_output.stat().st_mode), 0o400)
        self.assertFalse(plan.execution_performed)
        self.assertFalse(plan.output_observed)
        self.assertEqual(
            plan.expected_output_digest,
            self.fixture.spec.static_init.content_digest,
        )
        self.assertFalse(output.exists())
        self.assertFalse(work.exists())

    def test_cli_plan_root_persists_exact_record_and_sort_file(self) -> None:
        spec_path = self.base / "root-plan-spec.json"
        spec_path.write_bytes(self.fixture.spec.to_bytes())
        spec_path.chmod(0o400)
        output = self.base / "planned-root.squashfs"
        sort_file = self.base / "planned-root.sort"
        record_output = self.base / "root-assembly-plan.json"
        result = self._run_cli(
            "plan-root",
            "--spec",
            spec_path.as_posix(),
            "--source-directory",
            self.fixture.source.as_posix(),
            "--output",
            output.as_posix(),
            "--sort-file",
            sort_file.as_posix(),
            "--record-output",
            record_output.as_posix(),
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8"))
        summary = json.loads(result.stdout)
        plan = LinuxVerifierVMRootAssemblyPlanV2.from_bytes(record_output.read_bytes())
        self.assertEqual(
            summary["profile"],
            "proofgraph.verifier-vm-root-assembly-plan-output/2",
        )
        self.assertEqual(summary["authority_effect"], "none")
        self.assertFalse(summary["execution_performed"])
        self.assertTrue(summary["sort_file_materialized"])
        self.assertEqual(summary["plan_digest"], plan.plan_digest)
        self.assertEqual(summary["record_path"], record_output.as_posix())
        self.assertEqual(summary["sort_file_path"], sort_file.as_posix())
        self.assertEqual(
            sort_file.read_bytes(),
            base64.b64decode(plan.sort_file_base64.encode("ascii"), validate=True),
        )
        self.assertEqual(stat.S_IMODE(record_output.stat().st_mode), 0o400)
        self.assertEqual(stat.S_IMODE(sort_file.stat().st_mode), 0o400)
        self.assertFalse(output.exists())

    def test_cli_plan_root_rejects_symlink_aliased_outputs(self) -> None:
        spec_path = self.base / "aliased-root-plan-spec.json"
        spec_path.write_bytes(self.fixture.spec.to_bytes())
        spec_path.chmod(0o400)
        real = self.base / "aliased-real-parent"
        real.mkdir()
        alias = self.base / "aliased-parent-link"
        alias.symlink_to(real, target_is_directory=True)
        record_output = self.base / "aliased-root-plan.json"
        result = self._run_cli(
            "plan-root",
            "--spec",
            spec_path.as_posix(),
            "--source-directory",
            self.fixture.source.as_posix(),
            "--output",
            (real / "same-path").as_posix(),
            "--sort-file",
            (alias / "same-path").as_posix(),
            "--record-output",
            record_output.as_posix(),
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"paths must be disjoint", result.stderr)
        self.assertFalse((real / "same-path").exists())
        self.assertFalse(record_output.exists())

    def test_cli_plan_root_rolls_back_sort_file_if_record_publish_fails(self) -> None:
        spec_path = self.base / "rollback-root-plan-spec.json"
        spec_path.write_bytes(self.fixture.spec.to_bytes())
        spec_path.chmod(0o400)
        sort_file = self.base / "rollback-root.sort"
        record_output = self.base / "preexisting-root-plan.json"
        record_output.write_bytes(b"preserve-existing-record")
        record_output.chmod(0o400)
        result = self._run_cli(
            "plan-root",
            "--spec",
            spec_path.as_posix(),
            "--source-directory",
            self.fixture.source.as_posix(),
            "--output",
            (self.base / "rollback-root.squashfs").as_posix(),
            "--sort-file",
            sort_file.as_posix(),
            "--record-output",
            record_output.as_posix(),
        )
        self.assertEqual(result.returncode, 1)
        self.assertFalse(sort_file.exists())
        self.assertEqual(record_output.read_bytes(), b"preserve-existing-record")

    def test_cli_enrollment_rolls_back_support_before_existing_completion(self) -> None:
        chain = self._two_phase_build()
        spec_path = self.base / "enrollment-rollback-spec.json"
        spec_path.write_bytes(self.fixture.spec.to_bytes())
        spec_path.chmod(0o400)
        artifacts_output = self.base / "enrollment-rollback-artifacts.json"
        enrollment_output = self.base / "enrollment-rollback-record.json"
        request_output = self.base / "enrollment-existing-request.json"
        request_output.write_bytes(b"preserve-existing-request")
        request_output.chmod(0o400)

        result = self._run_cli(
            "enroll-candidate",
            "--spec",
            spec_path.as_posix(),
            "--source-directory",
            self.fixture.source.as_posix(),
            "--nonce",
            self.fixture.bootstrap.nonce,
            "--kernel",
            (self.fixture.source / "inputs/kernel").as_posix(),
            "--initial-ramdisk",
            chain["candidate_initramfs"].as_posix(),
            "--root-filesystem",
            chain["root_path"].as_posix(),
            "--artifact-verification-output",
            artifacts_output.as_posix(),
            "--enrollment-output",
            enrollment_output.as_posix(),
            "--request-output",
            request_output.as_posix(),
        )
        self.assertEqual(result.returncode, 1)
        self.assertFalse(artifacts_output.exists())
        self.assertFalse(enrollment_output.exists())
        self.assertEqual(request_output.read_bytes(), b"preserve-existing-request")

    def test_cli_finalize_rolls_back_support_before_existing_completion(self) -> None:
        chain = self._two_phase_build()
        inputs: dict[str, Path] = {}
        records = {
            "spec": self.fixture.spec,
            "candidate-artifacts": chain["candidate_artifacts"],
            "enrollment": chain["enrollment"],
            "observation": chain["observation"],
            "launch-plan": chain["launch_plan"],
        }
        for name, record in records.items():
            path = self.base / f"finalize-rollback-{name}.json"
            path.write_bytes(record.to_bytes())
            path.chmod(0o400)
            inputs[name] = path
        final_spec_output = self.base / "finalize-rollback-final-spec.json"
        final_initramfs_output = self.base / "finalize-rollback-initramfs.cpio"
        final_binding_output = self.base / "finalize-existing-binding.json"
        final_binding_output.write_bytes(b"preserve-existing-binding")
        final_binding_output.chmod(0o400)

        result = self._run_cli(
            "finalize",
            "--spec",
            inputs["spec"].as_posix(),
            "--source-directory",
            self.fixture.source.as_posix(),
            "--candidate-artifacts",
            inputs["candidate-artifacts"].as_posix(),
            "--enrollment",
            inputs["enrollment"].as_posix(),
            "--observation",
            inputs["observation"].as_posix(),
            "--launch-plan",
            inputs["launch-plan"].as_posix(),
            "--final-spec-output",
            final_spec_output.as_posix(),
            "--final-initramfs-output",
            final_initramfs_output.as_posix(),
            "--final-binding-output",
            final_binding_output.as_posix(),
        )
        self.assertEqual(result.returncode, 1)
        self.assertFalse(final_spec_output.exists())
        self.assertFalse(final_initramfs_output.exists())
        self.assertEqual(
            final_binding_output.read_bytes(), b"preserve-existing-binding"
        )

    def test_plan_root_publication_rejects_sort_rename_between_writes(self) -> None:
        tool = self._load_builder_tool()
        sort_file = self.base / "rename-race.sort"
        displaced = self.base / "rename-race.displaced"
        record_output = self.base / "rename-race-plan.json"
        real_link = os.link
        attacked = False

        def attacking_link(
            source,
            destination,
            *,
            src_dir_fd=None,
            dst_dir_fd=None,
            follow_symlinks=True,
        ):
            nonlocal attacked
            if destination == record_output.name and not attacked:
                attacked = True
                sort_file.rename(displaced)
            return real_link(
                source,
                destination,
                src_dir_fd=src_dir_fd,
                dst_dir_fd=dst_dir_fd,
                follow_symlinks=follow_symlinks,
            )

        with mock.patch.object(tool.os, "link", side_effect=attacking_link):
            with self.assertRaisesRegex(
                VerifierVMImageBuildV2Error,
                "output|pathname",
            ):
                tool._write_new_private_set(
                    ((sort_file, b"sort-evidence"), (record_output, b"record"))
                )
        self.assertTrue(attacked)
        self.assertFalse(record_output.exists())
        self.assertFalse(sort_file.exists())
        self.assertEqual(displaced.read_bytes(), b"sort-evidence")

    def test_plan_root_publication_rejects_sort_unlink_between_writes(self) -> None:
        tool = self._load_builder_tool()
        sort_file = self.base / "unlink-race.sort"
        record_output = self.base / "unlink-race-plan.json"
        real_link = os.link
        attacked = False

        def attacking_link(
            source,
            destination,
            *,
            src_dir_fd=None,
            dst_dir_fd=None,
            follow_symlinks=True,
        ):
            nonlocal attacked
            if destination == record_output.name and not attacked:
                attacked = True
                sort_file.unlink()
            return real_link(
                source,
                destination,
                src_dir_fd=src_dir_fd,
                dst_dir_fd=dst_dir_fd,
                follow_symlinks=follow_symlinks,
            )

        with mock.patch.object(tool.os, "link", side_effect=attacking_link):
            with self.assertRaises(VerifierVMImageBuildV2Error):
                tool._write_new_private_set(
                    ((sort_file, b"sort-evidence"), (record_output, b"record"))
                )
        self.assertTrue(attacked)
        self.assertFalse(record_output.exists())
        self.assertFalse(sort_file.exists())

    def test_plan_root_publication_preserves_sort_substitute_on_rollback(self) -> None:
        tool = self._load_builder_tool()
        sort_file = self.base / "substitute-race.sort"
        displaced = self.base / "substitute-race.displaced"
        record_output = self.base / "substitute-race-plan.json"
        substitute = b"same-user-adversary-substitute"
        real_link = os.link
        attacked = False

        def attacking_link(
            source,
            destination,
            *,
            src_dir_fd=None,
            dst_dir_fd=None,
            follow_symlinks=True,
        ):
            nonlocal attacked
            if destination == record_output.name and not attacked:
                attacked = True
                sort_file.rename(displaced)
                sort_file.write_bytes(substitute)
                sort_file.chmod(0o400)
            return real_link(
                source,
                destination,
                src_dir_fd=src_dir_fd,
                dst_dir_fd=dst_dir_fd,
                follow_symlinks=follow_symlinks,
            )

        with mock.patch.object(tool.os, "link", side_effect=attacking_link):
            with self.assertRaises(VerifierVMImageBuildV2Error):
                tool._write_new_private_set(
                    ((sort_file, b"sort-evidence"), (record_output, b"record"))
                )
        self.assertTrue(attacked)
        self.assertFalse(record_output.exists())
        self.assertEqual(sort_file.read_bytes(), substitute)
        self.assertEqual(displaced.read_bytes(), b"sort-evidence")

    def test_plan_root_member_close_failure_retracts_completion_first(self) -> None:
        tool = self._load_builder_tool()
        sort_file = self.base / "close-race.sort"
        record_output = self.base / "close-race-plan.json"
        real_open = os.open
        real_close = os.close
        real_unlink = os.unlink
        sort_descriptor = -1
        failed = False
        unlinked: list[str] = []

        def tracking_open(path, flags, mode=0o777, *, dir_fd=None):
            nonlocal sort_descriptor
            descriptor = real_open(path, flags, mode, dir_fd=dir_fd)
            if (
                sort_descriptor < 0
                and isinstance(path, str)
                and path.startswith(".proofgraph-vm-output-")
                and flags & os.O_CREAT
            ):
                sort_descriptor = descriptor
            return descriptor

        def failing_close(descriptor):
            nonlocal failed
            if descriptor == sort_descriptor and not failed:
                failed = True
                real_close(descriptor)
                raise OSError("injected member close failure")
            return real_close(descriptor)

        def recording_unlink(path, *args, **kwargs):
            unlinked.append(os.fspath(path))
            return real_unlink(path, *args, **kwargs)

        with (
            mock.patch.object(tool.os, "open", side_effect=tracking_open),
            mock.patch.object(tool.os, "close", side_effect=failing_close),
            mock.patch.object(tool.os, "unlink", side_effect=recording_unlink),
        ):
            with self.assertRaisesRegex(
                VerifierVMImageBuildV2Error,
                "member could not be closed",
            ):
                tool._write_new_private_set(
                    ((sort_file, b"sort-evidence"), (record_output, b"record"))
                )
        self.assertTrue(failed)
        self.assertEqual(unlinked[-2:], [record_output.name, sort_file.name])
        self.assertFalse(record_output.exists())
        self.assertFalse(sort_file.exists())

    def test_completion_name_is_absent_while_staged_payload_is_written(self) -> None:
        tool = self._load_builder_tool()
        support_output = self.base / "staged-support.json"
        completion_output = self.base / "staged-completion.json"
        real_open = os.open
        real_write = os.write
        staging_descriptor = -1
        observed_staged_write = False

        def tracking_open(path, flags, mode=0o777, *, dir_fd=None):
            nonlocal staging_descriptor
            descriptor = real_open(path, flags, mode, dir_fd=dir_fd)
            if (
                isinstance(path, str)
                and path.startswith(".proofgraph-vm-output-")
                and flags & os.O_CREAT
            ):
                staging_descriptor = descriptor
            return descriptor

        def checking_write(descriptor, payload):
            nonlocal observed_staged_write
            if descriptor == staging_descriptor:
                observed_staged_write = True
                self.assertFalse(completion_output.exists())
            return real_write(descriptor, payload)

        with (
            mock.patch.object(tool.os, "open", side_effect=tracking_open),
            mock.patch.object(tool.os, "write", side_effect=checking_write),
        ):
            tool._write_new_private_set(
                (
                    (support_output, b"support"),
                    (completion_output, b"completion" * 1024),
                )
            )
        self.assertTrue(observed_staged_write)
        self.assertEqual(support_output.read_bytes(), b"support")
        self.assertEqual(completion_output.read_bytes(), b"completion" * 1024)
        self.assertFalse(
            any(
                item.name.startswith(".proofgraph-vm-output-")
                for item in self.base.iterdir()
            )
        )

    def test_transient_completion_unlink_failure_retries_rollback(self) -> None:
        tool = self._load_builder_tool()
        support_output = self.base / "rollback-retry-support.json"
        completion_output = self.base / "rollback-retry-completion.json"
        real_open = os.open
        real_close = os.close
        real_unlink = os.unlink
        support_descriptor = -1
        close_failed = False
        completion_unlink_attempts = 0

        def tracking_open(path, flags, mode=0o777, *, dir_fd=None):
            nonlocal support_descriptor
            descriptor = real_open(path, flags, mode, dir_fd=dir_fd)
            if (
                support_descriptor < 0
                and isinstance(path, str)
                and path.startswith(".proofgraph-vm-output-")
                and flags & os.O_CREAT
            ):
                support_descriptor = descriptor
            return descriptor

        def failing_close(descriptor):
            nonlocal close_failed
            if descriptor == support_descriptor and not close_failed:
                close_failed = True
                real_close(descriptor)
                raise OSError("injected member close failure")
            return real_close(descriptor)

        def transient_unlink(path, *args, **kwargs):
            nonlocal completion_unlink_attempts
            if os.fspath(path) == completion_output.name:
                completion_unlink_attempts += 1
                if completion_unlink_attempts == 1:
                    raise OSError("injected transient completion unlink failure")
            return real_unlink(path, *args, **kwargs)

        with (
            mock.patch.object(tool.os, "open", side_effect=tracking_open),
            mock.patch.object(tool.os, "close", side_effect=failing_close),
            mock.patch.object(tool.os, "unlink", side_effect=transient_unlink),
            self.assertRaisesRegex(
                VerifierVMImageBuildV2Error,
                "member could not be closed",
            ),
        ):
            tool._write_new_private_set(
                (
                    (support_output, b"support"),
                    (completion_output, b"completion"),
                )
            )
        self.assertTrue(close_failed)
        self.assertGreaterEqual(completion_unlink_attempts, 2)
        self.assertFalse(completion_output.exists())
        self.assertFalse(support_output.exists())

    def test_handled_staging_failure_retries_transient_cleanup(self) -> None:
        tool = self._load_builder_tool()
        record_output = self.base / "staging-cleanup-retry.json"
        real_require_stable = tool._require_created_private_output_stable
        real_unlink = os.unlink
        stability_failed = False
        staging_unlink_attempts = 0

        def failing_stability_check(output):
            nonlocal stability_failed
            if not stability_failed:
                stability_failed = True
                raise OSError("injected post-write staging failure")
            return real_require_stable(output)

        def transient_staging_unlink(path, *args, **kwargs):
            nonlocal staging_unlink_attempts
            if os.fspath(path).startswith(".proofgraph-vm-output-"):
                staging_unlink_attempts += 1
                if staging_unlink_attempts == 1:
                    raise OSError("injected transient staging unlink failure")
            return real_unlink(path, *args, **kwargs)

        with (
            mock.patch.object(
                tool,
                "_require_created_private_output_stable",
                side_effect=failing_stability_check,
            ),
            mock.patch.object(
                tool.os,
                "unlink",
                side_effect=transient_staging_unlink,
            ),
            self.assertRaisesRegex(OSError, "post-write staging failure"),
        ):
            tool._write_new_private(record_output, b"completion record")
        self.assertTrue(stability_failed)
        self.assertGreaterEqual(staging_unlink_attempts, 2)
        self.assertFalse(record_output.exists())
        self.assertFalse(
            any(
                item.name.startswith(".proofgraph-vm-output-")
                for item in self.base.iterdir()
            )
        )

    def test_completion_substitute_makes_rollback_explicitly_unsafe(self) -> None:
        tool = self._load_builder_tool()
        support_output = self.base / "substituted-support.json"
        completion_output = self.base / "substituted-completion.json"
        displaced = self.base / "substituted-completion.displaced"
        substitute = b"same-user-adversary-completion"
        real_open = os.open
        real_close = os.close
        support_descriptor = -1
        attacked = False

        def tracking_open(path, flags, mode=0o777, *, dir_fd=None):
            nonlocal support_descriptor
            descriptor = real_open(path, flags, mode, dir_fd=dir_fd)
            if (
                support_descriptor < 0
                and isinstance(path, str)
                and path.startswith(".proofgraph-vm-output-")
                and flags & os.O_CREAT
            ):
                support_descriptor = descriptor
            return descriptor

        def substituting_close(descriptor):
            nonlocal attacked
            if descriptor == support_descriptor and not attacked:
                attacked = True
                completion_output.rename(displaced)
                completion_output.write_bytes(substitute)
                completion_output.chmod(0o400)
                real_close(descriptor)
                raise OSError("injected member close failure")
            return real_close(descriptor)

        with (
            mock.patch.object(tool.os, "open", side_effect=tracking_open),
            mock.patch.object(tool.os, "close", side_effect=substituting_close),
            self.assertRaisesRegex(
                VerifierVMImageBuildV2Error,
                "rollback could not be completed safely",
            ),
        ):
            tool._write_new_private_set(
                (
                    (support_output, b"support"),
                    (completion_output, b"completion"),
                )
            )
        self.assertTrue(attacked)
        self.assertFalse(support_output.exists())
        self.assertEqual(completion_output.read_bytes(), substitute)
        self.assertEqual(displaced.read_bytes(), b"completion")
        self.assertFalse(
            any(
                item.name.startswith(".proofgraph-vm-output-")
                for item in self.base.iterdir()
            )
        )

    def test_single_record_parent_close_failure_retracts_record(self) -> None:
        tool = self._load_builder_tool()
        record_output = self.base / "parent-close-plan.json"
        real_open = os.open
        real_close = os.close
        parent_descriptor = -1
        failed = False

        def tracking_open(path, flags, mode=0o777, *, dir_fd=None):
            nonlocal parent_descriptor
            descriptor = real_open(path, flags, mode, dir_fd=dir_fd)
            if (
                isinstance(path, Path)
                and path == self.base.resolve()
                and flags & getattr(os, "O_DIRECTORY", 0)
                and parent_descriptor < 0
            ):
                parent_descriptor = descriptor
            return descriptor

        def failing_close(descriptor):
            nonlocal failed
            if descriptor == parent_descriptor and not failed:
                failed = True
                real_close(descriptor)
                raise OSError("injected parent close failure")
            return real_close(descriptor)

        with (
            mock.patch.object(tool.os, "open", side_effect=tracking_open),
            mock.patch.object(tool.os, "close", side_effect=failing_close),
        ):
            with self.assertRaisesRegex(
                VerifierVMImageBuildV2Error,
                "parent could not be closed",
            ):
                tool._write_new_private(record_output, b"completion record")
        self.assertTrue(failed)
        self.assertFalse(record_output.exists())

    def test_cli_manifest_requires_and_verifies_exact_artifacts(self) -> None:
        chain = self._two_phase_build()
        spec_path = self.base / "spec.json"
        spec_path.write_bytes(chain["final_spec"].to_bytes())
        spec_path.chmod(0o400)
        artifacts_path = self.base / "final-artifacts.json"
        artifacts_path.write_bytes(chain["final_artifacts"].to_bytes())
        artifacts_path.chmod(0o400)
        binding_path = self.base / "final-binding.json"
        binding_path.write_bytes(chain["binding"].to_bytes())
        binding_path.chmod(0o400)
        initramfs = chain["final_initramfs"]
        root_image = chain["root_path"]
        common = (
            "manifest",
            "--spec",
            spec_path.as_posix(),
            "--source-directory",
            self.fixture.source.as_posix(),
            "--runner-implementation-digest",
            _digest("runner-source"),
            "--runner-executable-digest",
            _digest("runner-executable"),
            "--virtual-cpus",
            "2",
            "--memory-bytes",
            str(3 * 1024 * 1024 * 1024),
            "--scratch-bytes",
            str(512 * 1024 * 1024),
            "--kernel",
            (self.fixture.source / "inputs/kernel").as_posix(),
            "--initial-ramdisk",
            initramfs.as_posix(),
            "--artifact-verification",
            artifacts_path.as_posix(),
            "--final-build-binding",
            binding_path.as_posix(),
            "--root-filesystem",
        )
        missing = self._run_cli(*common, (self.base / "missing-root").as_posix())
        self.assertEqual(missing.returncode, 1)
        self.assertIn(b"root filesystem", missing.stderr)

        root_image.chmod(0o600)
        root_image.write_bytes(b"drift")
        root_image.chmod(0o400)
        drift = self._run_cli(*common, root_image.as_posix())
        self.assertEqual(drift.returncode, 1)
        self.assertIn(b"root filesystem", drift.stderr)

        root_image.chmod(0o600)
        root_image.write_bytes(self.fixture.root_image)
        root_image.chmod(0o400)
        valid = self._run_cli(*common, root_image.as_posix())
        self.assertEqual(valid.returncode, 0, valid.stderr.decode("utf-8"))
        manifest = json.loads(valid.stdout)
        self.assertEqual(manifest["authority_effect"], "none")
        self.assertEqual(
            manifest["image_build_recipe_digest"], chain["final_spec"].recipe_digest
        )

    def test_cli_writes_canonical_image_and_build_review_bundle(self) -> None:
        chain = self._two_phase_build()
        final_spec = chain["final_spec"]
        image = self._final_image(chain)
        paths: dict[str, Path] = {}
        final_spec_path = self.base / "cli-final-spec.json"
        final_spec_path.write_bytes(final_spec.to_bytes())
        final_spec_path.chmod(0o400)
        paths["final-spec"] = final_spec_path

        init_plan_path = self.base / "cli-init-compile-plan.json"
        init_result = self._run_cli(
            "plan-init",
            "--spec",
            final_spec_path.as_posix(),
            "--source-directory",
            self.fixture.source.as_posix(),
            "--output",
            (self.base / "cli-review-init-output").as_posix(),
            "--work-directory",
            (self.base / "cli-review-init-work").as_posix(),
            "--record-output",
            init_plan_path.as_posix(),
        )
        self.assertEqual(
            init_result.returncode, 0, init_result.stderr.decode("utf-8")
        )
        LinuxVerifierVMInitCompilePlanV2.from_bytes(init_plan_path.read_bytes())
        paths["init-compile-plan"] = init_plan_path

        root_plan_path = self.base / "cli-root-assembly-plan.json"
        root_sort_path = self.base / "cli-review-root.sort"
        root_result = self._run_cli(
            "plan-root",
            "--spec",
            final_spec_path.as_posix(),
            "--source-directory",
            self.fixture.source.as_posix(),
            "--output",
            (self.base / "cli-review-root-output").as_posix(),
            "--sort-file",
            root_sort_path.as_posix(),
            "--record-output",
            root_plan_path.as_posix(),
        )
        self.assertEqual(
            root_result.returncode, 0, root_result.stderr.decode("utf-8")
        )
        LinuxVerifierVMRootAssemblyPlanV2.from_bytes(root_plan_path.read_bytes())
        self.assertTrue(root_sort_path.is_file())
        paths["root-assembly-plan"] = root_plan_path

        records = {
            "provisional-spec": self.fixture.spec,
            "candidate-artifacts": chain["candidate_artifacts"],
            "enrollment": chain["enrollment"],
            "launch-plan": chain["launch_plan"],
            "run-receipt": chain["run_receipt"],
            "observation": chain["observation"],
            "final-binding": chain["binding"],
            "final-artifacts": chain["final_artifacts"],
            "image-manifest": image,
        }
        for name, record in records.items():
            path = self.base / f"cli-{name}.json"
            path.write_bytes(record.to_bytes())
            path.chmod(0o400)
            paths[name] = path
        output = self.base / "build-review.json"
        result = self._run_cli(
            "build-review",
            "--provisional-spec",
            paths["provisional-spec"].as_posix(),
            "--candidate-artifacts",
            paths["candidate-artifacts"].as_posix(),
            "--enrollment",
            paths["enrollment"].as_posix(),
            "--launch-plan",
            paths["launch-plan"].as_posix(),
            "--run-receipt",
            paths["run-receipt"].as_posix(),
            "--observation",
            paths["observation"].as_posix(),
            "--final-spec",
            paths["final-spec"].as_posix(),
            "--final-binding",
            paths["final-binding"].as_posix(),
            "--init-compile-plan",
            paths["init-compile-plan"].as_posix(),
            "--root-assembly-plan",
            paths["root-assembly-plan"].as_posix(),
            "--final-artifacts",
            paths["final-artifacts"].as_posix(),
            "--image-manifest",
            paths["image-manifest"].as_posix(),
            "--output",
            output.as_posix(),
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8"))
        summary = json.loads(result.stdout)
        bundle = LinuxVerifierVMBuildReviewBundleV2.from_bytes(output.read_bytes())
        self.assertEqual(summary["bundle_digest"], bundle.bundle_digest)
        self.assertEqual(bundle.image_manifest_digest, image.manifest_digest)
        self.assertTrue(summary["external_review_required"])
        self.assertFalse(summary["approval_created"])
        self.assertFalse(summary["activation_created"])


if __name__ == "__main__":
    unittest.main()
