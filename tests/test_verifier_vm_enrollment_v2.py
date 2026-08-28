from __future__ import annotations

from dataclasses import asdict, replace
import io
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import SchemaValidationError, sha256_digest
from proofgraph.executor_v2 import LocalExecutorV2Arm64, LocalExecutorV2Policy
from proofgraph.verification_environment_v2 import (
    CriticalToolchainFileV2,
    VerificationEnvironmentManifestV2,
    critical_toolchain_manifest_digest,
)
from proofgraph.verifier_vm import VerifierVMRunStage
from proofgraph.verifier_vm_enrollment_v2 import (
    LinuxVerifierVMCandidateBootstrapV2,
    LinuxVerifierVMCandidateCriticalPathV2,
    LinuxVerifierVMCandidateRequestV2,
    LinuxVerifierVMCandidateResponseV2,
    VerifierVMCandidateEnrollmentV2Error,
    candidate_request_for_enrollment_v2,
    observe_candidate_guest_v2,
    serve_one_candidate_stream_v2,
)
from proofgraph.verifier_vm_protocol import (
    LinuxVerifierVMCommandRegistry,
    LinuxVerifierVMCommandSpec,
    LinuxVerifierVMExecutableBootstrap,
    guest_main,
    read_vm_protocol_frame,
    write_vm_protocol_frame,
)


def _digest(label: str) -> str:
    return sha256_digest(label.encode("ascii"))


class CandidateEnrollmentProtocolV2Tests(unittest.TestCase):
    def setUp(self) -> None:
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
        critical_paths = tuple(
            sorted(
                (
                    LinuxVerifierVMCandidateCriticalPathV2(
                        role="checker", absolute_path="/usr/bin/checker"
                    ),
                    LinuxVerifierVMCandidateCriticalPathV2(
                        role="launcher-python", absolute_path="/usr/bin/python3"
                    ),
                    LinuxVerifierVMCandidateCriticalPathV2(
                        role="runtime-data", absolute_path="/usr/lib/runtime.dat"
                    ),
                ),
                key=lambda item: (item.role, item.absolute_path),
            )
        )
        self.observer_digest = _digest("candidate-observer")
        self.agent_digest = _digest("final-agent")
        self.bootstrap = LinuxVerifierVMCandidateBootstrapV2(
            nonce="1" * 64,
            architecture="aarch64",
            expected_kernel_release="6.12.1-proofgraph",
            command_registry=registry,
            executable_bindings=(binding,),
            system_read_paths=(),
            execution_roots=("/run/proofgraph-scratch/jobs",),
            scratch_root="/run/proofgraph-scratch/jobs",
            executor_policy=asdict(LocalExecutorV2Policy()),
            critical_paths=critical_paths,
            guest_port=31337,
            expected_executor_interface_digest=_digest("executor-interface"),
            expected_executor_implementation_digest=_digest("executor-implementation"),
            expected_isolation_backend=LocalExecutorV2Arm64.isolation_backend,
            final_guest_agent_implementation_digest=self.agent_digest,
            observer_implementation_digest=self.observer_digest,
        ).with_digest()
        self.request = candidate_request_for_enrollment_v2(
            enrollment_digest=_digest("enrollment"),
            bootstrap=self.bootstrap,
            kernel_image_digest=_digest("kernel"),
            candidate_initial_ramdisk_digest=_digest("candidate-initramfs"),
            candidate_root_filesystem_digest=_digest("rootfs"),
        )
        critical = tuple(
            CriticalToolchainFileV2(
                role=item.role,
                absolute_path=item.absolute_path,
                content_digest=_digest(item.role),
                size_bytes=10,
                mode=0o555 if item.role != "runtime-data" else 0o444,
                owner_uid=0,
                owner_gid=0,
                device=254,
                inode=index,
                link_count=1,
                mtime_ns=0,
                ctime_ns=0,
                executable=item.role != "runtime-data",
            )
            for index, item in enumerate(critical_paths, start=10)
        )
        self.environment = VerificationEnvironmentManifestV2(
            operating_system="linux",
            architecture="aarch64",
            kernel_release="6.12.1-proofgraph",
            isolation_backend=self.bootstrap.expected_isolation_backend,
            executor_interface_digest=self.bootstrap.expected_executor_interface_digest,
            executor_implementation_digest=(
                self.bootstrap.expected_executor_implementation_digest
            ),
            executor_configuration_digest=_digest("observed-configuration"),
            coordinator_runtime_implementation_digest=self.agent_digest,
            toolchain_manifest_digest=critical_toolchain_manifest_digest(critical),
            critical_files=critical,
        ).with_digest()

    def _observation_patches(self):
        return (
            mock.patch(
                "proofgraph.verifier_vm_enrollment_v2.os.uname",
                return_value=SimpleNamespace(
                    sysname="Linux",
                    machine="aarch64",
                    release="6.12.1-proofgraph",
                ),
            ),
            mock.patch(
                "proofgraph.verifier_vm_enrollment_v2.candidate_observer_implementation_digest",
                return_value=self.observer_digest,
            ),
            mock.patch(
                "proofgraph.verifier_vm_enrollment_v2.guest_agent_implementation_digest",
                return_value=self.agent_digest,
            ),
            mock.patch(
                "proofgraph.verifier_vm_enrollment_v2._build_candidate_executor",
                return_value=SimpleNamespace(
                    configuration_digest=_digest("observed-configuration")
                ),
            ),
            mock.patch(
                "proofgraph.verifier_vm_enrollment_v2.capture_verification_environment_v2",
                return_value=self.environment,
            ),
        )

    def _observe(self) -> LinuxVerifierVMCandidateResponseV2:
        patches = self._observation_patches()
        with patches[0], patches[1], patches[2], patches[3], patches[4]:
            return observe_candidate_guest_v2(
                self.bootstrap,
                self.request,
                boot_id="01234567-89ab-cdef-0123-456789abcdef",
            )

    def test_live_observer_returns_exact_final_bootstrap(self) -> None:
        response = self._observe()
        self.assertEqual(response.final_bootstrap.environment_manifest, self.environment)
        self.assertEqual(
            response.final_bootstrap.expected_executor_configuration_digest,
            _digest("observed-configuration"),
        )
        self.assertNotEqual(
            response.final_bootstrap.bootstrap_digest,
            self.bootstrap.bootstrap_digest,
        )
        response.require_for(self.request, self.bootstrap)
        self.assertEqual(
            LinuxVerifierVMCandidateResponseV2.from_bytes(response.to_bytes()),
            response,
        )

    def test_candidate_bootstrap_has_no_environment_or_authority(self) -> None:
        payload = self.bootstrap.to_dict()
        self.assertNotIn("environment_manifest", payload)
        self.assertFalse(payload["final_environment_present"])
        self.assertEqual(payload["authority_effect"], "none")
        parsed = LinuxVerifierVMCandidateBootstrapV2.from_bytes(
            self.bootstrap.to_bytes()
        )
        self.assertEqual(parsed, self.bootstrap)

    def test_nonce_bootstrap_and_response_replay_mismatch_fail_closed(self) -> None:
        different = replace(
            self.request,
            request_digest="",
            nonce="2" * 64,
        ).with_digest()
        with self.assertRaisesRegex(
            VerifierVMCandidateEnrollmentV2Error,
            "not bound",
        ):
            observe_candidate_guest_v2(self.bootstrap, different)

        response = self._observe()
        other_request = candidate_request_for_enrollment_v2(
            enrollment_digest=_digest("other-enrollment"),
            bootstrap=self.bootstrap,
            kernel_image_digest=_digest("kernel"),
            candidate_initial_ramdisk_digest=_digest("candidate-initramfs"),
            candidate_root_filesystem_digest=_digest("rootfs"),
        )
        with self.assertRaisesRegex(
            VerifierVMCandidateEnrollmentV2Error,
            "differs",
        ):
            response.require_for(other_request, self.bootstrap)

    def test_stream_path_accepts_one_framed_challenge(self) -> None:
        incoming = io.BytesIO()
        write_vm_protocol_frame(
            incoming,
            self.request.to_bytes(),
            maximum_bytes=64 * 1024,
        )
        incoming.seek(0)
        outgoing = io.BytesIO()
        response = self._observe()
        with mock.patch(
            "proofgraph.verifier_vm_enrollment_v2.observe_candidate_guest_v2",
            return_value=response,
        ) as observe:
            serve_one_candidate_stream_v2(self.bootstrap, incoming, outgoing)
        observe.assert_called_once_with(self.bootstrap, self.request)
        outgoing.seek(0)
        retained = read_vm_protocol_frame(
            outgoing,
            maximum_bytes=16 * 1024 * 1024,
        )
        self.assertEqual(retained, response.to_bytes())

    def test_normal_guest_entry_dispatches_candidate_profile_only(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "bootstrap.json"
            path.write_bytes(self.bootstrap.to_bytes())
            with mock.patch(
                "proofgraph.verifier_vm_enrollment_v2.serve_one_candidate_vsock_v2"
            ) as serve:
                self.assertEqual(
                    guest_main(("--bootstrap", path.as_posix())),
                    0,
                )
            serve.assert_called_once_with(self.bootstrap)

    def test_noncanonical_candidate_payload_is_rejected(self) -> None:
        with self.assertRaisesRegex(SchemaValidationError, "canonical"):
            LinuxVerifierVMCandidateBootstrapV2.from_bytes(
                self.bootstrap.to_bytes() + b"\n"
            )

    def test_malformed_candidate_json_is_bounded_before_model_decode(self) -> None:
        canonical = self.bootstrap.to_bytes()
        cases = (
            canonical[:-1] + b',"profile":"duplicate"}',
            b'{"x":' + b"[" * 65 + b"0" + b"]" * 65 + b"}",
            b'{"x":9223372036854775808}',
            b'{"x":1.0}',
            b'{"x":NaN}',
        )
        for payload in cases:
            with self.subTest(payload=payload[:80]), self.assertRaises(
                SchemaValidationError
            ):
                LinuxVerifierVMCandidateBootstrapV2.from_bytes(payload)


if __name__ == "__main__":
    unittest.main()
