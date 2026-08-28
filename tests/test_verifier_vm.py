from __future__ import annotations

from dataclasses import replace
import json
import unittest

from proofgraph.canonical import (
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
)
from proofgraph.verifier_vm import (
    APPLE_VIRTUALIZATION_BACKEND,
    LINUX_VERIFIER_VM_IMAGE_PROFILE,
    LINUX_VERIFIER_VM_RUN_RECEIPT_PROFILE,
    LINUX_VERIFIER_VM_RUN_REQUEST_PROFILE,
    MAX_VM_PROTOCOL_OUTPUT_BYTES,
    MAX_VM_PROTOCOL_OUTPUT_FILES,
    MAX_VM_PROTOCOL_RESPONSE_BYTES,
    MAX_VM_PROTOCOL_STDERR_BYTES,
    MAX_VM_PROTOCOL_STDOUT_BYTES,
    VIRTIO_SOCKET_TRANSPORT,
    LinuxVerifierVMImageManifest,
    LinuxVerifierVMOutputIdentity,
    LinuxVerifierVMRunReceipt,
    LinuxVerifierVMRunRequest,
    VerifierVMExitStatus,
    VerifierVMRunStage,
    _decode_bounded_canonical_json_object,
    maximum_vm_protocol_response_bytes,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def image_manifest(
    *,
    architecture: str = "aarch64",
    host_architecture: str | None = None,
    linux_release: str = "24.04",
    memory_bytes: int = 8 * 1024 * 1024 * 1024,
    scratch_disk_bytes: int = 2 * 1024 * 1024 * 1024,
) -> LinuxVerifierVMImageManifest:
    if host_architecture is None:
        host_architecture = "arm64" if architecture == "aarch64" else architecture
    return LinuxVerifierVMImageManifest(
        host_operating_system="darwin",
        guest_operating_system="linux",
        linux_distribution="ubuntu",
        linux_release=linux_release,
        kernel_release="6.8.0-79-generic",
        host_architecture=host_architecture,
        architecture=architecture,
        virtualization_backend=APPLE_VIRTUALIZATION_BACKEND,
        management_transport=VIRTIO_SOCKET_TRANSPORT,
        image_build_recipe_digest=digest("image-build-recipe"),
        init_lifecycle_digest=digest("init-lifecycle"),
        vm_runner_implementation_digest=digest("vm-runner-implementation"),
        vm_runner_executable_digest=digest("vm-runner-executable"),
        kernel_image_digest=digest("kernel-image"),
        initial_ramdisk_digest=digest("initial-ramdisk"),
        root_filesystem_digest=digest("root-filesystem"),
        guest_agent_implementation_digest=digest("guest-agent"),
        executor_implementation_digest=digest(f"executor-{architecture}"),
        executor_configuration_digest=digest("executor-configuration"),
        runtime_manifest_digest=digest("runtime-manifest"),
        environment_manifest_digest=digest("environment-manifest"),
        toolchain_manifest_digest=digest("toolchain-manifest"),
        command_registry_digest=digest("command-registry"),
        guest_port=4050,
        kernel_command_line="console=hvc0 panic=-1 ro rdinit=/init",
        virtual_cpu_count=4,
        memory_bytes=memory_bytes,
        scratch_disk_bytes=scratch_disk_bytes,
        root_filesystem_read_only=True,
        disposable_scratch=True,
        network_device_present=False,
        directory_sharing_device_present=False,
        rosetta_enabled=False,
        snapshot_resume_enabled=False,
    ).with_digest()


def run_request(
    image: LinuxVerifierVMImageManifest,
    *,
    nonce: str = "01" * 32,
    memory_bytes: int = 512 * 1024 * 1024,
    max_stdout_bytes: int = 4096,
    max_stderr_bytes: int = 4096,
    max_output_file_bytes: int = 16 * 1024,
    max_aggregate_output_bytes: int = 16 * 1024,
    max_output_files: int = 4,
) -> LinuxVerifierVMRunRequest:
    return LinuxVerifierVMRunRequest.bind(
        image,
        nonce=nonce,
        subject_digest=digest("subject"),
        stage=VerifierVMRunStage.VALIDATION,
        command_spec_digest=digest("locked-command-spec"),
        input_tree_digest=digest("input-tree"),
        input_blob_digests=(digest("input-a"), digest("input-b")),
        timeout_seconds=30,
        memory_bytes=memory_bytes,
        process_limit=1,
        max_stdout_bytes=max_stdout_bytes,
        max_stderr_bytes=max_stderr_bytes,
        max_output_file_bytes=max_output_file_bytes,
        max_aggregate_output_bytes=max_aggregate_output_bytes,
        max_output_files=max_output_files,
    )


def outputs() -> tuple[LinuxVerifierVMOutputIdentity, ...]:
    return (
        LinuxVerifierVMOutputIdentity(
            relative_path="artifacts/proof.bin",
            payload_digest=digest("proof-output"),
            size_bytes=128,
            executable=False,
        ),
        LinuxVerifierVMOutputIdentity(
            relative_path="result.json",
            payload_digest=digest("result-output"),
            size_bytes=64,
            executable=False,
        ),
    )


class VerifierVMCanonicalJSONBoundaryTests(unittest.TestCase):
    def test_accepts_exact_canonical_object_and_finite_response_float(self) -> None:
        payload = b'{"wall_time_seconds":0.125}'
        self.assertEqual(
            _decode_bounded_canonical_json_object(
                payload,
                label="test response",
                maximum_bytes=len(payload),
                maximum_items=8,
                allow_finite_floats=True,
            ),
            {"wall_time_seconds": 0.125},
        )

    def test_rejects_malformed_resource_exhaustion_shapes_before_models(self) -> None:
        cases = {
            "byte cap": (b'{"x":1}', {"maximum_bytes": 6}),
            "duplicate": (b'{"x":1,"x":2}', {}),
            "depth": (
                b'{"x":' + b"[" * 65 + b"0" + b"]" * 65 + b"}",
                {},
            ),
            "item cap": (b'{"x":[1,2,3]}', {"maximum_items": 2}),
            "integer": (b'{"x":9223372036854775808}', {}),
            "float": (b'{"x":1.0}', {}),
            "nonfinite": (b'{"x":NaN}', {"allow_finite_floats": True}),
            "float magnitude": (
                b'{"x":10000000000000.0}',
                {"allow_finite_floats": True},
            ),
        }
        for name, (payload, overrides) in cases.items():
            arguments = {
                "label": f"test {name}",
                "maximum_bytes": len(payload),
                "maximum_items": 128,
                **overrides,
            }
            with self.subTest(name=name), self.assertRaises(SchemaValidationError):
                _decode_bounded_canonical_json_object(payload, **arguments)

    def test_rejects_noncanonical_but_otherwise_valid_json(self) -> None:
        for payload in (b'{"x": 1}', b'{"b":1,"a":2}', b'{"x":1e0}'):
            with self.subTest(payload=payload), self.assertRaises(
                SchemaValidationError
            ):
                _decode_bounded_canonical_json_object(
                    payload,
                    label="test noncanonical",
                    maximum_bytes=len(payload),
                    maximum_items=16,
                    allow_finite_floats=True,
                )


class LinuxVerifierVMImageManifestTests(unittest.TestCase):
    def test_manifest_is_canonical_digest_bound_and_authority_inert(self) -> None:
        manifest = image_manifest()
        self.assertTrue(manifest.verify_digest())
        self.assertEqual(
            LinuxVerifierVMImageManifest.from_dict(manifest.to_dict()), manifest
        )
        self.assertEqual(
            LinuxVerifierVMImageManifest.from_bytes(manifest.to_bytes()), manifest
        )
        self.assertEqual(manifest.to_bytes(), canonical_json_bytes(manifest.to_dict()))
        self.assertEqual(manifest.profile, LINUX_VERIFIER_VM_IMAGE_PROFILE)
        self.assertEqual(manifest.authority_effect, "none")
        self.assertFalse(manifest.qualification_created)
        self.assertFalse(manifest.closure_created)
        self.assertFalse(manifest.authoritative_status_created)

    def test_manifest_accepts_only_native_linux_vm_topology(self) -> None:
        manifest = image_manifest()
        mutations = (
            {"host_operating_system": "linux"},
            {"guest_operating_system": "darwin"},
            {"host_architecture": "x86_64"},
            {"architecture": "arm64"},
            {"architecture": "x86_64"},
            {"architecture": "riscv64"},
            {"virtualization_backend": "qemu/1"},
            {"management_transport": "tcp/1"},
            {"root_filesystem_read_only": False},
            {"disposable_scratch": False},
            {"network_device_present": True},
            {"directory_sharing_device_present": True},
            {"rosetta_enabled": True},
            {"snapshot_resume_enabled": True},
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation), self.assertRaises(
                SchemaValidationError
            ):
                replace(manifest, manifest_digest="", **mutation)

        intel = image_manifest(architecture="x86_64")
        self.assertEqual(intel.host_architecture, "x86_64")
        self.assertEqual(intel.architecture, "x86_64")

    def test_manifest_resource_and_identity_fields_fail_closed(self) -> None:
        manifest = image_manifest()
        mutations = (
            {"virtual_cpu_count": 0},
            {"virtual_cpu_count": 257},
            {"memory_bytes": 255 * 1024 * 1024},
            {"memory_bytes": manifest.memory_bytes + 1},
            {"scratch_disk_bytes": 1},
            {"guest_port": 1023},
            {"kernel_command_line": "console=hvc0 ro"},
            {"init_lifecycle_digest": "sha256:" + "A" * 64},
            {"kernel_image_digest": "sha256:" + "A" * 64},
            {"linux_release": "Ubuntu 24.04"},
            {"profile": "proofgraph.linux-verifier-vm-image/3"},
            {"authority_effect": "claim-status"},
            {"qualification_created": True},
            {"closure_created": True},
            {"authoritative_status_created": True},
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation), self.assertRaises(
                (SchemaValidationError, ValueError)
            ):
                replace(manifest, manifest_digest="", **mutation)

    def test_manifest_digest_covers_every_byte_identity_and_configuration(self) -> None:
        manifest = image_manifest()
        changed = replace(
            manifest,
            manifest_digest="",
            root_filesystem_digest=digest("different-root-filesystem"),
        ).with_digest()
        changed_runner = replace(
            manifest,
            manifest_digest="",
            vm_runner_executable_digest=digest("different-runner"),
        ).with_digest()
        changed_cpu = replace(
            manifest,
            manifest_digest="",
            virtual_cpu_count=5,
        ).with_digest()
        self.assertNotEqual(manifest.manifest_digest, changed.manifest_digest)
        self.assertNotEqual(manifest.manifest_digest, changed_runner.manifest_digest)
        self.assertNotEqual(manifest.manifest_digest, changed_cpu.manifest_digest)


class LinuxVerifierVMRunRequestTests(unittest.TestCase):
    def test_response_envelope_covers_base64_and_retained_metadata(self) -> None:
        bound = maximum_vm_protocol_response_bytes(
            max_stdout_bytes=MAX_VM_PROTOCOL_STDOUT_BYTES,
            max_stderr_bytes=MAX_VM_PROTOCOL_STDERR_BYTES,
            max_aggregate_output_bytes=MAX_VM_PROTOCOL_OUTPUT_BYTES,
            max_output_files=MAX_VM_PROTOCOL_OUTPUT_FILES,
        )
        self.assertGreater(bound, MAX_VM_PROTOCOL_OUTPUT_BYTES * 4 // 3)
        self.assertLessEqual(bound, MAX_VM_PROTOCOL_RESPONSE_BYTES)

    def test_request_binds_image_nonce_inputs_command_and_budgets(self) -> None:
        image = image_manifest()
        request = run_request(image)
        request.require_for_image(image)
        self.assertTrue(request.verify_digest())
        self.assertEqual(request.image_manifest_digest, image.manifest_digest)
        self.assertEqual(request.stage, VerifierVMRunStage.VALIDATION)
        self.assertEqual(request.network_policy, "disabled")
        self.assertTrue(request.fresh_boot_required)
        self.assertEqual(request.max_output_file_bytes, 16 * 1024)
        self.assertEqual(request.max_aggregate_output_bytes, 16 * 1024)
        self.assertEqual(request.profile, LINUX_VERIFIER_VM_RUN_REQUEST_PROFILE)
        self.assertEqual(request.authority_effect, "none")
        self.assertFalse(request.qualification_created)
        self.assertFalse(request.closure_created)
        self.assertFalse(request.authoritative_status_created)
        self.assertEqual(
            LinuxVerifierVMRunRequest.from_bytes(request.to_bytes()), request
        )

    def test_request_rejects_stale_image_and_excess_guest_resources(self) -> None:
        image = image_manifest()
        other_image = image_manifest(linux_release="24.04.1")
        request = run_request(image)
        with self.assertRaisesRegex(SchemaValidationError, "different image"):
            request.require_for_image(other_image)
        with self.assertRaisesRegex(SchemaValidationError, "memory exceeds"):
            run_request(image, memory_bytes=image.memory_bytes + 4096)
        with self.assertRaisesRegex(SchemaValidationError, "scratch capacity"):
            run_request(
                image_manifest(scratch_disk_bytes=64 * 1024 * 1024),
                max_aggregate_output_bytes=64 * 1024 * 1024 + 1,
            )

    def test_request_rejects_ambiguous_nonce_inputs_and_policy(self) -> None:
        image = image_manifest()
        request = run_request(image)
        mutations = (
            {"nonce": "0" * 64},
            {"nonce": "AB" * 32},
            {"nonce": "01" * 31},
            {"stage": "unknown"},
            {"input_blob_digests": tuple(reversed(request.input_blob_digests))},
            {"input_blob_digests": (digest("input-a"), digest("input-a"))},
            {"timeout_seconds": 0},
            {"memory_bytes": True},
            {"process_limit": 0},
            {"max_output_files": 100_001},
            {"network_policy": "enabled"},
            {"fresh_boot_required": False},
            {"authority_effect": "approve"},
            {"qualification_created": True},
            {"closure_created": True},
            {"authoritative_status_created": True},
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation), self.assertRaises(
                (SchemaValidationError, ValueError)
            ):
                replace(request, request_digest="", **mutation)

    def test_request_selects_a_locked_command_not_an_argv(self) -> None:
        request = run_request(image_manifest())
        wire = request.to_dict()
        self.assertIn("command_spec_digest", wire)
        self.assertNotIn("command", wire)
        self.assertNotIn("argv", wire)
        self.assertNotIn("executable", wire)


class LinuxVerifierVMOutputIdentityTests(unittest.TestCase):
    def test_output_identity_is_relative_regular_file_metadata(self) -> None:
        output = outputs()[0]
        self.assertEqual(
            LinuxVerifierVMOutputIdentity.from_dict(output.to_dict()), output
        )
        self.assertEqual(output.relative_path, "artifacts/proof.bin")

    def test_output_identity_rejects_unsafe_paths_and_metadata(self) -> None:
        base = outputs()[0]
        unsafe_paths = (
            "",
            ".",
            "../escape",
            "nested/../escape",
            "/absolute",
            "nested//file",
            "nested/./file",
            "nested\\file",
            "line\nbreak",
        )
        for path in unsafe_paths:
            with self.subTest(path=path), self.assertRaises(SchemaValidationError):
                replace(base, relative_path=path)
        for mutation in (
            {"payload_digest": "not-a-digest"},
            {"size_bytes": -1},
            {"size_bytes": True},
            {"executable": 1},
        ):
            with self.subTest(mutation=mutation), self.assertRaises(
                (SchemaValidationError, ValueError)
            ):
                replace(base, **mutation)


class LinuxVerifierVMRunReceiptTests(unittest.TestCase):
    BOOT_EVIDENCE = b'{"boot_id":"boot-1","challenge":"accepted"}'
    EXECUTION_EVIDENCE = b'{"executor":"linux-aarch64-v2","status":"complete"}'
    STDOUT = b'{"accepted":true}\n'
    STDERR = b""

    def setUp(self) -> None:
        self.image = image_manifest()
        self.request = run_request(self.image)
        self.outputs = outputs()
        self.receipt = LinuxVerifierVMRunReceipt.bind(
            self.image,
            self.request,
            boot_evidence=self.BOOT_EVIDENCE,
            execution_evidence=self.EXECUTION_EVIDENCE,
            exit_status=VerifierVMExitStatus.SUCCEEDED,
            exit_code=0,
            stdout=self.STDOUT,
            stderr=self.STDERR,
            outputs=self.outputs,
        )

    def require_exact(self, **changes: object) -> None:
        values: dict[str, object] = {
            "boot_evidence": self.BOOT_EVIDENCE,
            "execution_evidence": self.EXECUTION_EVIDENCE,
            "exit_status": VerifierVMExitStatus.SUCCEEDED,
            "exit_code": 0,
            "stdout": self.STDOUT,
            "stderr": self.STDERR,
            "outputs": self.outputs,
        }
        values.update(changes)
        self.receipt.require_for(  # type: ignore[arg-type]
            self.image,
            self.request,
            **values,
        )

    def test_receipt_binds_exact_evidence_streams_and_outputs(self) -> None:
        self.require_exact()
        self.assertTrue(self.receipt.verify_digest())
        self.assertEqual(
            self.receipt.image_manifest_digest, self.image.manifest_digest
        )
        self.assertEqual(
            self.receipt.environment_manifest_digest,
            self.image.environment_manifest_digest,
        )
        self.assertEqual(self.receipt.run_request_digest, self.request.request_digest)
        self.assertEqual(self.receipt.nonce, self.request.nonce)
        self.assertEqual(
            self.receipt.boot_evidence_digest,
            sha256_digest(self.BOOT_EVIDENCE),
        )
        self.assertEqual(
            self.receipt.execution_evidence_digest,
            sha256_digest(self.EXECUTION_EVIDENCE),
        )
        self.assertEqual(self.receipt.stdout_digest, sha256_digest(self.STDOUT))
        self.assertEqual(self.receipt.stderr_digest, sha256_digest(self.STDERR))
        self.assertEqual(
            LinuxVerifierVMRunReceipt.from_bytes(self.receipt.to_bytes()),
            self.receipt,
        )

    def test_receipt_is_explicitly_not_qualification_or_authority(self) -> None:
        self.assertEqual(self.receipt.profile, LINUX_VERIFIER_VM_RUN_RECEIPT_PROFILE)
        self.assertEqual(self.receipt.authority_effect, "none")
        self.assertFalse(self.receipt.qualification_created)
        self.assertFalse(self.receipt.closure_created)
        self.assertFalse(self.receipt.authoritative_status_created)
        wire = self.receipt.to_dict()
        self.assertFalse(
            {"qualified", "approved", "activated", "trusted", "authority"} & set(wire)
        )

    def test_any_retained_evidence_or_result_mutation_fails_exact_replay(self) -> None:
        mutations = (
            {"boot_evidence": self.BOOT_EVIDENCE + b"!"},
            {"execution_evidence": self.EXECUTION_EVIDENCE + b"!"},
            {"stdout": self.STDOUT + b"!"},
            {"stderr": b"diagnostic"},
            {"exit_status": VerifierVMExitStatus.INVALID_OUTPUT},
            {"exit_code": -9},
            {
                "outputs": (
                    replace(self.outputs[0], payload_digest=digest("mutated")),
                    self.outputs[1],
                )
            },
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation), self.assertRaises(
                (SchemaValidationError, ValueError)
            ):
                self.require_exact(**mutation)

    def test_cross_image_cross_request_and_cross_nonce_fail_closed(self) -> None:
        other_image = image_manifest(linux_release="24.04.1")
        with self.assertRaises(SchemaValidationError):
            self.receipt.require_bindings(other_image, self.request)

        other_request = run_request(self.image, nonce="02" * 32)
        with self.assertRaisesRegex(SchemaValidationError, "different run request"):
            self.receipt.require_bindings(self.image, other_request)

        forged_nonce = replace(
            self.receipt,
            receipt_digest="",
            nonce="03" * 32,
        ).with_digest()
        with self.assertRaisesRegex(SchemaValidationError, "nonce differs"):
            forged_nonce.require_bindings(self.image, self.request)

    def test_receipt_enforces_request_capture_and_output_caps(self) -> None:
        tiny_streams = run_request(
            self.image,
            max_stdout_bytes=1,
            max_stderr_bytes=1,
        )
        with self.assertRaisesRegex(SchemaValidationError, "stdout exceeds"):
            LinuxVerifierVMRunReceipt.bind(
                self.image,
                tiny_streams,
                boot_evidence=self.BOOT_EVIDENCE,
                execution_evidence=self.EXECUTION_EVIDENCE,
                exit_status=VerifierVMExitStatus.SUCCEEDED,
                exit_code=0,
                stdout=b"xx",
                stderr=b"",
                outputs=(),
            )

        tiny_outputs = run_request(
            self.image,
            max_output_file_bytes=100,
            max_aggregate_output_bytes=100,
            max_output_files=1,
        )
        for selected, message in (
            (self.outputs, "file-count"),
            ((self.outputs[0],), "per-file cap"),
        ):
            with self.subTest(selected=selected), self.assertRaisesRegex(
                SchemaValidationError, message
            ):
                LinuxVerifierVMRunReceipt.bind(
                    self.image,
                    tiny_outputs,
                    boot_evidence=self.BOOT_EVIDENCE,
                    execution_evidence=self.EXECUTION_EVIDENCE,
                    exit_status=VerifierVMExitStatus.SUCCEEDED,
                    exit_code=0,
                    stdout=b"",
                    stderr=b"",
                    outputs=selected,
                )

        aggregate_limited = run_request(
            self.image,
            max_output_file_bytes=128,
            max_aggregate_output_bytes=150,
            max_output_files=2,
        )
        with self.assertRaisesRegex(SchemaValidationError, "aggregate"):
            LinuxVerifierVMRunReceipt.bind(
                self.image,
                aggregate_limited,
                boot_evidence=self.BOOT_EVIDENCE,
                execution_evidence=self.EXECUTION_EVIDENCE,
                exit_status=VerifierVMExitStatus.SUCCEEDED,
                exit_code=0,
                stdout=b"",
                stderr=b"",
                outputs=self.outputs,
            )

        independently_limited = run_request(
            self.image,
            max_output_file_bytes=128,
            max_aggregate_output_bytes=192,
            max_output_files=2,
        )
        accepted = LinuxVerifierVMRunReceipt.bind(
            self.image,
            independently_limited,
            boot_evidence=self.BOOT_EVIDENCE,
            execution_evidence=self.EXECUTION_EVIDENCE,
            exit_status=VerifierVMExitStatus.SUCCEEDED,
            exit_code=0,
            stdout=b"",
            stderr=b"",
            outputs=self.outputs,
        )
        self.assertEqual(sum(item.size_bytes for item in accepted.outputs), 192)

    def test_receipt_rejects_ambiguous_outputs_and_outcomes(self) -> None:
        mutations = (
            {"outputs": tuple(reversed(self.outputs))},
            {"outputs": (self.outputs[0], self.outputs[0])},
            {"output_tree_digest": digest("forged-output-tree")},
            {"exit_status": VerifierVMExitStatus.SUCCEEDED, "exit_code": 1},
            {"exit_status": VerifierVMExitStatus.FAILED, "exit_code": 0},
            {"exit_status": VerifierVMExitStatus.SIGNALED, "exit_code": 9},
            {"authority_effect": "closure"},
            {"qualification_created": True},
            {"closure_created": True},
            {"authoritative_status_created": True},
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation), self.assertRaises(
                (SchemaValidationError, ValueError)
            ):
                replace(self.receipt, receipt_digest="", **mutation)

    def test_non_success_receipt_can_omit_exit_code_canonically(self) -> None:
        timed_out = LinuxVerifierVMRunReceipt.bind(
            self.image,
            self.request,
            boot_evidence=self.BOOT_EVIDENCE,
            execution_evidence=b'{"status":"timed_out"}',
            exit_status=VerifierVMExitStatus.TIMED_OUT,
            exit_code=None,
            stdout=b"",
            stderr=b"timeout",
            outputs=(),
        )
        self.assertNotIn("exit_code", timed_out.to_dict())
        self.assertEqual(
            LinuxVerifierVMRunReceipt.from_bytes(timed_out.to_bytes()), timed_out
        )

    def test_digest_valid_forgery_remains_inert_and_fails_evidence_resolution(self) -> None:
        forged = replace(
            self.receipt,
            receipt_digest="",
            boot_evidence_digest=digest("caller-authored-boot"),
        ).with_digest()
        self.assertTrue(forged.verify_digest())
        self.assertEqual(LinuxVerifierVMRunReceipt.from_bytes(forged.to_bytes()), forged)
        with self.assertRaisesRegex(SchemaValidationError, "exact retained execution"):
            forged.require_for(
                self.image,
                self.request,
                boot_evidence=self.BOOT_EVIDENCE,
                execution_evidence=self.EXECUTION_EVIDENCE,
                exit_status=VerifierVMExitStatus.SUCCEEDED,
                exit_code=0,
                stdout=self.STDOUT,
                stderr=self.STDERR,
                outputs=self.outputs,
            )


class LinuxVerifierVMCanonicalWireTests(unittest.TestCase):
    def test_wire_parsers_reject_noncanonical_unknown_and_null_fields(self) -> None:
        image = image_manifest()
        request = run_request(image)
        receipt = LinuxVerifierVMRunReceipt.bind(
            image,
            request,
            boot_evidence=b"boot",
            execution_evidence=b"execution",
            exit_status=VerifierVMExitStatus.SUCCEEDED,
            exit_code=0,
            stdout=b"",
            stderr=b"",
            outputs=(),
        )
        cases = (
            (LinuxVerifierVMImageManifest, image.to_bytes()),
            (LinuxVerifierVMRunRequest, request.to_bytes()),
            (LinuxVerifierVMRunReceipt, receipt.to_bytes()),
        )
        for record_type, payload in cases:
            with self.subTest(record_type=record_type.__name__), self.assertRaises(
                SchemaValidationError
            ):
                record_type.from_bytes(b" " + payload)

            decoded = json.loads(payload)
            decoded["unknown"] = True
            with self.subTest(record_type=record_type.__name__), self.assertRaises(
                SchemaValidationError
            ):
                record_type.from_bytes(canonical_json_bytes(decoded))

        decoded_receipt = json.loads(receipt.to_bytes())
        decoded_receipt["exit_code"] = None
        with self.assertRaisesRegex(SchemaValidationError, "omit optional"):
            LinuxVerifierVMRunReceipt.from_bytes(
                canonical_json_bytes(decoded_receipt)
            )

    def test_wire_parsers_require_exact_bytes(self) -> None:
        with self.assertRaises(TypeError):
            LinuxVerifierVMImageManifest.from_bytes(bytearray(b"{}"))  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            LinuxVerifierVMRunRequest.from_bytes("{}")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            LinuxVerifierVMRunReceipt.from_bytes(memoryview(b"{}"))  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
