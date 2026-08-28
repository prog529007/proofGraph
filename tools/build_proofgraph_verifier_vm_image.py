#!/usr/bin/env python3
"""Authority-inert utility for verifier VM enrollment and image building.

Build commands never download inputs or run the external root-filesystem
packager.  ``plan-root`` prints the exact command/support bytes for an
independently enforced networkless Linux build sandbox.  The explicitly named
``run-candidate`` command is the sole live command: it invokes the exact bound
Swift runner for one provisional, non-authorizing enrollment boot.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path, PurePosixPath
import stat
import sys

from proofgraph.canonical import (
    canonical_json_bytes,
    sha256_digest,
)
from proofgraph.errors import ProofGraphError
from proofgraph.verifier_vm import LinuxVerifierVMImageManifest
from proofgraph.verifier_vm_image_build_v2 import (
    MAX_BUILD_SPEC_BYTES,
    MAX_CANDIDATE_OBSERVATION_BYTES,
    MAX_CANDIDATE_RUN_RECEIPT_BYTES,
    LinuxVerifierVMArtifactVerificationV2,
    LinuxVerifierVMCandidateEnrollmentV2,
    LinuxVerifierVMCandidateLaunchPlanV2,
    LinuxVerifierVMCandidateObservationV2,
    LinuxVerifierVMCandidateRunReceiptV2,
    LinuxVerifierVMFinalBuildBindingV2,
    LinuxVerifierVMImageBuildSpecV2,
    LinuxVerifierVMInitCompilePlanV2,
    LinuxVerifierVMRootAssemblyPlanV2,
    VerifierVMImageBuildV2Error,
    build_initramfs_v2,
    candidate_enrollment_request_v2,
    create_build_review_bundle_v2,
    create_candidate_enrollment_v2,
    create_candidate_launch_plan_v2,
    create_final_build_binding_v2,
    create_image_manifest_v2,
    finalize_observed_image_build_spec_v2,
    init_compile_plan_v2,
    preflight_image_build_v2,
    record_candidate_observation_v2,
    root_filesystem_assembly_plan_v2,
    verify_image_artifacts_v2,
    verify_image_artifacts_record_v2,
)
from proofgraph.verifier_vm_enrollment_v2 import LinuxVerifierVMCandidateRequestV2
from proofgraph.verifier_vm_runner import (
    candidate_host_adapter_implementation_digest_v2,
    run_candidate_enrollment_v2,
)


def _absolute_path(value: str) -> Path:
    path = Path(value)
    candidate = PurePosixPath(value)
    try:
        value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise argparse.ArgumentTypeError("path must be ASCII") from exc
    if (
        not path.is_absolute()
        or value == "/"
        or "\x00" in value
        or candidate.as_posix() != value
        or any(part in {"", ".", ".."} for part in candidate.parts[1:])
    ):
        raise argparse.ArgumentTypeError(
            "path must be a normalized, absolute, non-root POSIX path"
        )
    return path


def _read_bounded_regular(path: Path, *, maximum_bytes: int, label: str) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise VerifierVMImageBuildV2Error(f"cannot open {label} safely") from exc
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or before.st_size < 1
            or before.st_size > maximum_bytes
        ):
            raise VerifierVMImageBuildV2Error(f"{label} is not a bounded regular file")
        payload = bytearray()
        while len(payload) < before.st_size:
            chunk = os.read(descriptor, min(1024 * 1024, before.st_size - len(payload)))
            if not chunk:
                raise VerifierVMImageBuildV2Error(f"{label} was truncated")
            payload.extend(chunk)
        if os.read(descriptor, 1):
            raise VerifierVMImageBuildV2Error(f"{label} grew while being read")
        after = os.fstat(descriptor)
        stable = (
            "st_dev",
            "st_ino",
            "st_mode",
            "st_uid",
            "st_gid",
            "st_nlink",
            "st_size",
            "st_mtime_ns",
            "st_ctime_ns",
        )
        if any(getattr(before, name) != getattr(after, name) for name in stable):
            raise VerifierVMImageBuildV2Error(f"{label} drifted while being read")
        return bytes(payload)
    finally:
        os.close(descriptor)


def _load_spec(path: Path) -> LinuxVerifierVMImageBuildSpecV2:
    return LinuxVerifierVMImageBuildSpecV2.from_bytes(
        _read_bounded_regular(path, maximum_bytes=MAX_BUILD_SPEC_BYTES, label="build spec")
    )


def _load_record(path: Path, cls, *, label: str, maximum_bytes: int = MAX_BUILD_SPEC_BYTES):
    payload = _read_bounded_regular(path, maximum_bytes=maximum_bytes, label=label)
    return cls.from_bytes(payload)


def _write_new_private(path: Path, payload: bytes) -> None:
    try:
        parent = path.parent.resolve(strict=True)
        metadata = parent.stat(follow_symlinks=False)
    except (OSError, RuntimeError) as exc:
        raise VerifierVMImageBuildV2Error("output parent is unavailable") from exc
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
    ):
        raise VerifierVMImageBuildV2Error(
            "output parent must be current-user-owned and private"
        )
    destination = parent / path.name
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    descriptor = -1
    created = False
    try:
        descriptor = os.open(destination, flags, 0o400)
        created = True
        os.fchmod(descriptor, 0o400)
        view = memoryview(payload)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise VerifierVMImageBuildV2Error("short write while creating output")
            view = view[written:]
        os.fsync(descriptor)
    except BaseException:
        if descriptor >= 0:
            os.close(descriptor)
            descriptor = -1
        if created:
            try:
                destination.unlink()
            except FileNotFoundError:
                pass
        raise
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _print_json(value: object) -> None:
    sys.stdout.buffer.write(canonical_json_bytes(value) + b"\n")


def _common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--spec", required=True, type=_absolute_path)
    parser.add_argument("--source-directory", required=True, type=_absolute_path)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="ProofGraph authority-inert verifier VM enrollment/build boundary"
    )
    commands = parser.add_subparsers(dest="command", required=True)
    preflight = commands.add_parser("preflight")
    _common(preflight)

    initramfs = commands.add_parser("write-initramfs")
    _common(initramfs)
    initramfs.add_argument("--output", required=True, type=_absolute_path)

    init_plan = commands.add_parser("plan-init")
    _common(init_plan)
    init_plan.add_argument("--output", required=True, type=_absolute_path)
    init_plan.add_argument("--work-directory", required=True, type=_absolute_path)

    plan = commands.add_parser("plan-root")
    _common(plan)
    plan.add_argument("--output", required=True, type=_absolute_path)
    plan.add_argument("--sort-file", required=True, type=_absolute_path)

    verify = commands.add_parser("verify")
    _common(verify)
    verify.add_argument("--kernel", required=True, type=_absolute_path)
    verify.add_argument("--initial-ramdisk", required=True, type=_absolute_path)
    verify.add_argument("--root-filesystem", required=True, type=_absolute_path)
    verify.add_argument("--record-output", type=_absolute_path)

    enroll = commands.add_parser("enroll-candidate")
    _common(enroll)
    enroll.add_argument("--nonce", required=True)
    enroll.add_argument("--kernel", required=True, type=_absolute_path)
    enroll.add_argument("--initial-ramdisk", required=True, type=_absolute_path)
    enroll.add_argument("--root-filesystem", required=True, type=_absolute_path)
    enroll.add_argument(
        "--artifact-verification-output", required=True, type=_absolute_path
    )
    enroll.add_argument("--enrollment-output", required=True, type=_absolute_path)
    enroll.add_argument("--request-output", required=True, type=_absolute_path)

    observe = commands.add_parser("record-observation")
    _common(observe)
    observe.add_argument("--candidate-artifacts", required=True, type=_absolute_path)
    observe.add_argument("--enrollment", required=True, type=_absolute_path)
    observe.add_argument("--launch-plan", required=True, type=_absolute_path)
    observe.add_argument("--run-receipt", required=True, type=_absolute_path)
    observe.add_argument("--output", required=True, type=_absolute_path)

    launch = commands.add_parser("plan-candidate-launch")
    _common(launch)
    launch.add_argument("--candidate-artifacts", required=True, type=_absolute_path)
    launch.add_argument("--enrollment", required=True, type=_absolute_path)
    launch.add_argument("--runner", required=True, type=_absolute_path)
    launch.add_argument("--runner-implementation-digest", required=True)
    launch.add_argument("--runner-executable-digest", required=True)
    launch.add_argument("--kernel", required=True, type=_absolute_path)
    launch.add_argument("--initial-ramdisk", required=True, type=_absolute_path)
    launch.add_argument("--root-filesystem", required=True, type=_absolute_path)
    launch.add_argument("--virtual-cpus", required=True, type=int)
    launch.add_argument("--memory-bytes", required=True, type=int)
    launch.add_argument("--scratch-bytes", required=True, type=int)
    launch.add_argument("--timeout-seconds", required=True, type=int)
    launch.add_argument("--output", required=True, type=_absolute_path)

    run = commands.add_parser("run-candidate")
    run.add_argument("--launch-plan", required=True, type=_absolute_path)
    run.add_argument("--request", required=True, type=_absolute_path)
    run.add_argument("--receipt-output", required=True, type=_absolute_path)
    run.add_argument("--temporary-parent", type=_absolute_path)

    finalize = commands.add_parser("finalize")
    _common(finalize)
    finalize.add_argument("--candidate-artifacts", required=True, type=_absolute_path)
    finalize.add_argument("--enrollment", required=True, type=_absolute_path)
    finalize.add_argument("--observation", required=True, type=_absolute_path)
    finalize.add_argument("--launch-plan", required=True, type=_absolute_path)
    finalize.add_argument("--final-spec-output", required=True, type=_absolute_path)
    finalize.add_argument("--final-initramfs-output", required=True, type=_absolute_path)
    finalize.add_argument("--final-binding-output", required=True, type=_absolute_path)

    manifest = commands.add_parser("manifest")
    _common(manifest)
    manifest.add_argument("--runner-implementation-digest", required=True)
    manifest.add_argument("--runner-executable-digest", required=True)
    manifest.add_argument("--virtual-cpus", required=True, type=int)
    manifest.add_argument("--memory-bytes", required=True, type=int)
    manifest.add_argument("--scratch-bytes", required=True, type=int)
    manifest.add_argument("--kernel", required=True, type=_absolute_path)
    manifest.add_argument("--initial-ramdisk", required=True, type=_absolute_path)
    manifest.add_argument("--root-filesystem", required=True, type=_absolute_path)
    manifest.add_argument("--artifact-verification", required=True, type=_absolute_path)
    manifest.add_argument("--final-build-binding", required=True, type=_absolute_path)
    manifest.add_argument("--output", type=_absolute_path)

    review = commands.add_parser("build-review")
    review.add_argument("--provisional-spec", required=True, type=_absolute_path)
    review.add_argument("--candidate-artifacts", required=True, type=_absolute_path)
    review.add_argument("--enrollment", required=True, type=_absolute_path)
    review.add_argument("--launch-plan", required=True, type=_absolute_path)
    review.add_argument("--run-receipt", required=True, type=_absolute_path)
    review.add_argument("--observation", required=True, type=_absolute_path)
    review.add_argument("--final-spec", required=True, type=_absolute_path)
    review.add_argument("--final-binding", required=True, type=_absolute_path)
    review.add_argument("--init-compile-plan", required=True, type=_absolute_path)
    review.add_argument("--root-assembly-plan", required=True, type=_absolute_path)
    review.add_argument("--final-artifacts", required=True, type=_absolute_path)
    review.add_argument("--image-manifest", required=True, type=_absolute_path)
    review.add_argument("--output", required=True, type=_absolute_path)
    return parser


def main(argv: tuple[str, ...] | None = None) -> int:
    arguments = _parser().parse_args(None if argv is None else list(argv))
    spec = (
        None
        if arguments.command == "build-review"
        else _load_spec(arguments.spec)
    )
    if arguments.command == "preflight":
        checked = preflight_image_build_v2(
            spec, source_directory=arguments.source_directory
        )
        _print_json(
            {
                "authority_effect": "none",
                "build_phase": checked.build_phase,
                "live_boot_observation_completed": (
                    checked.live_boot_observation_completed
                ),
                "network_policy": "disabled",
                "profile": "proofgraph.verifier-vm-image-build-preflight/2",
                "recipe_digest": checked.recipe_digest,
                "status": "offline-inputs-valid",
            }
        )
        return 0
    if arguments.command == "write-initramfs":
        payload = build_initramfs_v2(
            spec, source_directory=arguments.source_directory
        )
        _write_new_private(arguments.output, payload)
        _print_json(
            {
                "authority_effect": "none",
                "digest": sha256_digest(payload),
                "path": arguments.output.as_posix(),
                "profile": "proofgraph.verifier-vm-initramfs-output/2",
                "size_bytes": len(payload),
            }
        )
        return 0
    if arguments.command == "plan-init":
        plan = init_compile_plan_v2(
            spec,
            source_directory=arguments.source_directory,
            output_path=arguments.output,
            work_directory=arguments.work_directory,
        )
        _print_json(plan.to_dict())
        return 0
    if arguments.command == "plan-root":
        plan = root_filesystem_assembly_plan_v2(
            spec,
            source_directory=arguments.source_directory,
            output_path=arguments.output,
            sort_file_path=arguments.sort_file,
        )
        _print_json(plan.to_dict())
        return 0
    if arguments.command == "verify":
        verification = verify_image_artifacts_record_v2(
            spec,
            source_directory=arguments.source_directory,
            kernel_path=arguments.kernel,
            initial_ramdisk_path=arguments.initial_ramdisk,
            root_filesystem_path=arguments.root_filesystem,
        )
        if arguments.record_output is not None:
            _write_new_private(arguments.record_output, verification.to_bytes())
        _print_json(
            {
                "artifact_identities": dict(verification.artifact_identities),
                "artifact_verification_digest": (
                    verification.artifact_verification_digest
                ),
                "authority_effect": "none",
                "profile": "proofgraph.verifier-vm-image-artifact-verification/2",
                "recipe_digest": spec.recipe_digest,
            }
        )
        return 0
    if arguments.command == "enroll-candidate":
        verification = verify_image_artifacts_record_v2(
            spec,
            source_directory=arguments.source_directory,
            kernel_path=arguments.kernel,
            initial_ramdisk_path=arguments.initial_ramdisk,
            root_filesystem_path=arguments.root_filesystem,
        )
        enrollment = create_candidate_enrollment_v2(
            spec,
            artifacts=verification,
            nonce=arguments.nonce,
        )
        request = candidate_enrollment_request_v2(
            enrollment,
            provisional_spec=spec,
            candidate_artifacts=verification,
        )
        _write_new_private(
            arguments.artifact_verification_output,
            verification.to_bytes(),
        )
        _write_new_private(arguments.enrollment_output, enrollment.to_bytes())
        _write_new_private(arguments.request_output, request.to_bytes())
        _print_json(
            {
                "artifact_verification": verification.to_dict(),
                "artifact_verification_path": (
                    arguments.artifact_verification_output.as_posix()
                ),
                "authority_effect": "none",
                "candidate_only": True,
                "enrollment_digest": enrollment.enrollment_digest,
                "enrollment_path": arguments.enrollment_output.as_posix(),
                "profile": "proofgraph.verifier-vm-candidate-enrollment-output/2",
                "request_digest": request.request_digest,
                "request_path": arguments.request_output.as_posix(),
            }
        )
        return 0
    if arguments.command == "record-observation":
        candidate_artifacts = _load_record(
            arguments.candidate_artifacts,
            LinuxVerifierVMArtifactVerificationV2,
            label="candidate artifact verification",
        )
        enrollment = _load_record(
            arguments.enrollment,
            LinuxVerifierVMCandidateEnrollmentV2,
            label="candidate enrollment",
        )
        launch_plan = _load_record(
            arguments.launch_plan,
            LinuxVerifierVMCandidateLaunchPlanV2,
            label="candidate launch plan",
        )
        run_receipt = _load_record(
            arguments.run_receipt,
            LinuxVerifierVMCandidateRunReceiptV2,
            label="candidate run receipt",
            maximum_bytes=32 * 1024 * 1024,
        )
        observation = record_candidate_observation_v2(
            enrollment,
            provisional_spec=spec,
            candidate_artifacts=candidate_artifacts,
            launch_plan=launch_plan,
            run_receipt=run_receipt,
        )
        _write_new_private(arguments.output, observation.to_bytes())
        _print_json(
            {
                "authority_effect": "none",
                "candidate_only": True,
                "observation_digest": observation.observation_digest,
                "output_path": arguments.output.as_posix(),
                "profile": "proofgraph.verifier-vm-candidate-observation-output/2",
            }
        )
        return 0
    if arguments.command == "plan-candidate-launch":
        candidate_artifacts = _load_record(
            arguments.candidate_artifacts,
            LinuxVerifierVMArtifactVerificationV2,
            label="candidate artifact verification",
        )
        enrollment = _load_record(
            arguments.enrollment,
            LinuxVerifierVMCandidateEnrollmentV2,
            label="candidate enrollment",
        )
        launch_plan = create_candidate_launch_plan_v2(
            enrollment,
            provisional_spec=spec,
            candidate_artifacts=candidate_artifacts,
            runner_path=arguments.runner,
            host_adapter_implementation_digest=(
                candidate_host_adapter_implementation_digest_v2()
            ),
            runner_implementation_digest=arguments.runner_implementation_digest,
            runner_executable_digest=arguments.runner_executable_digest,
            kernel_path=arguments.kernel,
            initial_ramdisk_path=arguments.initial_ramdisk,
            root_filesystem_path=arguments.root_filesystem,
            virtual_cpu_count=arguments.virtual_cpus,
            vm_memory_bytes=arguments.memory_bytes,
            scratch_disk_bytes=arguments.scratch_bytes,
            timeout_seconds=arguments.timeout_seconds,
        )
        _write_new_private(arguments.output, launch_plan.to_bytes())
        _print_json(
            {
                "authority_effect": "none",
                "candidate_only": True,
                "host_adapter_implementation_digest": (
                    launch_plan.host_adapter_implementation_digest
                ),
                "output_path": arguments.output.as_posix(),
                "plan_digest": launch_plan.plan_digest,
                "profile": "proofgraph.verifier-vm-candidate-launch-plan-output/2",
            }
        )
        return 0
    if arguments.command == "run-candidate":
        launch_plan = _load_record(
            arguments.launch_plan,
            LinuxVerifierVMCandidateLaunchPlanV2,
            label="candidate launch plan",
        )
        request = _load_record(
            arguments.request,
            LinuxVerifierVMCandidateRequestV2,
            label="candidate request",
            maximum_bytes=64 * 1024,
        )
        receipt = run_candidate_enrollment_v2(
            launch_plan,
            request,
            temporary_parent=arguments.temporary_parent,
        )
        _write_new_private(arguments.receipt_output, receipt.to_bytes())
        _print_json(
            {
                "authority_effect": "none",
                "candidate_only": True,
                "receipt_digest": receipt.receipt_digest,
                "receipt_path": arguments.receipt_output.as_posix(),
                "response_digest": receipt.response_digest,
                "transport_authenticated": False,
                "profile": "proofgraph.verifier-vm-candidate-run-output/2",
            }
        )
        return 0
    if arguments.command == "finalize":
        candidate_artifacts = _load_record(
            arguments.candidate_artifacts,
            LinuxVerifierVMArtifactVerificationV2,
            label="candidate artifact verification",
        )
        enrollment = _load_record(
            arguments.enrollment,
            LinuxVerifierVMCandidateEnrollmentV2,
            label="candidate enrollment",
        )
        observation = _load_record(
            arguments.observation,
            LinuxVerifierVMCandidateObservationV2,
            label="candidate observation",
            maximum_bytes=16 * 1024 * 1024,
        )
        launch_plan = _load_record(
            arguments.launch_plan,
            LinuxVerifierVMCandidateLaunchPlanV2,
            label="candidate launch plan",
        )
        final_spec = finalize_observed_image_build_spec_v2(
            spec,
            source_directory=arguments.source_directory,
            candidate_artifacts=candidate_artifacts,
            enrollment=enrollment,
            launch_plan=launch_plan,
            observation=observation,
        )
        final_initramfs = build_initramfs_v2(
            final_spec,
            source_directory=arguments.source_directory,
        )
        final_binding = create_final_build_binding_v2(
            spec,
            candidate_artifacts=candidate_artifacts,
            enrollment=enrollment,
            launch_plan=launch_plan,
            observation=observation,
            final_spec=final_spec,
        )
        _write_new_private(arguments.final_spec_output, final_spec.to_bytes())
        _write_new_private(arguments.final_initramfs_output, final_initramfs)
        _write_new_private(arguments.final_binding_output, final_binding.to_bytes())
        _print_json(
            {
                "authority_effect": "none",
                "candidate_observation_digest": observation.observation_digest,
                "final_initramfs_digest": sha256_digest(final_initramfs),
                "final_initramfs_path": arguments.final_initramfs_output.as_posix(),
                "final_build_binding_digest": final_binding.binding_digest,
                "final_build_binding_path": arguments.final_binding_output.as_posix(),
                "final_recipe_digest": final_spec.recipe_digest,
                "final_spec_path": arguments.final_spec_output.as_posix(),
                "profile": "proofgraph.verifier-vm-final-observed-build-output/2",
            }
        )
        return 0
    if arguments.command == "manifest":
        retained_artifacts = _load_record(
            arguments.artifact_verification,
            LinuxVerifierVMArtifactVerificationV2,
            label="final artifact verification",
        )
        observed_artifacts = verify_image_artifacts_record_v2(
            spec,
            source_directory=arguments.source_directory,
            kernel_path=arguments.kernel,
            initial_ramdisk_path=arguments.initial_ramdisk,
            root_filesystem_path=arguments.root_filesystem,
        )
        if retained_artifacts != observed_artifacts:
            raise VerifierVMImageBuildV2Error(
                "retained final artifact verification differs from current bytes"
            )
        final_binding = _load_record(
            arguments.final_build_binding,
            LinuxVerifierVMFinalBuildBindingV2,
            label="final build binding",
        )
        image = create_image_manifest_v2(
            spec,
            artifact_verification=retained_artifacts,
            final_build_binding=final_binding,
            vm_runner_implementation_digest=arguments.runner_implementation_digest,
            vm_runner_executable_digest=arguments.runner_executable_digest,
            virtual_cpu_count=arguments.virtual_cpus,
            memory_bytes=arguments.memory_bytes,
            scratch_disk_bytes=arguments.scratch_bytes,
        )
        if arguments.output is not None:
            _write_new_private(arguments.output, image.to_bytes())
        _print_json(image.to_dict())
        return 0
    if arguments.command == "build-review":
        provisional_spec = _load_record(
            arguments.provisional_spec,
            LinuxVerifierVMImageBuildSpecV2,
            label="provisional build spec",
        )
        candidate_artifacts = _load_record(
            arguments.candidate_artifacts,
            LinuxVerifierVMArtifactVerificationV2,
            label="candidate artifact verification",
        )
        enrollment = _load_record(
            arguments.enrollment,
            LinuxVerifierVMCandidateEnrollmentV2,
            label="candidate enrollment",
        )
        launch_plan = _load_record(
            arguments.launch_plan,
            LinuxVerifierVMCandidateLaunchPlanV2,
            label="candidate launch plan",
        )
        run_receipt = _load_record(
            arguments.run_receipt,
            LinuxVerifierVMCandidateRunReceiptV2,
            label="candidate run receipt",
            maximum_bytes=MAX_CANDIDATE_RUN_RECEIPT_BYTES,
        )
        observation = _load_record(
            arguments.observation,
            LinuxVerifierVMCandidateObservationV2,
            label="candidate observation",
            maximum_bytes=MAX_CANDIDATE_OBSERVATION_BYTES,
        )
        final_spec = _load_record(
            arguments.final_spec,
            LinuxVerifierVMImageBuildSpecV2,
            label="final build spec",
        )
        final_binding = _load_record(
            arguments.final_binding,
            LinuxVerifierVMFinalBuildBindingV2,
            label="final build binding",
        )
        init_plan = _load_record(
            arguments.init_compile_plan,
            LinuxVerifierVMInitCompilePlanV2,
            label="init compile plan",
        )
        root_plan = _load_record(
            arguments.root_assembly_plan,
            LinuxVerifierVMRootAssemblyPlanV2,
            label="root assembly plan",
        )
        final_artifacts = _load_record(
            arguments.final_artifacts,
            LinuxVerifierVMArtifactVerificationV2,
            label="final artifact verification",
        )
        image_manifest = _load_record(
            arguments.image_manifest,
            LinuxVerifierVMImageManifest,
            label="image manifest",
        )
        bundle = create_build_review_bundle_v2(
            provisional_spec=provisional_spec,
            candidate_artifacts=candidate_artifacts,
            enrollment=enrollment,
            candidate_launch_plan=launch_plan,
            candidate_run_receipt=run_receipt,
            observation=observation,
            final_spec=final_spec,
            final_build_binding=final_binding,
            init_compile_plan=init_plan,
            root_assembly_plan=root_plan,
            final_artifacts=final_artifacts,
            image_manifest=image_manifest,
        )
        _write_new_private(arguments.output, bundle.to_bytes())
        _print_json(
            {
                "approval_created": False,
                "activation_created": False,
                "authority_effect": "none",
                "bundle_digest": bundle.bundle_digest,
                "external_review_required": True,
                "image_manifest_digest": bundle.image_manifest_digest,
                "output_path": arguments.output.as_posix(),
                "profile": "proofgraph.verifier-vm-build-review-output/2",
            }
        )
        return 0
    raise AssertionError("argparse accepted an unknown command")


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ProofGraphError, VerifierVMImageBuildV2Error) as exc:
        print(f"build_proofgraph_verifier_vm_image: {exc}", file=sys.stderr)
        raise SystemExit(1)
