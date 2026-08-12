from __future__ import annotations

from dataclasses import replace
import gzip
import io
import json
import os
from pathlib import Path
import stat
import tarfile
import tempfile
import unittest

from proofgraph.bundle import (
    BundleCommand,
    BundleExecutionError,
    BundleExtractionError,
    BundleFile,
    BundleVerificationError,
    OfflineBundleRunner,
    ReproductionBundleManifest,
    build_bundle,
    bundle_digest,
    current_platform_constraints,
    extract_bundle,
    run_bundle_command,
    verify_bundle,
    verify_extracted_bundle,
)
from proofgraph.canonical import (
    DigestValidationError,
    SchemaValidationError,
    canonical_json_bytes,
    record_digest,
    sha256_digest,
)
from proofgraph.errors import IsolationError
from proofgraph.executor import LocalExecutor
from proofgraph.interfaces import ExecutionRequest, ExecutionResult
from proofgraph.models import ReproductionLevel
from proofgraph.sandbox import sandbox_capabilities


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def ambient_executable(executable: str) -> tuple[Path, str]:
    resolved, executable_digest = LocalExecutor().resolved_executable_identity(
        executable
    )
    return resolved, executable_digest


def tar_member(
    name: str,
    payload: bytes,
    *,
    executable: bool = False,
    uid: int = 0,
    type_: bytes = tarfile.REGTYPE,
    linkname: str = "",
) -> tuple[tarfile.TarInfo, bytes]:
    info = tarfile.TarInfo(name)
    info.size = len(payload)
    info.mode = 0o755 if executable else 0o644
    info.uid = uid
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.mtime = 0
    info.type = type_
    info.linkname = linkname
    info.devmajor = 0
    info.devminor = 0
    info.pax_headers = {}
    return info, payload


def raw_archive(entries: list[tuple[tarfile.TarInfo, bytes]]) -> bytes:
    stream = io.BytesIO()
    with tarfile.open(
        fileobj=stream,
        mode="w:",
        format=tarfile.USTAR_FORMAT,
        encoding="utf-8",
        errors="strict",
    ) as archive:
        for info, payload in entries:
            archive.addfile(info, io.BytesIO(payload) if info.isreg() else None)
    return stream.getvalue()


class RecordingExecutor:
    interface_version = "test.executor/1"

    def __init__(
        self,
        *,
        capability: bool = True,
        exit_code: int = 0,
        exit_status: str = "succeeded",
        timed_out: bool = False,
    ) -> None:
        self.capability = capability
        self.exit_code = exit_code
        self.exit_status = exit_status
        self.timed_out = timed_out
        self.requests: list[ExecutionRequest] = []

    def can_enforce(self, request: ExecutionRequest) -> bool:
        self.capability_request = request
        return self.capability

    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        self.requests.append(request)
        return ExecutionResult(
            exit_code=self.exit_code,
            exit_status=self.exit_status,
            stdout=b"checked\n",
            stderr=b"",
            wall_time_seconds=0.01,
            timed_out=self.timed_out,
            peak_memory_bytes=1024,
            isolation_backend="test-isolation/1",
            output_paths=(),
        )


class NoCapabilityExecutor:
    interface_version = "test.executor.unasserted/1"

    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        raise AssertionError("must fail before executing")


class BundleFixture(unittest.TestCase):
    payload = b"print('verified')\n"

    def command(
        self,
        *,
        level: ReproductionLevel = ReproductionLevel.RESULT_VERIFICATION,
        process_limit: int = 1,
        expected_exit_code: int = 0,
        argv: tuple[str, ...] = ("python3", "check.py"),
        executable_digest: str | None = None,
    ) -> BundleCommand:
        selected_executable_digest = (
            ambient_executable(argv[0])[1]
            if executable_digest is None
            else executable_digest
        )
        return BundleCommand.create(
            level=level,
            argv=argv,
            executable_digest=selected_executable_digest,
            cwd=".",
            expected_exit_code=expected_exit_code,
            timeout_seconds=10,
            memory_bytes=128 * 1024 * 1024,
            process_limit=process_limit,
        )

    def manifest(
        self,
        *,
        files: tuple[BundleFile, ...] | None = None,
        commands: tuple[BundleCommand, ...] | None = None,
        required_platform: dict[str, str] | None = None,
    ) -> ReproductionBundleManifest:
        declared_file = BundleFile.from_bytes(
            path="check.py",
            payload=self.payload,
            media_type="text/x-python",
        )
        file_items = (declared_file,) if files is None else files
        command_items = (self.command(),) if commands is None else commands
        return ReproductionBundleManifest(
            subject_digest=digest("subject"),
            problem_id="example.problem",
            problem_version="1.0.0",
            problem_manifest_digest=digest("problem-manifest"),
            problem_specification_hash=digest("problem-specification"),
            acceptance_policy_digest=digest("policy"),
            toolchain_digest=digest("toolchain"),
            required_platform=(
                dict(current_platform_constraints())
                if required_platform is None
                else required_platform
            ),
            files=file_items,
            commands=command_items,
            provenance={"created_by": "unit-test", "offline": True},
            citation={"title": "Synthetic bundle"},
            license={"spdx": "MIT"},
        ).with_digest()

    def bundle(
        self, *, manifest: ReproductionBundleManifest | None = None
    ) -> tuple[ReproductionBundleManifest, bytes]:
        selected = self.manifest() if manifest is None else manifest
        return selected, build_bundle(selected, {"check.py": self.payload})

    @staticmethod
    def manifest_mapping(manifest: ReproductionBundleManifest) -> dict[str, object]:
        return manifest.to_dict()

    def archive_with_manifest(
        self,
        manifest_bytes: bytes,
        *,
        file_info: tarfile.TarInfo | None = None,
        file_payload: bytes | None = None,
        before: list[tuple[tarfile.TarInfo, bytes]] | None = None,
        after: list[tuple[tarfile.TarInfo, bytes]] | None = None,
    ) -> bytes:
        info = file_info or tar_member("check.py", self.payload)[0]
        entries = [*(before or [])]
        entries.append(tar_member("manifest.json", manifest_bytes))
        entries.append((info, self.payload if file_payload is None else file_payload))
        entries.extend(after or [])
        return raw_archive(entries)


class BundleRecordTests(BundleFixture):
    def test_file_and_command_helpers_are_strict_frozen_records(self) -> None:
        declared = BundleFile.from_bytes(
            path="bin/check.py",
            payload=self.payload,
            media_type="text/x-python",
            executable=True,
        )
        self.assertEqual(declared.payload_digest, sha256_digest(self.payload))
        self.assertEqual(declared.byte_digest, declared.payload_digest)
        self.assertEqual(declared.size_bytes, len(self.payload))
        with self.assertRaisesRegex(Exception, "cannot assign"):
            declared.path = "changed"  # type: ignore[misc]

        command = BundleCommand.create(
            level=ReproductionLevel.RESULT_VERIFICATION,
            argv=("./check.py",),
            executable_digest=sha256_digest(self.payload),
            cwd="bin",
        )
        self.assertTrue(command.verify_digest())
        self.assertEqual(command.expected_exit, 0)
        self.assertEqual(
            command.command_digest,
            record_digest(command, identity_field="command_digest"),
        )

    def test_rejects_unsafe_paths_and_reserved_manifest(self) -> None:
        for path in (
            "",
            ".",
            "../escape",
            "a/../escape",
            "/absolute",
            "C:\\absolute",
            "a\\b",
            "a//b",
            "a/./b",
            "trailing/",
            " manifest",
            "manifest.json",
        ):
            with self.subTest(path=path), self.assertRaises(SchemaValidationError):
                BundleFile.from_bytes(
                    path=path,
                    payload=b"x",
                    media_type="application/octet-stream",
                )

        for cwd in ("", "..", "../x", "/tmp", "a\\b", "a//b"):
            with self.subTest(cwd=cwd), self.assertRaises(SchemaValidationError):
                BundleCommand.create(
                    level=ReproductionLevel.RESULT_VERIFICATION,
                    argv=("true",),
                    executable_digest=ambient_executable("true")[1],
                    cwd=cwd,
                )

        for field_name in (
            "expected_exit_code",
            "timeout_seconds",
            "memory_bytes",
            "process_limit",
        ):
            arguments = {
                "level": ReproductionLevel.RESULT_VERIFICATION,
                "argv": ("true",),
                "executable_digest": ambient_executable("true")[1],
                field_name: True,
            }
            with self.subTest(field=field_name), self.assertRaises(
                SchemaValidationError
            ):
                BundleCommand.create(**arguments)  # type: ignore[arg-type]

    def test_manifest_requires_sorted_unique_noncolliding_inventories(self) -> None:
        first = BundleFile.from_bytes(
            path="a", payload=b"a", media_type="text/plain"
        )
        second = BundleFile.from_bytes(
            path="b", payload=b"b", media_type="text/plain"
        )
        with self.assertRaisesRegex(SchemaValidationError, "sorted"):
            self.manifest(files=(second, first))
        with self.assertRaisesRegex(SchemaValidationError, "duplicate"):
            self.manifest(files=(first, first))
        child = BundleFile.from_bytes(
            path="a/child", payload=b"child", media_type="text/plain"
        )
        with self.assertRaisesRegex(SchemaValidationError, "prefix collision"):
            self.manifest(files=(first, child))

        one = self.command(argv=("python3", "one.py"))
        two = self.command(argv=("python3", "two.py"))
        ordered = tuple(sorted((one, two), key=lambda item: item.command_digest))
        with self.assertRaisesRegex(SchemaValidationError, "sorted"):
            self.manifest(commands=tuple(reversed(ordered)))
        with self.assertRaisesRegex(SchemaValidationError, "duplicate"):
            self.manifest(commands=(one, one))

    def test_manifest_rejects_draft_or_tampered_command(self) -> None:
        with self.assertRaisesRegex(SchemaValidationError, "must not be empty"):
            self.manifest(commands=())
        draft = BundleCommand(
            level=ReproductionLevel.RESULT_VERIFICATION,
            argv=("true",),
            executable_digest=ambient_executable("true")[1],
            cwd=".",
            expected_exit_code=0,
        )
        with self.assertRaisesRegex(SchemaValidationError, "draft"):
            self.manifest(commands=(draft,))
        command = self.command()
        tampered = replace(command, expected_exit_code=7)
        with self.assertRaises(DigestValidationError):
            self.manifest(commands=(tampered,))

    def test_platform_constraints_are_explicit_and_supported(self) -> None:
        with self.assertRaisesRegex(SchemaValidationError, "missing keys"):
            self.manifest(required_platform={})
        with self.assertRaisesRegex(SchemaValidationError, "unsupported keys"):
            self.manifest(
                required_platform={
                    "system": "Linux",
                    "machine": "x86_64",
                    "kernel": "unknown",
                }
            )

    def test_strict_wire_schema_rejects_unknown_and_wrong_types(self) -> None:
        manifest = self.manifest()
        data = manifest.to_dict()
        data["bundle_digest"] = digest("outer")
        data["digest"] = record_digest(data)
        with self.assertRaises(SchemaValidationError):
            ReproductionBundleManifest.from_dict(data)

        data = manifest.to_dict()
        data["files"][0]["size_bytes"] = True  # type: ignore[index]
        data["digest"] = record_digest(data)
        with self.assertRaises(SchemaValidationError):
            ReproductionBundleManifest.from_dict(data)


class BundleBuildAndVerifyTests(BundleFixture):
    def test_build_is_deterministic_and_outer_digest_is_exact_bytes(self) -> None:
        manifest = self.manifest()
        first = build_bundle(manifest, {"check.py": self.payload})
        second = build_bundle(manifest, {"check.py": self.payload})
        self.assertEqual(first, second)
        self.assertEqual(len(first) % 10_240, 0)
        self.assertEqual(bundle_digest(first), sha256_digest(first))

        verified = verify_bundle(first)
        self.assertEqual(verified.manifest, manifest)
        self.assertEqual(verified.bundle_digest, sha256_digest(first))
        self.assertEqual(verified.read_file("check.py"), self.payload)
        self.assertEqual(dict(verified.payloads), {"check.py": self.payload})
        self.assertEqual(verified.reverify(), verified)
        self.assertNotIn("bundle_digest", manifest.to_dict())

        with tarfile.open(fileobj=io.BytesIO(first), mode="r:") as archive:
            members = archive.getmembers()
            self.assertEqual([item.name for item in members], ["manifest.json", "check.py"])
            for member in members:
                self.assertEqual(member.uid, 0)
                self.assertEqual(member.gid, 0)
                self.assertEqual(member.uname, "")
                self.assertEqual(member.gname, "")
                self.assertEqual(member.mtime, 0)
                self.assertEqual(member.mode, 0o644)
                self.assertEqual(member.type, tarfile.REGTYPE)

    def test_builder_rejects_inventory_hash_and_size_mismatch(self) -> None:
        manifest = self.manifest()
        with self.assertRaisesRegex(SchemaValidationError, "inventory mismatch"):
            build_bundle(manifest, {})
        with self.assertRaisesRegex(SchemaValidationError, "extra"):
            build_bundle(manifest, {"check.py": self.payload, "extra": b"x"})
        with self.assertRaises(DigestValidationError):
            build_bundle(manifest, {"check.py": b"different bytes"})

        wrong_size_file = replace(manifest.files[0], size_bytes=len(self.payload) + 1)
        wrong_size_manifest = replace(
            manifest, digest="", files=(wrong_size_file,)
        ).with_digest()
        with self.assertRaisesRegex(DigestValidationError, "size mismatch"):
            build_bundle(wrong_size_manifest, {"check.py": self.payload})

    def test_builder_rejects_draft_and_tampered_manifest_identity(self) -> None:
        draft = replace(self.manifest(), digest="")
        with self.assertRaisesRegex(SchemaValidationError, "draft"):
            build_bundle(draft, {"check.py": self.payload})
        tampered = replace(self.manifest(), problem_version="changed")
        with self.assertRaises(DigestValidationError):
            build_bundle(tampered, {"check.py": self.payload})

    def test_rejects_noncanonical_manifest_and_duplicate_json_keys(self) -> None:
        manifest = self.manifest()
        pretty = json.dumps(manifest.to_dict(), sort_keys=True, indent=2).encode()
        with self.assertRaisesRegex(BundleVerificationError, "canonical JSON"):
            verify_bundle(self.archive_with_manifest(pretty))

        duplicate = b'{"digest":"sha256:' + b"0" * 64 + b'","digest":"sha256:' + b"0" * 64 + b'"}'
        archive = raw_archive([tar_member("manifest.json", duplicate)])
        with self.assertRaisesRegex(BundleVerificationError, "duplicate JSON"):
            verify_bundle(archive)

    def test_rejects_manifest_digest_tamper_and_outer_digest_field(self) -> None:
        manifest = self.manifest()
        data = manifest.to_dict()
        data["problem_version"] = "tampered"
        tampered = canonical_json_bytes(data)
        with self.assertRaisesRegex(BundleVerificationError, "digest"):
            verify_bundle(self.archive_with_manifest(tampered))

        data = manifest.to_dict()
        data["bundle_digest"] = digest("forbidden-circular-identity")
        data["digest"] = record_digest(data)
        with self.assertRaisesRegex(BundleVerificationError, "unknown fields"):
            verify_bundle(self.archive_with_manifest(canonical_json_bytes(data)))

    def test_rejects_payload_hash_and_declared_size_mutations(self) -> None:
        manifest, archive = self.bundle()
        mutated = bytearray(archive)
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as opened:
            member = opened.getmember("check.py")
            mutated[member.offset_data] ^= 1
        with self.assertRaisesRegex(BundleVerificationError, "digest mismatch"):
            verify_bundle(bytes(mutated))

        data = manifest.to_dict()
        data["files"][0]["size_bytes"] += 1  # type: ignore[index,operator]
        data["digest"] = record_digest(data)
        with self.assertRaisesRegex(BundleVerificationError, "size"):
            verify_bundle(self.archive_with_manifest(canonical_json_bytes(data)))

    def test_rejects_hostile_manifest_paths(self) -> None:
        for hostile in ("../escape", "/absolute", "a\\b", "a/../b"):
            with self.subTest(path=hostile):
                data = self.manifest().to_dict()
                data["files"][0]["path"] = hostile  # type: ignore[index]
                data["digest"] = record_digest(data)
                archive = raw_archive(
                    [
                        tar_member("manifest.json", canonical_json_bytes(data)),
                        tar_member(hostile, self.payload),
                    ]
                )
                with self.assertRaises(BundleVerificationError):
                    verify_bundle(archive)

    def test_rejects_tar_metadata_symlink_and_special_members(self) -> None:
        manifest_bytes = canonical_json_bytes(self.manifest().to_dict())
        uid_info = tar_member("check.py", self.payload, uid=7)[0]
        with self.assertRaisesRegex(BundleVerificationError, "uid 0"):
            verify_bundle(
                self.archive_with_manifest(manifest_bytes, file_info=uid_info)
            )

        symlink_info = tar_member(
            "check.py", b"", type_=tarfile.SYMTYPE, linkname="outside"
        )[0]
        with self.assertRaisesRegex(BundleVerificationError, "regular-file"):
            verify_bundle(
                self.archive_with_manifest(
                    manifest_bytes, file_info=symlink_info, file_payload=b""
                )
            )

        fifo_info = tar_member("check.py", b"", type_=tarfile.FIFOTYPE)[0]
        with self.assertRaisesRegex(BundleVerificationError, "regular-file"):
            verify_bundle(
                self.archive_with_manifest(
                    manifest_bytes, file_info=fifo_info, file_payload=b""
                )
            )

    def test_rejects_duplicate_missing_extra_and_noncanonical_order(self) -> None:
        manifest_bytes = canonical_json_bytes(self.manifest().to_dict())
        declared = tar_member("check.py", self.payload)
        duplicate = raw_archive(
            [
                tar_member("manifest.json", manifest_bytes),
                declared,
                tar_member("check.py", self.payload),
            ]
        )
        with self.assertRaisesRegex(BundleVerificationError, "duplicate"):
            verify_bundle(duplicate)

        missing = raw_archive([tar_member("manifest.json", manifest_bytes)])
        with self.assertRaisesRegex(BundleVerificationError, "inventory/order"):
            verify_bundle(missing)

        extra = raw_archive(
            [
                tar_member("manifest.json", manifest_bytes),
                declared,
                tar_member("extra.txt", b"extra"),
            ]
        )
        with self.assertRaisesRegex(BundleVerificationError, "inventory/order"):
            verify_bundle(extra)

        reordered = raw_archive(
            [declared, tar_member("manifest.json", manifest_bytes)]
        )
        with self.assertRaisesRegex(BundleVerificationError, "first"):
            verify_bundle(reordered)

    def test_rejects_noncanonical_trailing_bytes_padding_and_compression(self) -> None:
        _, archive = self.bundle()
        for suffix in (b"x", b"\0" * 512):
            with self.subTest(length=len(suffix)), self.assertRaisesRegex(
                BundleVerificationError, "unique normalized"
            ):
                verify_bundle(archive + suffix)
        with self.assertRaises(BundleVerificationError):
            verify_bundle(gzip.compress(archive, mtime=0))

    def test_rejects_corrupt_header_checksum(self) -> None:
        _, archive = self.bundle()
        mutated = bytearray(archive)
        mutated[0] ^= 1
        with self.assertRaises(BundleVerificationError):
            verify_bundle(bytes(mutated))


class BundleExtractionTests(BundleFixture):
    def test_safe_extract_never_overwrites_and_revalidates(self) -> None:
        _, archive = self.bundle()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            destination = root / "extracted"
            written = extract_bundle(archive, destination)
            self.assertEqual(
                [path.relative_to(destination).as_posix() for path in written],
                ["manifest.json", "check.py"],
            )
            self.assertEqual((destination / "check.py").read_bytes(), self.payload)
            self.assertEqual(
                stat.S_IMODE((destination / "check.py").stat().st_mode), 0o644
            )
            verify_extracted_bundle(archive, destination)

            with self.assertRaisesRegex(BundleExtractionError, "non-empty"):
                extract_bundle(archive, destination)
            self.assertEqual((destination / "check.py").read_bytes(), self.payload)

    def test_extract_accepts_an_existing_empty_directory(self) -> None:
        _, archive = self.bundle()
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "empty"
            destination.mkdir()
            extract_bundle(archive, destination)
            verify_extracted_bundle(archive, destination)

    def test_extract_rejects_existing_content_and_symlink_root(self) -> None:
        _, archive = self.bundle()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            destination = root / "destination"
            destination.mkdir()
            sentinel = destination / "sentinel"
            sentinel.write_text("keep")
            with self.assertRaisesRegex(BundleExtractionError, "non-empty"):
                extract_bundle(archive, destination)
            self.assertEqual(sentinel.read_text(), "keep")

            linked = root / "linked"
            linked.symlink_to(destination, target_is_directory=True)
            with self.assertRaises(BundleExtractionError):
                extract_bundle(archive, linked)

    def test_post_write_verification_detects_bytes_modes_and_extra_files(self) -> None:
        _, archive = self.bundle()
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "extracted"
            extract_bundle(archive, destination)
            (destination / "check.py").write_bytes(b"tampered")
            with self.assertRaisesRegex(BundleExtractionError, "bytes drifted"):
                verify_extracted_bundle(archive, destination)

            (destination / "check.py").write_bytes(self.payload)
            os.chmod(destination / "check.py", 0o755)
            with self.assertRaisesRegex(BundleExtractionError, "mode mismatch"):
                verify_extracted_bundle(archive, destination)

            os.chmod(destination / "check.py", 0o644)
            (destination / "extra").write_text("extra")
            with self.assertRaisesRegex(BundleExtractionError, "inventory mismatch"):
                verify_extracted_bundle(archive, destination)


class BundleRunnerTests(BundleFixture):
    def test_executable_digest_is_checked_before_executor(self) -> None:
        bad = self.command(executable_digest=digest("wrong-executable"))
        manifest = self.manifest(commands=(bad,))
        _, archive = self.bundle(manifest=manifest)
        executor = RecordingExecutor()
        with tempfile.TemporaryDirectory() as directory, self.assertRaisesRegex(
            BundleExecutionError, "executable digest mismatch"
        ):
            run_bundle_command(
                archive,
                command_digest=bad.command_digest,
                level=bad.level,
                output_directory=Path(directory) / "output",
                executor=executor,
            )
        self.assertEqual(executor.requests, [])

    def test_runs_only_exact_digest_and_level_with_network_disabled(self) -> None:
        manifest, archive = self.bundle()
        command = manifest.commands[0]
        executor = RecordingExecutor()
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            result = OfflineBundleRunner(executor).run(
                archive,
                command_digest=command.command_digest,
                level=ReproductionLevel.RESULT_VERIFICATION,
                output_directory=output,
            )
        self.assertEqual(result.stdout, b"checked\n")
        self.assertEqual(len(executor.requests), 1)
        request = executor.requests[0]
        self.assertEqual(request.network_policy, "disabled")
        self.assertEqual(request.process_limit, 1)
        self.assertEqual(
            request.command,
            (ambient_executable("python3")[0].as_posix(), "check.py"),
        )
        self.assertEqual(request.node_spec_digest, command.command_digest)

    def test_rejects_wrong_digest_or_level_before_execution(self) -> None:
        manifest, archive = self.bundle()
        executor = RecordingExecutor()
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            for selected_digest, selected_level in (
                (digest("unknown-command"), ReproductionLevel.RESULT_VERIFICATION),
                (
                    manifest.commands[0].command_digest,
                    ReproductionLevel.BUILD_REPRODUCTION,
                ),
            ):
                with self.subTest(level=selected_level), self.assertRaises(
                    BundleExecutionError
                ):
                    run_bundle_command(
                        archive,
                        command_digest=selected_digest,
                        level=selected_level,
                        output_directory=output,
                        executor=executor,
                    )
        self.assertEqual(executor.requests, [])

    def test_custom_executor_must_explicitly_affirm_all_limits(self) -> None:
        manifest, archive = self.bundle()
        command = manifest.commands[0]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            with self.assertRaisesRegex(IsolationError, "can_enforce"):
                run_bundle_command(
                    archive,
                    command_digest=command.command_digest,
                    level=command.level,
                    output_directory=output,
                    executor=NoCapabilityExecutor(),
                )
            refusing = RecordingExecutor(capability=False)
            with self.assertRaisesRegex(IsolationError, "did not affirm"):
                run_bundle_command(
                    archive,
                    command_digest=command.command_digest,
                    level=command.level,
                    output_directory=output,
                    executor=refusing,
                )
            self.assertEqual(refusing.requests, [])

    def test_build_children_fail_closed_by_default_but_explicit_executor_works(self) -> None:
        build = self.command(
            level=ReproductionLevel.BUILD_REPRODUCTION, process_limit=4
        )
        manifest = self.manifest(commands=(build,))
        _, archive = self.bundle(manifest=manifest)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            with self.assertRaisesRegex(IsolationError, "process_limit=1"):
                run_bundle_command(
                    archive,
                    command_digest=build.command_digest,
                    level=build.level,
                    output_directory=output,
                )

            executor = RecordingExecutor(capability=True)
            result = run_bundle_command(
                archive,
                command_digest=build.command_digest,
                level=build.level,
                output_directory=output,
                executor=executor,
            )
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(executor.requests[0].process_limit, 4)
        self.assertEqual(executor.requests[0].network_policy, "disabled")

    def test_platform_mismatch_fails_before_executor(self) -> None:
        constraints = dict(current_platform_constraints())
        constraints["system"] = constraints["system"] + "-different"
        manifest = self.manifest(required_platform=constraints)
        _, archive = self.bundle(manifest=manifest)
        executor = RecordingExecutor()
        with tempfile.TemporaryDirectory() as directory, self.assertRaisesRegex(
            IsolationError, "requires platform"
        ):
            run_bundle_command(
                archive,
                command_digest=manifest.commands[0].command_digest,
                level=manifest.commands[0].level,
                output_directory=Path(directory) / "output",
                executor=executor,
            )
        self.assertEqual(executor.requests, [])

    def test_expected_exit_and_sandbox_status_are_checked(self) -> None:
        manifest, archive = self.bundle()
        command = manifest.commands[0]
        for executor in (
            RecordingExecutor(exit_code=3, exit_status="failed"),
            RecordingExecutor(exit_code=0, exit_status="sandbox_failure"),
            RecordingExecutor(exit_code=0, exit_status="timed_out", timed_out=True),
        ):
            with self.subTest(
                status=executor.exit_status
            ), tempfile.TemporaryDirectory() as directory:
                with self.assertRaises(BundleExecutionError) as raised:
                    run_bundle_command(
                        archive,
                        command_digest=command.command_digest,
                        level=command.level,
                        output_directory=Path(directory) / "output",
                        executor=executor,
                    )
                self.assertIsNotNone(raised.exception.result)

    def test_rejects_writable_output_overlapping_bundle_input(self) -> None:
        manifest, archive = self.bundle()
        command = manifest.commands[0]
        executor = RecordingExecutor()
        with tempfile.TemporaryDirectory() as directory:
            extraction = Path(directory) / "input"
            extract_bundle(archive, extraction)
            with self.assertRaisesRegex(IsolationError, "disjoint"):
                run_bundle_command(
                    archive,
                    command_digest=command.command_digest,
                    level=command.level,
                    output_directory=extraction / "output",
                    extraction_directory=extraction,
                    executor=executor,
                )
        self.assertEqual(executor.requests, [])

    def test_reference_local_executor_runs_process_limit_one_offline(self) -> None:
        capabilities = sandbox_capabilities()
        if not capabilities.filesystem_isolation or not capabilities.network_isolation:
            self.skipTest("Landlock and seccomp are required")
        manifest, archive = self.bundle()
        command = manifest.commands[0]
        with tempfile.TemporaryDirectory() as directory:
            result = run_bundle_command(
                archive,
                command_digest=command.command_digest,
                level=command.level,
                output_directory=Path(directory) / "output",
            )
        self.assertEqual(result.exit_status, "succeeded", result.stderr)
        self.assertEqual(result.stdout, b"verified\n")
        self.assertEqual(result.exit_code, 0)


if __name__ == "__main__":
    unittest.main()
