from __future__ import annotations

import ast
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.executor_v2 import (
    ExecutableBindingV2,
    LocalExecutorV2,
    LocalExecutorV2Arm64,
    LocalExecutorV2Policy,
    native_elf_interpreter_v2,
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
from proofgraph.verification_authority import BASELINE_VERIFIER_CAPABILITIES
from proofgraph.verification_deployment_v2 import (
    NativeLinuxVerifierCandidateV2,
    capture_native_linux_verifier_candidate_v2,
    read_verifier_candidate_v2,
    run_and_export_native_linux_qualification_evidence_v2,
    write_verifier_candidate_v2,
)
from proofgraph.verification_operational_qualification_v2 import (
    OperationalInputSourceV2,
    OperationalQualificationCaseKindV2,
    OperationalQualificationCaseV2,
    OperationalQualificationCorpusBundleV2,
    OperationalQualificationCorpusV2,
    OperationalQualificationInputV2,
    OperationalSemanticOutcomeV2,
    review_operational_qualification_corpus_v2,
)
from proofgraph.verification_native_linux_runtime_closure_v2 import (
    capture_native_linux_runtime_closure_trace_evidence_v2,
    read_native_linux_runtime_closure_trace_evidence_v2,
    recheck_native_linux_runtime_closure_trace_evidence_v2,
    write_native_linux_runtime_closure_trace_evidence_v2,
)
from proofgraph.verification_qualification_archive_v2 import (
    import_linux_qualification_bundle_archive_v2,
)
from proofgraph.verification_qualification_v2 import (
    QualificationEvidenceBlobV2,
    review_qualification_bundle_v2,
)
from proofgraph.verification_execution_v2 import (
    VALIDATOR_RESULT_RECORD_V2,
    VERIFICATION_EXECUTION_GENERATION_V2,
)
from tests._linux_runtime_trace_support import (
    read_traced_runtime_directories,
    read_traced_runtime_files,
    trace_python_runtime_files,
)


_LIVE_GATE = "PROOFGRAPH_REQUIRE_LINUX_V2_LIVE_QUALIFICATION"
_OUTPUT_DIRECTORY = "PROOFGRAPH_LINUX_V2_LIVE_QUALIFICATION_OUTPUT_DIRECTORY"
_RUNTIME_IMPORT_PROBE = """
from __future__ import annotations
import ctypes
import errno
import fcntl
import hashlib
import json
import os
import pathlib
import resource
import signal
import socket
import stat
import sys
import threading
import time
ctypes.CDLL("libseccomp.so.2")
"""
_SUBJECT_DIGEST = sha256_digest(b"proofgraph Linux V2 live CI subject")
_CHECKER_DRIVER = (
    "from __future__ import annotations\n"
    "import json\n"
    "import os\n"
    "import sys\n"
    "payload = open(sys.argv[1], 'rb').read()\n"
    "if payload == b'malformed':\n"
    "    sys.stdout.buffer.write(b'{malformed\\n')\n"
    "    raise SystemExit(0)\n"
    "if payload not in {b'accepted', b'rejected'}:\n"
    "    raise SystemExit(17)\n"
    "record = {\n"
    "    'accepted': payload == b'accepted',\n"
    f"    'generation': {VERIFICATION_EXECUTION_GENERATION_V2!r},\n"
    f"    'record_type': {VALIDATOR_RESULT_RECORD_V2!r},\n"
    "    'run_nonce': os.environ['PROOFGRAPH_RUN_NONCE'],\n"
    "    'schema_version': 1,\n"
    "    'stage': 'artifact_binding',\n"
    f"    'subject_digest': {_SUBJECT_DIGEST!r},\n"
    "}\n"
    "sys.stdout.buffer.write(\n"
    "    json.dumps(record, sort_keys=True, separators=(',', ':')).encode('utf-8')\n"
    "    + b'\\n'\n"
    ")\n"
).encode("utf-8")


def _file_digest(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            hasher.update(chunk)
    return f"sha256:{hasher.hexdigest()}"


def _trace_python_runtime_files(root: Path) -> tuple[Path, ...]:
    """Discover the exact regular files opened by the fixed Python surface.

    This is dependency discovery, not host attestation or proof that the
    inventory is complete.  Every discovered file is subsequently sealed by
    the executor and environment manifest; an omitted dependency makes the
    live qualification fail closed when that dependency is used.
    """

    traced = trace_python_runtime_files(
        root,
        import_probe=_RUNTIME_IMPORT_PROBE,
        required=True,
    )
    if traced is None:  # The required path above is deliberately total.
        raise AssertionError("live Linux V2 qualification requires strace")
    return traced


def _blob(
    payload: bytes,
    blobs: dict[str, QualificationEvidenceBlobV2],
) -> QualificationEvidenceBlobV2:
    captured = QualificationEvidenceBlobV2.capture(payload)
    blobs[captured.payload_digest] = captured
    return captured


def _operational_corpus(
    *,
    python_digest: str,
) -> tuple[
    ValidatorRegistry,
    AcceptancePolicy,
    OperationalQualificationCorpusBundleV2,
]:
    blobs: dict[str, QualificationEvidenceBlobV2] = {}
    driver = _blob(_CHECKER_DRIVER, blobs)
    artifact_envelope = _blob(
        canonical_json_bytes({"subject_digest": _SUBJECT_DIGEST}), blobs
    )
    accepted = _blob(b"accepted", blobs)
    rejected = _blob(b"rejected", blobs)
    malformed = _blob(b"malformed", blobs)
    expected_true = _blob(canonical_json_bytes(True), blobs)
    expected_false = _blob(canonical_json_bytes(False), blobs)

    command = ValidatorCommandSpec(
        stage="artifact_binding",
        stage_implementation_digest=driver.payload_digest,
        stage_toolchain_digest=python_digest,
        executable_alias="python",
        executable_digest=python_digest,
        argv_template=(
            "python",
            "-I",
            "-S",
            "-B",
            "{checker_driver}",
            "{artifact_payload}",
        ),
        input_layout={
            "artifact_envelope": "artifact.json",
            "artifact_payload": "artifact.bin",
            "checker_driver": "checker.py",
        },
        fixed_input_digests={"checker_driver": driver.payload_digest},
        dynamic_input_roles=("artifact_envelope", "artifact_payload"),
        required_upstream_bindings={},
        passive_input_roles=("artifact_envelope",),
        result_channel=ValidatorResultChannel.STDOUT,
        result_protocol=ValidatorResultProtocol.CANONICAL_JSON_ACCEPTED,
        expected_exit_code=0,
        environment={},
        resource_limits={
            "timeout_seconds": 2,
            "memory_bytes": 512 * 1024 * 1024,
            "process_limit": 1,
        },
        network_policy={"mode": "disabled"},
    ).with_digest()
    workflow = ValidatorWorkflowSpec(
        validator_digest=driver.payload_digest,
        toolchain_digest=python_digest,
        command_spec_digests=(command.digest,),
    ).with_digest()
    registry = ValidatorRegistry(
        validator_entries=(
            ValidatorEntry(
                capability="proofgraph.live-linux-ci",
                validator_digest=workflow.validator_digest,
                implementation_digest=workflow.digest,
                toolchain_digest=workflow.toolchain_digest,
                supported_trust_classification=(
                    TrustClassification.EXTERNAL_CHECKED
                ),
            ),
        ),
        reproducer_entries=(),
    ).with_digest()
    policy = AcceptancePolicy(
        version="proofgraph-live-linux-qualification-ci/1",
        validator_registry_digest=registry.digest,
        required_validation_capabilities=("proofgraph.live-linux-ci",),
        artifact_validation_requirements=(),
        minimum_trust_classification=TrustClassification.EXTERNAL_CHECKED,
        allowed_axioms=(),
        native_decide=NativeDecidePolicy.FORBIDDEN,
        lean_version="not-applicable-live-ci",
        mathlib_revision="not-applicable-live-ci",
        result_verification_required=False,
        build_reproduction_required=False,
        independent_second_check_required=False,
    ).with_digest()

    def operational_input(
        role: str,
        relative_path: str,
        source: OperationalInputSourceV2,
        retained: QualificationEvidenceBlobV2,
    ) -> OperationalQualificationInputV2:
        return OperationalQualificationInputV2(
            role=role,
            relative_path=relative_path,
            source=source,
            payload_digest=retained.payload_digest,
            size_bytes=retained.size_bytes,
        )

    cases: list[OperationalQualificationCaseV2] = []
    for kind, payload, outcome, semantic in (
        (
            OperationalQualificationCaseKindV2.ACCEPTED,
            accepted,
            OperationalSemanticOutcomeV2.ACCEPTED_TRUE,
            expected_true,
        ),
        (
            OperationalQualificationCaseKindV2.ORDINARY_REJECTED,
            rejected,
            OperationalSemanticOutcomeV2.REJECTED_FALSE,
            expected_false,
        ),
        (
            OperationalQualificationCaseKindV2.MALFORMED_FAIL_CLOSED,
            malformed,
            OperationalSemanticOutcomeV2.DECODER_REJECTED,
            None,
        ),
    ):
        inputs = tuple(
            sorted(
                (
                    operational_input(
                        "artifact_envelope",
                        "artifact.json",
                        OperationalInputSourceV2.DYNAMIC,
                        artifact_envelope,
                    ),
                    operational_input(
                        "artifact_payload",
                        "artifact.bin",
                        OperationalInputSourceV2.DYNAMIC,
                        payload,
                    ),
                    operational_input(
                        "checker_driver",
                        "checker.py",
                        OperationalInputSourceV2.FIXED,
                        driver,
                    ),
                ),
                key=lambda item: item.role,
            )
        )
        cases.append(
            OperationalQualificationCaseV2(
                case_id=f"artifact-binding.{kind.value}",
                case_kind=kind,
                workflow_spec_digest=workflow.digest,
                command_spec_digest=command.digest,
                subject_digest=_SUBJECT_DIGEST,
                inputs=inputs,
                result_relative_path=None,
                expected_exit_code=0,
                expected_exit_status="succeeded",
                expected_timed_out=False,
                expected_semantic_outcome=outcome,
                expected_semantic_result_blob_digest=(
                    None if semantic is None else semantic.payload_digest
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
        timeout_control_executable_alias="python",
        timeout_control_executable_digest=python_digest,
        timeout_control_argv_template=(
            "python",
            "-I",
            "-S",
            "-B",
            "{timeout_driver}",
        ),
        timeout_control_seconds=1,
        timeout_control_memory_bytes=512 * 1024 * 1024,
    ).with_digest()
    bundle = OperationalQualificationCorpusBundleV2(
        corpus=corpus,
        blobs=tuple(blobs[digest] for digest in sorted(blobs)),
    )
    if review_operational_qualification_corpus_v2(bundle) is not corpus:
        raise AssertionError("operational corpus review substituted its input")
    return registry, policy, bundle


def _require_private_output_directory() -> Path | None:
    raw = os.environ.get(_OUTPUT_DIRECTORY)
    if raw is None:
        return None
    selected = Path(raw)
    if not selected.is_absolute():
        raise AssertionError(f"{_OUTPUT_DIRECTORY} must be absolute")
    selected = selected.resolve(strict=True)
    metadata = selected.stat(follow_symlinks=False)
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or metadata.st_mode & 0o077
    ):
        raise AssertionError(
            f"{_OUTPUT_DIRECTORY} must be current-user-owned and mode-private"
        )
    if any(selected.iterdir()):
        raise AssertionError(f"{_OUTPUT_DIRECTORY} must start empty")
    return selected


class RuntimeTraceDiscoveryV2Tests(unittest.TestCase):
    def test_discovery_imports_cover_the_actual_qualification_drivers(self) -> None:
        from proofgraph.verification_qualification_v2 import _PROBE_DRIVER

        def imports(source):
            names = set()
            for node in ast.walk(ast.parse(source)):
                if isinstance(node, ast.Import):
                    names.update(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom):
                    names.add(node.module)
            return names

        required = imports(_CHECKER_DRIVER) | imports(_PROBE_DRIVER)
        self.assertLessEqual(required, imports(_RUNTIME_IMPORT_PROBE))

    def test_directory_discovery_is_separate_and_requires_bound_descendants(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            base = Path(raw).resolve()
            scratch = base / "scratch"
            scratch.mkdir()
            runtime = base / "runtime"
            runtime.mkdir()
            unrelated = base / "unrelated"
            unrelated.mkdir()
            file = runtime / "module.py"
            file.write_bytes(b"pass")
            trace = scratch / "trace"
            trace.write_text("".join(
                f"openat(AT_FDCWD, {json.dumps(str(path))}, O_RDONLY) = 3\n"
                for path in (file, runtime, unrelated, scratch)
            ))
            files = read_traced_runtime_files(trace, scratch)
            self.assertEqual(files, (file,))
            self.assertEqual(
                read_traced_runtime_directories(trace, scratch, files), (runtime,)
            )
            self.assertEqual(read_traced_runtime_directories(trace, scratch, ()), ())

    def test_long_open_path_is_retained_without_default_strace_truncation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-trace-parser-") as raw:
            base = Path(raw).resolve(strict=True)
            qualification_root = base / "qualification"
            qualification_root.mkdir()
            runtime_root = base / ("runtime-" + "a" * 64)
            runtime_root.mkdir()
            runtime_file = runtime_root / ("library-" + "b" * 64 + ".so")
            runtime_file.write_bytes(b"fixture")
            trace_path = qualification_root / "trace"
            trace_path.write_text(
                "openat(AT_FDCWD, "
                + json.dumps(runtime_file.as_posix())
                + ", O_RDONLY|O_CLOEXEC) = 3\n",
                encoding="utf-8",
            )

            self.assertEqual(
                read_traced_runtime_files(trace_path, qualification_root),
                (runtime_file,),
            )

    def test_truncated_open_path_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-trace-parser-") as raw:
            qualification_root = Path(raw).resolve(strict=True)
            trace_path = qualification_root / "trace"
            trace_path.write_text(
                'openat(AT_FDCWD, "/usr/local/lib/python3.14/site-pack"..., '
                "O_RDONLY|O_CLOEXEC) = 3\n",
                encoding="utf-8",
            )

            with self.assertRaisesRegex(
                AssertionError, "truncated open pathname"
            ):
                read_traced_runtime_files(trace_path, qualification_root)

    def test_legacy_open_path_is_not_omitted(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-trace-parser-") as raw:
            base = Path(raw).resolve(strict=True)
            qualification_root = base / "qualification"
            qualification_root.mkdir()
            runtime_file = base / "legacy-open-runtime.so"
            runtime_file.write_bytes(b"fixture")
            trace_path = qualification_root / "trace"
            trace_path.write_text(
                "open("
                + json.dumps(runtime_file.as_posix())
                + ", O_RDONLY|O_CLOEXEC) = 3\n",
                encoding="utf-8",
            )

            self.assertEqual(
                read_traced_runtime_files(trace_path, qualification_root),
                (runtime_file,),
            )

    def test_procfs_process_state_is_not_retained_as_runtime_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-trace-parser-") as raw:
            base = Path(raw).resolve(strict=True)
            qualification_root = base / "qualification"
            qualification_root.mkdir()
            runtime_file = base / "stable-runtime.so"
            runtime_file.write_bytes(b"stable runtime")
            traced_paths = [
                Path("/proc/self/status"),
                Path("/proc/self/maps"),
                Path("//proc/self/status"),
            ]
            if sys.platform.startswith("linux"):
                procfs_alias = qualification_root / "procfs-alias"
                procfs_alias.symlink_to("/proc/self/status")
                traced_paths.append(procfs_alias)
            traced_paths.append(runtime_file)
            trace_path = qualification_root / "trace"
            trace_path.write_text(
                "".join(
                    f"openat(AT_FDCWD, {json.dumps(path.as_posix())}, "
                    "O_RDONLY|O_CLOEXEC) = 3\n"
                    for path in traced_paths
                ),
                encoding="utf-8",
            )

            self.assertEqual(
                read_traced_runtime_files(
                    trace_path,
                    qualification_root,
                ),
                (runtime_file,),
            )

    def test_unresolved_dirfd_relative_open_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-trace-parser-") as raw:
            qualification_root = Path(raw).resolve(strict=True)
            trace_path = qualification_root / "trace"
            trace_path.write_text(
                'openat(7, "libpython3.14.so.1.0", O_RDONLY|O_CLOEXEC) = 8\n',
                encoding="utf-8",
            )

            with self.assertRaisesRegex(
                AssertionError, "unresolved directory descriptor"
            ):
                read_traced_runtime_files(trace_path, qualification_root)


class LiveLinuxQualificationV2Tests(unittest.TestCase):
    @unittest.skipUnless(
        os.environ.get(_LIVE_GATE) == "1",
        f"set {_LIVE_GATE}=1 to require a native live qualification",
    )
    def test_live_candidate_operational_corpus_and_qualification_archive(self) -> None:
        self.assertEqual(sys.platform, "linux", "live qualification requires Linux")
        machine = os.uname().machine
        executor_type = {
            "x86_64": LocalExecutorV2,
            "aarch64": LocalExecutorV2Arm64,
        }.get(machine)
        self.assertIsNotNone(
            executor_type,
            f"live qualification does not support architecture {machine!r}",
        )
        capability_report = executor_type.capability_report()
        self.assertTrue(
            capability_report.enforceable,
            f"native Linux V2 capability set is unavailable: {capability_report!r}",
        )

        retained_output = _require_private_output_directory()
        with tempfile.TemporaryDirectory(prefix="proofgraph-live-linux-v2-") as raw:
            root = Path(raw).resolve(strict=True)
            os.chmod(root, 0o700)
            qualification_root = root / "qualification"
            qualification_root.mkdir(mode=0o700)

            executable = Path(sys.executable).resolve(strict=True)
            executable_digest = _file_digest(executable)
            interpreter = native_elf_interpreter_v2(executable)
            traced = _trace_python_runtime_files(root)
            executable_paths = {
                executable,
                *(() if interpreter is None else (interpreter,)),
            }
            runtime_reads = tuple(
                item for item in traced if item not in executable_paths
            )
            self.assertTrue(runtime_reads, "runtime discovery returned no read files")
            policy = LocalExecutorV2Policy(
                max_stdout_bytes=16 * 1024,
                max_stderr_bytes=16 * 1024,
                max_output_file_bytes=16 * 1024,
                max_aggregate_output_bytes=32 * 1024,
                max_output_entries=16,
                max_output_depth=4,
                max_timeout_seconds=4,
                min_memory_bytes=64 * 1024 * 1024,
                max_memory_bytes=512 * 1024 * 1024,
                open_files=64,
                max_input_paths=16,
            )
            executor = executor_type(
                executable_bindings={
                    "python": ExecutableBindingV2(
                        path=executable,
                        digest=executable_digest,
                        runtime_read_paths=runtime_reads,
                        runtime_list_paths=read_traced_runtime_directories(
                            root / "python-runtime-open.trace", root, runtime_reads
                        ),
                        runtime_execute_paths=(
                            () if interpreter is None else (interpreter,)
                        ),
                    )
                },
                system_read_paths=(),
                execution_roots=(root,),
                policy=policy,
            )
            registry, acceptance_policy, operational_corpus = _operational_corpus(
                python_digest=executable_digest
            )
            inventory = executor.critical_file_inventory("python")
            critical_files = tuple(
                (f"runtime.file{index:04d}", item.path)
                for index, item in enumerate(inventory)
            )
            candidate = capture_native_linux_verifier_candidate_v2(
                # The resolver deliberately rejects one logical profile/version
                # being reused for multiple architectures.  Keep the retained
                # CI candidates independently nameable for eventual side-by-side
                # review rather than relying only on their differing digests.
                profile_id=f"proofgraph-linux-{machine.replace('_', '-')}-v2-live-ci",
                profile_version=1,
                executor=executor,
                critical_files=critical_files,
                checker_executable_aliases=("python",),
                qualification_probe_alias="python",
                validator_registry=registry,
                acceptance_policy=acceptance_policy,
                operational_corpus_bundle=operational_corpus,
            )
            self.assertIs(type(candidate), NativeLinuxVerifierCandidateV2)
            self.assertEqual(candidate.authority_effect, "none")
            self.assertFalse(candidate.critical_closure_completeness_proven)
            self.assertTrue(candidate.critical_closure_review_required)
            self.assertFalse(candidate.qualification_created)
            self.assertFalse(candidate.approval_created)
            self.assertFalse(candidate.activation_created)
            self.assertFalse(candidate.trust_allowlist_modified)

            output = retained_output if retained_output is not None else root
            candidate_path = output / "native-linux-verifier-candidate-v2.json"
            archive_path = output / "native-linux-qualification-input-v2.tar"
            trace_evidence_path = (
                output / "native-linux-runtime-closure-trace-evidence-v2.json"
            )
            write_verifier_candidate_v2(candidate_path, candidate)
            retained_candidate = read_verifier_candidate_v2(candidate_path)
            self.assertEqual(retained_candidate, candidate)

            # Retain the new canonical discovery record while the exact live
            # candidate and executable still exist.  This remains sampled
            # trace evidence: it is never passed to the declarative closure,
            # deployment-review, qualification, or authority constructors.
            tracer_name = shutil.which("strace")
            self.assertIsNotNone(tracer_name, "live qualification requires strace")
            # This root deliberately does not belong to the auto-cleaned test
            # tree.  If Popen is interrupted before returning a tracer PID,
            # producer-preserved residue must survive test-stack unwinding.
            trace_scratch = Path(
                tempfile.mkdtemp(prefix="proofgraph-live-linux-v2-trace-")
            ).resolve(strict=True)
            os.chmod(trace_scratch, 0o700)
            trace_evidence = capture_native_linux_runtime_closure_trace_evidence_v2(
                candidate=retained_candidate,
                tracer_path=Path(tracer_name).resolve(strict=True),
                command=(
                    executable.as_posix(),
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    _RUNTIME_IMPORT_PROBE,
                ),
                trace_cwd=root,
                scratch_root=trace_scratch,
                timeout_seconds=60,
            )
            # A successful producer call has already proven process-group
            # absence and removed its unpredictable child directory.  Only
            # that state authorizes removal of this now-empty harness root.
            trace_scratch.rmdir()
            self.assertTrue(trace_evidence.trace_execution_succeeded)
            self.assertTrue(trace_evidence.trace_only_evidence)
            self.assertEqual(
                trace_evidence.trace_capture_profile,
                "proofgraph-descriptor-clean-handoff/2",
            )
            self.assertIsNotNone(trace_evidence.launcher_file)
            self.assertIsNotNone(trace_evidence.launcher_descriptor)
            self.assertIsNotNone(trace_evidence.target_handoff_stream_id)
            self.assertIsNotNone(trace_evidence.target_handoff_line_number)
            assert trace_evidence.launcher_file is not None
            self.assertEqual(
                trace_evidence.launcher_file.absolute_path,
                candidate.deployment_configuration.configuration[
                    "launcher_python"
                ]["path"],
            )
            self.assertEqual(trace_evidence.closure_completeness, "not-established")
            self.assertFalse(
                trace_evidence.accepted_as_native_runtime_closure_basis
            )
            self.assertEqual(trace_evidence.authority_effect, "none")
            self.assertFalse(trace_evidence.independent_review_created)
            self.assertFalse(trace_evidence.qualification_created)
            self.assertFalse(trace_evidence.deployment_review_created)
            self.assertFalse(trace_evidence.approval_created)
            self.assertFalse(trace_evidence.activation_created)
            write_native_linux_runtime_closure_trace_evidence_v2(
                trace_evidence_path,
                trace_evidence,
            )
            retained_trace_evidence = (
                read_native_linux_runtime_closure_trace_evidence_v2(
                    trace_evidence_path
                )
            )
            self.assertEqual(retained_trace_evidence, trace_evidence)
            self.assertIs(
                recheck_native_linux_runtime_closure_trace_evidence_v2(
                    retained_trace_evidence
                ),
                retained_trace_evidence,
            )

            # Omitting executor forces reconstruction from the exact persisted
            # deployment configuration before any live case or probe runs.
            archive = run_and_export_native_linux_qualification_evidence_v2(
                candidate=retained_candidate,
                executor=None,
                qualification_root=qualification_root,
                operational_corpus_bundle=operational_corpus,
                archive_path=archive_path,
            )
            self.assertEqual(stat.S_IMODE(candidate_path.stat().st_mode), 0o400)
            self.assertEqual(stat.S_IMODE(archive_path.stat().st_mode), 0o400)
            self.assertEqual(
                stat.S_IMODE(trace_evidence_path.stat().st_mode),
                0o400,
            )
            self.assertEqual(archive_path.read_bytes(), archive.archive_bytes)
            self.assertEqual(
                sha256_digest(archive.archive_bytes), archive.archive_digest
            )

            imported_from_wrapper = import_linux_qualification_bundle_archive_v2(
                archive
            )
            imported_from_disk = import_linux_qualification_bundle_archive_v2(
                archive_path.read_bytes()
            )
            wrapper_report = review_qualification_bundle_v2(imported_from_wrapper)
            disk_report = review_qualification_bundle_v2(imported_from_disk)
            self.assertEqual(disk_report, wrapper_report)
            self.assertEqual(
                disk_report.profile_digest,
                retained_candidate.profile.profile_digest,
            )
            self.assertEqual(disk_report.architecture, machine)
            self.assertEqual(
                disk_report.deployment_configuration_digest,
                retained_candidate.deployment_configuration_digest,
            )
            self.assertEqual(
                disk_report.environment_manifest_digest,
                retained_candidate.environment_manifest.environment_manifest_digest,
            )
            self.assertEqual(
                disk_report.operational_corpus_digest,
                operational_corpus.corpus.corpus_digest,
            )
            self.assertEqual(
                disk_report.verified_capabilities,
                BASELINE_VERIFIER_CAPABILITIES,
            )
            if retained_output is not None:
                self.assertEqual(
                    {item.name for item in retained_output.iterdir()},
                    {
                        candidate_path.name,
                        archive_path.name,
                        trace_evidence_path.name,
                    },
                )


if __name__ == "__main__":
    unittest.main()
