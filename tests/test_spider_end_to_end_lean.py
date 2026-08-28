from __future__ import annotations

from dataclasses import replace
import io
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.errors import IsolationError
from proofgraph.interfaces import ExecutionRequest, ExecutionResult
from proofgraph.research import wrap_worker_outputs
from proofgraph.sandbox import SandboxCapabilities
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.campaign import ResearchAttemptExecutor
from proofgraph_research.models import ResearchCheckVerdict
from proofgraph_spider_research import end_to_end_lean
from proofgraph_spider_research.end_to_end_lean import (
    LEAN_CHECK_ACTION_KIND,
    LEAN_CHECKER_CAPABILITY,
    LEAN_SOURCE_ROOT,
    LEAN_STDERR_MEDIA_TYPE,
    LEAN_STDOUT_MEDIA_TYPE,
    LEAN_TOOL_MAX_STREAM_BYTES,
    LEAN_TRANSIENT_PROCESS_FAILURE_REASON,
    LEAN_TRANSIENT_THREAD_FAILURE_STDERR,
    PINNED_LEAN_NUM_THREADS,
    DeterministicLeanAttemptExecutor,
    DeterministicLeanChecker,
    DeterministicLeanWorker,
    LEAN_EXACT_TYPE_AUDIT_MARKER,
    SpiderLeanBoundaryError,
    build_deterministic_lean_audit_source,
    build_lean_check_action,
    build_lean_project_archive,
    build_lean_source_archive,
    deterministic_lean_checker_identity,
    deterministic_lean_worker_identity,
    extract_lean_project_archive,
    resolved_lean_toolchain_digest,
)
from proofgraph_spider_research.end_to_end_wire import (
    LEAN_CHECK_OBSERVATION_MEDIA_TYPE,
    LEAN_GOAL_MEDIA_TYPE,
    LeanCheckObservation,
    LeanGoal,
    lean_command_digest,
)


ADAPTER = "proofgraph.spiders.research.lean-test.v1"
FRONTIER = sha256_digest(b"lean-test-frontier")
REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
MODULE = "ProofGraphSpiderUniversal.Candidate"
AUDIT_MODULE = "ProofGraphSpiderUniversal.CandidateAudit"
THEOREM = "ProofGraphSpiderUniversal.target"
EXPECTED_TYPE = "True"
SOURCE_PATH = "ProofGraphSpiderUniversal/Candidate.lean"
AUDIT_PATH = "ProofGraphSpiderUniversal/CandidateAudit.lean"


def _raw_tar(
    entries: tuple[tuple[tarfile.TarInfo, bytes], ...],
) -> bytes:
    output = io.BytesIO()
    with tarfile.open(
        fileobj=output,
        mode="w:",
        format=tarfile.USTAR_FORMAT,
        encoding="utf-8",
        errors="strict",
    ) as archive:
        for member, payload in entries:
            archive.addfile(member, io.BytesIO(payload))
    return output.getvalue()


def _member(
    name: str,
    payload: bytes,
    *,
    type_: bytes = tarfile.REGTYPE,
    mode: int = 0o644,
    linkname: str = "",
) -> tarfile.TarInfo:
    member = tarfile.TarInfo(name)
    member.type = type_
    member.mode = mode
    member.size = len(payload) if type_ == tarfile.REGTYPE else 0
    member.mtime = 0
    member.uid = 0
    member.gid = 0
    member.uname = ""
    member.gname = ""
    member.linkname = linkname
    member.devmajor = 0
    member.devminor = 0
    return member


def _write_tree(root: Path, files: dict[str, bytes]) -> None:
    for relative, payload in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)


class _LeanFixture:
    def __init__(
        self,
        root: Path,
        *,
        script: bytes,
        source: bytes = b"theorem target : True := True.intro\n",
        audit: bytes = build_deterministic_lean_audit_source(
            module_name=MODULE,
            theorem_name=THEOREM,
            expected_rendered_type=EXPECTED_TYPE,
        ),
        max_wall_time_ms: int = 5_000,
    ) -> None:
        base = root / "base"
        source_root = root / "source"
        base.mkdir()
        source_root.mkdir()
        _write_tree(
            base,
            {
                "fake_lean.py": script,
                "lakefile.toml": b"name = \"FakeLean\"\n",
                "lean-toolchain": b"fake\n",
            },
        )
        _write_tree(
            source_root,
            {
                SOURCE_PATH: source,
                AUDIT_PATH: audit,
            },
        )
        self.base_archive = build_lean_project_archive(base)
        self.source_archive = build_lean_project_archive(source_root)
        command = (sys.executable, "fake_lean.py")
        self.goal = LeanGoal(
            task_claim_digest=sha256_digest(b"lean-task"),
            module_name=MODULE,
            audit_module_name=AUDIT_MODULE,
            theorem_name=THEOREM,
            expected_rendered_type=EXPECTED_TYPE,
            source_path=SOURCE_PATH,
            audit_path=AUDIT_PATH,
            base_project_payload_digest=sha256_digest(self.base_archive),
            source_payload_digest=sha256_digest(self.source_archive),
            toolchain_digest=resolved_lean_toolchain_digest(command),
            command=command,
            command_digest=lean_command_digest(command),
            allowed_axioms=("Classical.choice",),
        )
        self.store = FilesystemContentAddressedStore(root / "store")
        for payload in (
            self.goal.to_bytes(),
            self.base_archive,
            self.source_archive,
        ):
            self.store.put(payload, expected_id=sha256_digest(payload))
        self.action = build_lean_check_action(
            adapter_id=ADAPTER,
            frontier_digest=FRONTIER,
            goal=self.goal,
            max_wall_time_ms=max_wall_time_ms,
            max_peak_memory_bytes=512 * 1024 * 1024,
        )
        self.resolved = {
            self.goal.payload_digest: self.goal.to_bytes(),
            self.goal.base_project_payload_digest: self.base_archive,
            self.goal.source_payload_digest: self.source_archive,
        }

    def run(self):
        worker = DeterministicLeanWorker(self.store)
        outputs = worker(self.action.envelope)
        submission = wrap_worker_outputs(
            self.action.envelope,
            deterministic_lean_worker_identity(),
            outputs,
        )
        return worker, submission


PASS_SCRIPT = f'''import os
from pathlib import Path
assert os.environ["LEAN_NUM_THREADS"] == {PINNED_LEAN_NUM_THREADS!r}
assert Path("{LEAN_SOURCE_ROOT}/{SOURCE_PATH}").is_file()
assert Path("{LEAN_SOURCE_ROOT}/{AUDIT_PATH}").is_file()
print("{LEAN_EXACT_TYPE_AUDIT_MARKER}")
print("'{THEOREM}' does not depend on any axioms")
'''.encode()


class LeanProjectArchiveTests(unittest.TestCase):
    def test_source_archive_is_canonical_nonexecutable_and_strict(self) -> None:
        sources = {
            "ProofGraph/B.lean": b"#check True\n",
            "ProofGraph/A.lean": b"theorem a : True := True.intro\n",
        }
        first = build_lean_source_archive(sources)
        second = build_lean_source_archive(dict(reversed(tuple(sources.items()))))
        self.assertEqual(first, second)
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "source"
            self.assertEqual(
                extract_lean_project_archive(first, destination),
                ("ProofGraph/A.lean", "ProofGraph/B.lean"),
            )
            self.assertEqual(
                stat.S_IMODE((destination / "ProofGraph/A.lean").stat().st_mode),
                0o644,
            )
            self.assertEqual(
                (destination / "ProofGraph/B.lean").read_bytes(),
                sources["ProofGraph/B.lean"],
            )

        for malformed in (
            {},
            {"../escape.lean": b"x"},
            {"Candidate.lean": bytearray(b"x")},
        ):
            with self.subTest(malformed=malformed):
                with self.assertRaises(SpiderLeanBoundaryError):
                    build_lean_source_archive(malformed)  # type: ignore[arg-type]

    def test_archive_is_deterministic_and_extracts_exact_regular_files(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "project"
            source.mkdir()
            _write_tree(
                source,
                {
                    "A.lean": b"theorem a : True := True.intro\n",
                    "nested/B.lean": b"#check True\n",
                    "run.py": b"print('ok')\n",
                },
            )
            (source / "run.py").chmod(0o755)
            first = build_lean_project_archive(source)
            second = build_lean_project_archive(source)
            self.assertEqual(first, second)
            self.assertEqual(sha256_digest(first), sha256_digest(second))

            destination = root / "extracted"
            paths = extract_lean_project_archive(first, destination)
            self.assertEqual(paths, ("A.lean", "nested/B.lean", "run.py"))
            self.assertEqual(
                (destination / "A.lean").read_bytes(),
                (source / "A.lean").read_bytes(),
            )
            self.assertEqual(
                stat.S_IMODE((destination / "run.py").stat().st_mode),
                0o755,
            )
            with self.assertRaises(SpiderLeanBoundaryError):
                extract_lean_project_archive(first, destination)

    def test_builder_rejects_links_specials_count_and_byte_caps(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            linked = root / "linked"
            linked.mkdir()
            (linked / "regular").write_bytes(b"x")
            (linked / "alias").symlink_to("regular")
            with self.assertRaisesRegex(SpiderLeanBoundaryError, "symbolic-link"):
                build_lean_project_archive(linked)

            counted = root / "counted"
            counted.mkdir()
            (counted / "a").write_bytes(b"a")
            (counted / "b").write_bytes(b"b")
            with patch.object(end_to_end_lean, "LEAN_ARCHIVE_MAX_FILES", 1):
                with self.assertRaisesRegex(SpiderLeanBoundaryError, "file-count"):
                    build_lean_project_archive(counted)
            with patch.object(end_to_end_lean, "LEAN_ARCHIVE_MAX_TOTAL_BYTES", 1):
                with self.assertRaisesRegex(SpiderLeanBoundaryError, "aggregate"):
                    build_lean_project_archive(counted)

            if hasattr(os, "mkfifo"):
                special = root / "special"
                special.mkdir()
                os.mkfifo(special / "fifo")
                with self.assertRaisesRegex(SpiderLeanBoundaryError, "special"):
                    build_lean_project_archive(special)

    def test_extractor_rejects_unsafe_types_order_metadata_and_bytes(self) -> None:
        attacks: list[bytes] = []
        for name in ("../escape", "/absolute", "a/../../escape"):
            attacks.append(_raw_tar(((_member(name, b"x"), b"x"),)))
        attacks.append(
            _raw_tar(
                (
                    (
                        _member(
                            "link",
                            b"",
                            type_=tarfile.SYMTYPE,
                            linkname="outside",
                        ),
                        b"",
                    ),
                )
            )
        )
        attacks.append(
            _raw_tar(((_member("fifo", b"", type_=tarfile.FIFOTYPE), b""),))
        )
        attacks.append(
            _raw_tar(
                (
                    (_member("b", b"b"), b"b"),
                    (_member("a", b"a"), b"a"),
                )
            )
        )
        duplicate = _member("same", b"x")
        attacks.append(
            _raw_tar(((duplicate, b"x"), (_member("same", b"y"), b"y")))
        )
        noncanonical = _member("file", b"x", mode=0o600)
        attacks.append(_raw_tar(((noncanonical, b"x"),)))
        canonical_member = _member("file", b"x")
        attacks.append(_raw_tar(((canonical_member, b"x"),)) + b"trailing")

        for index, attack in enumerate(attacks):
            with self.subTest(index=index):
                with tempfile.TemporaryDirectory() as temporary:
                    destination = Path(temporary) / "result"
                    with self.assertRaises(SpiderLeanBoundaryError):
                        extract_lean_project_archive(attack, destination)
                    self.assertFalse(destination.exists())


class DeterministicLeanActionTests(unittest.TestCase):
    def test_sealed_lean_threads_cannot_be_overridden_by_an_action(self) -> None:
        request = ExecutionRequest(
            attempt_id="override",
            node_spec_digest=sha256_digest(b"override"),
            command=(sys.executable, "-c", "pass"),
            input_paths=(),
            output_directory=Path("/not-reached/output"),
            working_directory=Path("/not-reached"),
            environment={"LEAN_NUM_THREADS": "99"},
            timeout_seconds=1,
            memory_bytes=512 * 1024 * 1024,
            process_limit=None,
            network_policy="disabled",
        )
        with (
            patch.object(
                end_to_end_lean,
                "sandbox_capabilities",
                return_value=SandboxCapabilities(
                    landlock_abi=6,
                    seccomp=True,
                    filesystem_isolation=True,
                    network_isolation=True,
                    resource_limits=True,
                ),
            ),
            self.assertRaisesRegex(IsolationError, "undeclared ambient inputs"),
        ):
            end_to_end_lean._BoundedLeanExecutor().execute(request)

    def test_setup_python_loader_closure_grants_only_exact_files(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            ldd = root / "usr/bin/ldd"
            interpreter = (
                root
                / "opt/hostedtoolcache/Python/3.14.7/x64/bin/python3.14"
            )
            libpython = (
                root
                / "opt/hostedtoolcache/Python/3.14.7/x64/lib"
                / "libpython3.14.so.1.0"
            )
            libc = root / "lib/libc.so.6"
            for path in (ldd, interpreter, libpython, libc):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"fixture\n")
            ldd.chmod(0o755)
            interpreter.chmod(0o755)
            result = subprocess.CompletedProcess(
                args=(ldd.as_posix(), interpreter.as_posix()),
                returncode=0,
                stdout=(
                    f"libpython3.14.so.1.0 => {libpython} (0x1a)\n"
                    f"libc.so.6 => {libc} (0x2b)\n"
                ).encode(),
                stderr=b"",
            )

            with (
                patch.object(end_to_end_lean.sys, "platform", "linux"),
                patch.object(
                    end_to_end_lean.sys,
                    "executable",
                    interpreter.as_posix(),
                ),
                patch.object(end_to_end_lean, "_PYTHON_LDD", ldd),
                patch.object(
                    end_to_end_lean.subprocess,
                    "run",
                    return_value=result,
                ) as run,
            ):
                dependencies = (
                    end_to_end_lean._python_interpreter_shared_libraries()
                )

            self.assertEqual(
                dependencies,
                tuple(
                    sorted(
                        (libc.resolve(), libpython.resolve()),
                        key=lambda item: item.as_posix(),
                    )
                ),
            )
            self.assertNotIn(libpython.parent.resolve(), dependencies)
            run.assert_called_once_with(
                (ldd.resolve().as_posix(), interpreter.resolve().as_posix()),
                cwd=ldd.resolve().parent,
                env=dict(end_to_end_lean._PYTHON_LDD_ENVIRONMENT),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=end_to_end_lean._PYTHON_LDD_TIMEOUT_SECONDS,
                check=False,
            )

            with patch.object(
                end_to_end_lean,
                "_python_interpreter_shared_libraries",
                return_value=(libpython.resolve(),),
            ):
                paths = end_to_end_lean._BoundedLeanExecutor.sealed_system_paths()
                executor = end_to_end_lean._BoundedLeanExecutor()
                executor.require_sealed_configuration()
            self.assertIn(libpython.resolve(), paths)
            self.assertNotIn(libpython.parent.resolve(), paths)

    def test_python_loader_closure_rejects_unresolved_and_broad_entries(
        self,
    ) -> None:
        with self.assertRaisesRegex(IsolationError, "unresolved"):
            end_to_end_lean._parse_python_ldd_dependencies(
                stdout=b"libpython3.14.so.1.0 => not found\n",
                stderr=b"",
                returncode=0,
            )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaisesRegex(IsolationError, "regular file"):
                end_to_end_lean._parse_python_ldd_dependencies(
                    stdout=f"{root} (0x1a)\n".encode(),
                    stderr=b"",
                    returncode=0,
                )

    def test_nonproduction_identity_is_cheap_but_lean_names_fail_closed(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "fake-worker"
            target.write_bytes(b"#!/bin/sh\nexit 0\n")
            target.chmod(0o755)
            command = (str(target), "--version")

            executor = end_to_end_lean._BoundedLeanExecutor()
            self.assertEqual(executor._resolve_command(command), command)
            self.assertEqual(
                resolved_lean_toolchain_digest(command),
                sha256_digest(target.read_bytes()),
            )
            for name in ("lake", "lean"):
                shim = root / name
                shim.symlink_to(target.name)
                for rejected in ((str(shim), "--version"), (name, "--version")):
                    with self.subTest(command=rejected):
                        with self.assertRaisesRegex(
                            SpiderLeanBoundaryError,
                            "exact pinned production command",
                        ):
                            executor._resolve_command(rejected)
                        with self.assertRaisesRegex(
                            SpiderLeanBoundaryError,
                            "exact pinned production command",
                        ):
                            resolved_lean_toolchain_digest(rejected)

    def test_production_identity_binds_pinned_toolchain_tree_and_shim(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(strict=True)
            invocation_root = root / "invocation"
            invocation_root.mkdir()
            elan = invocation_root / "elan"
            elan.write_bytes(b"fake Elan multi-call shim\n")
            elan.chmod(0o755)
            shim = invocation_root / "lake"
            shim.symlink_to(elan.name)

            elan_home = root / "elan-home"
            toolchain = (
                elan_home
                / "toolchains"
                / "leanprover--lean4---v4.32.2"
            )
            lake = toolchain / "bin/lake"
            lean = toolchain / "bin/lean"
            runtime = toolchain / "lib/runtime.dat"
            _write_tree(
                toolchain,
                {
                    "bin/lake": b"pinned lake executable\n",
                    "bin/lean": b"pinned lean executable\n",
                    "lib/runtime.dat": b"runtime-one",
                },
            )
            lake.chmod(0o755)
            lean.chmod(0o755)
            command = end_to_end_lean.PINNED_LEAN_PRODUCTION_COMMAND
            shim_digest = sha256_digest(elan.read_bytes())
            executor = end_to_end_lean._BoundedLeanExecutor()

            with (
                patch.object(end_to_end_lean, "_PINNED_ELAN_HOME", elan_home),
                patch.object(
                    end_to_end_lean,
                    "_BoundedLeanExecutor",
                    return_value=executor,
                ),
                patch.object(
                    end_to_end_lean.shutil,
                    "which",
                    return_value=str(shim),
                ),
                patch.object(
                    end_to_end_lean.subprocess,
                    "Popen",
                    side_effect=AssertionError(
                        "production identity must not execute the Elan shim"
                    ),
                ),
            ):
                self.assertEqual(
                    executor._resolve_command(command),
                    (lake.as_posix(), "build", "ProofGraphSpiderUniversal"),
                )
                first = resolved_lean_toolchain_digest(command)
                original_metadata = runtime.stat()
                runtime.write_bytes(b"runtime-two")
                os.utime(
                    runtime,
                    ns=(
                        original_metadata.st_atime_ns,
                        original_metadata.st_mtime_ns,
                    ),
                )
                self.assertEqual(
                    runtime.stat().st_mtime_ns,
                    original_metadata.st_mtime_ns,
                )
                second = resolved_lean_toolchain_digest(command)
                runtime.write_bytes(b"runtime-one")
                os.utime(
                    runtime,
                    ns=(
                        original_metadata.st_atime_ns,
                        original_metadata.st_mtime_ns,
                    ),
                )
                third = resolved_lean_toolchain_digest(command)
                elan.write_bytes(b"changed Elan multi-call shim\n")
                fourth = resolved_lean_toolchain_digest(command)

        self.assertNotEqual(first, shim_digest)
        self.assertNotEqual(second, shim_digest)
        self.assertNotEqual(first, second)
        self.assertEqual(first, third)
        self.assertNotEqual(first, fourth)

    def test_action_binds_goal_archives_worker_checker_and_sandbox(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _LeanFixture(Path(temporary), script=PASS_SCRIPT)
            action = fixture.action
            self.assertEqual(action.binding.action_kind, LEAN_CHECK_ACTION_KIND)
            self.assertEqual(
                action.binding.checker_capability,
                LEAN_CHECKER_CAPABILITY,
            )
            self.assertEqual(
                action.binding.worker_identity_digest,
                deterministic_lean_worker_identity(),
            )
            self.assertEqual(
                action.binding.checker_identity_digest,
                deterministic_lean_checker_identity(),
            )
            self.assertEqual(action.envelope.target_digest, fixture.goal.payload_digest)
            self.assertEqual(
                action.envelope.context_digests,
                tuple(
                    sorted(
                        (
                            fixture.goal.base_project_payload_digest,
                            fixture.goal.source_payload_digest,
                        )
                    )
                ),
            )
            self.assertEqual(action.envelope.network_policy.mode, "disabled")
            self.assertEqual(action.envelope.budget.max_network_requests, 0)
            self.assertEqual(len(action.new_input_blobs), 1)
            self.assertEqual(action.new_input_blobs[0].media_type, LEAN_GOAL_MEDIA_TYPE)
            self.assertEqual(action.new_input_blobs[0].payload, fixture.goal.to_bytes())

    def test_action_rejects_substituted_toolchain_and_archive_identity(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _LeanFixture(Path(temporary), script=PASS_SCRIPT)
            goal_dict = fixture.goal.to_dict()
            goal_dict["toolchain_digest"] = sha256_digest(b"another-toolchain")
            substituted_toolchain = LeanGoal.from_bytes(canonical_json_bytes(goal_dict))
            with self.assertRaisesRegex(SpiderLeanBoundaryError, "toolchain"):
                build_lean_check_action(
                    adapter_id=ADAPTER,
                    frontier_digest=FRONTIER,
                    goal=substituted_toolchain,
                )

            goal_dict = fixture.goal.to_dict()
            goal_dict["source_payload_digest"] = goal_dict[
                "base_project_payload_digest"
            ]
            same_archives = LeanGoal.from_bytes(canonical_json_bytes(goal_dict))
            with self.assertRaisesRegex(SpiderLeanBoundaryError, "must differ"):
                build_lean_check_action(
                    adapter_id=ADAPTER,
                    frontier_digest=FRONTIER,
                    goal=same_archives,
                )


class DeterministicLeanExecutionTests(unittest.TestCase):
    def test_attempt_executor_runs_exact_worker_and_checker(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _LeanFixture(Path(temporary), script=PASS_SCRIPT)
            ticks = iter((1_000_000_000, 1_002_000_000))
            executor = DeterministicLeanAttemptExecutor(
                fixture.store,
                monotonic_ns=ticks.__next__,
                peak_memory_bytes=lambda: 1_024,
            )
            self.assertIsInstance(executor, ResearchAttemptExecutor)
            reopened = type(fixture.action)(
                fixture.action.binding,
                fixture.action.envelope,
            )

            attempt = executor.execute(reopened, fixture.resolved)

            attempt.__post_init__()
            self.assertEqual(attempt.action, reopened)
            self.assertIsNotNone(attempt.submission)
            self.assertIsNotNone(attempt.check_result)
            assert attempt.check_result is not None
            self.assertIs(
                attempt.check_result.verdict,
                ResearchCheckVerdict.VALID_CANDIDATE,
            )
            self.assertEqual(attempt.telemetry.outcome, "submitted")
            self.assertEqual(attempt.telemetry.measurement_state, "measured")
            self.assertEqual(attempt.telemetry.wall_time_ms, 2)
            self.assertEqual(attempt.telemetry.tool_calls, 1)
            self.assertEqual(attempt.telemetry.network_requests, 0)

    def test_attempt_executor_runtime_failures_return_bound_attempts(self) -> None:
        scenarios = (
            (
                DeterministicLeanWorker,
                "__call__",
                "lean-worker-failed:RuntimeError",
                "failed",
                False,
            ),
            (
                DeterministicLeanChecker,
                "check",
                "lean-checker-failed:RuntimeError",
                "submitted",
                True,
            ),
        )
        for component, method, diagnostic, outcome, has_submission in scenarios:
            with self.subTest(component=component.__name__):
                with tempfile.TemporaryDirectory() as temporary:
                    fixture = _LeanFixture(Path(temporary), script=PASS_SCRIPT)
                    ticks = iter((10_000_000, 12_000_000))
                    executor = DeterministicLeanAttemptExecutor(
                        fixture.store,
                        monotonic_ns=ticks.__next__,
                        peak_memory_bytes=lambda: 2_048,
                    )
                    with patch.object(
                        component,
                        method,
                        side_effect=RuntimeError("injected failure"),
                    ):
                        attempt = executor.execute(
                            fixture.action,
                            fixture.resolved,
                        )
                    attempt.__post_init__()
                    self.assertEqual(attempt.telemetry.outcome, outcome)
                    self.assertEqual(attempt.telemetry.diagnostic, diagnostic)
                    self.assertEqual(
                        attempt.submission is not None,
                        has_submission,
                    )
                    self.assertIsNone(attempt.check_result)

    def test_attempt_executor_rejects_substitution_before_worker(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _LeanFixture(Path(temporary), script=PASS_SCRIPT)
            executor = DeterministicLeanAttemptExecutor(fixture.store)
            wrong_binding = replace(
                fixture.action.binding,
                action_digest="",
                worker_identity_digest=sha256_digest(b"substituted worker"),
            ).with_digest()
            substituted = type(fixture.action)(
                wrong_binding,
                fixture.action.envelope,
                fixture.action.new_input_blobs,
            )
            with patch.object(
                DeterministicLeanWorker,
                "__call__",
                side_effect=AssertionError("worker must not run"),
            ) as worker:
                with self.assertRaisesRegex(
                    SpiderLeanBoundaryError,
                    "exact boundary binding",
                ):
                    executor.execute(substituted, fixture.resolved)
                worker.assert_not_called()
            missing = dict(fixture.resolved)
            missing.pop(fixture.goal.source_payload_digest)
            with self.assertRaisesRegex(
                SpiderLeanBoundaryError,
                "differ from target and contexts",
            ):
                executor.execute(fixture.action, missing)

    def test_exact_pass_emits_observation_and_raw_streams_and_checks_valid(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _LeanFixture(Path(temporary), script=PASS_SCRIPT)
            worker, submission = fixture.run()
            self.assertEqual(worker.call_count, 1)
            self.assertEqual(
                tuple(item.media_type for item in submission.outputs),
                (
                    LEAN_CHECK_OBSERVATION_MEDIA_TYPE,
                    LEAN_STDOUT_MEDIA_TYPE,
                    LEAN_STDERR_MEDIA_TYPE,
                ),
            )
            observation = LeanCheckObservation.from_bytes(
                submission.outputs[0].payload
            )
            observation.require_for(fixture.goal)
            self.assertEqual(observation.result, "pass")
            self.assertEqual(
                observation.reported_theorem_types,
                (EXPECTED_TYPE,),
            )
            self.assertEqual(observation.reported_axiom_surfaces, ((),))
            self.assertTrue(observation.escape_hatches_absent)
            outcome = DeterministicLeanChecker().check(
                fixture.action.envelope,
                submission,
                fixture.resolved,
            )
            self.assertIs(outcome.verdict, ResearchCheckVerdict.VALID_CANDIDATE)
            self.assertEqual(outcome.reason_codes, ("lean-goal-exact-pass",))
            self.assertEqual(
                outcome.checked_output_digests,
                tuple(sorted({item.payload_digest for item in submission.outputs})),
            )

    def test_allowed_axiom_surface_is_parsed_and_checked(self) -> None:
        script = f'''print("{LEAN_EXACT_TYPE_AUDIT_MARKER}")
print("'{THEOREM}' depends on axioms: [Classical.choice]")
'''.encode()
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _LeanFixture(Path(temporary), script=script)
            _worker, submission = fixture.run()
            observation = LeanCheckObservation.from_bytes(
                submission.outputs[0].payload
            )
            self.assertEqual(observation.result, "pass")
            self.assertEqual(
                observation.reported_axiom_surfaces,
                (("Classical.choice",),),
            )
            self.assertIs(
                DeterministicLeanChecker().check(
                    fixture.action.envelope,
                    submission,
                    fixture.resolved,
                ).verdict,
                ResearchCheckVerdict.VALID_CANDIDATE,
            )

    def test_lake_info_prefix_is_accepted_only_for_the_bound_audit_path(self) -> None:
        script = (
            f'print("info: lean/{AUDIT_PATH}:4:0: {LEAN_EXACT_TYPE_AUDIT_MARKER}")\n'
            f'print("info: lean/{AUDIT_PATH}:5:0: \'{THEOREM}\' does not depend on any axioms")\n'
        ).encode()
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _LeanFixture(Path(temporary), script=script)
            _worker, submission = fixture.run()
            observation = LeanCheckObservation.from_bytes(
                submission.outputs[0].payload
            )
            self.assertEqual(observation.result, "pass")

        wrong_path_script = script.replace(
            f"lean/{AUDIT_PATH}".encode(),
            b"lean/ProofGraphSpiderUniversal/AnotherAudit.lean",
        )
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _LeanFixture(Path(temporary), script=wrong_path_script)
            _worker, submission = fixture.run()
            observation = LeanCheckObservation.from_bytes(
                submission.outputs[0].payload
            )
            self.assertEqual(observation.result, "partial")

    def test_audit_source_is_a_deterministic_boundary_input(self) -> None:
        model_controlled_audit = (
            b"import ProofGraphSpiderUniversal.Candidate\n\n"
            b"example : True := ProofGraphSpiderUniversal.target\n\n"
            b"#eval IO.println \"PROOFGRAPH_LEAN_EXACT_TYPE_OK\"\n"
            b"#print axioms ProofGraphSpiderUniversal.target\n"
            b"#eval IO.println \"forged surface\"\n"
        )
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _LeanFixture(
                Path(temporary),
                script=PASS_SCRIPT,
                audit=model_controlled_audit,
            )
            with self.assertRaisesRegex(
                SpiderLeanBoundaryError,
                "deterministic exact surface",
            ):
                fixture.run()

    def test_sandbox_does_not_expose_the_ambient_repository(self) -> None:
        ambient = REPOSITORY_ROOT / "README.md"
        self.assertTrue(ambient.is_file())
        script = f'''from pathlib import Path
import sys
try:
    Path({str(ambient)!r}).read_bytes()
except PermissionError:
    pass
else:
    sys.exit(9)
print("{LEAN_EXACT_TYPE_AUDIT_MARKER}")
print("'{THEOREM}' does not depend on any axioms")
'''.encode()
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _LeanFixture(Path(temporary), script=script)
            _worker, submission = fixture.run()
            observation = LeanCheckObservation.from_bytes(
                submission.outputs[0].payload
            )
            self.assertEqual(observation.result, "pass")
            self.assertIs(
                DeterministicLeanChecker().check(
                    fixture.action.envelope,
                    submission,
                    fixture.resolved,
                ).verdict,
                ResearchCheckVerdict.VALID_CANDIDATE,
            )

    def test_successful_wrong_surface_and_forbidden_source_are_partial(self) -> None:
        wrong_script = f'''print("{THEOREM} : False")
print("'{THEOREM}' does not depend on any axioms")
'''.encode()
        scenarios = (
            {"script": wrong_script},
            {
                "script": (
                    f'print("{LEAN_EXACT_TYPE_AUDIT_MARKER}")\n'
                    f'print("\'{THEOREM}\' depends on axioms: [propext]")\n'
                ).encode(),
            },
            {
                "script": PASS_SCRIPT,
                "source": b"theorem target : True := by sorry\n",
            },
        )
        for index, kwargs in enumerate(scenarios):
            with self.subTest(index=index):
                with tempfile.TemporaryDirectory() as temporary:
                    fixture = _LeanFixture(Path(temporary), **kwargs)
                    _worker, submission = fixture.run()
                    observation = LeanCheckObservation.from_bytes(
                        submission.outputs[0].payload
                    )
                    self.assertEqual(observation.result, "partial")
                    outcome = DeterministicLeanChecker().check(
                        fixture.action.envelope,
                        submission,
                        fixture.resolved,
                    )
                    self.assertIs(
                        outcome.verdict,
                        ResearchCheckVerdict.INCONCLUSIVE,
                    )
                    self.assertEqual(
                        outcome.reason_codes,
                        ("lean-goal-partial",),
                    )
        self.assertEqual(observation.escape_hatch_tokens, ("sorry",))

    def test_compile_error_and_timeout_are_inconclusive(self) -> None:
        scripts_and_results = (
            (
                b"import sys\n"
                b"print('compile failed', file=sys.stderr)\n"
                b"sys.exit(2)\n",
                "compile_error",
            ),
            (
                b"import subprocess, sys, time\n"
                b"subprocess.Popen([sys.executable, '-c', "
                b"'import time; time.sleep(10)'])\n"
                b"time.sleep(10)\n",
                "timeout",
            ),
        )
        for script, expected in scripts_and_results:
            with self.subTest(result=expected):
                with tempfile.TemporaryDirectory() as temporary:
                    fixture = _LeanFixture(
                        Path(temporary),
                        script=script,
                        max_wall_time_ms=250 if expected == "timeout" else 5_000,
                    )
                    started = time.monotonic()
                    _worker, submission = fixture.run()
                    elapsed = time.monotonic() - started
                    if expected == "timeout":
                        self.assertLess(elapsed, 3.0)
                    observation = LeanCheckObservation.from_bytes(
                        submission.outputs[0].payload
                    )
                    self.assertEqual(observation.result, expected)
                    outcome = DeterministicLeanChecker().check(
                        fixture.action.envelope,
                        submission,
                        fixture.resolved,
                    )
                    self.assertIs(
                        outcome.verdict,
                        ResearchCheckVerdict.INCONCLUSIVE,
                    )

    def test_stdout_is_killed_and_truncated_at_the_hard_cap(self) -> None:
        script = (
            "import os\n"
            f"os.write(1, b'x' * ({LEAN_TOOL_MAX_STREAM_BYTES} + 65536))\n"
        ).encode()
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _LeanFixture(Path(temporary), script=script)
            _worker, submission = fixture.run()
            observation = LeanCheckObservation.from_bytes(
                submission.outputs[0].payload
            )
            self.assertEqual(
                len(submission.outputs[1].payload),
                LEAN_TOOL_MAX_STREAM_BYTES,
            )
            self.assertEqual(observation.result, "compile_error")
            outcome = DeterministicLeanChecker().check(
                fixture.action.envelope,
                submission,
                fixture.resolved,
            )
            self.assertIs(outcome.verdict, ResearchCheckVerdict.INCONCLUSIVE)

    def test_checker_replay_accepts_volatile_stream_text_with_stable_semantics(self) -> None:
        script = f'''import os
print(os.getpid())
print("{LEAN_EXACT_TYPE_AUDIT_MARKER}")
print("'{THEOREM}' does not depend on any axioms")
'''.encode()
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _LeanFixture(Path(temporary), script=script)
            _worker, submission = fixture.run()
            observation = LeanCheckObservation.from_bytes(
                submission.outputs[0].payload
            )
            self.assertEqual(observation.result, "pass")
            outcome = DeterministicLeanChecker().check(
                fixture.action.envelope,
                submission,
                fixture.resolved,
            )
            self.assertIs(outcome.verdict, ResearchCheckVerdict.VALID_CANDIDATE)

    def test_checker_replay_rejects_semantic_divergence(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _LeanFixture(Path(temporary), script=PASS_SCRIPT)
            _worker, submission = fixture.run()
            divergent = ExecutionResult(
                exit_code=0,
                exit_status="succeeded",
                stdout=b"unrelated Lake progress\n",
                stderr=b"",
                wall_time_seconds=0.001,
                timed_out=False,
                peak_memory_bytes=1,
                isolation_backend="test",
            )
            with patch.object(
                end_to_end_lean,
                "_execute_materialized_goal",
                return_value=divergent,
            ):
                outcome = DeterministicLeanChecker().check(
                    fixture.action.envelope,
                    submission,
                    fixture.resolved,
                )
            self.assertIs(
                outcome.verdict,
                ResearchCheckVerdict.INVALID_CANDIDATE,
            )

    def test_checker_classifies_only_exact_thread_crash_as_transient(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _LeanFixture(Path(temporary), script=PASS_SCRIPT)
            transient = ExecutionResult(
                exit_code=-6,
                exit_status="signaled",
                stdout=b"",
                stderr=LEAN_TRANSIENT_THREAD_FAILURE_STDERR,
                wall_time_seconds=0.194,
                timed_out=False,
                peak_memory_bytes=1,
                isolation_backend="test",
            )
            with patch.object(
                end_to_end_lean,
                "_execute_materialized_goal",
                return_value=transient,
            ):
                _worker, submission = fixture.run()

            outcome = DeterministicLeanChecker().check(
                fixture.action.envelope,
                submission,
                fixture.resolved,
            )
            self.assertIs(outcome.verdict, ResearchCheckVerdict.INCONCLUSIVE)
            self.assertEqual(
                outcome.reason_codes,
                (LEAN_TRANSIENT_PROCESS_FAILURE_REASON,),
            )
            observation = LeanCheckObservation.from_bytes(
                submission.outputs[0].payload
            )
            self.assertEqual(observation.raw_exit_code, -6)
            self.assertEqual(submission.outputs[1].payload, b"")
            self.assertEqual(
                submission.outputs[2].payload,
                LEAN_TRANSIENT_THREAD_FAILURE_STDERR,
            )

            lookalike = replace(
                transient,
                stderr=LEAN_TRANSIENT_THREAD_FAILURE_STDERR + b"extra\n",
            )
            with patch.object(
                end_to_end_lean,
                "_execute_materialized_goal",
                return_value=lookalike,
            ):
                _worker, lookalike_submission = fixture.run()
            rejected = DeterministicLeanChecker().check(
                fixture.action.envelope,
                lookalike_submission,
                fixture.resolved,
            )
            self.assertIs(
                rejected.verdict,
                ResearchCheckVerdict.INVALID_CANDIDATE,
            )

    def test_checker_rejects_malformed_substituted_and_unbound_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _LeanFixture(Path(temporary), script=PASS_SCRIPT)
            _worker, submission = fixture.run()
            checker = DeterministicLeanChecker()

            wrong_worker = wrap_worker_outputs(
                fixture.action.envelope,
                sha256_digest(b"wrong-worker"),
                tuple((item.media_type, item.payload) for item in submission.outputs),
            )
            self.assertIs(
                checker.check(
                    fixture.action.envelope,
                    wrong_worker,
                    fixture.resolved,
                ).verdict,
                ResearchCheckVerdict.INVALID_CANDIDATE,
            )

            malformed = wrap_worker_outputs(
                fixture.action.envelope,
                deterministic_lean_worker_identity(),
                (
                    (LEAN_CHECK_OBSERVATION_MEDIA_TYPE, b"{}"),
                    (LEAN_STDOUT_MEDIA_TYPE, submission.outputs[1].payload),
                    (LEAN_STDERR_MEDIA_TYPE, submission.outputs[2].payload),
                ),
            )
            self.assertIs(
                checker.check(
                    fixture.action.envelope,
                    malformed,
                    fixture.resolved,
                ).verdict,
                ResearchCheckVerdict.INVALID_CANDIDATE,
            )

            changed_stdout = wrap_worker_outputs(
                fixture.action.envelope,
                deterministic_lean_worker_identity(),
                (
                    (
                        LEAN_CHECK_OBSERVATION_MEDIA_TYPE,
                        submission.outputs[0].payload,
                    ),
                    (
                        LEAN_STDOUT_MEDIA_TYPE,
                        submission.outputs[1].payload + b"noise\n",
                    ),
                    (LEAN_STDERR_MEDIA_TYPE, submission.outputs[2].payload),
                ),
            )
            self.assertIs(
                checker.check(
                    fixture.action.envelope,
                    changed_stdout,
                    fixture.resolved,
                ).verdict,
                ResearchCheckVerdict.INVALID_CANDIDATE,
            )

            missing_input = dict(fixture.resolved)
            missing_input.pop(fixture.goal.source_payload_digest)
            self.assertIs(
                checker.check(
                    fixture.action.envelope,
                    submission,
                    missing_input,
                ).verdict,
                ResearchCheckVerdict.INVALID_CANDIDATE,
            )

            wrong_shape = wrap_worker_outputs(
                fixture.action.envelope,
                deterministic_lean_worker_identity(),
                tuple(
                    (item.media_type, item.payload)
                    for item in reversed(submission.outputs)
                ),
            )
            self.assertIs(
                checker.check(
                    fixture.action.envelope,
                    wrong_shape,
                    fixture.resolved,
                ).verdict,
                ResearchCheckVerdict.INVALID_CANDIDATE,
            )

    def test_public_api_names_the_boundary_components(self) -> None:
        expected = {
            "DeterministicLeanAttemptExecutor",
            "DeterministicLeanChecker",
            "DeterministicLeanWorker",
            "build_lean_check_action",
            "build_lean_project_archive",
            "build_lean_source_archive",
            "extract_lean_project_archive",
            "resolved_lean_toolchain_digest",
        }
        self.assertTrue(expected.issubset(set(end_to_end_lean.__all__)))


if __name__ == "__main__":
    unittest.main()
