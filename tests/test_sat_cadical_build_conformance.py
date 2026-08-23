from __future__ import annotations

from dataclasses import asdict
import hashlib
import importlib.util
from io import BytesIO
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

from proofgraph.executor import LocalExecutor
from proofgraph.interfaces import ExecutionRequest
from proofgraph.sandbox import sandbox_capabilities
from proofgraph_sat.cadical import parse_cadical_result
from proofgraph_spiders.calibration import six_arm_length_two_instance
from proofgraph_spiders.graceful import verify_graceful_labeling
from proofgraph_spiders.independent import verify_graceful_labeling_independent
from proofgraph_spiders.sat_encoding import (
    build_graceful_spider_cnf,
    graceful_labeling_from_sat_model,
)


ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "sat_cadical"
BUILD_SCRIPT = PACK / "build_conformance.py"
BUILD_LOCK = PACK / "BUILD_CONFORMANCE_LOCK.json"
HEADER_LOCK = PACK / "TOOLCHAIN_HEADERS_LOCK.json"
RUN_LOCK = PACK / "RUN_CONFORMANCE_LOCK.json"
LAUNCHER_SOURCE = PACK / "limited_exec.c"
POSITIVE_LOCK = PACK / "POSITIVE_CONTROL_LOCK.json"
POSITIVE_RESULT = PACK / "fixtures" / "spider_s2x6.result"
LOCAL_REPORT = PACK / "LOCAL_BUILD_CONFORMANCE.json"

_SPEC = importlib.util.spec_from_file_location(
    "proofgraph_cadical_build_conformance", BUILD_SCRIPT
)
if _SPEC is None or _SPEC.loader is None:  # pragma: no cover - import invariant
    raise AssertionError("cannot load CaDiCaL build conformance module")
BUILD_CONFORMANCE = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = BUILD_CONFORMANCE
_SPEC.loader.exec_module(BUILD_CONFORMANCE)


def _sha256(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


class CadicalSourceBuildConformanceTests(unittest.TestCase):
    def test_lock_binds_source_tree_license_recipe_binary_and_toolchain(self) -> None:
        lock = json.loads(BUILD_LOCK.read_text(encoding="utf-8"))
        self.assertEqual(lock["schema_version"], 1)
        self.assertEqual(
            lock["authority"], "none-local-build-conformance-only"
        )
        source = lock["source_import"]
        self.assertEqual(source["profile"], "materialized-git-tree-sha1-v1")
        self.assertEqual(
            source["commit"], "c60730422e758ef1cebe7aeddf2dda31c996bf04"
        )
        self.assertEqual(
            source["expected_git_tree_sha1"],
            "git-tree-sha1:9630ba7aaccee77f6fec916e5babd6d1ccedd404",
        )
        self.assertEqual(source["expected_file_count"], 468)
        self.assertEqual(source["expected_payload_byte_count"], 3_641_715)
        self.assertEqual(
            source["expected_snapshot_sha256"],
            "sha256:d78959f98016e2c3ad49c3242308776403191230be48acfea37e3ef9faacd9cb",
        )
        self.assertFalse(source["git_metadata_required"])
        self.assertEqual(
            source["license_sha256"], _sha256((PACK / "LICENSE").read_bytes())
        )
        build = lock["build"]
        self.assertEqual(build["method"], "cadical-fixed-object-build-v1")
        self.assertEqual(build["command_count"], 95)
        self.assertEqual(build["library_cpp_count"], 91)
        self.assertEqual(
            build["upstream_configure_argv"],
            ["./configure", "--competition", "-static"],
        )
        self.assertEqual(
            build["upstream_make_argv"],
            ["make", "-C", "build", "-j1", "cadical"],
        )
        self.assertEqual(
            lock["output"]["binary_sha256"],
            "sha256:dee047a017f871d7bc2613f6977852e205d04e96f578ae0a2fa86e5c5d5a3eeb",
        )
        self.assertEqual(lock["output"]["binary_size"], 2_747_456)
        self.assertTrue(lock["output"]["static_elf_required"])
        self.assertFalse(
            lock["local_report"]["executor_build_receipt_complete"]
        )
        self.assertEqual(
            lock["local_report"]["producer_lock_sha256"],
            _sha256((PACK / "BUILD_LOCK.json").read_bytes()),
        )
        self.assertEqual(
            lock["toolchain"]["headers_lock_sha256"],
            _sha256(HEADER_LOCK.read_bytes()),
        )
        toolchain = lock["toolchain"]
        self.assertEqual(toolchain["component_count"], 39)
        self.assertEqual(len(toolchain["components"]), 39)
        self.assertTrue(toolchain["runtime_closure_complete"])
        self.assertFalse(toolchain["host_kernel_abi_bound"])

        headers = json.loads(HEADER_LOCK.read_text(encoding="utf-8"))
        self.assertEqual(headers["input_count"], 428)
        self.assertEqual(len(headers["inputs"]), 428)
        self.assertEqual(headers["total_bytes"], 5_843_283)

    @unittest.skipUnless(
        os.environ.get("PROOFGRAPH_RUN_CADICAL_TOOLCHAIN") == "1",
        "set PROOFGRAPH_RUN_CADICAL_TOOLCHAIN=1 for the exact host probe",
    )
    def test_opt_in_exact_host_toolchain_snapshot(self) -> None:
        # The lock deliberately includes host-global inputs such as
        # /etc/ld.so.cache.  Keep that exact reproduction probe fail-closed,
        # but do not make the normal repository gate depend on mutable host
        # package state.
        facts = BUILD_CONFORMANCE.verify_toolchain()

        self.assertEqual(facts["component_count"], 39)
        self.assertEqual(facts["header_input_count"], 428)
        self.assertEqual(facts["header_input_bytes"], 5_843_283)
        self.assertTrue(facts["runtime_closure_complete"])
        self.assertFalse(facts["host_kernel_abi_bound"])

    def test_materialized_tree_algorithm_matches_git_and_is_mutation_hostile(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="cadical-tree-algorithm-") as raw:
            root = Path(raw)
            (root / "plain").write_bytes(b"plain\n")
            executable = root / "run"
            executable.write_bytes(b"#!/bin/sh\nexit 0\n")
            executable.chmod(0o755)
            (root / "sub").mkdir()
            (root / "sub" / "value").write_bytes(b"42\n")
            os.symlink("../plain", root / "sub" / "link")
            subprocess.run(
                ["/usr/bin/git", "init", "-q", str(root)],
                check=True,
                capture_output=True,
                timeout=10,
            )
            subprocess.run(
                ["/usr/bin/git", "-C", str(root), "add", "-A"],
                check=True,
                capture_output=True,
                timeout=10,
            )
            expected = subprocess.run(
                ["/usr/bin/git", "-C", str(root), "write-tree"],
                check=True,
                capture_output=True,
                timeout=10,
            ).stdout.decode("ascii").strip()
            counters = BUILD_CONFORMANCE._TreeCounters()
            actual = BUILD_CONFORMANCE._scan_git_tree(
                root, counters, depth=0, root=True
            ).hex()
            self.assertEqual(actual, expected)
            self.assertEqual(counters.files, 4)
            self.assertEqual(counters.directories, 1)
            self.assertEqual(counters.executable_files, 1)
            self.assertEqual(counters.symlinks, 1)

            (root / "plain").write_bytes(b"changed\n")
            changed = BUILD_CONFORMANCE._TreeCounters()
            self.assertNotEqual(
                BUILD_CONFORMANCE._scan_git_tree(
                    root, changed, depth=0, root=True
                ).hex(),
                expected,
            )

    def test_bounded_json_is_parsed_from_its_hashed_descriptor_snapshot(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="cadical-json-snapshot-") as raw:
            lock = Path(raw) / "lock.json"
            lock.write_bytes(b'{"schema_version":1}\n')
            with mock.patch.object(
                Path,
                "read_bytes",
                side_effect=AssertionError("second path read is forbidden"),
            ):
                self.assertEqual(
                    BUILD_CONFORMANCE._load_json(lock),
                    {"schema_version": 1},
                )
            with self.assertRaisesRegex(
                BUILD_CONFORMANCE.ConformanceError, "byte cap"
            ):
                BUILD_CONFORMANCE._load_json(lock, maximum=4)

    def test_reproduction_uses_frozen_lock_header_and_binary_snapshots(
        self,
    ) -> None:
        build_lock = {"build": {"environment": {}, "command_plan_sha256": "x"}, "output": {}}
        header_lock = {"schema_version": 1}
        binary_payload = b"ELF snapshot"
        build_digest = _sha256(b"build snapshot")
        header_digest = _sha256(b"header snapshot")
        binary_digest = _sha256(binary_payload)
        facts = BUILD_CONFORMANCE.SourceTreeFacts(
            profile=BUILD_CONFORMANCE.SOURCE_IMPORT_PROFILE,
            git_tree_sha1="git-tree-sha1:" + "0" * 40,
            snapshot_sha256="sha256:" + "0" * 64,
            file_count=0,
            directory_count=0,
            payload_byte_count=0,
            regular_file_count=0,
            executable_file_count=0,
            symlink_count=0,
            git_metadata_ignored=False,
            license_sha256="sha256:" + "0" * 64,
        )
        with tempfile.TemporaryDirectory(prefix="cadical-frozen-identities-") as raw:
            source = Path(raw) / "source"
            source.mkdir()
            output = Path(raw) / "output"

            def materialize(
                _source: object,
                destination: Path,
                **kwargs: object,
            ) -> object:
                self.assertIs(kwargs.get("_build_lock"), build_lock)
                destination.mkdir()
                return facts

            with (
                mock.patch.object(
                    BUILD_CONFORMANCE,
                    "_read_build_lock_with_identity",
                    return_value=(build_lock, build_digest, 1),
                ),
                mock.patch.object(
                    BUILD_CONFORMANCE,
                    "_load_json_with_identity",
                    return_value=(header_lock, header_digest, 1),
                ),
                mock.patch.object(BUILD_CONFORMANCE, "inspect_source_tree"),
                mock.patch.object(
                    BUILD_CONFORMANCE,
                    "verify_toolchain",
                    return_value={"headers_lock_sha256": header_digest},
                ) as verify,
                mock.patch.object(
                    BUILD_CONFORMANCE,
                    "materialize_verified_source",
                    side_effect=materialize,
                ),
                mock.patch.object(
                    BUILD_CONFORMANCE, "_build_command_plan", return_value=[]
                ),
                mock.patch.object(
                    BUILD_CONFORMANCE,
                    "_read_regular_bytes",
                    return_value=(binary_payload, binary_digest, len(binary_payload)),
                ),
                mock.patch.object(
                    BUILD_CONFORMANCE,
                    "_inspect_static_elf",
                    return_value={"profile": "snapshot"},
                ),
                mock.patch.object(
                    BUILD_CONFORMANCE,
                    "_bounded_process_output",
                    side_effect=(b"version", b"build"),
                ),
            ):
                build_lock["output"] = {
                    "binary_sha256": binary_digest,
                    "binary_size": len(binary_payload),
                    "build_stdout": "build",
                    "static_elf_required": True,
                    "version_stdout": "version",
                }
                report = BUILD_CONFORMANCE.reproduce_local_build(source, output)
            self.assertEqual(report["build_lock_sha256"], build_digest)
            self.assertEqual(report["toolchain_headers_lock_sha256"], header_digest)
            self.assertEqual(report["binary"]["sha256"], binary_digest)
            verify.assert_called_once()
            self.assertIs(verify.call_args.kwargs["_build_lock"], build_lock)
            self.assertEqual(
                verify.call_args.kwargs["_header_snapshot"],
                (header_lock, header_digest, 1),
            )

    def test_copy_rejects_post_precheck_sparse_file_and_fifo_without_consuming(
        self,
    ) -> None:
        facts = BUILD_CONFORMANCE.SourceTreeFacts(
            profile=BUILD_CONFORMANCE.SOURCE_IMPORT_PROFILE,
            git_tree_sha1="git-tree-sha1:" + "0" * 40,
            snapshot_sha256="sha256:" + "0" * 64,
            file_count=1,
            directory_count=0,
            payload_byte_count=6,
            regular_file_count=1,
            executable_file_count=0,
            symlink_count=0,
            git_metadata_ignored=False,
            license_sha256="sha256:" + "0" * 64,
        )

        for mutation in ("sparse", "fifo"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(
                prefix="cadical-copy-mutation-"
            ) as raw:
                root = Path(raw)
                source = root / "source"
                source.mkdir()
                (source / "plain").write_bytes(b"plain\n")
                destination = root / "copy"

                def mutate_after_precheck(*_args: object, **_kwargs: object) -> object:
                    hostile = source / "00-hostile"
                    if mutation == "sparse":
                        descriptor = os.open(
                            hostile,
                            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC,
                            0o600,
                        )
                        try:
                            os.ftruncate(
                                descriptor,
                                BUILD_CONFORMANCE.MAX_SOURCE_FILE_BYTES + 1,
                            )
                        finally:
                            os.close(descriptor)
                    else:
                        os.mkfifo(hostile)
                    return facts

                with mock.patch.object(
                    BUILD_CONFORMANCE,
                    "inspect_source_tree",
                    side_effect=mutate_after_precheck,
                ):
                    with self.assertRaises(BUILD_CONFORMANCE.ConformanceError):
                        BUILD_CONFORMANCE.materialize_verified_source(
                            source, destination
                        )
                copied_hostile = destination / "00-hostile"
                self.assertFalse(copied_hostile.exists())
                self.assertFalse(copied_hostile.is_symlink())

    def test_descriptor_copy_preserves_bounded_regular_symlink_and_modes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cadical-copy-profile-") as raw:
            root = Path(raw)
            source = root / "source"
            source.mkdir()
            (source / "plain").write_bytes(b"plain\n")
            executable = source / "run"
            executable.write_bytes(b"#!/bin/sh\n")
            executable.chmod(0o755)
            (source / "sub").mkdir()
            os.symlink("../plain", source / "sub" / "link")
            destination = root / "copy"
            BUILD_CONFORMANCE._copy_materialized_tree(
                source, destination, root=True
            )
            self.assertEqual((destination / "plain").read_bytes(), b"plain\n")
            self.assertEqual(
                stat.S_IMODE((destination / "plain").stat().st_mode), 0o644
            )
            self.assertEqual(
                stat.S_IMODE((destination / "run").stat().st_mode), 0o755
            )
            self.assertEqual(os.readlink(destination / "sub" / "link"), "../plain")

    def test_exact_cached_source_tree_when_available(self) -> None:
        configured = os.environ.get("PROOFGRAPH_CADICAL_SOURCE")
        cached = Path(
            configured
            or "/tmp/proofgraph-cadical-build.MH7MFA/cadical"
        )
        if not (cached / ".git").is_dir():
            self.skipTest("the exact cached CaDiCaL Git checkout is unavailable")
        head = subprocess.run(
            ["/usr/bin/git", "-C", str(cached), "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            timeout=10,
        ).stdout.decode("ascii").strip()
        if head != "c60730422e758ef1cebe7aeddf2dda31c996bf04":
            self.skipTest("the cached checkout is not the locked commit")
        archive = subprocess.run(
            ["/usr/bin/git", "-C", str(cached), "archive", "HEAD"],
            check=True,
            capture_output=True,
            timeout=20,
        ).stdout
        with tempfile.TemporaryDirectory(prefix="cadical-source-import-") as raw:
            imported = Path(raw) / "source"
            imported.mkdir()
            with tarfile.open(fileobj=BytesIO(archive), mode="r:") as tar:
                tar.extractall(imported, filter="fully_trusted")
            facts = BUILD_CONFORMANCE.inspect_source_tree(imported)
            self.assertEqual(
                facts.git_tree_sha1,
                "git-tree-sha1:9630ba7aaccee77f6fec916e5babd6d1ccedd404",
            )
            self.assertEqual(facts.file_count, 468)
            self.assertEqual(facts.payload_byte_count, 3_641_715)
            self.assertEqual(
                facts.snapshot_sha256,
                "sha256:d78959f98016e2c3ad49c3242308776403191230be48acfea37e3ef9faacd9cb",
            )
            (imported / "README.md").write_bytes(b"mutation\n")
            with self.assertRaisesRegex(
                BUILD_CONFORMANCE.ConformanceError,
                "source import mismatch",
            ):
                BUILD_CONFORMANCE.inspect_source_tree(imported)

    def test_checked_local_report_is_exact_and_explicitly_not_a_receipt(self) -> None:
        report = json.loads(LOCAL_REPORT.read_text(encoding="utf-8"))
        self.assertEqual(
            report["report_type"],
            "proofgraph.cadical-local-build-conformance/1",
        )
        self.assertEqual(
            report["authority"], "none-local-build-conformance-only"
        )
        self.assertEqual(
            report["build_lock_sha256"], _sha256(BUILD_LOCK.read_bytes())
        )
        self.assertEqual(
            report["toolchain_headers_lock_sha256"],
            _sha256(HEADER_LOCK.read_bytes()),
        )
        self.assertEqual(
            report["binary"]["sha256"],
            "sha256:dee047a017f871d7bc2613f6977852e205d04e96f578ae0a2fa86e5c5d5a3eeb",
        )
        self.assertEqual(report["binary"]["size"], 2_747_456)
        self.assertFalse(report["binary"]["elf"]["has_dynamic_segment"])
        self.assertFalse(report["binary"]["elf"]["has_interpreter_segment"])
        controls = report["execution_controls"]
        self.assertEqual(
            controls,
            {
                "executor_receipt_issued": False,
                "filesystem_isolation_enforced": False,
                "network_isolation_enforced": False,
                "process_limit_enforced": False,
                "receipt_eligible": False,
                "runner": "standalone-local-no-shell-driver-v1",
            },
        )

    @unittest.skipUnless(
        os.environ.get("PROOFGRAPH_RUN_CADICAL_BUILD") == "1",
        "set PROOFGRAPH_RUN_CADICAL_BUILD=1 for the full offline rebuild",
    )
    def test_opt_in_full_offline_rebuild(self) -> None:
        source = os.environ.get("PROOFGRAPH_CADICAL_SOURCE")
        if source is None:
            self.fail("PROOFGRAPH_CADICAL_SOURCE must name a pristine source tree")
        with tempfile.TemporaryDirectory(prefix="cadical-build-parent-") as raw:
            output = Path(raw) / "build"
            report = BUILD_CONFORMANCE.reproduce_local_build(source, output)
        expected = json.loads(LOCAL_REPORT.read_text(encoding="utf-8"))
        self.assertEqual(report, expected)


class CadicalLimitedRunAndPositiveControlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._build = tempfile.TemporaryDirectory(prefix="cadical-limited-build-")
        cls.launcher = Path(cls._build.name) / "proofgraph-cadical-limited"
        cls.run_lock = json.loads(RUN_LOCK.read_text(encoding="utf-8"))
        argv = [
            str(ROOT / item)
            if item == "sat_cadical/limited_exec.c"
            else item
            for item in cls.run_lock["compiler"]["argv_before_output"]
        ]
        completed = subprocess.run(
            [*argv, "-o", str(cls.launcher)],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if completed.returncode != 0:
            raise AssertionError(completed.stdout + completed.stderr)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._build.cleanup()

    def test_launcher_source_toolchain_binary_license_and_contract_lock(self) -> None:
        lock = self.run_lock
        self.assertEqual(lock["schema_version"], 1)
        self.assertEqual(lock["authority"], "none-local-run-conformance-only")
        self.assertEqual(lock["source"]["sha256"], _sha256(LAUNCHER_SOURCE.read_bytes()))
        self.assertEqual(lock["source"]["size"], LAUNCHER_SOURCE.stat().st_size)
        self.assertEqual(
            lock["binary"]["expected_sha256"], _sha256(self.launcher.read_bytes())
        )
        self.assertEqual(lock["binary"]["expected_size"], self.launcher.stat().st_size)
        self.assertEqual(
            lock["license"]["sha256"],
            _sha256((PACK / "LAUNCHER_LICENSE").read_bytes()),
        )
        compiler = subprocess.run(
            [lock["compiler"]["path"], "--version"],
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(
            compiler.stdout.splitlines()[0],
            lock["compiler"]["version_first_line"],
        )
        self.assertEqual(lock["execution_contract"]["process_limit"], 1)
        self.assertEqual(lock["execution_contract"]["network_policy"], "disabled")
        self.assertEqual(
            lock["execution_contract"]["output_file_limit_bytes"],
            16 * 1024 * 1024,
        )
        self.assertFalse(
            lock["execution_contract"]["core_executor_integration_complete"]
        )
        source = LAUNCHER_SOURCE.read_text(encoding="utf-8")
        self.assertIn("set_limit(RLIMIT_FSIZE", source)
        self.assertIn("execve(solver", source)
        for forbidden in ("fork(", "system(", "popen(", "socket("):
            self.assertNotIn(forbidden, source)

    def test_launcher_rejects_usage_and_nonempty_output_without_writing(self) -> None:
        usage = subprocess.run(
            [str(self.launcher)],
            check=False,
            capture_output=True,
            timeout=5,
        )
        self.assertEqual(usage.returncode, 64)
        self.assertEqual(usage.stdout, b"")
        self.assertEqual(usage.stderr, b"")
        with tempfile.TemporaryDirectory(prefix="cadical-limited-input-") as raw:
            root = Path(raw)
            output = root / "output"
            output.mkdir()
            (output / "occupied").write_bytes(b"x")
            formula = root / "formula.cnf"
            formula.write_bytes(b"p cnf 0 0\n")
            rejected = subprocess.run(
                [
                    str(self.launcher),
                    "/bin/true",
                    str(formula),
                    str(output),
                    "model",
                ],
                check=False,
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(rejected.returncode, 66)
            self.assertEqual(rejected.stdout, b"")
            self.assertEqual(rejected.stderr, b"")
            self.assertEqual(tuple(path.name for path in output.iterdir()), ("occupied",))

    def test_launcher_rejects_compressed_suffix_shell_dispatch_surface(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cadical-compressed-input-") as raw:
            root = Path(raw)
            formula = root / "formula;touch-INJECTION.gz"
            formula.write_bytes(b"p cnf 0 0\n")
            output = root / "output"
            output.mkdir()
            rejected = subprocess.run(
                [
                    str(self.launcher),
                    "/bin/true",
                    str(formula),
                    str(output),
                    "model",
                ],
                check=False,
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(rejected.returncode, 66)
            self.assertEqual(rejected.stdout, b"")
            self.assertEqual(rejected.stderr, b"")
            self.assertFalse((root / "touch-INJECTION").exists())
            self.assertEqual(tuple(output.iterdir()), ())

    def test_positive_fixture_decodes_to_a_doubly_checked_graceful_labeling(
        self,
    ) -> None:
        lock = json.loads(POSITIVE_LOCK.read_text(encoding="utf-8"))
        self.assertEqual(
            lock["authority"],
            "none-local-positive-producer-conformance-only",
        )
        self.assertFalse(lock["invocation"]["partial_proof_retained"])
        self.assertFalse(lock["invocation"]["raw_proof_is_evidence"])
        instance = six_arm_length_two_instance()
        encoding, formula = build_graceful_spider_cnf(instance)
        result_payload = POSITIVE_RESULT.read_bytes()
        self.assertEqual(_sha256(instance.to_bytes()), lock["instance"]["instance_payload_sha256"])
        self.assertEqual(len(formula), lock["encoding"]["formula_size"])
        self.assertEqual(_sha256(formula), lock["encoding"]["formula_payload_sha256"])
        self.assertEqual(_sha256(encoding.to_bytes()), lock["encoding"]["encoding_payload_sha256"])
        self.assertEqual(len(result_payload), lock["model"]["result_size"])
        self.assertEqual(_sha256(result_payload), lock["model"]["result_sha256"])
        parsed = parse_cadical_result(formula, result_payload, exit_code=10)
        self.assertIsNotNone(parsed.model_certificate)
        assert parsed.model_certificate is not None
        model_payload = parsed.model_certificate.to_bytes()
        self.assertEqual(len(model_payload), lock["model"]["model_certificate_size"])
        self.assertEqual(_sha256(model_payload), lock["model"]["model_certificate_sha256"])
        labeling = graceful_labeling_from_sat_model(
            instance, encoding, formula, model_payload
        )
        self.assertEqual(list(labeling.vertex_labels), lock["labeling"]["vertex_labels"])
        self.assertEqual(_sha256(labeling.to_bytes()), lock["labeling"]["labeling_payload_sha256"])
        self.assertTrue(verify_graceful_labeling(instance, labeling))
        self.assertTrue(verify_graceful_labeling_independent(instance, labeling))
        self.assertFalse((PACK / "fixtures" / "spider_s2x6.raw.lrat").exists())

    def test_exact_positive_run_under_one_process_network_disabled_sandbox(
        self,
    ) -> None:
        capabilities = sandbox_capabilities()
        if not capabilities.filesystem_isolation or not capabilities.network_isolation:
            self.skipTest("Landlock and seccomp are required")
        configured = os.environ.get("PROOFGRAPH_CADICAL_BINARY")
        solver = Path(
            configured
            or "/tmp/proofgraph-cadical-build.MH7MFA/cadical/locked-env/cadical"
        )
        expected_solver_digest = json.loads(
            POSITIVE_LOCK.read_text(encoding="utf-8")
        )["solver_binary_sha256"]
        if not solver.is_file() or _sha256(solver.read_bytes()) != expected_solver_digest:
            self.skipTest("the exact locally reproduced CaDiCaL binary is unavailable")
        instance = six_arm_length_two_instance()
        _encoding, formula_payload = build_graceful_spider_cnf(instance)
        with tempfile.TemporaryDirectory(prefix="cadical-positive-sandbox-") as raw:
            root = Path(raw)
            work = root / "work"
            output = root / "output"
            work.mkdir()
            output.mkdir()
            formula = root / "formula.cnf"
            formula.write_bytes(formula_payload)
            request = ExecutionRequest(
                attempt_id="cadical-positive-control",
                node_spec_digest="sha256:" + "0" * 64,
                command=(
                    "cadical-limited",
                    str(solver),
                    str(formula),
                    str(output),
                    "model",
                ),
                input_paths=(solver, formula),
                output_directory=output,
                working_directory=work,
                environment={},
                timeout_seconds=30,
                memory_bytes=512 * 1024 * 1024,
                process_limit=1,
                network_policy="disabled",
            )
            result = LocalExecutor(
                executable_overrides={"cadical-limited": self.launcher}
            ).execute(request)
            # CaDiCaL's semantic SAT exit 10 is intentionally not rewritten to
            # generic process success by the authority-free launcher.
            self.assertEqual(result.exit_code, 10)
            self.assertEqual(result.exit_status, "failed")
            self.assertEqual(result.stdout, b"")
            self.assertEqual(result.stderr, b"")
            names = tuple(path.name for path in result.output_paths)
            self.assertEqual(names, ("result.txt", "stderr.log", "stdout.log"))
            self.assertEqual((output / "stderr.log").read_bytes(), b"")
            self.assertEqual((output / "stdout.log").read_bytes(), b"")
            self.assertEqual(
                (output / "result.txt").read_bytes(), POSITIVE_RESULT.read_bytes()
            )
            self.assertFalse((output / "raw.lrat").exists())


if __name__ == "__main__":
    unittest.main()
