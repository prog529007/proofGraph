from __future__ import annotations

from dataclasses import fields
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

from proofgraph.bundle import (
    BundleCommand,
    BundleFile,
    ReproductionBundleManifest,
    build_bundle,
    current_platform_constraints,
    verify_bundle,
)
from proofgraph.campaign import BoundedLocalCampaignExecutor
from proofgraph.canonical import SchemaValidationError, sha256_digest
from proofgraph.models import (
    AcceptancePolicy,
    ClaimStatus,
    ClosureRouteSubject,
    NativeDecidePolicy,
    ReproducerEntry,
    ReproductionExecutionRecord,
    ReproductionLevel,
    ReproductionRecord,
    ScopeRef,
    TrustClassification,
    ValidatorRegistry,
)
from proofgraph.policy import require_reproduction_eligible
from proofgraph.reproduction import (
    ReproductionExecutionSnapshot,
    reproduction_runner_implementation_digest,
)
from proofgraph.reproduction_v2 import (
    BundleCommandV2,
    ReproductionExecutionErrorV2,
    ReproductionExecutionSnapshotV2,
    ReproductionIssuanceV2,
    ReproductionOutputSpecV2,
    _ISSUER_SOURCE_NAMES,
    _require_closed_local_imports_v2,
    canonical_reproduction_output_manifest_v2,
    replay_and_resolve_v2,
    reproduction_v2_runner_implementation_digest,
    require_reproduction_v2_eligible,
    run_and_issue_reproduction_v2,
)
from proofgraph.runtime import RuntimeWorkspace
from proofgraph.sandbox import sandbox_capabilities
from tests.historical_source_test_support import require_frozen_v1_receipt_runtime


ROOT = Path(__file__).resolve().parents[1]
TIMESTAMP = "2026-08-16T12:00:00Z"
EXPECTED_STDOUT = b"s UNSATISFIABLE\n"
EXPECTED_OUTPUT = b"exact-lrat"


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


SUCCESS_SCRIPT = (
    b"from pathlib import Path\n"
    b"import sys\n"
    b"Path(sys.argv[1]).write_bytes(b'exact-lrat')\n"
    b"sys.stdout.buffer.write(b's UNSATISFIABLE\\n')\n"
    b"raise SystemExit(20)\n"
)


class ReproductionV2Fixture(unittest.TestCase):
    def setUp(self) -> None:
        capabilities = sandbox_capabilities()
        if not capabilities.filesystem_isolation or not capabilities.network_isolation:
            self.skipTest("Landlock and seccomp are required")
        self.python = Path(sys.executable).resolve(strict=True)
        self.python_digest = sha256_digest(self.python.read_bytes())

    def context(
        self,
        *,
        script: bytes = SUCCESS_SCRIPT,
        expected_stdout: bytes = EXPECTED_STDOUT,
        expected_stderr: bytes = b"",
        expected_output: bytes = EXPECTED_OUTPUT,
        expected_exit_code: int = 20,
        executable_digest: str | None = None,
        implementation_digest: str | None = None,
        provenance_digest: str | None = None,
        v2_argv: tuple[str, ...] | None = None,
        carrier_argv: tuple[str, ...] | None = None,
        timeout_seconds: int = 3,
        max_output_file_bytes: int = 1024,
        max_aggregate_output_bytes: int = 1024,
        max_output_entries: int = 1,
        extra_same_level_carrier: bool = False,
    ) -> dict[str, object]:
        selected_executable_digest = (
            self.python_digest if executable_digest is None else executable_digest
        )
        selected_v2_argv = v2_argv or (
            "sealed-python",
            "-I",
            "-S",
            "check.py",
            "{output:proof}",
        )
        selected_carrier_argv = carrier_argv or selected_v2_argv
        carrier = BundleCommand.create(
            level=ReproductionLevel.BUILD_REPRODUCTION,
            argv=selected_carrier_argv,
            executable_digest=selected_executable_digest,
            expected_exit_code=expected_exit_code,
            timeout_seconds=timeout_seconds,
            memory_bytes=128 * 1024 * 1024,
            process_limit=1,
        )
        output = ReproductionOutputSpecV2(
            role="proof",
            relative_path="candidate.lrat",
            media_type="application/vnd.proofgraph.lrat",
            size_bytes=len(expected_output),
            payload_digest=sha256_digest(expected_output),
        )
        command = BundleCommandV2.create(
            level=ReproductionLevel.BUILD_REPRODUCTION,
            carrier_command_digest=carrier.command_digest,
            executable_alias="sealed-python",
            executable_digest=selected_executable_digest,
            argv_template=selected_v2_argv,
            environment={},
            expected_exit_code=expected_exit_code,
            expected_stdout_digest=sha256_digest(expected_stdout),
            expected_stderr_digest=sha256_digest(expected_stderr),
            outputs=(output,),
            timeout_seconds=timeout_seconds,
            memory_bytes=128 * 1024 * 1024,
            process_limit=1,
            max_stdout_bytes=128,
            max_stderr_bytes=128,
            max_output_file_bytes=max_output_file_bytes,
            max_aggregate_output_bytes=max_aggregate_output_bytes,
            max_output_entries=max_output_entries,
        )
        entry = ReproducerEntry(
            level=command.level,
            runner_digest=digest("v2-runner"),
            allowed_command_digests=(command.command_digest,),
            implementation_digest=(
                reproduction_v2_runner_implementation_digest()
                if implementation_digest is None
                else implementation_digest
            ),
            toolchain_digest=digest("v2-toolchain"),
        )
        registry = ValidatorRegistry(
            validator_entries=(), reproducer_entries=(entry,)
        ).with_digest()
        policy = AcceptancePolicy(
            version="reproduction-v2-test",
            validator_registry_digest=registry.digest,
            required_validation_capabilities=(),
            artifact_validation_requirements=(),
            minimum_trust_classification=TrustClassification.UNVERIFIED,
            allowed_axioms=(),
            native_decide=NativeDecidePolicy.FORBIDDEN,
            lean_version="not-used",
            mathlib_revision="not-used",
            result_verification_required=False,
            build_reproduction_required=True,
            independent_second_check_required=False,
        ).with_digest()
        problem_manifest_digest = digest("v2-problem-manifest")
        route = ClosureRouteSubject(
            problem_manifest_digest=problem_manifest_digest,
            claim_digest=digest("v2-claim"),
            logical_scope=ScopeRef(
                domain_pack_and_version="test.reproduction-v2@1",
                normalized_scope_digest=digest("v2-scope"),
                scope_payload={"pigeonholes": 5, "holes": 4},
            ),
            derived_status=ClaimStatus.DISPROVED,
            supporting_edge_digest=digest("v2-edge"),
            dependency_closure_digest=digest("v2-dependency"),
            acceptance_policy_digest=policy.digest,
            closure_validator_digest=digest("v2-closure-validator"),
        ).with_digest()
        declared = BundleFile.from_bytes(
            path="check.py", payload=script, media_type="text/x-python"
        )
        commands = (carrier,)
        if extra_same_level_carrier:
            extra = BundleCommand.create(
                level=carrier.level,
                argv=("sealed-python", "-c", "raise SystemExit(20)"),
                executable_digest=selected_executable_digest,
                expected_exit_code=20,
                timeout_seconds=timeout_seconds,
                memory_bytes=128 * 1024 * 1024,
                process_limit=1,
            )
            commands = tuple(
                sorted((carrier, extra), key=lambda item: item.command_digest)
            )
        manifest = ReproductionBundleManifest(
            subject_digest=route.digest,
            problem_id="test.reproduction-v2",
            problem_version="1",
            problem_manifest_digest=problem_manifest_digest,
            problem_specification_hash=digest("v2-problem-specification"),
            acceptance_policy_digest=policy.digest,
            toolchain_digest=entry.toolchain_digest,
            required_platform=current_platform_constraints(),
            files=(declared,),
            commands=commands,
            provenance={
                "reproduction_command_v2_digest": (
                    command.command_digest
                    if provenance_digest is None
                    else provenance_digest
                )
            },
            citation={"title": "bounded reproduction-v2 test"},
            license={"spdx": "MIT"},
        ).with_digest()
        archive = build_bundle(manifest, {"check.py": script})
        return {
            "archive": archive,
            "bundle": verify_bundle(archive),
            "carrier": carrier,
            "command": command,
            "entry": entry,
            "registry": registry,
            "policy": policy,
            "problem_manifest_digest": problem_manifest_digest,
            "route": route,
        }

    def executor(self, context: dict[str, object]) -> BoundedLocalCampaignExecutor:
        command = context["command"]
        assert isinstance(command, BundleCommandV2)
        return BoundedLocalCampaignExecutor(
            max_stdout_bytes=command.max_stdout_bytes,
            max_stderr_bytes=command.max_stderr_bytes,
            max_output_file_bytes=command.max_output_file_bytes,
            max_aggregate_output_bytes=command.max_aggregate_output_bytes,
            max_output_entries=command.max_output_entries,
            external_executables={"sealed-python": self.python},
        )

    def issue(
        self,
        root: Path,
        context: dict[str, object],
        *,
        executor: BoundedLocalCampaignExecutor | None = None,
    ) -> ReproductionIssuanceV2:
        return run_and_issue_reproduction_v2(
            bundle=context["archive"],
            command=context["command"],
            route_subject=context["route"],
            problem_manifest_digest=context["problem_manifest_digest"],
            policy=context["policy"],
            registry=context["registry"],
            entry=context["entry"],
            output_directory=root / "output",
            timestamp=TIMESTAMP,
            executor=self.executor(context) if executor is None else executor,
        )


class ReproductionV2Tests(ReproductionV2Fixture):
    def test_semantic_exit_twenty_issues_exact_existing_records(self) -> None:
        context = self.context()
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            issuance = self.issue(root, context)
            self.assertIs(type(issuance.reproduction_record), ReproductionRecord)
            self.assertIs(type(issuance.execution_record), ReproductionExecutionRecord)
            self.assertEqual(issuance.reproduction_record.result, "passed")
            self.assertEqual(issuance.reproduction_record.exit_code, 20)
            self.assertEqual(issuance.execution_record.exit_code, 20)
            self.assertEqual(issuance.execution_record.exit_status, "failed")
            self.assertEqual(issuance.stdout, EXPECTED_STDOUT)
            self.assertEqual(issuance.stderr, b"")
            self.assertEqual(issuance.output_items, (("proof", EXPECTED_OUTPUT),))
            self.assertEqual(
                (root / "output" / "candidate.lrat").read_bytes(), EXPECTED_OUTPUT
            )
            output_manifest = json.loads(
                canonical_reproduction_output_manifest_v2(
                    issuance.command.outputs, issuance.output_items
                )
            )
            self.assertEqual(
                output_manifest["outputs"][0]["media_type"],
                "application/vnd.proofgraph.lrat",
            )
            self.assertEqual(
                issuance.execution_record.output_manifest_digest,
                sha256_digest(
                    canonical_reproduction_output_manifest_v2(
                        issuance.command.outputs, issuance.output_items
                    )
                ),
            )
            snapshot = issuance.snapshot()
            selected = require_reproduction_v2_eligible(
                issuance.reproduction_record,
                route_subject=context["route"],
                problem_manifest_digest=context["problem_manifest_digest"],
                bundle=context["bundle"],
                command=context["command"],
                policy=context["policy"],
                registry=context["registry"],
                execution_resolver=snapshot,
            )
            self.assertEqual(selected, context["entry"])
            self.assertEqual(
                snapshot.lookup(issuance.reproduction_record.digest),
                issuance.execution_record,
            )
            self.assertNotIsInstance(snapshot, ReproductionExecutionSnapshot)
            with self.assertRaisesRegex(Exception, "exit successfully"):
                require_reproduction_eligible(
                    issuance.reproduction_record,
                    route_subject=context["route"],
                    problem_manifest_digest=context["problem_manifest_digest"],
                    bundle=context["bundle"],
                    policy=context["policy"],
                    registry=context["registry"],
                    execution_resolver=snapshot,
                )

    def test_durable_runtime_reopen_and_fresh_replay(self) -> None:
        context = self.context()
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            issuance = self.issue(root / "first", context)
            runtime_root = root / "runtime"
            with RuntimeWorkspace(runtime_root) as workspace:
                workspace.persist_typed_record(issuance.reproduction_record)
                workspace.persist_typed_record(issuance.execution_record)
                workspace.validate_integrity()
            with RuntimeWorkspace(runtime_root) as reopened:
                reopened.validate_integrity()
                record = reopened.load_typed_record(
                    issuance.reproduction_record.digest,
                    expected_type=ReproductionRecord,
                )
                receipt = reopened.load_typed_record(
                    issuance.execution_record.digest,
                    expected_type=ReproductionExecutionRecord,
                )
            self.assertEqual(record, issuance.reproduction_record)
            self.assertEqual(receipt, issuance.execution_record)
            snapshot = replay_and_resolve_v2(
                record,
                receipt,
                bundle=context["archive"],
                command=context["command"],
                route_subject=context["route"],
                problem_manifest_digest=context["problem_manifest_digest"],
                policy=context["policy"],
                registry=context["registry"],
                entry=context["entry"],
                output_directory=root / "replay" / "output",
                executor=self.executor(context),
            )
            self.assertEqual(snapshot.lookup(record.digest), receipt)
            self.assertEqual(
                require_reproduction_v2_eligible(
                    record,
                    route_subject=context["route"],
                    problem_manifest_digest=context["problem_manifest_digest"],
                    bundle=context["bundle"],
                    command=context["command"],
                    policy=context["policy"],
                    registry=context["registry"],
                    execution_resolver=snapshot,
                ),
                context["entry"],
            )

    def test_wrong_exit_signal_timeout_and_channel_drift_fail_closed(self) -> None:
        scripts = {
            "wrong-exit": (
                b"from pathlib import Path\nimport sys\n"
                b"Path(sys.argv[1]).write_bytes(b'exact-lrat')\n"
                b"sys.stdout.buffer.write(b's UNSATISFIABLE\\n')\n"
                b"raise SystemExit(19)\n"
            ),
            "signal": (
                b"import os,signal,sys\n"
                b"os.kill(os.getpid(), signal.SIGTERM)\n"
            ),
            "timeout": b"while True:\n    pass\n",
            "stderr": (
                b"from pathlib import Path\nimport sys\n"
                b"Path(sys.argv[1]).write_bytes(b'exact-lrat')\n"
                b"sys.stdout.buffer.write(b's UNSATISFIABLE\\n')\n"
                b"sys.stderr.buffer.write(b'unexpected')\n"
                b"raise SystemExit(20)\n"
            ),
            "stdout-overflow": (
                b"from pathlib import Path\nimport sys\n"
                b"Path(sys.argv[1]).write_bytes(b'exact-lrat')\n"
                b"sys.stdout.buffer.write(b'x'*256)\n"
                b"raise SystemExit(20)\n"
            ),
            "stderr-overflow": (
                b"from pathlib import Path\nimport sys\n"
                b"Path(sys.argv[1]).write_bytes(b'exact-lrat')\n"
                b"sys.stdout.buffer.write(b's UNSATISFIABLE\\n')\n"
                b"sys.stderr.buffer.write(b'x'*256)\n"
                b"raise SystemExit(20)\n"
            ),
        }
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            for label, script in scripts.items():
                with self.subTest(label=label):
                    context = self.context(
                        script=script,
                        timeout_seconds=1 if label == "timeout" else 3,
                    )
                    with self.assertRaises(ReproductionExecutionErrorV2):
                        self.issue(root / label, context)
        wrong_stdout = self.context(expected_stdout=b"another channel\n")
        with tempfile.TemporaryDirectory() as raw, self.assertRaises(
            ReproductionExecutionErrorV2
        ):
            self.issue(Path(raw), wrong_stdout)

    def test_missing_extra_symlink_special_oversize_and_digest_drift_fail(self) -> None:
        scripts = {
            "missing": (
                b"import sys\n"
                b"sys.stdout.buffer.write(b's UNSATISFIABLE\\n')\n"
                b"raise SystemExit(20)\n"
            ),
            "extra": (
                b"from pathlib import Path\nimport os,sys\n"
                b"out=Path(sys.argv[1]);out.write_bytes(b'exact-lrat')\n"
                b"(out.parent/'extra.bin').write_bytes(b'x')\n"
                b"sys.stdout.buffer.write(b's UNSATISFIABLE\\n')\n"
                b"raise SystemExit(20)\n"
            ),
            "symlink": (
                b"from pathlib import Path\nimport os,sys\n"
                b"Path(sys.argv[1]).symlink_to('missing-target')\n"
                b"sys.stdout.buffer.write(b's UNSATISFIABLE\\n')\n"
                b"raise SystemExit(20)\n"
            ),
            "special": (
                b"import os,sys\n"
                b"os.mkfifo(sys.argv[1])\n"
                b"sys.stdout.buffer.write(b's UNSATISFIABLE\\n')\n"
                b"raise SystemExit(20)\n"
            ),
            "oversize": (
                b"from pathlib import Path\nimport sys\n"
                b"Path(sys.argv[1]).write_bytes(b'x'*2048)\n"
                b"sys.stdout.buffer.write(b's UNSATISFIABLE\\n')\n"
                b"raise SystemExit(20)\n"
            ),
            "digest": (
                b"from pathlib import Path\nimport sys\n"
                b"Path(sys.argv[1]).write_bytes(b'wrong-lrat')\n"
                b"sys.stdout.buffer.write(b's UNSATISFIABLE\\n')\n"
                b"raise SystemExit(20)\n"
            ),
        }
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            for label, script in scripts.items():
                with self.subTest(label=label):
                    context = self.context(script=script)
                    with self.assertRaises(ReproductionExecutionErrorV2):
                        self.issue(root / label, context)

    def test_registry_carrier_provenance_and_executable_substitution_fail(self) -> None:
        contexts = {
            "registry": self.context(implementation_digest=digest("substituted")),
            "provenance": self.context(provenance_digest=digest("other-command")),
            "carrier": self.context(
                carrier_argv=(
                    "sealed-python",
                    "-I",
                    "-S",
                    "check.py",
                    "ignored",
                    "{output:proof}",
                )
            ),
            "extra-carrier": self.context(extra_same_level_carrier=True),
            "executable": self.context(executable_digest=digest("not-python")),
        }
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            for label, context in contexts.items():
                with self.subTest(label=label), self.assertRaises(
                    ReproductionExecutionErrorV2
                ):
                    self.issue(root / label, context)

    def test_model_rejects_embedded_unknown_duplicate_and_unsafe_bindings(self) -> None:
        context = self.context()
        command = context["command"]
        assert isinstance(command, BundleCommandV2)
        carrier = context["carrier"]
        assert isinstance(carrier, BundleCommand)
        base = command.to_dict()

        malformed = dict(base)
        malformed["argv_template"] = [
            "sealed-python",
            "check.py",
            "prefix{output:proof}suffix",
        ]
        malformed["command_digest"] = digest("irrelevant")
        with self.assertRaisesRegex(SchemaValidationError, "unknown placeholder"):
            BundleCommandV2.from_dict(malformed)

        malformed = dict(base)
        malformed["argv_template"] = [
            "sealed-python",
            "check.py",
            "{output:proof}",
            "{output:proof}",
        ]
        malformed["command_digest"] = digest("irrelevant")
        with self.assertRaisesRegex(SchemaValidationError, "exactly once"):
            BundleCommandV2.from_dict(malformed)

        malformed = dict(base)
        malformed["expected_exit_code"] = True
        malformed["command_digest"] = digest("irrelevant")
        with self.assertRaises(SchemaValidationError):
            BundleCommandV2.from_dict(malformed)

        malformed = dict(base)
        malformed["environment"] = {"PROOFGRAPH_OUTPUT_DIR": "/tmp/escape"}
        malformed["command_digest"] = digest("irrelevant")
        with self.assertRaisesRegex(SchemaValidationError, "fixed bindings"):
            BundleCommandV2.from_dict(malformed)

        first = ReproductionOutputSpecV2(
            role="a",
            relative_path="same.bin",
            media_type="application/octet-stream",
            size_bytes=1,
            payload_digest=digest("a"),
        )
        second = ReproductionOutputSpecV2(
            role="b",
            relative_path="same.bin",
            media_type="application/octet-stream",
            size_bytes=1,
            payload_digest=digest("b"),
        )
        with self.assertRaisesRegex(SchemaValidationError, "unique relative paths"):
            BundleCommandV2.create(
                level=command.level,
                carrier_command_digest=carrier.command_digest,
                executable_alias="sealed-python",
                executable_digest=self.python_digest,
                argv_template=(
                    "sealed-python",
                    "{output:a}",
                    "{output:b}",
                ),
                environment={},
                expected_exit_code=20,
                expected_stdout_digest=sha256_digest(b""),
                expected_stderr_digest=sha256_digest(b""),
                outputs=(first, second),
            )

    def test_exact_executor_subclass_fabrication_and_preexisting_output_fail(self) -> None:
        class ExecutorSubclass(BoundedLocalCampaignExecutor):
            pass

        context = self.context()
        command = context["command"]
        assert isinstance(command, BundleCommandV2)
        subclass = ExecutorSubclass(
            max_stdout_bytes=command.max_stdout_bytes,
            max_stderr_bytes=command.max_stderr_bytes,
            max_output_file_bytes=command.max_output_file_bytes,
            max_aggregate_output_bytes=command.max_aggregate_output_bytes,
            max_output_entries=command.max_output_entries,
            external_executables={"sealed-python": self.python},
        )
        with tempfile.TemporaryDirectory() as raw, self.assertRaisesRegex(
            ReproductionExecutionErrorV2, "exact bounded executor"
        ):
            self.issue(Path(raw), context, executor=subclass)

        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            output = root / "output"
            output.mkdir()
            (output / "sentinel").write_bytes(b"preserve")
            with self.assertRaisesRegex(
                ReproductionExecutionErrorV2, "start empty"
            ):
                self.issue(root, context)
            self.assertEqual((output / "sentinel").read_bytes(), b"preserve")

        with tempfile.TemporaryDirectory() as raw:
            issuance = self.issue(Path(raw), context)
        kwargs = {
            field.name: getattr(issuance, field.name)
            for field in fields(ReproductionIssuanceV2)
            if field.name != "_seal"
        }
        kwargs["_factory_token"] = object()
        with self.assertRaisesRegex(TypeError, "verified bounded run"):
            ReproductionIssuanceV2(**kwargs)
        with self.assertRaisesRegex(TypeError, "verified issuances"):
            ReproductionExecutionSnapshotV2(
                _factory_token=object(), issuances_by_record={}
            )
        with self.assertRaisesRegex(
            ReproductionExecutionErrorV2, "exactly one receipt"
        ):
            ReproductionExecutionSnapshotV2.from_issuances((issuance, issuance))

    def test_import_closure_guard_catches_scheduler_and_direct_core_omissions(self) -> None:
        _require_closed_local_imports_v2()
        without_init = tuple(
            name for name in _ISSUER_SOURCE_NAMES if name != "__init__.py"
        )
        with self.assertRaisesRegex(
            ReproductionExecutionErrorV2, r"omits __init__\.py"
        ):
            _require_closed_local_imports_v2(without_init)
        without_scheduler = tuple(
            name for name in _ISSUER_SOURCE_NAMES if name != "scheduler.py"
        )
        with self.assertRaisesRegex(
            ReproductionExecutionErrorV2, r"scheduler\.py imported by campaign\.py"
        ):
            _require_closed_local_imports_v2(without_scheduler)
        without_bundle = tuple(
            name for name in _ISSUER_SOURCE_NAMES if name != "bundle.py"
        )
        with self.assertRaisesRegex(
            ReproductionExecutionErrorV2,
            r"bundle\.py imported by .*reproduction_v2\.py",
        ):
            _require_closed_local_imports_v2(without_bundle)

        with tempfile.TemporaryDirectory() as raw:
            copied_root = Path(raw) / "proofgraph"
            shutil.copytree(ROOT / "src" / "proofgraph", copied_root)
            init_path = copied_root / "__init__.py"
            init_path.write_bytes(
                init_path.read_bytes() + b"\nfrom . import observation\n"
            )
            with self.assertRaisesRegex(
                ReproductionExecutionErrorV2,
                r"observation\.py imported by __init__\.py",
            ):
                _require_closed_local_imports_v2(
                    _ISSUER_SOURCE_NAMES, module_root=copied_root
                )

    def test_v1_core_bytes_and_execution_fixture_are_unchanged(self) -> None:
        require_frozen_v1_receipt_runtime(self)
        expected_files = {
            "src/proofgraph/bundle.py": "588517a9c0231f0958e706610382a23437bb451d9251e29fe235b3ca066ec879",
            "src/proofgraph/reproduction.py": "ac4cae0dcc4c92172183a6b4dff10164332221339c2346caf484032a58a27c31",
            "src/proofgraph/models.py": "7c901ee74c54e847c6952ae21f232518f302c56bcefcee0177682fe4823cc28f",
            "src/proofgraph/policy.py": "3b1cff8f83cf5f56cff3f38e181b81cc204b1841af77f05df2ed32e6f24ee692",
            "src/proofgraph/closure.py": "b5a4ef793ea6172b82ee44df94aabca74ed6507c8f3c724d3ba7e9d5638f8b94",
            "src/proofgraph/runtime.py": "48384885b71c0ea8ea117318924b05ac8d280f6bb0f4362791b34c7e1446f975",
        }
        for relative, expected in expected_files.items():
            self.assertEqual(
                sha256_digest((ROOT / relative).read_bytes()), f"sha256:{expected}"
            )
        self.assertEqual(
            reproduction_runner_implementation_digest(),
            "sha256:0006b0ad659a32e5c306d40ff74ea63bcc543900a8f04bc664376444c67c9785",
        )

        from tests.test_reproduction_execution import ReproductionAuthorityFixture

        fixture = ReproductionAuthorityFixture(methodName="runTest")
        fixture.setUp()
        context = fixture.context()
        with tempfile.TemporaryDirectory() as raw:
            issuance = fixture.issue(Path(raw), context)
        self.assertEqual(
            issuance.reproduction_record.digest,
            "sha256:847700a38b9b38655e9e26509e5fc32d1bf8ddd933d6b31cefd1e76abab42e5b",
        )
        self.assertEqual(
            issuance.execution_record.digest,
            "sha256:f07e609a1718ce9a7d44a0b329a5db5b812adb40f1443b69f48cfbb39e8b886d",
        )
        self.assertEqual(
            issuance.reproduction_record.log_digest,
            "sha256:c5b3bcf2c6154bfe9c32f071c78f0dcf3037dec5580430eec00bba6f9ebf4c75",
        )


if __name__ == "__main__":
    unittest.main()
