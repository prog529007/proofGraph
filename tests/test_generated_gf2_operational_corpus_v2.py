from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT, ROOT / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from proofgraph.canonical import canonical_json_bytes, sha256_digest  # noqa: E402
from proofgraph.closure_v2 import closure_v2_implementation_digest  # noqa: E402
from proofgraph.models import ScopeRef  # noqa: E402
from proofgraph.reproduction_v3 import (  # noqa: E402
    reproduction_v3_issuer_implementation_digest,
)
from proofgraph.verification_reproducer_binding_v2 import (  # noqa: E402
    ReproducerExecutableBindingV2,
)
from proofgraph.verification_execution_v2 import (  # noqa: E402
    review_audit_result_bytes_v2,
    review_validator_result_bytes_v2,
)
from proofgraph.verification_operational_qualification_v2 import (  # noqa: E402
    OperationalQualificationCaseKindV2,
    OperationalQualificationCorpusBundleV2,
    OperationalQualificationV2Error,
    OperationalSemanticOutcomeV2,
    export_operational_qualification_corpus_input_archive_v2,
    import_operational_qualification_corpus_input_archive_v2,
    read_operational_qualification_corpus_input_archive_v2,
)
from tools.build_generated_gf2_operational_corpus_v2 import (  # noqa: E402
    APPROVAL_BLOCKERS,
    GeneratedGF2OperationalCorpusV2Error,
    NATIVE_DARWIN_ARM64_PROFILE_ID,
    QUALIFICATION_INPUT_STATUS,
    STATEMENT_INDEPENDENT_CAPABILITY,
    STATEMENT_PRIMARY_CAPABILITY,
    build_native_darwin_arm64_generated_gf2_positive_canary_inputs_v2,
    compose_generated_gf2_positive_operational_inputs_v2,
)
from tools.lock_generated_gf2_package import (  # noqa: E402
    AUDIT_CAPABILITY,
    CLOSURE_CAPABILITY,
    INDEPENDENT_CAPABILITY,
    PRIMARY_CAPABILITY,
)
from tools.validate_generated_gf2_artifact_v2 import (  # noqa: E402
    SOLUTION_KIND,
    STATEMENT_KIND,
    ValidationError,
    check_binding,
)


class GeneratedGF2OperationalCorpusV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.inputs = compose_generated_gf2_positive_operational_inputs_v2(
            repository_root=ROOT,
            python_executable=Path(sys.executable),
        )
        cls.corpus = cls.inputs.corpus_bundle.corpus
        cls.blobs = {
            item.payload_digest: item.payload
            for item in cls.inputs.corpus_bundle.blobs
        }
        cls.commands = {item.digest: item for item in cls.corpus.command_specs}
        cls.workflows = {item.digest: item for item in cls.corpus.workflow_specs}

    def _run_case(self, case):
        spec = self.commands[case.command_spec_digest]
        nonce = sha256_digest(case.case_digest.encode("ascii"))[7:]
        with tempfile.TemporaryDirectory(prefix="gf2-v2-validator-") as raw:
            work = Path(raw)
            for item in case.inputs:
                target = work / item.relative_path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(self.blobs[item.payload_digest])
            command = tuple(
                spec.input_layout[item[1:-1]]
                if item.startswith("{") and item.endswith("}")
                else item
                for item in spec.argv_template
            )
            command = (Path(sys.executable).resolve(strict=True).as_posix(), *command[1:])
            environment = {
                "HOME": raw,
                "LANG": "C",
                "LC_ALL": "C",
                "PATH": "",
                "PROOFGRAPH_RUN_NONCE": nonce,
                "PYTHONHASHSEED": "0",
                "TZ": "UTC",
            }
            completed = subprocess.run(
                command,
                cwd=work,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
        return spec, nonce, completed

    def test_decision_is_exact_and_authority_inert(self) -> None:
        self.assertIsNone(self.inputs.target_profile_id)
        self.assertIsNone(self.inputs.target_profile_version)
        self.assertEqual(self.inputs.authority_effect, "none")
        self.assertEqual(self.inputs.status, QUALIFICATION_INPUT_STATUS)
        self.assertEqual(self.inputs.approval_blockers, APPROVAL_BLOCKERS)
        self.assertEqual(self.inputs.python_implementation, sys.implementation.name)
        self.assertEqual(
            self.inputs.python_version,
            ".".join(str(item) for item in sys.version_info[:3]),
        )
        self.assertEqual(len(self.corpus.workflow_specs), 5)
        self.assertEqual(len(self.corpus.command_specs), 5)
        self.assertEqual(len(self.corpus.cases), 15)

    def test_darwin_arm64_target_name_is_attached_only_on_that_platform(self) -> None:
        if (
            self.inputs.python_system == "Darwin"
            and self.inputs.python_machine == "arm64"
        ):
            target = build_native_darwin_arm64_generated_gf2_positive_canary_inputs_v2(
                repository_root=ROOT,
                python_executable=Path(sys.executable),
                reproduction_toolchain_digest=(
                    self.inputs.reproduction_toolchain_digest
                ),
            )
            self.assertEqual(
                target.target_profile_id,
                NATIVE_DARWIN_ARM64_PROFILE_ID,
            )
            self.assertEqual(target.target_profile_version, 1)
        else:
            with self.assertRaises(GeneratedGF2OperationalCorpusV2Error):
                build_native_darwin_arm64_generated_gf2_positive_canary_inputs_v2(
                    repository_root=ROOT,
                    python_executable=Path(sys.executable),
                    reproduction_toolchain_digest=(
                        self.inputs.reproduction_toolchain_digest
                    ),
                )

    def test_cli_exclusively_publishes_the_inert_corpus_on_its_target(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gf2-v2-authoring-") as raw:
            output = Path(raw).resolve(strict=True) / "corpus-input.json"
            completed = subprocess.run(
                (
                    Path(sys.executable).resolve(strict=True).as_posix(),
                    (ROOT / "tools/build_generated_gf2_operational_corpus_v2.py").as_posix(),
                    "--output",
                    output.as_posix(),
                    "--runtime-toolchain-manifest-digest",
                    self.inputs.reproduction_toolchain_digest,
                ),
                cwd=ROOT,
                env={
                    "HOME": raw,
                    "LANG": "C",
                    "LC_ALL": "C",
                    "PATH": "",
                    "PYTHONHASHSEED": "0",
                    "PYTHONPATH": "src",
                    "TZ": "UTC",
                },
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            is_target = (
                self.inputs.python_system == "Darwin"
                and self.inputs.python_machine == "arm64"
            )
            if not is_target:
                self.assertNotEqual(completed.returncode, 0)
                self.assertFalse(output.exists())
                return
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(completed.stderr, b"")
            summary = json.loads(completed.stdout)
            archive = read_operational_qualification_corpus_input_archive_v2(output)
            self.assertEqual(output.stat().st_mode & 0o777, 0o400)
            self.assertEqual(
                summary["operational_corpus_input_archive_digest"],
                archive.archive_digest,
            )
            self.assertEqual(summary["authority_effect"], "none")

    def test_both_independent_checkers_accept_reject_and_fail_closed(self) -> None:
        observed_workflows: set[str] = set()
        for case in self.corpus.cases:
            spec, nonce, completed = self._run_case(case)
            observed_workflows.add(case.workflow_spec_digest)
            self.assertEqual(completed.returncode, case.expected_exit_code)
            if case.case_kind is OperationalQualificationCaseKindV2.MALFORMED_FAIL_CLOSED:
                self.assertEqual(completed.stdout, b"")
                self.assertTrue(completed.stderr.endswith(b"\n"))
                diagnostic = json.loads(completed.stderr)
                self.assertEqual(
                    diagnostic["record_type"],
                    (
                        "proofgraph.audit-process-rejection/1"
                        if spec.stage == "dependency_audit"
                        else "proofgraph.validator-process-rejection/1"
                    ),
                )
                self.assertIs(
                    case.expected_semantic_outcome,
                    OperationalSemanticOutcomeV2.PROCESS_REJECTED,
                )
                continue
            if spec.stage == "dependency_audit":
                semantic = review_audit_result_bytes_v2(
                    completed.stdout,
                    subject_digest=case.subject_digest,
                    stage=spec.stage,
                    run_nonce=nonce,
                )
            else:
                semantic = review_validator_result_bytes_v2(
                    completed.stdout,
                    subject_digest=case.subject_digest,
                    stage=spec.stage,
                    run_nonce=nonce,
                    final_stage=True,
                    protocol=spec.result_protocol,
                )
            expected = (
                case.case_kind is OperationalQualificationCaseKindV2.ACCEPTED
            )
            self.assertIs(semantic, expected)
            self.assertEqual(completed.stderr, b"")
        self.assertEqual(observed_workflows, set(self.workflows))

    def test_adapter_requires_a_fresh_nonce(self) -> None:
        accepted = next(
            item
            for item in self.corpus.cases
            if (
                item.case_kind is OperationalQualificationCaseKindV2.ACCEPTED
                and ".statement.primary." in item.case_id
            )
        )
        spec = self.commands[accepted.command_spec_digest]
        with tempfile.TemporaryDirectory(prefix="gf2-v2-no-nonce-") as raw:
            work = Path(raw)
            for item in accepted.inputs:
                (work / item.relative_path).write_bytes(self.blobs[item.payload_digest])
            command = tuple(
                spec.input_layout[item[1:-1]]
                if item.startswith("{") and item.endswith("}")
                else item
                for item in spec.argv_template
            )
            command = (Path(sys.executable).resolve(strict=True).as_posix(), *command[1:])
            completed = subprocess.run(
                command,
                cwd=work,
                env={"PATH": ""},
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(completed.stdout, b"")

    def test_adapter_statement_route_is_exact_and_fails_closed(self) -> None:
        accepted = next(
            item
            for item in self.corpus.cases
            if (
                item.case_kind is OperationalQualificationCaseKindV2.ACCEPTED
                and ".statement.primary." in item.case_id
            )
        )
        retained = {item.role: self.blobs[item.payload_digest] for item in accepted.inputs}
        statement = self.inputs.statement_artifact
        statement_bytes = retained["statement_envelope"]
        with tempfile.TemporaryDirectory(prefix="gf2-v2-statement-") as raw:
            checker = Path(raw) / "checker.py"
            checker.write_bytes(retained["certificate_checker"])
            subject, accepted_result = check_binding(
                checker.as_posix(),
                retained["problem_input"],
                statement_bytes,
                statement_bytes,
                retained["problem_input"],
                STATEMENT_KIND,
            )
            self.assertEqual(subject, statement.artifact_digest)
            self.assertTrue(accepted_result)
            assert statement.logical_scope is not None
            substituted_scope = ScopeRef(
                domain_pack_and_version=statement.logical_scope.domain_pack_and_version,
                normalized_scope_digest=sha256_digest(b"other-instance"),
                scope_payload=statement.logical_scope.scope_payload,
            )
            rebound = replace(
                statement,
                artifact_digest="",
                logical_scope=substituted_scope,
            ).with_digest()
            with self.assertRaises(ValidationError):
                check_binding(
                    checker.as_posix(),
                    retained["problem_input"],
                    statement_bytes,
                    canonical_json_bytes(rebound.to_dict()),
                    retained["problem_input"],
                    STATEMENT_KIND,
                )
            with self.assertRaises(ValidationError):
                check_binding(
                    checker.as_posix(),
                    retained["problem_input"],
                    statement_bytes + b"\n",
                    statement_bytes,
                    retained["problem_input"],
                    STATEMENT_KIND,
                )

    def test_logical_runner_has_one_separate_exact_launcher_identity(self) -> None:
        bindings = self.corpus.reproducer_executable_bindings
        self.assertIsNotNone(bindings)
        assert bindings is not None
        self.assertEqual(len(bindings), 1)
        self.assertEqual(
            {item.runner_digest for item in bindings},
            {item.runner_digest for item in self.corpus.validator_registry.reproducer_entries},
        )
        self.assertEqual(
            {item.runner_digest for item in bindings},
            {self.inputs.reproduction_runner_digest},
        )
        self.assertEqual(
            {item.executable_alias for item in bindings},
            {self.inputs.reproduction_runner_executable_alias},
        )
        self.assertEqual(
            {item.executable_digest for item in bindings},
            {self.inputs.reproduction_runner_executable_digest},
        )
        self.assertEqual(
            sha256_digest(self.inputs.reproduction_runner_executable_payload),
            self.inputs.reproduction_runner_executable_digest,
        )
        self.assertEqual(
            dict(self.corpus.reproduction_only_checker_bindings),
            {
                self.inputs.reproduction_runner_executable_alias:
                    self.inputs.reproduction_runner_executable_digest
            },
        )

    def test_successor_policy_closure_audit_and_reproduction_are_current(self) -> None:
        requirements = {
            item.artifact_kind: set(item.required_capabilities)
            for item in self.inputs.acceptance_policy.artifact_validation_requirements
        }
        self.assertEqual(
            requirements[STATEMENT_KIND],
            {STATEMENT_PRIMARY_CAPABILITY, STATEMENT_INDEPENDENT_CAPABILITY},
        )
        self.assertEqual(
            requirements[SOLUTION_KIND],
            {PRIMARY_CAPABILITY, INDEPENDENT_CAPABILITY},
        )
        entries = {
            item.capability: item
            for item in self.inputs.validator_registry.validator_entries
        }
        self.assertEqual(
            entries[CLOSURE_CAPABILITY].implementation_digest,
            closure_v2_implementation_digest(),
        )
        audit_workflow = next(
            item
            for item in self.corpus.workflow_specs
            if item.validator_digest == entries[AUDIT_CAPABILITY].validator_digest
        )
        self.assertEqual(
            audit_workflow.command_spec_digests,
            tuple(
                item.digest
                for item in self.corpus.command_specs
                if item.stage == "dependency_audit"
            ),
        )
        self.assertNotIn(
            entries[AUDIT_CAPABILITY].implementation_digest,
            self.corpus.authority_internal_validator_implementation_digests,
        )
        expected_commands = {
            item.level: item.command_digest
            for item in self.inputs.reproduction_commands
        }
        self.assertEqual(len(expected_commands), 2)
        for entry in self.inputs.validator_registry.reproducer_entries:
            self.assertEqual(
                entry.implementation_digest,
                reproduction_v3_issuer_implementation_digest(),
            )
            self.assertEqual(
                entry.toolchain_digest,
                self.inputs.reproduction_toolchain_digest,
            )
            self.assertEqual(
                entry.allowed_command_digests,
                (expected_commands[entry.level],),
            )

    def test_explicit_runner_binding_is_archive_stable_and_fail_closed(self) -> None:
        archive = export_operational_qualification_corpus_input_archive_v2(
            self.inputs.corpus_bundle
        )
        reopened = import_operational_qualification_corpus_input_archive_v2(archive)
        self.assertEqual(reopened.corpus, self.corpus)
        self.assertEqual(
            reopened.corpus.reproducer_executable_bindings,
            self.corpus.reproducer_executable_bindings,
        )
        bindings = self.corpus.reproducer_executable_bindings
        assert bindings is not None
        substituted = (
            ReproducerExecutableBindingV2(
                runner_digest=bindings[0].runner_digest,
                executable_alias=bindings[0].executable_alias,
                executable_digest=sha256_digest(b"substituted-python"),
            ),
            *bindings[1:],
        )
        with self.assertRaises(OperationalQualificationV2Error):
            replace(
                self.corpus,
                corpus_digest="",
                reproducer_executable_bindings=substituted,
            ).with_digest()

    def test_builder_does_not_modify_historical_package_files(self) -> None:
        package = ROOT / "problems" / "generated_gf2_campaign_calibration"

        def snapshot() -> dict[str, str]:
            return {
                path.relative_to(package).as_posix(): sha256_digest(path.read_bytes())
                for path in sorted(package.rglob("*"))
                if path.is_file() and "__pycache__" not in path.parts
            }

        before = snapshot()
        compose_generated_gf2_positive_operational_inputs_v2(
            repository_root=ROOT,
            python_executable=Path(sys.executable),
        )
        self.assertEqual(snapshot(), before)
        self.assertNotEqual(
            self.inputs.validator_registry.digest,
            self.inputs.source_validator_registry_digest,
        )
        self.assertNotEqual(
            self.inputs.acceptance_policy.digest,
            self.inputs.source_acceptance_policy_digest,
        )
        self.assertNotEqual(
            self.inputs.problem_manifest_digest,
            self.inputs.source_problem_manifest_digest,
        )
        self.assertEqual(
            self.inputs.problem_manifest.acceptance_policy_digest,
            self.inputs.acceptance_policy.digest,
        )
        self.assertEqual(
            self.inputs.statement_artifact.problem_version,
            self.inputs.problem_manifest.version,
        )
        # The operator README links to the retained implementation record;
        # historical calibration authority must remain documented there.
        record_path = "docs/history/README_IMPLEMENTATION_RECORD_2026-09-04.md"
        self.assertIn(record_path, (ROOT / "README.md").read_text("utf-8"))
        record = (ROOT / record_path).read_text("utf-8")
        self.assertIn("generated GF(2)", record)
        self.assertIn("PREAPPROVAL", record)


if __name__ == "__main__":
    unittest.main()
