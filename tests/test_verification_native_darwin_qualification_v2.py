from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.executor_darwin_v2 import (
    NativeDarwinCapabilityReportV2,
    NativeDarwinExecutableBindingV2,
    NativeDarwinExecutorV2Arm64,
    NativeDarwinExecutorV2Policy,
    NativeDarwinExecutorV2X86_64,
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
from proofgraph.verification_execution_v2 import (
    VALIDATOR_RESULT_RECORD_V2,
    VERIFICATION_EXECUTION_GENERATION_V2,
)
from proofgraph.verification_native_darwin_deployment_v2 import (
    NativeDarwinDeploymentReviewConclusionV2,
    NativeDarwinRuntimeClosureBasisV2,
    capture_native_darwin_verifier_candidate_v2,
    review_native_darwin_runtime_closure_v2,
    review_native_darwin_verifier_deployment_v2,
    write_native_darwin_runtime_closure_review_v2,
    write_native_darwin_verifier_candidate_v2,
)
from proofgraph.verification_native_darwin_environment_v2 import (
    observed_native_darwin_coordinator_runtime_files_v2,
)
from proofgraph.verification_native_darwin_qualification_v2 import (
    NATIVE_DARWIN_QUALIFICATION_IDENTITY_V2_PROFILE,
    NativeDarwinQualificationBundleV2,
    NativeDarwinQualificationV2Error,
    _build_capability_index,
    _capability_report_from_bytes,
    _strict_json_object,
    review_native_darwin_qualification_bundle_v2,
    run_native_darwin_qualification_v2,
)
from proofgraph.verification_operational_qualification_v2 import (
    OperationalInputSourceV2,
    OperationalQualificationCaseKindV2,
    OperationalQualificationCaseV2,
    OperationalQualificationCorpusBundleV2,
    OperationalQualificationCorpusV2,
    OperationalQualificationInputV2,
    OperationalSemanticOutcomeV2,
    export_operational_qualification_corpus_input_archive_v2,
    write_operational_qualification_corpus_input_archive_v2,
)
from proofgraph.verification_qualification_archive_v2 import (
    NATIVE_DARWIN_QUALIFICATION_BUNDLE_KIND_V2,
    export_qualification_bundle_archive_v2,
    import_native_darwin_qualification_bundle_archive_v2,
)
from proofgraph.verification_qualification_v2 import QualificationEvidenceBlobV2
from proofgraph.verification_authority import (
    VerifierAssuranceTier,
    VerifierAuthorityResolverV2,
    VerifierOperatingSystem,
)
from proofgraph.verification_authority_controller_v2 import (
    issue_verifier_approval_v3,
)
from proofgraph.verification_runtime_v2 import (
    NATIVE_DARWIN_EXECUTION_ORIGIN_V2,
    NativeDarwinExecutorCapabilitySnapshotV2,
    ProductionVerifierRuntimeV2,
    VerifierRunConfigurationV2,
    VerifierRuntimeV2Error,
)
from tests.verification_authority_state_v2_fixtures import (
    ExternalAuthorityStateWriterV3,
)
from tests import test_verification_native_darwin_deployment_v2 as deployment_fixtures


_LIVE_PUBLICATION_OUTPUT_DIRECTORY = (
    "PROOFGRAPH_DARWIN_V2_LIVE_QUALIFICATION_OUTPUT_DIRECTORY"
)


def _retained_live_publication_parent() -> Path | None:
    raw = os.environ.get(_LIVE_PUBLICATION_OUTPUT_DIRECTORY)
    if raw is None:
        return None
    selected = Path(raw)
    if not selected.is_absolute():
        raise AssertionError(
            f"{_LIVE_PUBLICATION_OUTPUT_DIRECTORY} must be absolute"
        )
    selected = selected.resolve(strict=True)
    metadata = selected.stat(follow_symlinks=False)
    if (
        not selected.is_dir()
        or metadata.st_uid != os.geteuid()
        or metadata.st_mode & 0o077
    ):
        raise AssertionError(
            f"{_LIVE_PUBLICATION_OUTPUT_DIRECTORY} must be current-user-owned "
            "and mode-private"
        )
    if any(selected.iterdir()):
        raise AssertionError(
            f"{_LIVE_PUBLICATION_OUTPUT_DIRECTORY} must start empty"
        )
    return selected


_XCODE_RUNTIME = Path(
    os.environ.get(
        "PROOFGRAPH_DARWIN_V2_TEST_RUNTIME",
        "/Applications/Xcode.app/Contents/Developer/Library/Frameworks/"
        "Python3.framework/Versions/3.9",
    )
)
_XCODE_PYTHON = Path(
    os.environ.get(
        "PROOFGRAPH_DARWIN_V2_TEST_PYTHON",
        str(
            _XCODE_RUNTIME
            / "Resources/Python.app/Contents/MacOS/Python"
        ),
    )
)


def _digest(value: str | bytes) -> str:
    payload = value.encode("utf-8") if type(value) is str else value
    return sha256_digest(payload)


@unittest.skipUnless(sys.platform == "darwin", "native Darwin qualification test")
class NativeDarwinQualificationV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if (
            not _XCODE_PYTHON.is_file()
            or not _XCODE_RUNTIME.is_dir()
        ):
            raise unittest.SkipTest("exact immutable Xcode Python runtime is unavailable")
        cls.temporary = tempfile.TemporaryDirectory(prefix="pg-darwin-qual-v2-")
        cls.root = Path(cls.temporary.name).resolve(strict=True)
        os.chmod(cls.root, 0o700)
        checker_digest = "sha256:" + hashlib.sha256(
            _XCODE_PYTHON.read_bytes()
        ).hexdigest()
        binding = NativeDarwinExecutableBindingV2(
            _XCODE_PYTHON,
            checker_digest,
            (_XCODE_RUNTIME,),
            (),
        )
        executor_type = (
            NativeDarwinExecutorV2Arm64
            if os.uname().machine == "arm64"
            else NativeDarwinExecutorV2X86_64
        )
        cls.executor = executor_type(
            executable_bindings={"python": binding},
            execution_roots=(cls.root,),
            launcher_python=_XCODE_PYTHON,
            launcher_runtime_read_paths=(_XCODE_RUNTIME,),
            policy=NativeDarwinExecutorV2Policy(
                max_stdout_bytes=64 * 1024,
                max_stderr_bytes=64 * 1024,
                max_output_file_bytes=1024 * 1024,
                max_aggregate_output_bytes=4 * 1024 * 1024,
            ),
        )
        cls.blobs: dict[str, QualificationEvidenceBlobV2] = {}

        def capture(payload: bytes) -> str:
            blob = QualificationEvidenceBlobV2.capture(payload)
            cls.blobs[blob.payload_digest] = blob
            return blob.payload_digest

        subject_digest = _digest("native-darwin-operational-subject")
        script = ";".join(
            (
                "import json,os,pathlib,sys",
                "value=pathlib.Path(sys.argv[1]).read_bytes()",
                "malformed=value==b'malformed'",
                "record=dict(schema_version=1,record_type="
                + json.dumps(VALIDATOR_RESULT_RECORD_V2)
                + ",generation="
                + json.dumps(VERIFICATION_EXECUTION_GENERATION_V2)
                + ",subject_digest="
                + json.dumps(subject_digest)
                + ",stage='verify',run_nonce=os.environ['PROOFGRAPH_RUN_NONCE'],"
                "accepted=value==b'accept')",
                "sys.stdout.write(chr(123)+'malformed\\n' if malformed else "
                "json.dumps(record,separators=(',',':'),sort_keys=True)+'\\n')",
            )
        )
        command = ValidatorCommandSpec(
            stage="verify",
            stage_implementation_digest=_digest("native-darwin-stage"),
            stage_toolchain_digest=_digest("native-darwin-semantic-toolchain"),
            executable_alias="python",
            executable_digest=checker_digest,
            argv_template=(
                "python",
                "-I",
                "-S",
                "-B",
                "-c",
                script,
                "{candidate}",
            ),
            input_layout={"candidate": "candidate.bin"},
            fixed_input_digests={},
            dynamic_input_roles=("candidate",),
            required_upstream_bindings={},
            passive_input_roles=(),
            result_channel=ValidatorResultChannel.STDOUT,
            result_protocol=ValidatorResultProtocol.CANONICAL_JSON_ACCEPTED,
            expected_exit_code=0,
            environment={},
            resource_limits={
                "timeout_seconds": 5,
                "memory_bytes": 256 * 1024 * 1024,
                "process_limit": 1,
            },
            network_policy={"mode": "disabled"},
        ).with_digest()
        workflow = ValidatorWorkflowSpec(
            validator_digest=_digest("native-darwin-validator"),
            toolchain_digest=_digest("native-darwin-validator-toolchain"),
            command_spec_digests=(command.digest,),
        ).with_digest()
        registry = ValidatorRegistry(
            validator_entries=(
                ValidatorEntry(
                    capability="tests.native-darwin",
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
            version="native-darwin-operational-v2-test/1",
            validator_registry_digest=registry.digest,
            required_validation_capabilities=("tests.native-darwin",),
            artifact_validation_requirements=(),
            minimum_trust_classification=TrustClassification.EXTERNAL_CHECKED,
            allowed_axioms=(),
            native_decide=NativeDecidePolicy.FORBIDDEN,
            lean_version="4.24.0",
            mathlib_revision="native-darwin-test",
            result_verification_required=False,
            build_reproduction_required=False,
            independent_second_check_required=False,
        ).with_digest()
        cases: list[OperationalQualificationCaseV2] = []
        for kind, payload, outcome, semantic in (
            (
                OperationalQualificationCaseKindV2.ACCEPTED,
                b"accept",
                OperationalSemanticOutcomeV2.ACCEPTED_TRUE,
                canonical_json_bytes(True),
            ),
            (
                OperationalQualificationCaseKindV2.ORDINARY_REJECTED,
                b"reject",
                OperationalSemanticOutcomeV2.REJECTED_FALSE,
                canonical_json_bytes(False),
            ),
            (
                OperationalQualificationCaseKindV2.MALFORMED_FAIL_CLOSED,
                b"malformed",
                OperationalSemanticOutcomeV2.DECODER_REJECTED,
                None,
            ),
        ):
            payload_digest = capture(payload)
            semantic_digest = capture(semantic) if semantic is not None else None
            cases.append(
                OperationalQualificationCaseV2(
                    case_id=f"verify.{kind.value}",
                    case_kind=kind,
                    workflow_spec_digest=workflow.digest,
                    command_spec_digest=command.digest,
                    subject_digest=subject_digest,
                    inputs=(
                        OperationalQualificationInputV2(
                            role="candidate",
                            relative_path="candidate.bin",
                            source=OperationalInputSourceV2.DYNAMIC,
                            payload_digest=payload_digest,
                            size_bytes=len(payload),
                        ),
                    ),
                    result_relative_path=None,
                    expected_exit_code=0,
                    expected_exit_status="succeeded",
                    expected_timed_out=False,
                    expected_semantic_outcome=outcome,
                    expected_semantic_result_blob_digest=semantic_digest,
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
            timeout_control_executable_digest=checker_digest,
            timeout_control_argv_template=("python", "{timeout_driver}"),
            timeout_control_seconds=1,
            timeout_control_memory_bytes=256 * 1024 * 1024,
        ).with_digest()
        cls.corpus_bundle = OperationalQualificationCorpusBundleV2(
            corpus=corpus,
            blobs=tuple(cls.blobs[digest] for digest in sorted(cls.blobs)),
        )
        cls.candidate = capture_native_darwin_verifier_candidate_v2(
            profile_id="proofgraph.native-darwin-live-test",
            profile_version=2,
            executor=cls.executor,
            validator_registry=registry,
            acceptance_policy=policy,
            operational_corpus_bundle=cls.corpus_bundle,
            coordinator_runtime_files=(
                observed_native_darwin_coordinator_runtime_files_v2()
            ),
        )
        cls.runtime_closure_review = review_native_darwin_runtime_closure_v2(
            candidate=cls.candidate,
            closure_basis_artifacts=(
                (
                    NativeDarwinRuntimeClosureBasisV2.EXACT_RUNTIME_FILE_INVENTORY,
                    b"live-operator-runtime-closure-basis-v2",
                ),
            ),
            external_closure_evidence=(
                b"live-operator-runtime-closure-corroboration-v2",
            ),
            reviewer_conclusion=(
                NativeDarwinDeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE
            ),
            reviewed_by="independent-native-darwin-live-operator-reviewer",
            reviewed_at="2026-08-30T12:00:00Z",
            reviewer_statement=(
                "Reviewed the exact declarative live operator runtime closure."
            ),
        )
        cls.bundle = run_native_darwin_qualification_v2(
            candidate=cls.candidate,
            corpus_bundle=cls.corpus_bundle,
            executor=cls.executor,
            qualification_root=cls.root,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def test_live_bundle_is_complete_authority_inert_and_reviewable(self) -> None:
        report = review_native_darwin_qualification_bundle_v2(self.bundle)
        self.assertEqual(report.candidate_digest, self.candidate.candidate_digest)
        configuration = self.candidate.deployment_configuration
        self.assertEqual(
            configuration.launcher_executable_path,
            _XCODE_PYTHON.as_posix(),
        )
        self.assertEqual(
            configuration.runner_executable_path,
            Path(sys.executable).resolve(strict=True).as_posix(),
        )
        self.assertNotEqual(
            configuration.launcher_executable_path,
            configuration.runner_executable_path,
        )
        coordinator = {
            item.role: item for item in self.candidate.environment_manifest.critical_files
        }["coordinator.runner-executable"]
        self.assertEqual(
            (coordinator.absolute_path, coordinator.content_digest),
            (
                configuration.runner_executable_path,
                configuration.runner_executable_digest,
            ),
        )
        self.assertEqual(
            tuple(item.probe_name for item in self.bundle.probe_evidence),
            (
                "capability.before",
                "operational.corpus",
                "environment.clean-fixed",
                "filesystem.staged-readonly",
                "output.stdout-bound",
                "output.stderr-bound",
                "output.file-bound",
                "resource.open-files",
                "resource.cpu-stress",
                "resource.memory-excess",
                "resource.wall-time",
                "capability.after",
            ),
        )
        self.assertTrue(all(item.passed for item in self.bundle.probe_evidence))
        self.assertEqual(
            tuple(item.capability for item in report.capability_evidence),
            report.verified_capabilities,
        )
        self.assertTrue(
            all(
                item.direct_evidence_digests
                or item.structural_evidence_digests
                for item in report.capability_evidence
            )
        )
        probes_by_digest = {
            item.evidence_digest: item.probe_name
            for item in self.bundle.probe_evidence
        }
        cpu_evidence = next(
            item
            for item in report.capability_evidence
            if item.capability == "resource.cpu-time-enforced"
        )
        self.assertEqual(
            tuple(
                probes_by_digest[digest]
                for digest in cpu_evidence.direct_evidence_digests
            ),
            ("resource.cpu-stress",),
        )
        self.assertEqual(cpu_evidence.structural_evidence_digests, ())
        self.assertEqual(report.authority_effect, "none")
        self.assertFalse(report.approval_created)
        self.assertFalse(report.activation_created)

    def test_archive_round_trip_retains_the_exact_native_bundle(self) -> None:
        archive = export_qualification_bundle_archive_v2(self.bundle)
        self.assertEqual(
            archive.bundle_kind,
            NATIVE_DARWIN_QUALIFICATION_BUNDLE_KIND_V2,
        )
        imported = import_native_darwin_qualification_bundle_archive_v2(archive)
        self.assertEqual(imported.report, self.bundle.report)
        self.assertEqual(imported.probe_evidence, self.bundle.probe_evidence)
        self.assertEqual(imported.structural_evidence, self.bundle.structural_evidence)

    def test_cli_run_and_verify_output_execute_the_live_orchestration(self) -> None:
        retained_publication_parent = _retained_live_publication_parent()
        with (
            tempfile.TemporaryDirectory(
                prefix="pg-darwin-cli-live-inputs-"
            ) as external_temporary,
            tempfile.TemporaryDirectory(
                prefix="pg-darwin-cli-live-scratch-",
                dir=self.root,
            ) as qualification_temporary,
        ):
            work = Path(external_temporary).resolve(strict=True)
            os.chmod(work, 0o700)
            qualification_root = Path(qualification_temporary).resolve(strict=True)
            os.chmod(qualification_root, 0o700)
            candidate_path = work / "candidate.json"
            write_native_darwin_verifier_candidate_v2(
                candidate_path,
                self.candidate,
            )
            closure_review_path = work / "runtime-closure-review.json"
            write_native_darwin_runtime_closure_review_v2(
                closure_review_path,
                self.runtime_closure_review,
            )
            corpus_path = work / "corpus-input.json"
            write_operational_qualification_corpus_input_archive_v2(
                corpus_path,
                export_operational_qualification_corpus_input_archive_v2(
                    self.corpus_bundle
                ),
            )
            request_path = work / "request.json"
            publication_path = (
                retained_publication_parent / "publication"
                if retained_publication_parent is not None
                else work / "publication"
            )
            environment = dict(os.environ)
            environment["PYTHONPATH"] = str(
                Path(__file__).resolve().parents[1] / "src"
            )
            create = subprocess.run(
                (
                    sys.executable,
                    "-m",
                    "proofgraph.verification_native_darwin_operator_cli_v2",
                    "create-request",
                    "--candidate",
                    str(candidate_path),
                    "--runtime-closure-review",
                    str(closure_review_path),
                    "--corpus-input-archive",
                    str(corpus_path),
                    "--qualification-root",
                    str(qualification_root),
                    "--publication-directory",
                    str(publication_path),
                    "--request-output",
                    str(request_path),
                ),
                cwd=Path(__file__).resolve().parents[1],
                env=environment,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=120,
                check=False,
            )
            self.assertEqual(create.returncode, 0, create.stderr.decode("utf-8"))
            self.assertEqual(request_path.stat().st_mode & 0o777, 0o400)
            preflight = subprocess.run(
                (
                    sys.executable,
                    "-m",
                    "proofgraph.verification_native_darwin_operator_cli_v2",
                    "preflight",
                    str(request_path),
                ),
                cwd=Path(__file__).resolve().parents[1],
                env=environment,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=120,
                check=False,
            )
            self.assertEqual(
                preflight.returncode,
                0,
                preflight.stderr.decode("utf-8"),
            )
            self.assertFalse(publication_path.exists())
            run = subprocess.run(
                (
                    sys.executable,
                    "-m",
                    "proofgraph.verification_native_darwin_operator_cli_v2",
                    "run",
                    str(request_path),
                ),
                cwd=Path(__file__).resolve().parents[1],
                env=environment,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=120,
                check=False,
            )
            self.assertEqual(run.returncode, 0, run.stderr.decode("utf-8"))
            self.assertTrue((publication_path / "manifest.json").is_file())
            replay = subprocess.run(
                (
                    sys.executable,
                    "-m",
                    "proofgraph.verification_native_darwin_operator_cli_v2",
                    "verify-output",
                    str(publication_path),
                ),
                cwd=Path(__file__).resolve().parents[1],
                env=environment,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=30,
                check=False,
            )
            self.assertEqual(replay.returncode, 0, replay.stderr.decode("utf-8"))
            run_summary = json.loads(run.stdout)
            replay_summary = json.loads(replay.stdout)
            self.assertEqual(run_summary, replay_summary)
            self.assertEqual(run_summary["authority_effect"], "none")
            self.assertFalse(run_summary["approval_created"])
            self.assertFalse(run_summary["activation_created"])

    def test_review_rejects_substituted_probe_evidence(self) -> None:
        first_index, first = next(
            (index, item)
            for index, item in enumerate(self.bundle.probe_evidence)
            if item.probe_name == "capability.before"
        )
        forged = replace(
            first,
            evidence_digest="",
            result_blob_digest=first.request_blob_digest,
            evidence_blob_digests=(first.request_blob_digest,),
        ).with_digest()
        probes = tuple(
            forged if index == first_index else item
            for index, item in enumerate(self.bundle.probe_evidence)
        )
        report = replace(
            self.bundle.report,
            report_digest="",
            evidence_digests=tuple(
                sorted(
                    item.evidence_digest
                    for item in (*probes, *self.bundle.structural_evidence)
                )
            ),
            capability_evidence=_build_capability_index(
                probes,
                self.bundle.structural_evidence,
            ),
        ).with_digest()
        bundle = NativeDarwinQualificationBundleV2(
            report=report,
            probe_evidence=probes,
            structural_evidence=self.bundle.structural_evidence,
            blobs=tuple(
                item
                for item in self.bundle.blobs
                if item.payload_digest != first.result_blob_digest
            ),
        )
        with self.assertRaisesRegex(
            NativeDarwinQualificationV2Error,
            "capability report fields are malformed",
        ):
            review_native_darwin_qualification_bundle_v2(bundle)

    def test_review_rejects_self_consistent_forged_probe_capabilities(self) -> None:
        first_index, first = next(
            (index, item)
            for index, item in enumerate(self.bundle.probe_evidence)
            if item.probe_name == "environment.clean-fixed"
        )
        second_index, second = next(
            (index, item)
            for index, item in enumerate(self.bundle.probe_evidence)
            if item.probe_name == "filesystem.staged-readonly"
        )
        forged_first = replace(
            first,
            evidence_digest="",
            capabilities=second.capabilities,
        ).with_digest()
        forged_second = replace(
            second,
            evidence_digest="",
            capabilities=first.capabilities,
        ).with_digest()
        probes = tuple(
            forged_first
            if index == first_index
            else forged_second
            if index == second_index
            else item
            for index, item in enumerate(self.bundle.probe_evidence)
        )
        report = replace(
            self.bundle.report,
            report_digest="",
            evidence_digests=tuple(
                sorted(
                    item.evidence_digest
                    for item in (*probes, *self.bundle.structural_evidence)
                )
            ),
            capability_evidence=_build_capability_index(
                probes,
                self.bundle.structural_evidence,
            ),
        ).with_digest()
        bundle = NativeDarwinQualificationBundleV2(
            report=report,
            probe_evidence=probes,
            structural_evidence=self.bundle.structural_evidence,
            blobs=self.bundle.blobs,
        )
        with self.assertRaisesRegex(
            NativeDarwinQualificationV2Error,
            "probe contract is incomplete or reordered",
        ):
            review_native_darwin_qualification_bundle_v2(bundle)

    def test_review_rejects_self_consistent_forged_structural_capabilities(
        self,
    ) -> None:
        source_index, source = next(
            (index, item)
            for index, item in enumerate(self.bundle.structural_evidence)
            if item.check_name == "launch.control-order"
        )
        destination_index, destination = next(
            (index, item)
            for index, item in enumerate(self.bundle.structural_evidence)
            if item.check_name == "candidate.exact"
        )
        forged_source = replace(
            source,
            evidence_digest="",
            capabilities=(),
        ).with_digest()
        forged_destination = replace(
            destination,
            evidence_digest="",
            capabilities=("launch.pre-input-isolated",),
        ).with_digest()
        structural = tuple(
            forged_source
            if index == source_index
            else forged_destination
            if index == destination_index
            else item
            for index, item in enumerate(self.bundle.structural_evidence)
        )
        report = replace(
            self.bundle.report,
            report_digest="",
            evidence_digests=tuple(
                sorted(
                    item.evidence_digest
                    for item in (*self.bundle.probe_evidence, *structural)
                )
            ),
            capability_evidence=_build_capability_index(
                self.bundle.probe_evidence,
                structural,
            ),
        ).with_digest()
        bundle = NativeDarwinQualificationBundleV2(
            report=report,
            probe_evidence=self.bundle.probe_evidence,
            structural_evidence=structural,
            blobs=self.bundle.blobs,
        )
        with self.assertRaisesRegex(
            NativeDarwinQualificationV2Error,
            "structural contract is incomplete or reordered",
        ):
            review_native_darwin_qualification_bundle_v2(bundle)

    def test_review_rejects_forged_capability_evidence_index(self) -> None:
        index = next(
            offset
            for offset, item in enumerate(self.bundle.report.capability_evidence)
            if item.capability == "environment.clean-fixed"
        )
        original = self.bundle.report.capability_evidence[index]
        forged_entry = replace(
            original,
            direct_evidence_digests=(_digest("forged-darwin-capability-evidence"),),
        )
        capability_evidence = tuple(
            forged_entry if offset == index else item
            for offset, item in enumerate(self.bundle.report.capability_evidence)
        )
        report = replace(
            self.bundle.report,
            report_digest="",
            capability_evidence=capability_evidence,
        ).with_digest()
        bundle = NativeDarwinQualificationBundleV2(
            report=report,
            probe_evidence=self.bundle.probe_evidence,
            structural_evidence=self.bundle.structural_evidence,
            blobs=self.bundle.blobs,
        )
        with self.assertRaisesRegex(
            NativeDarwinQualificationV2Error,
            "capability evidence index is incomplete or forged",
        ):
            review_native_darwin_qualification_bundle_v2(bundle)

    def _bundle_with_self_consistent_capability_fields(
        self,
        changes: dict[str, object],
    ) -> NativeDarwinQualificationBundleV2:
        original_probes = self.bundle.probe_evidence
        original_blobs = {
            item.payload_digest: item for item in self.bundle.blobs
        }
        probe_index = {
            item.probe_name: index for index, item in enumerate(original_probes)
        }
        before_index = probe_index["capability.before"]
        after_index = probe_index["capability.after"]
        before = _capability_report_from_bytes(
            original_blobs[original_probes[before_index].result_blob_digest].payload
        )
        after = _capability_report_from_bytes(
            original_blobs[original_probes[after_index].result_blob_digest].payload
        )
        self.assertIs(type(before), NativeDarwinCapabilityReportV2)
        forged_before = replace(before, **changes)
        forged_after = replace(after, **changes)
        stable_blob = QualificationEvidenceBlobV2.capture(
            canonical_json_bytes(forged_before.stable_identity_object())
        )
        before_blob = QualificationEvidenceBlobV2.capture(
            canonical_json_bytes(forged_before.to_dict())
        )
        after_blob = QualificationEvidenceBlobV2.capture(
            canonical_json_bytes(forged_after.to_dict())
        )
        forged_before_probe = replace(
            original_probes[before_index],
            evidence_digest="",
            request_blob_digest=stable_blob.payload_digest,
            result_blob_digest=before_blob.payload_digest,
            evidence_blob_digests=tuple(
                sorted(
                    {
                        stable_blob.payload_digest,
                        before_blob.payload_digest,
                    }
                )
            ),
        ).with_digest()
        forged_after_probe = replace(
            original_probes[after_index],
            evidence_digest="",
            request_blob_digest=stable_blob.payload_digest,
            result_blob_digest=after_blob.payload_digest,
            evidence_blob_digests=tuple(
                sorted(
                    {
                        stable_blob.payload_digest,
                        after_blob.payload_digest,
                    }
                )
            ),
        ).with_digest()
        forged_probes = tuple(
            forged_before_probe
            if index == before_index
            else forged_after_probe
            if index == after_index
            else item
            for index, item in enumerate(original_probes)
        )
        index_digest: str | None = None
        for digest in self.bundle.report.identity_blob_digests:
            try:
                decoded = json.loads(original_blobs[digest].payload)
            except (UnicodeError, json.JSONDecodeError):
                continue
            if (
                type(decoded) is dict
                and decoded.get("profile")
                == NATIVE_DARWIN_QUALIFICATION_IDENTITY_V2_PROFILE
            ):
                index_digest = digest
                break
        self.assertIsNotNone(index_digest)
        assert index_digest is not None
        index = json.loads(original_blobs[index_digest].payload)
        old_stable_digest = index["identity_blobs"]["capability-stable"]
        index["identity_blobs"]["capability-stable"] = (
            stable_blob.payload_digest
        )
        index_blob = QualificationEvidenceBlobV2.capture(
            canonical_json_bytes(index)
        )
        identity_digests = tuple(
            sorted(
                {
                    *self.bundle.report.identity_blob_digests,
                    stable_blob.payload_digest,
                    index_blob.payload_digest,
                }
                - {old_stable_digest, index_digest}
            )
        )
        evidence_digests = tuple(
            sorted(
                item.evidence_digest
                for item in (*forged_probes, *self.bundle.structural_evidence)
            )
        )
        report = replace(
            self.bundle.report,
            report_digest="",
            capability_report_digest=forged_before.stable_digest,
            evidence_digests=evidence_digests,
            identity_blob_digests=identity_digests,
            capability_evidence=_build_capability_index(
                forged_probes,
                self.bundle.structural_evidence,
            ),
        ).with_digest()
        discarded = {
            old_stable_digest,
            original_probes[before_index].result_blob_digest,
            original_probes[after_index].result_blob_digest,
            index_digest,
        }
        blobs = {
            digest: item
            for digest, item in original_blobs.items()
            if digest not in discarded
        }
        for item in (stable_blob, before_blob, after_blob, index_blob):
            blobs[item.payload_digest] = item
        return NativeDarwinQualificationBundleV2(
            report=report,
            probe_evidence=forged_probes,
            structural_evidence=self.bundle.structural_evidence,
            blobs=tuple(blobs[digest] for digest in sorted(blobs)),
        )

    def test_review_rejects_self_consistent_foreign_stable_capability(self) -> None:
        process_identity = self.candidate.deployment_configuration.executor_configuration[
            "process_identity"
        ]
        cases = (
            (
                "machine",
                {
                    "machine": (
                        "x86_64"
                        if self.candidate.profile.architecture != "x86_64"
                        else "arm64"
                    )
                },
            ),
            ("kernel_release", {"kernel_release": "99.99.99"}),
            ("macos_version", {"macos_version": "99.99"}),
            (
                "uid",
                {
                    "real_uid": process_identity["real_uid"] + 1,
                    "effective_uid": process_identity["effective_uid"] + 1,
                },
            ),
            (
                "gid",
                {
                    "real_gid": process_identity["real_gid"] + 1,
                    "effective_gid": process_identity["effective_gid"] + 1,
                },
            ),
            (
                "sandbox_exec_path",
                {"sandbox_exec_path": "/opt/foreign/sandbox-exec"},
            ),
            (
                "sandbox_exec_digest",
                {"sandbox_exec_digest": _digest("foreign-sandbox")},
            ),
            (
                "launcher_executable_path",
                {"launcher_executable_path": "/opt/foreign/python"},
            ),
            (
                "launcher_executable_digest",
                {"launcher_executable_digest": _digest("foreign-launcher")},
            ),
            ("worker_digest", {"worker_digest": _digest("foreign-worker")}),
            (
                "executor_implementation_digest",
                {"executor_implementation_digest": _digest("foreign-executor")},
            ),
        )
        for field, changes in cases:
            with self.subTest(field=field):
                bundle = self._bundle_with_self_consistent_capability_fields(
                    changes
                )
                with self.assertRaisesRegex(
                    NativeDarwinQualificationV2Error,
                    "stale or misbound",
                ):
                    review_native_darwin_qualification_bundle_v2(bundle)

    def test_retained_identity_json_rejects_unbounded_integers(self) -> None:
        payload = b'{"value":' + (b"9" * 129) + b"}"
        with self.assertRaisesRegex(
            NativeDarwinQualificationV2Error, "strict canonical JSON"
        ):
            _strict_json_object(payload, label="test identity")

    def test_live_qualified_candidate_can_issue_one_authority_backed_run(self) -> None:
        archive = export_qualification_bundle_archive_v2(self.bundle)
        external = {
            label: f"native-darwin-live-external:{label}".encode("utf-8")
            for label in (
                "environment",
                "toolchain",
                "containment",
                "signing",
                "seatbelt",
                "operator",
                "storage",
                "lifecycle",
                "monitoring",
                "closure-a",
                "closure-b",
            )
        }
        closure_review = review_native_darwin_runtime_closure_v2(
            candidate=self.candidate,
            closure_basis_artifacts=(
                (
                    NativeDarwinRuntimeClosureBasisV2.EXACT_RUNTIME_FILE_INVENTORY,
                    external["closure-a"],
                ),
            ),
            external_closure_evidence=(external["closure-b"],),
            reviewer_conclusion=(
                NativeDarwinDeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE
            ),
            reviewed_by="independent-native-darwin-live-closure-reviewer",
            reviewed_at="2026-01-01T00:00:00Z",
            reviewer_statement=(
                "Reviewed the exact declarative native Darwin runtime closure."
            ),
        )
        qualification_output_manifest = (
            deployment_fixtures.native_darwin_qualification_output_manifest_fixture(
                candidate=self.candidate,
                runtime_closure_review=closure_review,
                qualification_report=self.bundle.report,
                qualification_archive_digest=archive.archive_digest,
                qualification_archive_manifest_digest=archive.manifest_digest,
                qualification_archive_size=archive.size_bytes,
            )
        )
        review = review_native_darwin_verifier_deployment_v2(
            candidate=self.candidate,
            qualification_archive=archive,
            qualification_output_manifest=qualification_output_manifest,
            environment_evidence=external["environment"],
            toolchain_closure_evidence=external["toolchain"],
            containment_evidence=external["containment"],
            runner_signing_evidence=external["signing"],
            seatbelt_policy_review_evidence=external["seatbelt"],
            operator_installation_execution_evidence=external["operator"],
            evidence_storage_durability_custody=external["storage"],
            lifecycle_cleanup_recovery_evidence=external["lifecycle"],
            operational_monitoring_plan=external["monitoring"],
            runtime_closure_review=closure_review,
            reviewer_conclusion=(
                NativeDarwinDeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE
            ),
            reviewed_by="independent-native-darwin-live-test-reviewer",
            reviewed_at="2026-01-01T00:00:00Z",
            reviewer_statement=(
                "Reviewed the exact retained native Darwin baseline evidence."
            ),
        ).with_digest()
        script = ";".join(
            (
                "import os,pathlib",
                "pathlib.Path(os.environ['PROOFGRAPH_OUTPUT_DIR'],'proof.bin')"
                ".write_bytes(b'verified')",
            )
        )
        command = ("python", "-I", "-S", "-B", "-c", script)
        run = VerifierRunConfigurationV2.for_executor(
            self.executor,
            command=command,
            timeout_seconds=5,
            memory_bytes=256 * 1024 * 1024,
            request_environment=None,
        )
        now = datetime.now(timezone.utc).replace(microsecond=0)

        def timestamp(value: datetime) -> str:
            return value.isoformat().replace("+00:00", "Z")

        approval = issue_verifier_approval_v3(
            review,
            run,
            certification_scope_digest=_digest("native-darwin-live-scope"),
            approved_by="native-darwin-live-test-owner",
            approved_at=timestamp(now - timedelta(minutes=2)),
            valid_from=timestamp(now - timedelta(minutes=2)),
            valid_until=timestamp(now + timedelta(hours=1)),
        )
        authority_store = ExternalAuthorityStateWriterV3(
            f"native-darwin-live:{approval.approval_digest}"
        ).new_store(enabled=(approval.approval_digest,), observed_at=now)
        resolver = VerifierAuthorityResolverV2(
            profiles=(self.candidate.profile,),
            deployment_reviews=(review,),
            approvals=(approval,),
            authority_state_store=authority_store,
        )
        active = resolver.resolve_for_issuance(
            approval.approval_digest,
            minimum_assurance_tier=VerifierAssuranceTier.BASELINE,
            certification_scope_digest=approval.certification_scope_digest,
            operating_system=VerifierOperatingSystem.DARWIN,
            architecture=self.candidate.profile.architecture,
            isolation_backend=self.candidate.profile.isolation_backend,
            deployment_configuration_digest=review.deployment_configuration_digest,
            environment_manifest_digest=review.environment_manifest_digest,
            run_configuration_digest=run.digest,
        )
        authority_root = self.root / "authority-run"
        authority_root.mkdir(mode=0o700)
        with mock.patch(
            "proofgraph.verification_native_darwin_environment_v2.sys.executable",
            "/bin/sh",
        ):
            with self.assertRaisesRegex(
                VerifierRuntimeV2Error,
                "exact native Darwin verification environment is unavailable",
            ):
                ProductionVerifierRuntimeV2(
                    authority_root=authority_root,
                    executor=self.executor,
                    environment_manifest=self.candidate.environment_manifest,
                )
        raw = ProductionVerifierRuntimeV2(
            authority_root=authority_root,
            executor=self.executor,
            environment_manifest=self.candidate.environment_manifest,
        ).execute(
            active,
            subject_digest=_digest("native-darwin-live-subject"),
            stage="verification",
            command=command,
            inputs=(("input.bin", b"candidate", _digest(b"candidate")),),
            timeout_seconds=5,
            memory_bytes=256 * 1024 * 1024,
        )
        self.assertEqual(raw.execution_origin, NATIVE_DARWIN_EXECUTION_ORIGIN_V2)
        self.assertIs(
            type(raw.capability_report),
            NativeDarwinExecutorCapabilitySnapshotV2,
        )
        self.assertEqual(
            tuple((item.relative_path, item.payload) for item in raw.outputs),
            (("proof.bin", b"verified"),),
        )


if __name__ == "__main__":
    unittest.main()
