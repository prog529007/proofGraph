from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from types import SimpleNamespace
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import (
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
)
from proofgraph.executor_v2 import ExecutableBindingV2, ExecutorCriticalFileV2
from proofgraph.verification_deployment_review_v2 import (
    DeploymentReviewConclusionV2,
    NativeRuntimeClosureBasisEvidenceV2,
    NativeRuntimeClosureBasisV2,
    review_native_pre_control_runtime_closure_v2,
)
from proofgraph.verification_deployment_v2 import (
    compose_native_linux_verifier_candidate_v2,
)
from proofgraph.verification_environment_v2 import (
    CriticalToolchainFileV2,
    critical_toolchain_manifest_digest,
)
import proofgraph.verification_native_linux_operator_v2 as operator_v2
from proofgraph.verification_native_linux_operator_v2 import (
    NativeLinuxQualificationOperatorV2Error,
    NativeLinuxQualificationOutputManifestV2,
    NativeLinuxQualificationRequestV2,
    create_native_linux_qualification_request_v2,
    native_linux_qualification_request_v2_bytes,
    preflight_native_linux_qualification_v2,
    read_native_linux_qualification_request_v2,
    read_native_runtime_closure_review_v2,
    run_native_linux_qualification_v2,
    verify_native_linux_qualification_output_v2,
    write_native_linux_qualification_request_v2,
    write_native_runtime_closure_review_v2,
)
from proofgraph.verification_operational_qualification_v2 import (
    export_operational_qualification_corpus_input_archive_v2,
    write_operational_qualification_corpus_input_archive_v2,
)
from proofgraph.verification_qualification_archive_v2 import (
    export_qualification_bundle_archive_v2,
)
from tests.test_verification_qualification_v2 import (
    VerificationQualificationV2Fixture,
)
from tests.verification_deployment_review_v2_fixtures import (
    fixture_digest,
    make_fixture_native_candidate_v2,
    seal_native_test_executor_configuration_v2,
)


class NativeLinuxQualificationOperatorV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        """Build one real canonical evidence chain with only execution faked."""

        fixture = VerificationQualificationV2Fixture(methodName="runTest")
        fixture.setUp()
        cls.qualification_fixture = fixture
        cls.addClassCleanup(fixture.doCleanups)

        toolchain = fixture.root.parent / "operator-toolchain"
        toolchain.mkdir(mode=0o700)
        checker_path = toolchain / "qualified-python"
        checker_path.write_bytes(b"qualified-python")
        checker_path.chmod(0o500)
        checker_path = checker_path.resolve(strict=True)
        observed = checker_path.stat(follow_symlinks=False)
        if sha256_digest(checker_path.read_bytes()) != fixture.probe_digest:
            raise AssertionError("real fixture checker digest changed")

        critical = CriticalToolchainFileV2(
            role="checker.python",
            absolute_path=checker_path.as_posix(),
            content_digest=fixture.probe_digest,
            size_bytes=observed.st_size,
            mode=stat.S_IMODE(observed.st_mode),
            owner_uid=observed.st_uid,
            owner_gid=observed.st_gid,
            device=observed.st_dev,
            inode=observed.st_ino,
            link_count=observed.st_nlink,
            mtime_ns=observed.st_mtime_ns,
            ctime_ns=observed.st_ctime_ns,
            executable=True,
        )
        identity = SimpleNamespace(
            path=checker_path,
            digest=fixture.probe_digest,
            mode=observed.st_mode,
        )
        binding = ExecutableBindingV2(
            path=checker_path,
            digest=fixture.probe_digest,
        )
        fixture.executor._worker_identity = identity
        fixture.executor._python_identity = identity
        fixture.executor._system_read_paths = ()
        fixture.executor._bindings = {
            "qualification-python": (binding, identity, (), ())
        }
        fixture.executor.critical_file_inventory = lambda alias: (
            ExecutorCriticalFileV2(
                path=checker_path,
                digest=fixture.probe_digest,
                executable=True,
                execute_permitted=True,
            ),
        )

        manifest = replace(
            fixture.manifest,
            environment_manifest_digest="",
            critical_files=(critical,),
            toolchain_manifest_digest=critical_toolchain_manifest_digest(
                (critical,)
            ),
        ).with_digest()
        manifest = seal_native_test_executor_configuration_v2(
            fixture.executor,
            manifest,
        )
        with mock.patch(
            "proofgraph.verification_deployment_v2."
            "require_current_verification_environment_v2",
            return_value=manifest,
        ):
            cls.candidate = compose_native_linux_verifier_candidate_v2(
                profile_id=fixture.profile.profile_id,
                profile_version=fixture.profile.profile_version,
                executor=fixture.executor,
                environment_manifest=manifest,
                checker_executable_aliases=("qualification-python",),
                qualification_probe_alias="qualification-python",
                validator_registry=fixture.registry,
                acceptance_policy=fixture.acceptance_policy,
                operational_corpus_bundle=fixture.operational_corpus_bundle,
                additional_component_digests=(
                    fixture_digest("critical-component"),
                ),
            )

        fixture.profile = cls.candidate.profile
        fixture.manifest = cls.candidate.environment_manifest
        fixture.operational_bundle = fixture._make_operational_bundle(
            profile=fixture.profile,
            manifest=fixture.manifest,
            executor=fixture.executor,
        )
        qualification_bundle = fixture.run_bundle()
        cls.qualification_archive = export_qualification_bundle_archive_v2(
            qualification_bundle
        )
        report = qualification_bundle.report
        if (
            report.profile_digest != cls.candidate.profile.profile_digest
            or report.deployment_configuration_digest
            != cls.candidate.deployment_configuration_digest
            or report.environment_manifest_digest
            != cls.candidate.environment_manifest.environment_manifest_digest
            or report.operational_corpus_digest
            != cls.candidate.operational_corpus_digest
        ):
            raise AssertionError("real qualification archive differs from candidate")

        cls.closure = review_native_pre_control_runtime_closure_v2(
            candidate=cls.candidate,
            closure_basis_evidence=(
                NativeRuntimeClosureBasisEvidenceV2(
                    basis=(
                        NativeRuntimeClosureBasisV2.DECLARATIVE_IMAGE_CLOSURE
                    ),
                    closure_manifest_digest=fixture_digest(
                        "operator-v2-closure-manifest"
                    ),
                ),
            ),
            external_closure_evidence_digests=(
                fixture_digest("operator-v2-closure-evidence"),
            ),
            reviewer_conclusion=(
                DeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE
            ),
            reviewed_by="independent-operator-test-reviewer",
            reviewed_at="2026-01-01T00:00:00Z",
            reviewer_statement=(
                "Independent declarative closure review for the operator fixture."
            ),
        )
        cls.corpus_archive = (
            export_operational_qualification_corpus_input_archive_v2(
                fixture.operational_corpus_bundle
            )
        )
        cls.execution_root = fixture.root.resolve(strict=True)
        cls.external_root = fixture.root.parent.resolve(strict=True)
        cls.closure_path = cls.external_root / "operator-closure.json"
        cls.corpus_path = cls.external_root / "operator-corpus.json"
        write_native_runtime_closure_review_v2(cls.closure_path, cls.closure)
        write_operational_qualification_corpus_input_archive_v2(
            cls.corpus_path,
            cls.corpus_archive,
        )
        cls.substituted_candidate = make_fixture_native_candidate_v2(
            profile_id="other-native-linux-operator-v2",
            operational_case_namespace="other-native-linux-operator-v2",
        )

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve(strict=True)
        self.root.chmod(0o700)
        self.scratch_temporary = tempfile.TemporaryDirectory(
            prefix="operator-scratch-",
            dir=self.execution_root,
        )
        self.addCleanup(self.scratch_temporary.cleanup)
        self.qualification_root = Path(self.scratch_temporary.name).resolve(
            strict=True
        )
        self.qualification_root.chmod(0o700)
        self.publication = self.root / "retained-output"
        self.request_path = self.root / "request.json"

    def _request(
        self,
        *,
        publication: Path | None = None,
    ) -> NativeLinuxQualificationRequestV2:
        return create_native_linux_qualification_request_v2(
            runtime_closure_review=self.closure,
            runtime_closure_review_path=self.closure_path,
            operational_corpus_input_archive=self.corpus_archive,
            operational_corpus_input_archive_path=self.corpus_path,
            qualification_root=self.qualification_root,
            publication_directory=(
                self.publication if publication is None else publication
            ),
        )

    def _run_success(
        self,
        *,
        request: NativeLinuxQualificationRequestV2 | None = None,
    ) -> NativeLinuxQualificationOutputManifestV2:
        selected = self._request() if request is None else request

        def execute(**arguments):
            self.assertEqual(arguments["candidate"], self.candidate)
            self.assertIs(
                arguments["executor"], self.qualification_fixture.executor
            )
            self.assertEqual(
                arguments["qualification_root"], self.qualification_root
            )
            self.assertEqual(
                arguments["operational_corpus_bundle"].corpus.corpus_digest,
                self.candidate.operational_corpus_digest,
            )
            self.assertIsNone(arguments["archive_path"])
            return self.qualification_archive

        with (
            mock.patch.object(
                operator_v2,
                "load_operational_qualification_corpus_input_archive_v2",
                wraps=(
                    operator_v2.load_operational_qualification_corpus_input_archive_v2
                ),
            ) as load_corpus,
            mock.patch.object(
                operator_v2,
                "reconstruct_native_linux_executor_v2",
                return_value=self.qualification_fixture.executor,
            ),
            mock.patch.object(
                operator_v2,
                "capture_native_linux_verifier_candidate_v2",
                return_value=self.candidate,
            ) as capture,
            mock.patch.object(
                operator_v2,
                "run_and_export_native_linux_qualification_evidence_v2",
                side_effect=execute,
            ) as run,
        ):
            manifest = run_native_linux_qualification_v2(selected)
        self.assertEqual(load_corpus.call_count, 1)
        self.assertEqual(capture.call_count, 2)
        run.assert_called_once()
        return manifest

    def _copy_publication(self, name: str) -> Path:
        copied = self.root / name
        shutil.copytree(self.publication, copied, copy_function=shutil.copy2)
        copied.chmod(0o700)
        return copied

    def _cli(self, *arguments: str) -> subprocess.CompletedProcess[bytes]:
        environment = dict(os.environ)
        source_root = Path(__file__).resolve().parents[1] / "src"
        existing = environment.get("PYTHONPATH")
        environment["PYTHONPATH"] = (
            source_root.as_posix()
            if not existing
            else os.pathsep.join((source_root.as_posix(), existing))
        )
        return subprocess.run(
            (
                sys.executable,
                "-B",
                "-m",
                "proofgraph.verification_native_linux_operator_cli_v2",
                *arguments,
            ),
            cwd=Path(__file__).resolve().parents[1],
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )

    def test_request_and_external_closure_round_trip_canonical_bytes(self) -> None:
        request = self._request()
        payload = native_linux_qualification_request_v2_bytes(request)
        written = write_native_linux_qualification_request_v2(
            self.request_path,
            request,
        )

        retained = read_native_linux_qualification_request_v2(self.request_path)
        closure = read_native_runtime_closure_review_v2(self.closure_path)

        self.assertEqual(retained, request)
        self.assertEqual(written, self.request_path)
        self.assertEqual(self.request_path.read_bytes(), payload)
        self.assertEqual(stat.S_IMODE(self.request_path.stat().st_mode), 0o400)
        self.assertEqual(closure, self.closure)
        self.assertEqual(
            retained.expected_candidate_digest,
            self.candidate.candidate_digest,
        )
        self.assertEqual(
            retained.runtime_closure_review_digest,
            self.closure.runtime_closure_review_digest,
        )
        self.assertEqual(
            retained.operational_corpus_input_archive_digest,
            self.corpus_archive.archive_digest,
        )
        self.assertEqual(retained.authority_effect, "none")
        self.assertFalse(retained.qualification_created)
        self.assertFalse(retained.deployment_review_created)
        self.assertFalse(retained.approval_created)
        self.assertFalse(retained.activation_created)
        with self.assertRaisesRegex(
            NativeLinuxQualificationOperatorV2Error,
            "already exists",
        ):
            write_native_linux_qualification_request_v2(
                self.request_path,
                request,
            )

    def test_request_reader_rejects_noncanonical_and_writable_input(self) -> None:
        payload = native_linux_qualification_request_v2_bytes(self._request())
        self.request_path.write_bytes(payload + b"\n")
        self.request_path.chmod(0o400)
        with self.assertRaisesRegex(
            NativeLinuxQualificationOperatorV2Error, "canonically"
        ):
            read_native_linux_qualification_request_v2(self.request_path)

        self.request_path.chmod(0o600)
        self.request_path.write_bytes(payload)
        self.request_path.chmod(0o620)
        with self.assertRaisesRegex(
            NativeLinuxQualificationOperatorV2Error, "mode-0400"
        ):
            read_native_linux_qualification_request_v2(self.request_path)

    def test_request_rejects_path_overlap_and_authority_claims(self) -> None:
        request = self._request()
        raw = request.to_dict()
        raw["request_digest"] = ""
        raw["publication_directory"] = (
            self.qualification_root / "output"
        ).as_posix()
        with self.assertRaisesRegex(
            SchemaValidationError, "outside every execution root"
        ):
            NativeLinuxQualificationRequestV2.from_dict(raw)

        raw = request.to_dict()
        raw["request_digest"] = ""
        raw["qualification_root"] = self.execution_root.as_posix()
        with self.assertRaisesRegex(SchemaValidationError, "strict descendant"):
            NativeLinuxQualificationRequestV2.from_dict(raw)

        raw = request.to_dict()
        raw["request_digest"] = ""
        raw["activation_created"] = True
        with self.assertRaisesRegex(SchemaValidationError, "authority-inert"):
            NativeLinuxQualificationRequestV2.from_dict(raw)

    def test_request_digest_covers_every_operator_path(self) -> None:
        request = self._request()
        changed = replace(
            request,
            request_digest="",
            publication_directory=(self.root / "different-output").as_posix(),
        ).with_digest()
        self.assertNotEqual(changed.request_digest, request.request_digest)
        decoded = json.loads(native_linux_qualification_request_v2_bytes(changed))
        self.assertEqual(
            decoded["publication_directory"], changed.publication_directory
        )

    def test_installed_cli_surface_creates_request_and_rejects_abbreviation(
        self,
    ) -> None:
        result = self._cli(
            "create-request",
            "--runtime-closure-review",
            self.closure_path.as_posix(),
            "--corpus-input-archive",
            self.corpus_path.as_posix(),
            "--qualification-root",
            self.qualification_root.as_posix(),
            "--publication-directory",
            self.publication.as_posix(),
            "--request-output",
            self.request_path.as_posix(),
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8"))
        self.assertEqual(result.stdout, self.request_path.read_bytes() + b"\n")
        self.assertEqual(stat.S_IMODE(self.request_path.stat().st_mode), 0o400)

        repeated = self._cli(
            "create-request",
            "--runtime-closure-review",
            self.closure_path.as_posix(),
            "--corpus-input-archive",
            self.corpus_path.as_posix(),
            "--qualification-root",
            self.qualification_root.as_posix(),
            "--publication-directory",
            self.publication.as_posix(),
            "--request-output",
            self.request_path.as_posix(),
        )
        self.assertEqual(repeated.returncode, 1)
        self.assertEqual(repeated.stdout, b"")
        self.assertNotIn(b"Traceback", repeated.stderr)

        abbreviated = self._cli(
            "create-request",
            "--runtime",
            self.closure_path.as_posix(),
        )
        self.assertEqual(abbreviated.returncode, 2)
        self.assertNotIn(b"Traceback", abbreviated.stderr)

    def test_real_preflight_recaptures_without_publishing_or_authority(self) -> None:
        request = self._request()
        with (
            mock.patch.object(
                operator_v2,
                "reconstruct_native_linux_executor_v2",
                return_value=self.qualification_fixture.executor,
            ),
            mock.patch.object(
                operator_v2,
                "capture_native_linux_verifier_candidate_v2",
                return_value=self.candidate,
            ) as capture,
        ):
            preflight = preflight_native_linux_qualification_v2(request)

        capture.assert_called_once()
        self.assertFalse(self.publication.exists())
        self.assertEqual(preflight.candidate_digest, self.candidate.candidate_digest)
        self.assertTrue(preflight.producer_assertion_only)
        self.assertTrue(preflight.producer_asserted_live_candidate_recaptured)
        self.assertTrue(
            preflight.producer_asserted_runtime_closure_review_rechecked
        )
        self.assertTrue(
            preflight.producer_asserted_operational_corpus_imported_and_reviewed
        )
        self.assertTrue(
            preflight.producer_asserted_qualification_root_empty_before_preflight
        )
        self.assertTrue(
            preflight.producer_asserted_qualification_root_empty_after_preflight
        )
        self.assertEqual(preflight.authority_effect, "none")
        self.assertFalse(preflight.qualification_created)
        self.assertFalse(preflight.deployment_review_created)
        self.assertFalse(preflight.approval_created)
        self.assertFalse(preflight.activation_created)

    def test_real_run_publishes_and_independently_reopens_exact_evidence(self) -> None:
        manifest = self._run_success()

        expected_names = {
            "candidate.json",
            "manifest.json",
            "operational-corpus-input-v2.json",
            "qualification.tar",
            "request.json",
            "runtime-closure-review.json",
        }
        self.assertEqual(
            {item.name for item in self.publication.iterdir()}, expected_names
        )
        self.assertEqual(stat.S_IMODE(self.publication.stat().st_mode), 0o700)
        for member in self.publication.iterdir():
            self.assertEqual(stat.S_IMODE(member.stat().st_mode), 0o400)
        self.assertEqual(
            (self.publication / "qualification.tar").read_bytes(),
            self.qualification_archive.archive_bytes,
        )
        self.assertEqual(
            verify_native_linux_qualification_output_v2(self.publication),
            manifest,
        )
        self.assertEqual(manifest.authority_effect, "none")
        self.assertFalse(manifest.qualification_created)
        self.assertFalse(manifest.deployment_review_created)
        self.assertFalse(manifest.approval_created)
        self.assertFalse(manifest.activation_created)

        cli_review = self._cli(
            "verify-output",
            self.publication.as_posix(),
        )
        self.assertEqual(
            cli_review.returncode,
            0,
            cli_review.stderr.decode("utf-8"),
        )
        self.assertEqual(
            cli_review.stdout,
            canonical_json_bytes(manifest.to_dict()) + b"\n",
        )

    def test_verify_accepts_historical_operator_implementation(self) -> None:
        manifest = self._run_success()
        historical = fixture_digest("different-current-operator-implementation")
        self.assertNotEqual(historical, manifest.operator_implementation_digest)
        with mock.patch.object(
            operator_v2,
            "native_linux_qualification_operator_v2_implementation_digest",
            return_value=historical,
        ):
            self.assertEqual(
                verify_native_linux_qualification_output_v2(self.publication),
                manifest,
            )

    def test_execution_failure_leaves_no_completion_manifest(self) -> None:
        request = self._request()
        with (
            mock.patch.object(
                operator_v2,
                "reconstruct_native_linux_executor_v2",
                return_value=self.qualification_fixture.executor,
            ),
            mock.patch.object(
                operator_v2,
                "capture_native_linux_verifier_candidate_v2",
                return_value=self.candidate,
            ),
            mock.patch.object(
                operator_v2,
                "run_and_export_native_linux_qualification_evidence_v2",
                side_effect=RuntimeError("injected qualification failure"),
            ),
            self.assertRaisesRegex(RuntimeError, "injected qualification failure"),
        ):
            run_native_linux_qualification_v2(request)

        self.assertTrue(self.publication.is_dir())
        self.assertFalse((self.publication / "manifest.json").exists())
        with self.assertRaises(NativeLinuxQualificationOperatorV2Error):
            verify_native_linux_qualification_output_v2(self.publication)

    def test_second_capture_substitution_leaves_no_completion_manifest(self) -> None:
        request = self._request()
        with (
            mock.patch.object(
                operator_v2,
                "reconstruct_native_linux_executor_v2",
                return_value=self.qualification_fixture.executor,
            ),
            mock.patch.object(
                operator_v2,
                "capture_native_linux_verifier_candidate_v2",
                side_effect=(self.candidate, self.substituted_candidate),
            ),
            mock.patch.object(
                operator_v2,
                "run_and_export_native_linux_qualification_evidence_v2",
                return_value=self.qualification_archive,
            ),
            self.assertRaisesRegex(
                NativeLinuxQualificationOperatorV2Error,
                "differs from the independently reviewed candidate",
            ),
        ):
            run_native_linux_qualification_v2(request)

        self.assertTrue(self.publication.is_dir())
        self.assertFalse((self.publication / "manifest.json").exists())

    def test_qualification_root_residue_leaves_no_completion_manifest(self) -> None:
        request = self._request()

        def leave_residue(**_arguments):
            residue = self.qualification_root / "unexpected-residue"
            residue.write_bytes(b"residue")
            return self.qualification_archive

        with (
            mock.patch.object(
                operator_v2,
                "reconstruct_native_linux_executor_v2",
                return_value=self.qualification_fixture.executor,
            ),
            mock.patch.object(
                operator_v2,
                "capture_native_linux_verifier_candidate_v2",
                return_value=self.candidate,
            ),
            mock.patch.object(
                operator_v2,
                "run_and_export_native_linux_qualification_evidence_v2",
                side_effect=leave_residue,
            ),
            self.assertRaisesRegex(
                NativeLinuxQualificationOperatorV2Error,
                "no longer empty",
            ),
        ):
            run_native_linux_qualification_v2(request)

        self.assertFalse((self.publication / "manifest.json").exists())

    def test_existing_publication_is_refused_before_execution(self) -> None:
        self.publication.mkdir(mode=0o700)
        request = self._request()
        with (
            mock.patch.object(
                operator_v2,
                "reconstruct_native_linux_executor_v2",
                return_value=self.qualification_fixture.executor,
            ),
            mock.patch.object(
                operator_v2,
                "capture_native_linux_verifier_candidate_v2",
                return_value=self.candidate,
            ),
            mock.patch.object(
                operator_v2,
                "run_and_export_native_linux_qualification_evidence_v2",
            ) as forbidden,
            self.assertRaisesRegex(
                NativeLinuxQualificationOperatorV2Error,
                "already exists",
            ),
        ):
            run_native_linux_qualification_v2(request)
        forbidden.assert_not_called()
        self.assertEqual(tuple(self.publication.iterdir()), ())

    def test_verify_rejects_missing_and_extra_members(self) -> None:
        self._run_success()
        missing = self._copy_publication("missing-member")
        (missing / "candidate.json").unlink()
        with self.assertRaisesRegex(
            NativeLinuxQualificationOperatorV2Error,
            "inventory",
        ):
            verify_native_linux_qualification_output_v2(missing)

        extra = self._copy_publication("extra-member")
        unexpected = extra / "unexpected.json"
        unexpected.write_bytes(b"{}")
        unexpected.chmod(0o400)
        with self.assertRaisesRegex(
            NativeLinuxQualificationOperatorV2Error,
            "inventory",
        ):
            verify_native_linux_qualification_output_v2(extra)

    def test_verify_rejects_tampered_or_wrong_mode_members(self) -> None:
        self._run_success()
        tampered = self._copy_publication("tampered-member")
        target = tampered / "candidate.json"
        target.chmod(0o600)
        target.write_bytes(target.read_bytes() + b"\n")
        target.chmod(0o400)
        with self.assertRaises(NativeLinuxQualificationOperatorV2Error):
            verify_native_linux_qualification_output_v2(tampered)

        wrong_mode = self._copy_publication("wrong-mode-member")
        (wrong_mode / "request.json").chmod(0o600)
        with self.assertRaisesRegex(
            NativeLinuxQualificationOperatorV2Error,
            "mode-0400",
        ):
            verify_native_linux_qualification_output_v2(wrong_mode)

    def test_verify_rejects_manifest_request_digest_mismatch(self) -> None:
        self._run_success()
        mismatched = self._copy_publication("mismatched-manifest")
        path = mismatched / "manifest.json"
        manifest = NativeLinuxQualificationOutputManifestV2.from_dict(
            json.loads(path.read_bytes())
        )
        changed = replace(
            manifest,
            output_manifest_digest="",
            request_digest=fixture_digest("another-request"),
        ).with_digest()
        path.chmod(0o600)
        path.write_bytes(canonical_json_bytes(changed.to_dict()))
        path.chmod(0o400)
        with self.assertRaisesRegex(
            NativeLinuxQualificationOperatorV2Error,
            "request_digest",
        ):
            verify_native_linux_qualification_output_v2(mismatched)

    def test_verify_rejects_hardlink_and_symlink_members(self) -> None:
        self._run_success()
        hardlinked = self._copy_publication("hardlinked-member")
        hardlink_shadow = self.root / "hardlink-shadow"
        os.link(hardlinked / "candidate.json", hardlink_shadow)
        with self.assertRaisesRegex(
            NativeLinuxQualificationOperatorV2Error,
            "single-link",
        ):
            verify_native_linux_qualification_output_v2(hardlinked)

        symlinked = self._copy_publication("symlinked-member")
        symlink_target = self.root / "symlink-target"
        symlink_target.write_bytes((symlinked / "candidate.json").read_bytes())
        symlink_target.chmod(0o400)
        (symlinked / "candidate.json").unlink()
        (symlinked / "candidate.json").symlink_to(symlink_target)
        with self.assertRaisesRegex(
            NativeLinuxQualificationOperatorV2Error,
            "regular file|safely",
        ):
            verify_native_linux_qualification_output_v2(symlinked)


if __name__ == "__main__":
    unittest.main()
