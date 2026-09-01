from __future__ import annotations

from contextlib import ExitStack
from dataclasses import replace
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from proofgraph.canonical import sha256_digest
from proofgraph.verification_reproducer_binding_v2 import (
    ReproducerExecutableBindingV2,
)
from proofgraph.verification_native_darwin_deployment_v2 import (
    native_darwin_runtime_closure_review_v2_bytes,
    native_darwin_verifier_candidate_v2_bytes,
)
import proofgraph.verification_native_darwin_operator_v2 as operator_v2
from proofgraph.verification_native_darwin_operator_v2 import (
    NativeDarwinQualificationOperatorV2Error,
    NativeDarwinQualificationRequestV2,
    native_darwin_qualification_operator_v2_implementation_digest,
    parse_native_darwin_qualification_request_v2,
    preflight_native_darwin_qualification_v2,
    read_native_darwin_qualification_request_v2,
    run_native_darwin_qualification_v2,
    verify_native_darwin_qualification_output_v2,
    write_native_darwin_qualification_request_v2,
)
from proofgraph.verification_qualification_archive_v2 import (
    NATIVE_DARWIN_QUALIFICATION_BUNDLE_KIND_V2,
    QualificationBundleArchiveV2,
)
from tests import test_verification_native_darwin_deployment_v2 as deployment_fixtures


class NativeDarwinQualificationOperatorV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        fixture = deployment_fixtures.NativeDarwinDeploymentV2Tests
        fixture.setUpClass()
        cls.candidate = fixture.candidate
        cls.closure_review = fixture.runtime_closure_review
        cls.report = fixture.qualification_report

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="pg-darwin-operator-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve(strict=True)
        os.chmod(self.root, 0o700)
        self.candidate_path = self.root / "candidate-source.json"
        self.closure_review_path = self.root / "closure-review-source.json"
        self.corpus_path = self.root / "corpus-source.json"
        self.publication = self.root / "publication"
        execution_roots = operator_v2._candidate_execution_roots(self.candidate)
        self.qualification_root = Path(execution_roots[0]) / "qualification"
        self.corpus_payload = b"exact-corpus-input-fixture"
        self.corpus_archive = SimpleNamespace(
            archive_bytes=self.corpus_payload,
            archive_digest=sha256_digest(self.corpus_payload),
            corpus_digest=self.candidate.operational_corpus_digest,
        )
        self.corpus_bundle = object()
        self.request = NativeDarwinQualificationRequestV2(
            profile_id=self.candidate.profile.profile_id,
            profile_version=self.candidate.profile.profile_version,
            operator_implementation_digest=(
                native_darwin_qualification_operator_v2_implementation_digest()
            ),
            expected_candidate_digest=self.candidate.candidate_digest,
            candidate_path=self.candidate_path.as_posix(),
            runtime_closure_review_path=self.closure_review_path.as_posix(),
            runtime_closure_review_digest=(
                self.closure_review.runtime_closure_review_digest
            ),
            deployment_configuration_record_digest=(
                self.candidate.deployment_configuration_record_digest
            ),
            environment_manifest_digest=self.candidate.environment_manifest_digest,
            runtime_closure_digest=self.candidate.runtime_closure_digest,
            operational_corpus_input_archive_path=self.corpus_path.as_posix(),
            operational_corpus_input_archive_digest=(
                self.corpus_archive.archive_digest
            ),
            operational_corpus_digest=self.corpus_archive.corpus_digest,
            critical_files=operator_v2._request_critical_files(self.candidate),
            candidate_core_component_digests=self.candidate.core_component_digests,
            candidate_domain_component_digests=(
                self.candidate.domain_component_digests
            ),
            execution_roots=execution_roots,
            qualification_root=self.qualification_root.as_posix(),
            publication_directory=self.publication.as_posix(),
        ).with_digest()
        self.candidate_payload = native_darwin_verifier_candidate_v2_bytes(
            self.candidate
        )
        self.closure_review_payload = (
            native_darwin_runtime_closure_review_v2_bytes(self.closure_review)
        )
        qualification_payload = b"exact-native-darwin-qualification-fixture"
        self.qualification_archive = QualificationBundleArchiveV2(
            archive_bytes=qualification_payload,
            archive_digest=sha256_digest(qualification_payload),
            manifest_digest=sha256_digest(b"qualification-manifest"),
            bundle_kind=NATIVE_DARWIN_QUALIFICATION_BUNDLE_KIND_V2,
            size_bytes=len(qualification_payload),
        )
        self.prepared = operator_v2._PreparedNativeDarwinQualificationV2(
            request=self.request,
            request_payload=self.request.to_bytes(),
            candidate_payload=self.candidate_payload,
            candidate=self.candidate,
            closure_review_payload=self.closure_review_payload,
            closure_review=self.closure_review,
            corpus_payload=self.corpus_payload,
            corpus_archive=self.corpus_archive,
            corpus_bundle=self.corpus_bundle,
            executor=object(),
            qualification_root_handle=object(),  # type: ignore[arg-type]
        )

    def _run_patches(self) -> tuple[object, ...]:
        return (
            mock.patch.object(
                operator_v2,
                "_prepare_native_darwin_qualification_v2",
                return_value=self.prepared,
            ),
            mock.patch.object(
                operator_v2,
                "_recapture_candidate",
                return_value=self.candidate,
            ),
            mock.patch.object(operator_v2, "_reread_prepared_sources"),
            mock.patch.object(operator_v2, "_require_pinned_directory_stable"),
            mock.patch.object(
                operator_v2,
                "_close_pinned_directory",
                return_value=None,
            ),
            mock.patch.object(
                operator_v2,
                "run_native_darwin_qualification_harness_v2",
                return_value=object(),
            ),
            mock.patch.object(
                operator_v2,
                "review_native_darwin_qualification_bundle_v2",
                return_value=self.report,
            ),
            mock.patch.object(
                operator_v2,
                "export_qualification_bundle_archive_v2",
                return_value=self.qualification_archive,
            ),
            mock.patch.object(
                operator_v2,
                "_parse_pre_manifest_evidence",
                return_value=(
                    self.request,
                    self.candidate,
                    self.closure_review,
                    self.corpus_archive,
                    self.corpus_bundle,
                    self.qualification_archive,
                    self.report,
                ),
            ),
        )

    def test_request_round_trip_and_private_exclusive_custody(self) -> None:
        path = self.root / "request.json"
        write_native_darwin_qualification_request_v2(path, self.request)

        self.assertEqual(read_native_darwin_qualification_request_v2(path), self.request)
        self.assertEqual(
            parse_native_darwin_qualification_request_v2(self.request.to_bytes()),
            self.request,
        )
        self.assertEqual(path.stat().st_mode & 0o777, 0o400)
        self.assertEqual(path.stat().st_nlink, 1)
        self.assertEqual(self.request.authority_effect, "none")
        self.assertTrue(self.request.external_deployment_review_required)
        self.assertFalse(self.request.deployment_review_created)
        with self.assertRaisesRegex(Exception, "already exists"):
            write_native_darwin_qualification_request_v2(path, self.request)

    def test_request_rejects_sources_inside_an_execution_root(self) -> None:
        with self.assertRaisesRegex(Exception, "outside every execution root"):
            replace(
                self.request,
                request_digest="",
                candidate_path=(self.qualification_root / "candidate.json").as_posix(),
            )

    def test_create_request_binds_candidate_closure_review_and_corpus(self) -> None:
        source_values = (
            self.candidate_payload,
            self.candidate,
            self.closure_review_payload,
            self.closure_review,
            self.corpus_payload,
            self.corpus_archive,
            self.corpus_bundle,
        )
        with (
            mock.patch.object(
                operator_v2,
                "_read_source_inputs",
                return_value=source_values,
            ),
            mock.patch.object(operator_v2, "_require_candidate_corpus_match"),
        ):
            request = operator_v2.create_native_darwin_qualification_request_v2(
                candidate_path=self.candidate_path,
                runtime_closure_review_path=self.closure_review_path,
                operational_corpus_input_archive_path=self.corpus_path,
                qualification_root=self.qualification_root,
                publication_directory=self.publication,
            )

        self.assertEqual(request.expected_candidate_digest, self.candidate.candidate_digest)
        self.assertEqual(
            request.runtime_closure_review_digest,
            self.closure_review.runtime_closure_review_digest,
        )
        self.assertEqual(
            request.operational_corpus_input_archive_digest,
            self.corpus_archive.archive_digest,
        )

    def test_candidate_corpus_pair_rejects_same_bytes_under_another_alias(self) -> None:
        bindings = self.candidate.reproducer_executable_bindings
        self.assertIsNotNone(bindings)
        assert bindings is not None
        alternate = tuple(
            ReproducerExecutableBindingV2(
                runner_digest=item.runner_digest,
                executable_alias=f"alternate-{item.executable_alias}",
                executable_digest=item.executable_digest,
            )
            for item in bindings
        )
        corpus = SimpleNamespace(
            corpus_digest=self.candidate.operational_corpus_digest,
            validator_registry=self.candidate.validator_registry,
            acceptance_policy=self.candidate.acceptance_policy,
            reproducer_executable_bindings=alternate,
        )
        archive = SimpleNamespace(corpus_digest=corpus.corpus_digest)
        with (
            mock.patch.object(
                operator_v2,
                "review_operational_qualification_corpus_v2",
                return_value=corpus,
            ),
            self.assertRaisesRegex(
                NativeDarwinQualificationOperatorV2Error,
                "cross-paired",
            ),
        ):
            operator_v2._require_candidate_corpus_match(
                self.candidate,
                self.closure_review,
                archive,
                object(),
            )

    def test_preflight_recaptures_rereads_and_does_not_qualify(self) -> None:
        with (
            mock.patch.object(
                operator_v2,
                "_prepare_native_darwin_qualification_v2",
                return_value=self.prepared,
            ),
            mock.patch.object(
                operator_v2,
                "_recapture_candidate",
                return_value=self.candidate,
            ) as recapture,
            mock.patch.object(operator_v2, "_reread_prepared_sources") as reread,
            mock.patch.object(operator_v2, "_require_pinned_directory_stable"),
            mock.patch.object(
                operator_v2,
                "_close_pinned_directory",
                return_value=None,
            ),
            mock.patch.object(
                operator_v2,
                "run_native_darwin_qualification_harness_v2",
            ) as harness,
        ):
            preflight = preflight_native_darwin_qualification_v2(self.request)

        recapture.assert_called_once()
        reread.assert_called_once_with(self.prepared)
        harness.assert_not_called()
        self.assertEqual(preflight.candidate_digest, self.candidate.candidate_digest)
        self.assertEqual(preflight.authority_effect, "none")
        self.assertFalse(preflight.qualification_executed)

    def test_run_commits_manifest_last_and_verify_replays_publication(self) -> None:
        with ExitStack() as stack:
            patches = [stack.enter_context(item) for item in self._run_patches()]
            manifest = run_native_darwin_qualification_v2(self.request)
        recapture = patches[1]

        self.assertGreaterEqual(recapture.call_count, 3)
        self.assertEqual(manifest.authority_effect, "none")
        self.assertEqual(
            set(path.name for path in self.publication.iterdir()),
            set(operator_v2._COMPLETED_PUBLICATION_NAMES),
        )
        for path in self.publication.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o400)

        with mock.patch.object(
            operator_v2,
            "_parse_pre_manifest_evidence",
            return_value=(
                self.request,
                self.candidate,
                self.closure_review,
                self.corpus_archive,
                self.corpus_bundle,
                self.qualification_archive,
                self.report,
            ),
        ):
            acquired = operator_v2.acquire_native_darwin_qualification_publication_v2(
                self.publication
            )
        self.assertEqual(acquired.manifest, manifest)
        self.assertEqual(acquired.candidate, self.candidate)
        self.assertEqual(acquired.runtime_closure_review, self.closure_review)
        self.assertEqual(acquired.qualification_archive, self.qualification_archive)
        self.assertEqual(
            {name for name, _digest in acquired.member_digests},
            set(operator_v2._COMPLETED_PUBLICATION_NAMES),
        )

    def test_acquisition_rejects_repacked_foreign_operator_identity(self) -> None:
        with ExitStack() as stack:
            for item in self._run_patches():
                stack.enter_context(item)
            manifest = run_native_darwin_qualification_v2(self.request)

        foreign_digest = sha256_digest(b"foreign-darwin-operator")
        forged_request = replace(
            self.request,
            request_digest="",
            operator_implementation_digest=foreign_digest,
        ).with_digest()
        request_path = self.publication / operator_v2._REQUEST_FILE
        os.chmod(request_path, 0o600)
        request_path.write_bytes(forged_request.to_bytes())
        os.chmod(request_path, 0o400)

        pre_manifest_payloads = {
            name: (self.publication / name).read_bytes()
            for name in operator_v2._COMPLETED_PUBLICATION_NAMES
            if name != operator_v2._OUTPUT_MANIFEST_FILE
        }
        forged_manifest = replace(
            manifest,
            output_manifest_digest="",
            request_digest=forged_request.request_digest,
            operator_implementation_digest=foreign_digest,
            artifacts=operator_v2._artifacts(pre_manifest_payloads),
        ).with_digest()
        manifest_path = self.publication / operator_v2._OUTPUT_MANIFEST_FILE
        os.chmod(manifest_path, 0o600)
        manifest_path.write_bytes(forged_manifest.to_bytes())
        os.chmod(manifest_path, 0o400)

        with self.assertRaisesRegex(
            NativeDarwinQualificationOperatorV2Error,
            "different operator implementation",
        ):
            operator_v2.acquire_native_darwin_qualification_publication_v2(
                self.publication
            )

    def test_failed_run_never_creates_completion_manifest(self) -> None:
        with ExitStack() as stack:
            patches = [stack.enter_context(item) for item in self._run_patches()]
            patches[5].side_effect = NativeDarwinQualificationOperatorV2Error(
                "qualification failed"
            )
            with self.assertRaisesRegex(Exception, "qualification failed"):
                run_native_darwin_qualification_v2(self.request)

        self.assertTrue(self.publication.is_dir())
        self.assertFalse((self.publication / operator_v2._OUTPUT_MANIFEST_FILE).exists())

    def test_operator_implementation_drift_stops_before_qualification(self) -> None:
        with ExitStack() as stack:
            patches = [stack.enter_context(item) for item in self._run_patches()]
            stack.enter_context(
                mock.patch.object(
                    operator_v2,
                    "native_darwin_qualification_operator_v2_implementation_digest",
                    return_value=sha256_digest(b"changed-operator-source"),
                )
            )
            with self.assertRaisesRegex(Exception, "changed before qualification"):
                run_native_darwin_qualification_v2(self.request)

        patches[5].assert_not_called()
        self.assertFalse((self.publication / operator_v2._OUTPUT_MANIFEST_FILE).exists())

    def test_operator_identity_closes_over_every_producer_source(self) -> None:
        expected = set(operator_v2._OPERATOR_IMPLEMENTATION_SOURCE_SET_NAMES)
        self.assertIn("verification_native_darwin_operator_cli_v2.py", expected)
        self.assertEqual(
            set(operator_v2.native_darwin_qualification_source_closure_v2()),
            expected,
        )
        original_read_bytes = Path.read_bytes
        observed: set[str] = set()

        def observe(path: Path) -> bytes:
            observed.add(path.name)
            return original_read_bytes(path)

        with mock.patch.object(Path, "read_bytes", new=observe):
            baseline = (
                native_darwin_qualification_operator_v2_implementation_digest()
            )
        self.assertEqual(observed, expected)

        for target in expected:
            def altered(path: Path, selected: str = target) -> bytes:
                payload = original_read_bytes(path)
                if path.name == selected:
                    return payload + b"\n# operator identity mutation\n"
                return payload

            with self.subTest(source=target), mock.patch.object(
                Path,
                "read_bytes",
                new=altered,
            ):
                self.assertNotEqual(
                    native_darwin_qualification_operator_v2_implementation_digest(),
                    baseline,
                )

    def test_verify_rejects_an_extra_publication_member(self) -> None:
        with ExitStack() as stack:
            for item in self._run_patches():
                stack.enter_context(item)
            run_native_darwin_qualification_v2(self.request)
        extra = self.publication / "unexpected"
        extra.write_bytes(b"unexpected")
        os.chmod(extra, 0o400)

        with self.assertRaisesRegex(Exception, "inexact inventory"):
            verify_native_darwin_qualification_output_v2(self.publication)


if __name__ == "__main__":
    unittest.main()
