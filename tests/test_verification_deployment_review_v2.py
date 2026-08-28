from __future__ import annotations

import copy
from dataclasses import replace
import json
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from proofgraph.canonical import SchemaValidationError, canonical_json_bytes, sha256_digest
from proofgraph.verification_deployment_review_v2 import (
    DeploymentReviewConclusionV2,
    MacBuildProvenanceBasisEvidenceV2,
    MacBuildProvenanceBasisV2,
    NativeRuntimeClosureBasisEvidenceV2,
    NativeRuntimeClosureBasisV2,
    ReviewedVerifierDeploymentV2,
    VerificationDeploymentReviewV2Error,
    _exact_candidate,
    _require_candidate_qualification_alias_binding,
    _require_mac_operational_timeout_binding,
    mac_vm_runtime_closure_digest_v2,
    parse_reviewed_verifier_deployment_v2,
    read_reviewed_verifier_deployment_v2,
    review_native_pre_control_runtime_closure_v2,
    review_verifier_deployment_v2,
    reviewed_verifier_deployment_v2_bytes,
    write_reviewed_verifier_deployment_v2,
)
from proofgraph.verification_qualification_archive_v2 import (
    LINUX_QUALIFICATION_BUNDLE_KIND_V2,
    MAC_VM_QUALIFICATION_BUNDLE_KIND_V2,
    QualificationBundleArchiveV2,
)
from proofgraph.verification_native_linux_operator_v2 import (
    NativeLinuxQualificationOutputManifestV2,
)
from proofgraph.verification_qualification_v2 import QualificationEvidenceBlobV2
from tests.verification_deployment_review_v2_fixtures import (
    fixture_digest,
    make_fixture_native_candidate_v2,
    make_native_qualification_output_manifest_v2,
    make_reviewed_native_deployment_v2,
    synthetic_mac_build_chain_for_candidate_v2,
)


def _archive() -> QualificationBundleArchiveV2:
    payload = b"retained qualification archive fixture"
    return QualificationBundleArchiveV2(
        archive_bytes=payload,
        archive_digest=sha256_digest(payload),
        manifest_digest=fixture_digest("qualification-archive-manifest"),
        bundle_kind=LINUX_QUALIFICATION_BUNDLE_KIND_V2,
        size_bytes=len(payload),
    )


def _qualification_alias_bundle(
    report,
    *,
    checker_aliases: tuple[str, ...] | None,
    probe_alias: str,
    executable_alias_bindings: tuple[tuple[str, str], ...] | None = None,
    probe_executable_digest: str | None = None,
):
    suite: dict[str, object] = {"probe_executable_alias": probe_alias}
    if checker_aliases is not None:
        suite["checker_executable_aliases"] = list(checker_aliases)
    if executable_alias_bindings is not None:
        suite["executable_alias_bindings"] = [
            {"alias": alias, "declared_digest": digest_}
            for alias, digest_ in executable_alias_bindings
        ]
    if probe_executable_digest is not None:
        suite["probe_executable_digest"] = probe_executable_digest
    blob = QualificationEvidenceBlobV2.capture(canonical_json_bytes(suite))
    bound_report = replace(
        report,
        report_digest="",
        qualification_suite_digest=blob.payload_digest,
        identity_blob_digests=(blob.payload_digest,),
    ).with_digest()
    return SimpleNamespace(report=bound_report, blobs=(blob,))


def _native_candidate_alias_bindings(candidate) -> tuple[tuple[str, str], ...]:
    configured = candidate.deployment_configuration.configuration[
        "executable_bindings"
    ]
    aliases = sorted(
        {*candidate.checker_executable_aliases, candidate.qualification_probe_alias}
    )
    return tuple(
        (alias, configured[alias]["declared_digest"])
        for alias in aliases
    )


class NativeDeploymentReviewV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.candidate = make_fixture_native_candidate_v2()
        self.review = make_reviewed_native_deployment_v2(
            candidate=self.candidate,
            capability_report_digest=fixture_digest("native-capability"),
            qualification_suite_digest=fixture_digest("native-suite"),
            evidence_digests=(fixture_digest("native-qualification-evidence"),),
            label="deployment-review-test",
        )

    def test_native_closure_rederives_exact_launch_and_inventory(self) -> None:
        closure = self.review.native_runtime_closure_review
        assert closure is not None
        self.assertEqual(closure.candidate, self.candidate)
        self.assertEqual(
            closure.environment_inventory,
            self.candidate.environment_manifest.critical_files,
        )
        self.assertEqual(closure.launcher_cwd, "/")
        self.assertEqual(closure.launcher_environment["PATH"], "")
        self.assertIn("/proc/self/fd/{worker_fd}", closure.launcher_argv_template)
        self.assertFalse(closure.trace_only_evidence_accepted)
        self.assertFalse(closure.qualification_created)

    def test_trace_only_empty_and_mutated_closure_evidence_fail(self) -> None:
        with self.assertRaises((SchemaValidationError, ValueError)):
            NativeRuntimeClosureBasisEvidenceV2(
                basis="trace-only",  # type: ignore[arg-type]
                closure_manifest_digest=fixture_digest("trace"),
            )
        with self.assertRaises(VerificationDeploymentReviewV2Error):
            review_native_pre_control_runtime_closure_v2(
                candidate=self.candidate,
                closure_basis_evidence=(),
                external_closure_evidence_digests=(),
                reviewer_conclusion=DeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE,
                reviewed_by="reviewer",
                reviewed_at="2026-08-27T00:00:00Z",
                reviewer_statement="Reviewed declarative closure.",
            )
        closure = self.review.native_runtime_closure_review
        assert closure is not None
        with self.assertRaisesRegex(SchemaValidationError, "launcher_cwd"):
            replace(closure, launcher_cwd="/tmp")

    def test_strict_archive_import_binds_candidate_report_and_closure(self) -> None:
        archive = _archive()
        closure = self.review.native_runtime_closure_review
        assert closure is not None
        alias_bindings = _native_candidate_alias_bindings(self.candidate)
        imported = _qualification_alias_bundle(
            self.review.qualification_report,
            checker_aliases=self.candidate.checker_executable_aliases,
            probe_alias=self.candidate.qualification_probe_alias,
            executable_alias_bindings=alias_bindings,
            probe_executable_digest=dict(alias_bindings)[
                self.candidate.qualification_probe_alias
            ],
        )
        with mock.patch(
            "proofgraph.verification_deployment_review_v2."
            "import_linux_qualification_bundle_archive_v2",
            return_value=imported,
        ):
            output_manifest = make_native_qualification_output_manifest_v2(
                candidate=self.candidate,
                runtime_closure_review=closure,
                qualification_archive_digest=archive.archive_digest,
                qualification_archive_manifest_digest=archive.manifest_digest,
                qualification_report_digest=imported.report.report_digest,
                operational_corpus_digest=(
                    imported.report.operational_corpus_digest
                ),
                label="strict-archive-import",
            )
            reviewed = review_verifier_deployment_v2(
                candidate=self.candidate,
                qualification_archive=archive,
                reviewer_conclusion=(
                    DeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE
                ),
                reviewed_by="independent-reviewer",
                reviewed_at="2026-08-27T00:00:00Z",
                reviewer_statement="Exact archive and deployment reviewed.",
                native_qualification_output_manifest=output_manifest.to_dict(),
                native_runtime_closure_review=closure,
            )
        self.assertEqual(reviewed.qualification_archive_digest, archive.archive_digest)
        self.assertEqual(reviewed.candidate_digest, self.candidate.candidate_digest)

        other_candidate = make_fixture_native_candidate_v2(
            profile_id="other-reviewed-fixture"
        )
        other_closure = review_native_pre_control_runtime_closure_v2(
            candidate=other_candidate,
            closure_basis_evidence=(
                NativeRuntimeClosureBasisEvidenceV2(
                    basis=NativeRuntimeClosureBasisV2.DECLARATIVE_IMAGE_CLOSURE,
                    closure_manifest_digest=fixture_digest("other-closure"),
                ),
            ),
            external_closure_evidence_digests=(fixture_digest("other-external"),),
            reviewer_conclusion=DeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE,
            reviewed_by="independent-reviewer",
            reviewed_at="2026-08-27T00:00:00Z",
            reviewer_statement="Other exact declarative closure reviewed.",
        )
        with mock.patch(
            "proofgraph.verification_deployment_review_v2."
            "import_linux_qualification_bundle_archive_v2",
            return_value=imported,
        ), self.assertRaisesRegex(
            VerificationDeploymentReviewV2Error, "report"
        ):
            review_verifier_deployment_v2(
                candidate=other_candidate,
                qualification_archive=_archive(),
                reviewer_conclusion=(
                    DeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE
                ),
                reviewed_by="independent-reviewer",
                reviewed_at="2026-08-27T00:00:00Z",
                reviewer_statement="Exact archive and deployment reviewed.",
                native_runtime_closure_review=other_closure,
            )

        with mock.patch(
            "proofgraph.verification_deployment_review_v2."
            "import_linux_qualification_bundle_archive_v2",
            return_value=imported,
        ), self.assertRaisesRegex(
            VerificationDeploymentReviewV2Error, "closure review"
        ):
            review_verifier_deployment_v2(
                candidate=self.candidate,
                qualification_archive=_archive(),
                reviewer_conclusion=(
                    DeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE
                ),
                reviewed_by="independent-reviewer",
                reviewed_at="2026-08-27T00:00:00Z",
                reviewer_statement="Exact archive and deployment reviewed.",
            )

        object.__setattr__(archive, "archive_bytes", b"post-construction mutation")
        with mock.patch(
            "proofgraph.verification_deployment_review_v2."
            "import_linux_qualification_bundle_archive_v2",
            return_value=SimpleNamespace(report=self.review.qualification_report),
        ), self.assertRaisesRegex(
            VerificationDeploymentReviewV2Error, "archive"
        ):
            review_verifier_deployment_v2(
                candidate=self.candidate,
                qualification_archive=archive,
                reviewer_conclusion=(
                    DeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE
                ),
                reviewed_by="independent-reviewer",
                reviewed_at="2026-08-27T00:00:00Z",
                reviewer_statement="Exact archive and deployment reviewed.",
                native_runtime_closure_review=closure,
            )

    def test_native_completion_manifest_is_required_and_strictly_bound(self) -> None:
        raw = self.review.native_qualification_output_manifest
        assert raw is not None
        manifest = NativeLinuxQualificationOutputManifestV2.from_dict(raw)

        with self.assertRaisesRegex(
            SchemaValidationError,
            "native_qualification_output_manifest",
        ):
            replace(
                self.review,
                deployment_review_digest="",
                native_qualification_output_manifest=None,
            )

        substitutions = {
            "candidate_digest": fixture_digest("manifest-other-candidate"),
            "runtime_closure_review_digest": fixture_digest(
                "manifest-other-runtime-closure"
            ),
            "operational_corpus_digest": fixture_digest(
                "manifest-other-operational-corpus"
            ),
            "qualification_archive_digest": fixture_digest(
                "manifest-other-qualification-archive"
            ),
            "qualification_archive_manifest_digest": fixture_digest(
                "manifest-other-qualification-archive-manifest"
            ),
            "qualification_report_digest": fixture_digest(
                "manifest-other-qualification-report"
            ),
            "execution_roots": ("/different-execution-root",),
            "qualification_root": manifest.execution_roots[0],
        }
        for field, value in substitutions.items():
            changed = replace(
                manifest,
                output_manifest_digest="",
                **{field: value},
            ).with_digest()
            with self.subTest(field=field), self.assertRaisesRegex(
                SchemaValidationError,
                f"native_qualification_output_manifest.{field}",
            ):
                replace(
                    self.review,
                    deployment_review_digest="",
                    native_qualification_output_manifest=changed.to_dict(),
                )

        for attribute, value in (
            ("payload_digest", fixture_digest("manifest-other-candidate-bytes")),
            ("size_bytes", 1),
        ):
            artifacts = tuple(
                replace(item, **{attribute: value})
                if item.role == "candidate"
                else item
                for item in manifest.artifacts
            )
            changed = replace(
                manifest,
                output_manifest_digest="",
                artifacts=artifacts,
            ).with_digest()
            with self.subTest(attribute=attribute), self.assertRaisesRegex(
                SchemaValidationError,
                "native_qualification_output_manifest.artifacts",
            ):
                replace(
                    self.review,
                    deployment_review_digest="",
                    native_qualification_output_manifest=changed.to_dict(),
                )

        corpus_artifacts = tuple(
            replace(
                item,
                payload_digest=fixture_digest("manifest-other-corpus-archive"),
            )
            if item.role == "operational-corpus-input"
            else item
            for item in manifest.artifacts
        )
        changed_corpus = replace(
            manifest,
            output_manifest_digest="",
            artifacts=corpus_artifacts,
        ).with_digest()
        with self.assertRaisesRegex(
            SchemaValidationError,
            "native_qualification_output_manifest.artifacts",
        ):
            replace(
                self.review,
                deployment_review_digest="",
                native_qualification_output_manifest=changed_corpus.to_dict(),
            )

        swapped_roles = tuple(
            replace(item, role="request")
            if item.role == "candidate"
            else replace(item, role="candidate")
            if item.role == "request"
            else item
            for item in manifest.artifacts
        )
        changed_roles = replace(
            manifest,
            output_manifest_digest="",
            artifacts=swapped_roles,
        ).with_digest()
        with self.assertRaisesRegex(
            SchemaValidationError,
            "native_qualification_output_manifest.artifacts",
        ):
            replace(
                self.review,
                deployment_review_digest="",
                native_qualification_output_manifest=changed_roles.to_dict(),
            )

        inexact = manifest.to_dict()
        inexact["unrecognized_field"] = True
        with self.assertRaisesRegex(
            SchemaValidationError,
            "native_qualification_output_manifest",
        ):
            replace(
                self.review,
                deployment_review_digest="",
                native_qualification_output_manifest=inexact,
            )

    def test_native_suite_alias_cross_pair_is_rejected(self) -> None:
        other_digest = fixture_digest("other-checker-digest")
        cross_paired = _qualification_alias_bundle(
            self.review.qualification_report,
            checker_aliases=("other-checker",),
            probe_alias="other-checker",
            executable_alias_bindings=(("other-checker", other_digest),),
            probe_executable_digest=other_digest,
        )
        with self.assertRaisesRegex(
            VerificationDeploymentReviewV2Error,
            "probe alias|checker aliases",
        ):
            _require_candidate_qualification_alias_binding(
                self.candidate, cross_paired
            )

    def test_native_rehashed_suite_cannot_substitute_alias_declared_digest(self) -> None:
        wrong_digest = fixture_digest("substituted-checker-digest")
        substituted = _qualification_alias_bundle(
            self.review.qualification_report,
            checker_aliases=self.candidate.checker_executable_aliases,
            probe_alias=self.candidate.qualification_probe_alias,
            executable_alias_bindings=(
                (self.candidate.qualification_probe_alias, wrong_digest),
            ),
            probe_executable_digest=wrong_digest,
        )

        with self.assertRaisesRegex(
            VerificationDeploymentReviewV2Error,
            "alias-to-digest bindings",
        ):
            _require_candidate_qualification_alias_binding(
                self.candidate, substituted
            )

    def test_native_rehashed_suite_cannot_substitute_probe_digest(self) -> None:
        alias_bindings = _native_candidate_alias_bindings(self.candidate)
        substituted = _qualification_alias_bundle(
            self.review.qualification_report,
            checker_aliases=self.candidate.checker_executable_aliases,
            probe_alias=self.candidate.qualification_probe_alias,
            executable_alias_bindings=alias_bindings,
            probe_executable_digest=fixture_digest("substituted-probe-digest"),
        )

        with self.assertRaisesRegex(
            VerificationDeploymentReviewV2Error,
            "alias-to-digest bindings",
        ):
            _require_candidate_qualification_alias_binding(
                self.candidate, substituted
            )

    def test_operational_corpus_report_and_archive_substitution_fail_closed(self) -> None:
        other_corpus_candidate = make_fixture_native_candidate_v2(
            operational_case_namespace="substituted-corpus",
        )
        self.assertEqual(other_corpus_candidate.profile, self.candidate.profile)
        self.assertNotEqual(
            other_corpus_candidate.operational_corpus_digest,
            self.candidate.operational_corpus_digest,
        )
        other_closure = review_native_pre_control_runtime_closure_v2(
            candidate=other_corpus_candidate,
            closure_basis_evidence=(
                NativeRuntimeClosureBasisEvidenceV2(
                    basis=NativeRuntimeClosureBasisV2.DECLARATIVE_IMAGE_CLOSURE,
                    closure_manifest_digest=fixture_digest(
                        "other-operational-corpus-closure"
                    ),
                ),
            ),
            external_closure_evidence_digests=(
                fixture_digest("other-operational-corpus-evidence"),
            ),
            reviewer_conclusion=DeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE,
            reviewed_by="independent-reviewer",
            reviewed_at="2026-08-27T00:00:00Z",
            reviewer_statement="Other exact operational corpus closure reviewed.",
        )
        with (
            mock.patch(
                "proofgraph.verification_deployment_review_v2."
                "import_linux_qualification_bundle_archive_v2",
                return_value=SimpleNamespace(
                    report=self.review.qualification_report
                ),
            ),
            self.assertRaisesRegex(
                VerificationDeploymentReviewV2Error,
                "report",
            ),
        ):
            review_verifier_deployment_v2(
                candidate=other_corpus_candidate,
                qualification_archive=_archive(),
                reviewer_conclusion=(
                    DeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE
                ),
                reviewed_by="independent-reviewer",
                reviewed_at="2026-08-27T00:00:00Z",
                reviewer_statement="Substituted corpus must fail.",
                native_runtime_closure_review=other_closure,
            )

        for field in (
            "operational_qualification_report_digest",
            "operational_qualification_archive_digest",
        ):
            with self.subTest(field=field), self.assertRaisesRegex(
                SchemaValidationError,
                field,
            ):
                replace(
                    self.review,
                    deployment_review_digest="",
                    **{field: fixture_digest(f"substituted-{field}")},
                )

    def test_canonical_bytes_parser_and_file_round_trip_fail_closed(self) -> None:
        payload = reviewed_verifier_deployment_v2_bytes(self.review)
        self.assertEqual(parse_reviewed_verifier_deployment_v2(payload), self.review)
        mutated = ReviewedVerifierDeploymentV2.from_dict(self.review.to_dict())
        object.__setattr__(mutated, "reviewer_statement", "Post-issuance mutation.")
        with self.assertRaises(VerificationDeploymentReviewV2Error):
            reviewed_verifier_deployment_v2_bytes(mutated)
        decoded = json.loads(payload)
        decoded["candidate_digest"] = fixture_digest("substituted-candidate")
        with self.assertRaises(VerificationDeploymentReviewV2Error):
            parse_reviewed_verifier_deployment_v2(canonical_json_bytes(decoded))
        duplicate = payload.replace(
            b'{"activation_created":false,',
            b'{"activation_created":false,"activation_created":false,',
            1,
        )
        with self.assertRaises(VerificationDeploymentReviewV2Error):
            parse_reviewed_verifier_deployment_v2(duplicate)
        too_deep = (b'[' * 70) + (b']' * 70)
        with self.assertRaisesRegex(VerificationDeploymentReviewV2Error, "depth"):
            parse_reviewed_verifier_deployment_v2(too_deep)
        huge_integer = payload.replace(b'"schema_version":1', b'"schema_version":' + b"9" * 40, 1)
        with self.assertRaises(VerificationDeploymentReviewV2Error):
            parse_reviewed_verifier_deployment_v2(huge_integer)

        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary).resolve() / "review.json"
            self.assertEqual(
                write_reviewed_verifier_deployment_v2(path, self.review), path
            )
            self.assertEqual(read_reviewed_verifier_deployment_v2(path), self.review)
            self.assertEqual(path.stat().st_mode & 0o777, 0o400)
            with self.assertRaisesRegex(
                VerificationDeploymentReviewV2Error, "already exists"
            ):
                write_reviewed_verifier_deployment_v2(path, self.review)
            path.chmod(0o600)
            path.write_bytes(payload + b"\n")
            path.chmod(0o400)
            with self.assertRaises(VerificationDeploymentReviewV2Error):
                read_reviewed_verifier_deployment_v2(path)

    def test_writer_readback_retracts_equal_length_interposition(self) -> None:
        payload = reviewed_verifier_deployment_v2_bytes(self.review)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary).resolve() / "interposed-review.json"
            real_fchmod = os.fchmod
            interposed = False

            def mutate_after_mode_change(descriptor: int, mode: int) -> None:
                nonlocal interposed
                real_fchmod(descriptor, mode)
                if mode == 0o400 and not interposed:
                    interposed = True
                    os.lseek(descriptor, 0, os.SEEK_SET)
                    self.assertEqual(os.write(descriptor, b"x"), 1)
                    os.fsync(descriptor)

            with mock.patch(
                "proofgraph.verification_deployment_review_v2.os.fchmod",
                side_effect=mutate_after_mode_change,
            ), self.assertRaisesRegex(
                VerificationDeploymentReviewV2Error,
                "payload readback",
            ):
                write_reviewed_verifier_deployment_v2(path, self.review)
            self.assertTrue(interposed)
            self.assertFalse(path.exists())
            self.assertGreater(len(payload), 1)

    def test_writer_recovers_identity_after_initial_fstat_failure(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary).resolve()
            path = parent / "initial-fstat-failure.json"
            real_fstat = os.fstat
            failed_initial_identity = False

            def fail_first_regular_fstat(descriptor: int):
                nonlocal failed_initial_identity
                metadata = real_fstat(descriptor)
                if stat.S_ISREG(metadata.st_mode) and not failed_initial_identity:
                    failed_initial_identity = True
                    raise OSError("interposed initial identity failure")
                return metadata

            with mock.patch(
                "proofgraph.verification_deployment_review_v2.os.fstat",
                side_effect=fail_first_regular_fstat,
            ), self.assertRaisesRegex(
                VerificationDeploymentReviewV2Error,
                "durably",
            ):
                write_reviewed_verifier_deployment_v2(path, self.review)
            self.assertTrue(failed_initial_identity)
            self.assertEqual(tuple(parent.iterdir()), ())

    def test_writer_atomically_publishes_one_read_only_link(self) -> None:
        payload = reviewed_verifier_deployment_v2_bytes(self.review)
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary).resolve()
            path = parent / "review.json"
            real_link = os.link
            observed_staging = False

            def inspect_then_link(
                source,
                destination,
                *,
                src_dir_fd=None,
                dst_dir_fd=None,
                follow_symlinks=True,
            ):
                nonlocal observed_staging
                self.assertEqual(destination, path.name)
                self.assertFalse(path.exists())
                staging = parent / source
                metadata = staging.stat(follow_symlinks=False)
                self.assertEqual(stat.S_IMODE(metadata.st_mode), 0o400)
                self.assertEqual(metadata.st_nlink, 1)
                self.assertEqual(staging.read_bytes(), payload)
                observed_staging = True
                return real_link(
                    source,
                    destination,
                    src_dir_fd=src_dir_fd,
                    dst_dir_fd=dst_dir_fd,
                    follow_symlinks=follow_symlinks,
                )

            with mock.patch(
                "proofgraph.verification_deployment_review_v2.os.link",
                side_effect=inspect_then_link,
            ):
                write_reviewed_verifier_deployment_v2(path, self.review)
            self.assertTrue(observed_staging)
            self.assertEqual({item.name for item in parent.iterdir()}, {path.name})
            metadata = path.stat(follow_symlinks=False)
            self.assertEqual(stat.S_IMODE(metadata.st_mode), 0o400)
            self.assertEqual(metadata.st_nlink, 1)
            self.assertEqual(path.read_bytes(), payload)

    def test_writer_retracts_link_then_raise_with_transient_unlink(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary).resolve()
            path = parent / "interposed-link.json"
            real_link = os.link
            real_unlink = os.unlink
            transient_unlinks = 0

            def link_then_raise(*args, **kwargs):
                real_link(*args, **kwargs)
                raise OSError("interposed failure after link publication")

            def fail_first_final_unlink(
                target,
                *,
                dir_fd=None,
            ):
                nonlocal transient_unlinks
                if target == path.name and transient_unlinks == 0:
                    transient_unlinks += 1
                    raise OSError("transient rollback failure")
                return real_unlink(target, dir_fd=dir_fd)

            with (
                mock.patch(
                    "proofgraph.verification_deployment_review_v2.os.link",
                    side_effect=link_then_raise,
                ),
                mock.patch(
                    "proofgraph.verification_deployment_review_v2.os.unlink",
                    side_effect=fail_first_final_unlink,
                ),
                self.assertRaisesRegex(
                    VerificationDeploymentReviewV2Error,
                    "durably",
                ),
            ):
                write_reviewed_verifier_deployment_v2(path, self.review)
            self.assertEqual(transient_unlinks, 1)
            self.assertEqual(tuple(parent.iterdir()), ())

    def test_writer_never_retracts_a_substituted_final_target(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary).resolve()
            path = parent / "substituted-final.json"
            real_link = os.link
            substitute = b"independently substituted target"

            def link_substitute_then_raise(*args, **kwargs):
                real_link(*args, **kwargs)
                path.unlink()
                path.write_bytes(substitute)
                raise OSError("interposed substitution after publication")

            with mock.patch(
                "proofgraph.verification_deployment_review_v2.os.link",
                side_effect=link_substitute_then_raise,
            ), self.assertRaisesRegex(
                VerificationDeploymentReviewV2Error,
                "could not be retracted safely",
            ):
                write_reviewed_verifier_deployment_v2(path, self.review)
            self.assertEqual(path.read_bytes(), substitute)
            self.assertEqual({item.name for item in parent.iterdir()}, {path.name})

    def test_writer_close_failure_retracts_instead_of_reporting_success(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary).resolve()
            path = parent / "close-failure.json"
            real_close = os.close
            failed_regular_close = False

            def close_then_raise_once(descriptor: int) -> None:
                nonlocal failed_regular_close
                metadata = os.fstat(descriptor)
                real_close(descriptor)
                if stat.S_ISREG(metadata.st_mode) and not failed_regular_close:
                    failed_regular_close = True
                    raise OSError("interposed regular-file close failure")

            with mock.patch(
                "proofgraph.verification_deployment_review_v2.os.close",
                side_effect=close_then_raise_once,
            ), self.assertRaisesRegex(
                VerificationDeploymentReviewV2Error,
                "durably",
            ):
                write_reviewed_verifier_deployment_v2(path, self.review)
            self.assertTrue(failed_regular_close)
            self.assertEqual(tuple(parent.iterdir()), ())


class MacDeploymentReviewV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        # This established runtime fixture owns a synthetically small test image;
        # its review still embeds an exact, canonical build-review bundle.
        from tests.test_verification_vm_runtime_v2 import (
            MacHostedLinuxVerifierRuntimeV2Tests,
        )

        self.fixture = MacHostedLinuxVerifierRuntimeV2Tests(methodName="runTest")
        self.fixture.setUp()
        self.review = self.fixture.active.deployment_review
        candidate = self.review.candidate
        bundle = self.review.mac_build_review_bundle
        assert bundle is not None
        self.chain = synthetic_mac_build_chain_for_candidate_v2(candidate, bundle)

    def tearDown(self) -> None:
        self.fixture.tearDown()

    def test_mac_review_forbids_native_completion_manifest(self) -> None:
        with mock.patch(
            "proofgraph.verification_deployment_review_v2."
            "_reviewed_mac_build_chain",
            return_value=self.chain,
        ), self.assertRaisesRegex(
            SchemaValidationError,
            "native_qualification_output_manifest",
        ):
            replace(
                self.review,
                deployment_review_digest="",
                native_qualification_output_manifest={"unexpected": True},
            )

    def _runtime_digest(
        self,
        *,
        build_basis: tuple[MacBuildProvenanceBasisEvidenceV2, ...],
        build_replay: tuple[str, ...],
        boot_replay: tuple[str, ...] | None = None,
    ) -> str:
        candidate = self.review.candidate
        bundle, root_plan, artifacts, image = self.chain
        return mac_vm_runtime_closure_digest_v2(
            candidate_digest=candidate.candidate_digest,
            build_review_bundle_digest=bundle.bundle_digest,
            image_manifest_digest=image.manifest_digest,
            final_recipe_digest=bundle.final_recipe_digest,
            root_assembly_plan_digest=root_plan.plan_digest,
            final_root_tree_digest=root_plan.root_tree_digest,
            final_artifact_verification_digest=artifacts.artifact_verification_digest,
            final_kernel_image_digest=artifacts.kernel_image_digest,
            final_initial_ramdisk_digest=artifacts.initial_ramdisk_digest,
            final_root_filesystem_digest=artifacts.root_filesystem_digest,
            host_runtime_closure_basis_evidence=(
                self.review.mac_host_runtime_closure_basis_evidence
            ),
            host_runtime_closure_evidence_digests=(
                self.review.mac_host_runtime_closure_evidence_digests
            ),
            build_provenance_basis_evidence=build_basis,
            independent_build_replay_evidence_digests=build_replay,
            independent_boot_replay_evidence_digests=(
                self.review.mac_independent_boot_replay_evidence_digests
                if boot_replay is None
                else boot_replay
            ),
            reviewer_conclusion=self.review.reviewer_conclusion,
            reviewed_by=self.review.reviewed_by,
            reviewed_at=self.review.reviewed_at,
            reviewer_statement=self.review.reviewer_statement,
            host_attestation_digest=self.review.host_attestation_digest,
        )

    def test_mac_requires_exact_bundle_host_closure_and_build_provenance(self) -> None:
        with mock.patch(
            "proofgraph.verification_deployment_review_v2._reviewed_mac_build_chain",
            return_value=self.chain,
        ):
            for field, value in (
                ("mac_build_review_bundle", None),
                ("mac_host_runtime_closure_basis_evidence", ()),
                ("mac_host_runtime_closure_evidence_digests", ()),
                ("mac_build_provenance_basis_evidence", ()),
            ):
                with self.subTest(field=field), self.assertRaises(SchemaValidationError):
                    replace(
                        self.review,
                        deployment_review_digest="",
                        **{field: value},
                    )

    def test_portable_mac_qualification_cannot_cross_deployment_review(self) -> None:
        payload = b"portable synthetic Mac qualification archive"
        archive = QualificationBundleArchiveV2(
            archive_bytes=payload,
            archive_digest=sha256_digest(payload),
            manifest_digest=fixture_digest("portable-mac-qualification-manifest"),
            bundle_kind=MAC_VM_QUALIFICATION_BUNDLE_KIND_V2,
            size_bytes=len(payload),
        )
        self.assertIsNone(self.review.qualification_report.lifecycle_report_digest)
        with (
            mock.patch(
                "proofgraph.verification_deployment_review_v2."
                "import_mac_vm_qualification_bundle_archive_v2",
                return_value=SimpleNamespace(
                    report=self.review.qualification_report,
                    blobs=(),
                ),
            ),
            self.assertRaisesRegex(
                VerificationDeploymentReviewV2Error,
                "live lifecycle evidence",
            ),
        ):
            review_verifier_deployment_v2(
                candidate=self.review.candidate,
                qualification_archive=archive,
                reviewer_conclusion=(
                    DeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE
                ),
                reviewed_by="independent-reviewer",
                reviewed_at="2026-08-27T00:00:00Z",
                reviewer_statement="Portable evidence must remain non-promotable.",
            )

    def test_mac_timeout_corpus_rejects_omission_substitution_and_extra(self) -> None:
        candidate = self.review.candidate
        archive = self.fixture.synthetic_operational_archive
        retained = QualificationEvidenceBlobV2.capture(archive.archive_bytes)
        qualification_bundle = SimpleNamespace(
            report=self.review.qualification_report,
            blobs=(retained,),
        )
        _require_mac_operational_timeout_binding(candidate, qualification_bundle)

        substituted = replace(
            candidate,
            candidate_digest="",
            operational_timeout_seconds=candidate.operational_timeout_seconds + 1,
        ).with_digest()
        with self.assertRaisesRegex(
            VerificationDeploymentReviewV2Error,
            "differs from the exact candidate",
        ):
            _require_mac_operational_timeout_binding(
                substituted, qualification_bundle
            )

        timeout_digest = candidate.operational_timeout_command_spec_digest
        for label, mutate in (
            (
                "omitted",
                lambda commands: tuple(
                    item
                    for item in commands
                    if item.command_spec_digest != timeout_digest
                ),
            ),
            ("extra", lambda commands: (*commands, commands[0])),
        ):
            changed = copy.deepcopy(candidate)
            registry = changed.guest_bootstrap.command_registry
            object.__setattr__(registry, "commands", mutate(registry.commands))
            with self.subTest(label=label), self.assertRaisesRegex(
                VerificationDeploymentReviewV2Error,
                "malformed|qualification corpus",
            ):
                _exact_candidate(changed)

    def test_mac_suite_probe_alias_cross_pair_is_rejected(self) -> None:
        candidate = self.review.candidate
        cross_paired = _qualification_alias_bundle(
            self.review.qualification_report,
            checker_aliases=None,
            probe_alias=candidate.operational_timeout_executable_alias,
        )
        self.assertNotEqual(
            candidate.operational_timeout_executable_alias,
            candidate.qualification_probe_alias,
        )
        with self.assertRaisesRegex(
            VerificationDeploymentReviewV2Error,
            "probe alias",
        ):
            _require_candidate_qualification_alias_binding(
                candidate, cross_paired
            )

    def test_baseline_uses_qualification_boot_without_independent_replay(self) -> None:
        boot_replay = set(self.review.mac_independent_boot_replay_evidence_digests)
        retained = tuple(
            digest
            for digest in self.review.retained_external_evidence_digests
            if digest not in boot_replay
        )
        with mock.patch(
            "proofgraph.verification_deployment_review_v2._reviewed_mac_build_chain",
            return_value=self.chain,
        ):
            reviewed = replace(
                self.review,
                deployment_review_digest="",
                mac_independent_boot_replay_evidence_digests=(),
                retained_external_evidence_digests=retained,
                runtime_closure_digest=self._runtime_digest(
                    build_basis=self.review.mac_build_provenance_basis_evidence,
                    build_replay=(
                        self.review.mac_independent_build_replay_evidence_digests
                    ),
                    boot_replay=(),
                ),
            ).with_digest()
        self.assertTrue(reviewed.verify_digest())
        self.assertEqual(reviewed.mac_independent_boot_replay_evidence_digests, ())

    def test_signed_vendor_provenance_is_baseline_build_replay_alternative(self) -> None:
        basis = (
            MacBuildProvenanceBasisEvidenceV2(
                basis=MacBuildProvenanceBasisV2.REVIEWED_SIGNED_VENDOR_SUPPLY_CHAIN,
                provenance_manifest_digest=fixture_digest("signed-vendor-provenance"),
                direct_binary_recipe_review_digest=fixture_digest(
                    "direct-binary-recipe-review"
                ),
            ),
        )
        retained = tuple(
            sorted(
                {
                    *self.review.mac_host_runtime_closure_evidence_digests,
                    *self.review.mac_independent_boot_replay_evidence_digests,
                    basis[0].provenance_manifest_digest,
                    basis[0].direct_binary_recipe_review_digest,
                }
            )
        )
        with mock.patch(
            "proofgraph.verification_deployment_review_v2._reviewed_mac_build_chain",
            return_value=self.chain,
        ):
            reviewed = replace(
                self.review,
                deployment_review_digest="",
                mac_build_provenance_basis_evidence=basis,
                mac_independent_build_replay_evidence_digests=(),
                retained_external_evidence_digests=retained,
                runtime_closure_digest=self._runtime_digest(
                    build_basis=basis, build_replay=()
                ),
            ).with_digest()
        self.assertTrue(reviewed.verify_digest())

    def test_mac_host_closure_or_bundle_substitution_is_rejected(self) -> None:
        host = self.review.mac_host_runtime_closure_basis_evidence[0]
        substituted = replace(
            host, closure_manifest_digest=fixture_digest("other-host-runtime")
        )
        with mock.patch(
            "proofgraph.verification_deployment_review_v2._reviewed_mac_build_chain",
            return_value=self.chain,
        ), self.assertRaisesRegex(SchemaValidationError, "runtime_closure_digest"):
            replace(
                self.review,
                deployment_review_digest="",
                mac_host_runtime_closure_basis_evidence=(substituted,),
            )
        # Strict deserialization reparses the embedded candidate before it can
        # reopen this synthetic review fixture's deliberately different tiny
        # image, so the fail-closed boundary is the candidate union itself.
        with self.assertRaisesRegex(SchemaValidationError, "candidate"):
            ReviewedVerifierDeploymentV2.from_dict(self.review.to_dict())


if __name__ == "__main__":
    unittest.main()
