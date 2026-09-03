from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import signal
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

from proofgraph.canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
)
from proofgraph.executor_darwin_v2 import NativeDarwinExecutorV2Policy
from proofgraph.verification_authority import BASELINE_VERIFIER_CAPABILITIES
from proofgraph.verification_native_darwin_qualification_v2 import (
    NATIVE_DARWIN_QUALIFICATION_PROBE_EVIDENCE_V2_RECORD_TYPE,
    NATIVE_DARWIN_QUALIFICATION_REPORT_V2_RECORD_TYPE,
    NATIVE_DARWIN_QUALIFICATION_STRUCTURAL_EVIDENCE_V2_RECORD_TYPE,
    NATIVE_DARWIN_QUALIFICATION_SUITE_V2_PROFILE,
    NativeDarwinQualificationBundleV2,
    NativeDarwinQualificationProbeEvidenceV2,
    NativeDarwinQualificationReportV2,
    NativeDarwinQualificationStructuralEvidenceV2,
    NativeDarwinQualificationV2Error,
    _DIRECT_PROBE_DRIVER,
    _NATIVE_DARWIN_QUALIFICATION_SOURCE_CLOSURE_V2,
    _PROBE_CAPABILITIES,
    _PROBE_STATUSES,
    _build_capability_index,
    _direct_probe_request_object,
    _internal_source_dependencies_v2,
    _memory_excess_request_object,
    _require_direct_probe_evidence,
    _require_memory_excess_evidence,
    _require_memory_excess_policy_eligibility,
    native_darwin_qualification_suite_digest_v2,
    review_native_darwin_qualification_bundle_v2,
)
from proofgraph.verification_qualification_v2 import (
    QualificationCapabilityEvidenceV2,
    QualificationEvidenceBlobV2,
)


class NativeDarwinQualificationSourceClosureV2Tests(unittest.TestCase):
    def test_every_declared_source_contributes_to_the_suite_digest(self) -> None:
        import proofgraph.verification_native_darwin_qualification_v2 as qualification

        module_root = Path(qualification.__file__).resolve(strict=True).parent
        source_digests = {
            name: sha256_digest((module_root / name).read_bytes())
            for name in _NATIVE_DARWIN_QUALIFICATION_SOURCE_CLOSURE_V2
        }
        expected = sha256_digest(
            canonical_json_bytes(
                {
                    "schema_version": SCHEMA_VERSION,
                    "profile": NATIVE_DARWIN_QUALIFICATION_SUITE_V2_PROFILE,
                    "source_digests": source_digests,
                }
            )
        )
        self.assertEqual(native_darwin_qualification_suite_digest_v2(), expected)

    def test_dynamic_sandbox_worker_is_in_the_closed_source_set(self) -> None:
        import proofgraph.verification_native_darwin_qualification_v2 as qualification

        module_root = Path(qualification.__file__).resolve(strict=True).parent
        self.assertIn(
            "sandbox_worker.py",
            _NATIVE_DARWIN_QUALIFICATION_SOURCE_CLOSURE_V2,
        )
        self.assertIn(
            "sandbox_worker.py",
            _internal_source_dependencies_v2(
                (module_root / "executor.py").read_bytes(),
                source_name="executor.py",
                module_root=module_root,
            ),
        )

    def test_package_and_literal_dynamic_import_forms_are_closed(self) -> None:
        import proofgraph.verification_native_darwin_qualification_v2 as qualification

        module_root = Path(qualification.__file__).resolve(strict=True).parent
        omitted_name = "verification_new_qualification_dependency_v2.py"
        original_is_file = Path.is_file

        def internal_module_exists(path: Path) -> bool:
            return path.name == omitted_name or original_is_file(path)

        sources = (
            b"from proofgraph import verification_new_qualification_dependency_v2\n",
            b"import_module('proofgraph.verification_new_qualification_dependency_v2')\n",
            b"__import__('proofgraph.verification_new_qualification_dependency_v2')\n",
            b"COMMAND = ('python', '-m', "
            b"'proofgraph.verification_new_qualification_dependency_v2')\n",
        )
        with mock.patch.object(Path, "is_file", internal_module_exists):
            for payload in sources:
                with self.subTest(payload=payload):
                    self.assertIn(
                        omitted_name,
                        _internal_source_dependencies_v2(
                            payload,
                            source_name="synthetic.py",
                            module_root=module_root,
                        ),
                    )
        with self.assertRaisesRegex(
            NativeDarwinQualificationV2Error,
            "unresolved dynamic import",
        ):
            _internal_source_dependencies_v2(
                b"import_module(selected_name)\n",
                source_name="synthetic.py",
                module_root=module_root,
            )

    def test_new_undeclared_internal_import_fails_closed(self) -> None:
        original_read_bytes = Path.read_bytes
        original_is_file = Path.is_file
        omitted_name = "verification_new_qualification_dependency_v2.py"

        def imported_dependency(path: Path) -> bytes:
            payload = original_read_bytes(path)
            if path.name == "verification_native_darwin_qualification_v2.py":
                return payload + (
                    b"\nfrom .verification_new_qualification_dependency_v2 "
                    b"import dependency\n"
                )
            return payload

        def internal_module_exists(path: Path) -> bool:
            return path.name == omitted_name or original_is_file(path)

        with (
            mock.patch.object(Path, "read_bytes", imported_dependency),
            mock.patch.object(Path, "is_file", internal_module_exists),
        ):
            with self.assertRaisesRegex(
                NativeDarwinQualificationV2Error,
                "omits internal dependencies: "
                "verification_new_qualification_dependency_v2.py",
            ):
                native_darwin_qualification_suite_digest_v2()


class NativeDarwinQualificationGeneration3PortableTests(unittest.TestCase):
    @staticmethod
    def _digest(label: str) -> str:
        return sha256_digest(label.encode("ascii"))

    def _report(self) -> NativeDarwinQualificationReportV2:
        evidence_digest = self._digest("portable-darwin-evidence")
        return NativeDarwinQualificationReportV2(
            candidate_digest=self._digest("portable-darwin-candidate"),
            profile_digest=self._digest("portable-darwin-profile"),
            deployment_configuration_digest=self._digest(
                "portable-darwin-configuration"
            ),
            environment_manifest_digest=self._digest(
                "portable-darwin-environment"
            ),
            toolchain_manifest_digest=self._digest("portable-darwin-toolchain"),
            runtime_closure_digest=self._digest("portable-darwin-runtime"),
            operational_corpus_digest=self._digest("portable-darwin-corpus"),
            operational_qualification_report_digest=self._digest(
                "portable-darwin-operational-report"
            ),
            operational_qualification_archive_digest=self._digest(
                "portable-darwin-operational-archive"
            ),
            operational_validator_checker_identity_digests=(),
            reproduction_only_checker_identity_digests=(),
            capability_report_digest=self._digest(
                "portable-darwin-capability-report"
            ),
            qualification_suite_digest=self._digest(
                "portable-darwin-qualification-suite"
            ),
            evidence_digests=(evidence_digest,),
            identity_blob_digests=(self._digest("portable-darwin-identity"),),
            verified_capabilities=BASELINE_VERIFIER_CAPABILITIES,
            capability_evidence=tuple(
                QualificationCapabilityEvidenceV2(
                    capability=capability,
                    direct_evidence_digests=(evidence_digest,),
                    structural_evidence_digests=(),
                )
                for capability in BASELINE_VERIFIER_CAPABILITIES
            ),
        ).with_digest()

    def test_cpu_capability_has_only_the_behavioral_stress_probe(self) -> None:
        self.assertEqual(
            tuple(
                probe_name
                for probe_name, capabilities in _PROBE_CAPABILITIES.items()
                if "resource.cpu-time-enforced" in capabilities
            ),
            ("resource.cpu-stress",),
        )

    def test_generation_two_record_types_are_rejected(self) -> None:
        request_digest = self._digest("portable-direct-request")
        result_digest = self._digest("portable-direct-result")
        probe = NativeDarwinQualificationProbeEvidenceV2(
            probe_name="environment.clean-fixed",
            capabilities=("environment.clean-fixed",),
            request_blob_digest=request_digest,
            result_blob_digest=result_digest,
            evidence_blob_digests=tuple(sorted({request_digest, result_digest})),
            expected_status="succeeded",
            observed_status="succeeded",
            passed=True,
        ).with_digest()
        structural = NativeDarwinQualificationStructuralEvidenceV2(
            check_name="candidate.exact",
            capabilities=(),
            expected_digest=self._digest("portable-structural"),
            observed_digest=self._digest("portable-structural"),
            passed=True,
        ).with_digest()
        report = self._report()
        cases = (
            (
                probe,
                "proofgraph.native-darwin-qualification-probe-evidence/2",
                "evidence_digest",
            ),
            (
                structural,
                "proofgraph.native-darwin-qualification-structural-evidence/2",
                "evidence_digest",
            ),
            (
                report,
                "proofgraph.native-darwin-qualification-report/2",
                "report_digest",
            ),
        )
        for record, old_type, identity_field in cases:
            with self.subTest(record=type(record).__name__), self.assertRaisesRegex(
                SchemaValidationError,
                "record_type",
            ):
                replace(
                    record,
                    **{identity_field: "", "record_type": old_type},
                )
        self.assertEqual(
            probe.record_type,
            NATIVE_DARWIN_QUALIFICATION_PROBE_EVIDENCE_V2_RECORD_TYPE,
        )
        self.assertEqual(
            structural.record_type,
            NATIVE_DARWIN_QUALIFICATION_STRUCTURAL_EVIDENCE_V2_RECORD_TYPE,
        )
        self.assertEqual(
            report.record_type,
            NATIVE_DARWIN_QUALIFICATION_REPORT_V2_RECORD_TYPE,
        )

    def test_report_rejects_an_incomplete_capability_index(self) -> None:
        report = self._report()
        with self.assertRaisesRegex(
            SchemaValidationError,
            "capability_evidence",
        ):
            replace(
                report,
                report_digest="",
                capability_evidence=report.capability_evidence[:-1],
            )


class NativeDarwinQualificationDirectReplayPortableTests(unittest.TestCase):
    probe_name = "environment.clean-fixed"
    nonce = "2" * 64
    isolation_backend = "portable-native-darwin-seatbelt-v2"
    candidate_digest = sha256_digest(b"portable-direct-candidate")

    def setUp(self) -> None:
        self.policy = NativeDarwinExecutorV2Policy(
            max_stdout_bytes=32,
            max_stderr_bytes=32,
            max_output_file_bytes=32,
            max_aggregate_output_bytes=64,
            max_timeout_seconds=10,
            min_memory_bytes=64 * 1024 * 1024,
            max_memory_bytes=64 * 1024 * 1024,
            open_files=16,
        )
        self.corpus = SimpleNamespace(
            corpus_digest=sha256_digest(b"portable-direct-corpus"),
            timeout_control_executable_alias="python",
            timeout_control_executable_digest=sha256_digest(
                b"portable-direct-python"
            ),
            timeout_control_argv_template=("python", "{timeout_driver}"),
            timeout_control_memory_bytes=64 * 1024 * 1024,
        )
        working = Path("/private/tmp/.proofgraph-direct-portable-v3/input")
        output = working.parent / "output"
        self.request = _direct_probe_request_object(
            probe_name=self.probe_name,
            nonce=self.nonce,
            candidate_digest=self.candidate_digest,
            corpus=self.corpus,
            working_root=working,
            output_root=output,
            policy=self.policy,
            memory_bytes=self.corpus.timeout_control_memory_bytes,
        )
        self.request_blob = QualificationEvidenceBlobV2.capture(
            canonical_json_bytes(self.request)
        )
        self.stdout_blob = QualificationEvidenceBlobV2.capture(
            b"PASS:environment.clean-fixed\n"
        )
        self.stderr_blob = QualificationEvidenceBlobV2.capture(b"")
        self.driver_blob = QualificationEvidenceBlobV2.capture(_DIRECT_PROBE_DRIVER)
        self.result = {
            "schema_version": SCHEMA_VERSION,
            "profile": "proofgraph.native-darwin-direct-probe-result/3",
            "probe_name": self.probe_name,
            "request_blob_digest": self.request_blob.payload_digest,
            "exit_code": 0,
            "exit_status": "succeeded",
            "timed_out": False,
            "wall_time_nanoseconds": 1,
            "peak_memory_bytes": 1024,
            "isolation_backend": self.isolation_backend,
            "stdout_digest": self.stdout_blob.payload_digest,
            "stdout_size_bytes": self.stdout_blob.size_bytes,
            "stderr_digest": self.stderr_blob.payload_digest,
            "stderr_size_bytes": self.stderr_blob.size_bytes,
            "output_files": [],
        }
        self.result_blob = QualificationEvidenceBlobV2.capture(
            canonical_json_bytes(self.result)
        )
        retained = {
            self.request_blob.payload_digest,
            self.result_blob.payload_digest,
            self.stdout_blob.payload_digest,
            self.stderr_blob.payload_digest,
            self.driver_blob.payload_digest,
        }
        self.evidence = NativeDarwinQualificationProbeEvidenceV2(
            probe_name=self.probe_name,
            capabilities=tuple(sorted(_PROBE_CAPABILITIES[self.probe_name])),
            request_blob_digest=self.request_blob.payload_digest,
            result_blob_digest=self.result_blob.payload_digest,
            evidence_blob_digests=tuple(sorted(retained)),
            expected_status=_PROBE_STATUSES[self.probe_name],
            observed_status=_PROBE_STATUSES[self.probe_name],
            passed=True,
        ).with_digest()
        self.blobs = {
            item.payload_digest: item
            for item in (
                self.request_blob,
                self.result_blob,
                self.stdout_blob,
                self.stderr_blob,
                self.driver_blob,
            )
        }

    def _review(
        self,
        evidence: NativeDarwinQualificationProbeEvidenceV2,
        blobs: dict[str, QualificationEvidenceBlobV2],
    ) -> None:
        _require_direct_probe_evidence(
            evidence=evidence,
            blobs=blobs,
            candidate_digest=self.candidate_digest,
            corpus=self.corpus,
            policy=self.policy,
            isolation_backend=self.isolation_backend,
        )

    def _replace_result(
        self,
        **changes: object,
    ) -> tuple[
        NativeDarwinQualificationProbeEvidenceV2,
        dict[str, QualificationEvidenceBlobV2],
    ]:
        result = {**self.result, **changes}
        result_blob = QualificationEvidenceBlobV2.capture(
            canonical_json_bytes(result)
        )
        retained = set(self.evidence.evidence_blob_digests)
        retained.remove(self.result_blob.payload_digest)
        retained.add(result_blob.payload_digest)
        evidence = replace(
            self.evidence,
            evidence_digest="",
            result_blob_digest=result_blob.payload_digest,
            evidence_blob_digests=tuple(sorted(retained)),
        ).with_digest()
        blobs = dict(self.blobs)
        blobs.pop(self.result_blob.payload_digest)
        blobs[result_blob.payload_digest] = result_blob
        return evidence, blobs

    def _replace_request(
        self,
        **changes: object,
    ) -> tuple[
        NativeDarwinQualificationProbeEvidenceV2,
        dict[str, QualificationEvidenceBlobV2],
    ]:
        request_blob = QualificationEvidenceBlobV2.capture(
            canonical_json_bytes({**self.request, **changes})
        )
        result_blob = QualificationEvidenceBlobV2.capture(
            canonical_json_bytes(
                {
                    **self.result,
                    "request_blob_digest": request_blob.payload_digest,
                }
            )
        )
        retained = set(self.evidence.evidence_blob_digests)
        retained.remove(self.request_blob.payload_digest)
        retained.remove(self.result_blob.payload_digest)
        retained.update((request_blob.payload_digest, result_blob.payload_digest))
        evidence = replace(
            self.evidence,
            evidence_digest="",
            request_blob_digest=request_blob.payload_digest,
            result_blob_digest=result_blob.payload_digest,
            evidence_blob_digests=tuple(sorted(retained)),
        ).with_digest()
        blobs = dict(self.blobs)
        blobs.pop(self.request_blob.payload_digest)
        blobs.pop(self.result_blob.payload_digest)
        blobs[request_blob.payload_digest] = request_blob
        blobs[result_blob.payload_digest] = result_blob
        return evidence, blobs

    def test_exact_portable_direct_result_replays(self) -> None:
        self._review(self.evidence, self.blobs)

    def test_direct_result_rejects_extra_fields_and_generation_two(self) -> None:
        cases = (
            ({"unexpected": True}, "result is malformed"),
            (
                {"profile": "proofgraph.native-darwin-direct-probe-result/2"},
                "result is malformed",
            ),
        )
        for changes, expected in cases:
            with self.subTest(changes=changes):
                evidence, blobs = self._replace_result(**changes)
                with self.assertRaisesRegex(
                    NativeDarwinQualificationV2Error,
                    expected,
                ):
                    self._review(evidence, blobs)

    def test_direct_result_rejects_type_confused_numeric_fields(self) -> None:
        cases = (
            {"schema_version": True},
            {"exit_code": False},
            {"stdout_size_bytes": False},
            {"stderr_size_bytes": True},
            {"wall_time_nanoseconds": False},
            {"peak_memory_bytes": False},
            {"peak_memory_bytes": -1},
            {"peak_memory_bytes": "1024"},
        )
        for changes in cases:
            with self.subTest(changes=changes):
                evidence, blobs = self._replace_result(**changes)
                with self.assertRaisesRegex(
                    NativeDarwinQualificationV2Error,
                    "result is malformed",
                ):
                    self._review(evidence, blobs)

    def test_direct_request_rejects_type_confused_schema_version(self) -> None:
        evidence, blobs = self._replace_request(schema_version=True)
        with self.assertRaisesRegex(
            NativeDarwinQualificationV2Error,
            "request was substituted",
        ):
            self._review(evidence, blobs)

    def test_direct_result_rejects_an_inexact_blob_closure(self) -> None:
        evidence = replace(
            self.evidence,
            evidence_digest="",
            evidence_blob_digests=tuple(
                digest
                for digest in self.evidence.evidence_blob_digests
                if digest != self.driver_blob.payload_digest
            ),
        ).with_digest()
        with self.assertRaisesRegex(
            NativeDarwinQualificationV2Error,
            "blob closure is inexact",
        ):
            self._review(evidence, self.blobs)


class NativeDarwinQualificationMemoryReplayV2Tests(unittest.TestCase):
    candidate_digest = sha256_digest(b"portable-native-darwin-candidate")
    isolation_backend = "darwin-seatbelt-v2"
    nonce = "1" * 64
    corpus = SimpleNamespace(
        corpus_digest=sha256_digest(b"portable-native-darwin-corpus"),
        timeout_control_executable_alias="python",
        timeout_control_executable_digest=sha256_digest(
            b"portable-native-darwin-python"
        ),
        timeout_control_argv_template=("python", "{timeout_driver}"),
    )

    def setUp(self) -> None:
        self.request = _memory_excess_request_object(
            nonce=self.nonce,
            candidate_digest=self.candidate_digest,
            corpus=self.corpus,
        )
        self.request_payload = canonical_json_bytes(self.request)
        self.result = {
            "schema_version": SCHEMA_VERSION,
            "profile": "proofgraph.native-darwin-memory-excess-result/2",
            "request_blob_digest": sha256_digest(self.request_payload),
            "attempt_id": self.nonce,
            "exit_code": -signal.SIGKILL,
            "exit_status": "resource_limit",
            "timed_out": False,
            "peak_memory_bytes": 64 * 1024 * 1024 + 1,
            "stdout_digest": sha256_digest(b""),
            "stderr_digest": sha256_digest(b""),
            "isolation_backend": self.isolation_backend,
            "output_paths": [],
        }

    def _review(
        self,
        result: dict[str, object],
        *,
        request_payload: bytes | None = None,
    ) -> None:
        _require_memory_excess_evidence(
            request_payload=(
                self.request_payload if request_payload is None else request_payload
            ),
            result_payload=canonical_json_bytes(result),
            candidate_digest=self.candidate_digest,
            corpus=self.corpus,
            isolation_backend=self.isolation_backend,
        )

    def test_exact_resource_limited_result_replays(self) -> None:
        self._review(self.result)

    def test_replay_rejects_type_confused_result_schema_version(self) -> None:
        self.result["schema_version"] = True
        with self.assertRaisesRegex(
            NativeDarwinQualificationV2Error,
            "not resource-limited exactly",
        ):
            self._review(self.result)

    def test_replay_rejects_type_confused_request_schema_version(self) -> None:
        request_payload = canonical_json_bytes(
            {**self.request, "schema_version": True}
        )
        self.result["request_blob_digest"] = sha256_digest(request_payload)
        with self.assertRaisesRegex(
            NativeDarwinQualificationV2Error,
            "request was substituted",
        ):
            self._review(self.result, request_payload=request_payload)

    def test_replay_rejects_success_exit_code_alone(self) -> None:
        self.result["exit_code"] = 0
        with self.assertRaisesRegex(
            NativeDarwinQualificationV2Error,
            "not resource-limited exactly",
        ):
            self._review(self.result)

    def test_replay_rejects_timed_out_flag_alone(self) -> None:
        self.result["timed_out"] = True
        with self.assertRaisesRegex(
            NativeDarwinQualificationV2Error,
            "not resource-limited exactly",
        ):
            self._review(self.result)

    def test_replay_rejects_peak_at_the_requested_boundary(self) -> None:
        self.result["peak_memory_bytes"] = 64 * 1024 * 1024
        with self.assertRaisesRegex(
            NativeDarwinQualificationV2Error,
            "not resource-limited exactly",
        ):
            self._review(self.result)

    def test_fixed_probe_policy_eligibility_is_explicit(self) -> None:
        accepted = {
            "min_memory_bytes": 64 * 1024 * 1024,
            "max_memory_bytes": 64 * 1024 * 1024,
            "max_timeout_seconds": 10,
        }
        _require_memory_excess_policy_eligibility(accepted)
        rejected = (
            {**accepted, "min_memory_bytes": 64 * 1024 * 1024 + 1},
            {**accepted, "max_memory_bytes": 64 * 1024 * 1024 - 1},
            {**accepted, "max_timeout_seconds": 9},
        )
        for policy in rejected:
            with self.subTest(policy=policy):
                with self.assertRaisesRegex(
                    NativeDarwinQualificationV2Error,
                    "deployment policy accepting the exact 64 MiB and 10-second",
                ):
                    _require_memory_excess_policy_eligibility(policy)


@unittest.skipUnless(
    sys.platform == "darwin"
    and os.environ.get("PROOFGRAPH_RUN_DARWIN_V2_INTEGRATION") == "1",
    "explicit native Darwin V2 integration target required",
)
class NativeDarwinQualificationMemoryEvidenceV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from tests import test_verification_native_darwin_qualification_v2 as fixtures

        cls.fixture = fixtures.NativeDarwinQualificationV2Tests
        cls.fixture.setUpClass()
        cls.bundle = cls.fixture.bundle

    @classmethod
    def tearDownClass(cls) -> None:
        cls.fixture.tearDownClass()

    def _memory_probe(self):
        matches = tuple(
            item
            for item in self.bundle.probe_evidence
            if item.probe_name == "resource.memory-excess"
        )
        self.assertEqual(len(matches), 1)
        return matches[0]

    def _replace_memory_payloads(
        self,
        *,
        request: dict[str, object] | None = None,
        result: dict[str, object] | None = None,
    ) -> NativeDarwinQualificationBundleV2:
        original_probe = self._memory_probe()
        original_blobs = {
            item.payload_digest: item for item in self.bundle.blobs
        }
        request_blob = original_blobs[original_probe.request_blob_digest]
        result_blob = original_blobs[original_probe.result_blob_digest]
        if request is not None:
            request_blob = QualificationEvidenceBlobV2.capture(
                canonical_json_bytes(request)
            )
            if result is None:
                result = json.loads(result_blob.payload)
        if result is not None:
            result = dict(result)
            result["request_blob_digest"] = request_blob.payload_digest
            result_blob = QualificationEvidenceBlobV2.capture(
                canonical_json_bytes(result)
            )
        forged_probe = replace(
            original_probe,
            evidence_digest="",
            request_blob_digest=request_blob.payload_digest,
            result_blob_digest=result_blob.payload_digest,
            evidence_blob_digests=tuple(
                sorted(
                    {
                        request_blob.payload_digest,
                        result_blob.payload_digest,
                    }
                )
            ),
        ).with_digest()
        probes = tuple(
            forged_probe if item is original_probe else item
            for item in self.bundle.probe_evidence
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
        discarded = {
            original_probe.request_blob_digest,
            original_probe.result_blob_digest,
        } - {request_blob.payload_digest, result_blob.payload_digest}
        blobs = {
            digest: item
            for digest, item in original_blobs.items()
            if digest not in discarded
        }
        blobs[request_blob.payload_digest] = request_blob
        blobs[result_blob.payload_digest] = result_blob
        return NativeDarwinQualificationBundleV2(
            report=report,
            probe_evidence=probes,
            structural_evidence=self.bundle.structural_evidence,
            blobs=tuple(blobs[digest] for digest in sorted(blobs)),
        )

    def test_live_memory_excess_probe_is_retained_and_replayable(self) -> None:
        report = review_native_darwin_qualification_bundle_v2(self.bundle)
        probe = self._memory_probe()
        blobs = {item.payload_digest: item for item in self.bundle.blobs}
        request = json.loads(blobs[probe.request_blob_digest].payload)
        result = json.loads(blobs[probe.result_blob_digest].payload)

        self.assertEqual(probe.expected_status, "resource-limited")
        self.assertEqual(probe.observed_status, "resource-limited")
        self.assertTrue(probe.passed)
        self.assertEqual(request["candidate_digest"], report.candidate_digest)
        self.assertGreater(
            request["touched_memory_bytes"],
            request["requested_memory_bytes"],
        )
        self.assertEqual(result["exit_status"], "resource_limit")
        self.assertEqual(result["exit_code"], -signal.SIGKILL)
        self.assertFalse(result["timed_out"])
        self.assertGreater(
            result["peak_memory_bytes"],
            request["requested_memory_bytes"],
        )

    def test_direct_probe_replay_rejects_self_consistent_memory_substitution(self) -> None:
        original_probe = next(
            item
            for item in self.bundle.probe_evidence
            if item.probe_name == "environment.clean-fixed"
        )
        original_blobs = {
            item.payload_digest: item for item in self.bundle.blobs
        }
        request = json.loads(
            original_blobs[original_probe.request_blob_digest].payload
        )
        request["memory_bytes"] += 1
        request_blob = QualificationEvidenceBlobV2.capture(
            canonical_json_bytes(request)
        )
        result = json.loads(
            original_blobs[original_probe.result_blob_digest].payload
        )
        result["request_blob_digest"] = request_blob.payload_digest
        result_blob = QualificationEvidenceBlobV2.capture(
            canonical_json_bytes(result)
        )
        evidence_blobs = set(original_probe.evidence_blob_digests)
        evidence_blobs.difference_update(
            {
                original_probe.request_blob_digest,
                original_probe.result_blob_digest,
            }
        )
        evidence_blobs.update(
            {request_blob.payload_digest, result_blob.payload_digest}
        )
        forged_probe = replace(
            original_probe,
            evidence_digest="",
            request_blob_digest=request_blob.payload_digest,
            result_blob_digest=result_blob.payload_digest,
            evidence_blob_digests=tuple(sorted(evidence_blobs)),
        ).with_digest()
        probes = tuple(
            forged_probe if item is original_probe else item
            for item in self.bundle.probe_evidence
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
        discarded = {
            original_probe.request_blob_digest,
            original_probe.result_blob_digest,
        } - {request_blob.payload_digest, result_blob.payload_digest}
        blobs = {
            digest: item
            for digest, item in original_blobs.items()
            if digest not in discarded
        }
        blobs[request_blob.payload_digest] = request_blob
        blobs[result_blob.payload_digest] = result_blob
        forged = NativeDarwinQualificationBundleV2(
            report=report,
            probe_evidence=probes,
            structural_evidence=self.bundle.structural_evidence,
            blobs=tuple(blobs[digest] for digest in sorted(blobs)),
        )
        with self.assertRaisesRegex(
            NativeDarwinQualificationV2Error,
            "request was substituted",
        ):
            review_native_darwin_qualification_bundle_v2(forged)

    def test_replay_rejects_missing_memory_excess_probe(self) -> None:
        memory_probe = self._memory_probe()
        probes = tuple(
            item for item in self.bundle.probe_evidence if item is not memory_probe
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
        ).with_digest()
        discarded = {
            memory_probe.request_blob_digest,
            memory_probe.result_blob_digest,
        }
        bundle = NativeDarwinQualificationBundleV2(
            report=report,
            probe_evidence=probes,
            structural_evidence=self.bundle.structural_evidence,
            blobs=tuple(
                item
                for item in self.bundle.blobs
                if item.payload_digest not in discarded
            ),
        )
        with self.assertRaisesRegex(
            NativeDarwinQualificationV2Error,
            "probe contract is incomplete or reordered",
        ):
            review_native_darwin_qualification_bundle_v2(bundle)

    def test_replay_rejects_substituted_memory_excess_request(self) -> None:
        probe = self._memory_probe()
        blobs = {item.payload_digest: item for item in self.bundle.blobs}
        request = json.loads(blobs[probe.request_blob_digest].payload)
        request["touched_memory_bytes"] += 4096
        bundle = self._replace_memory_payloads(request=request)

        with self.assertRaisesRegex(
            NativeDarwinQualificationV2Error,
            "memory-excess request was substituted",
        ):
            review_native_darwin_qualification_bundle_v2(bundle)

    def test_replay_rejects_successful_memory_excess_result(self) -> None:
        probe = self._memory_probe()
        blobs = {item.payload_digest: item for item in self.bundle.blobs}
        result = json.loads(blobs[probe.result_blob_digest].payload)
        result.update(exit_code=0, exit_status="succeeded", timed_out=False)
        bundle = self._replace_memory_payloads(result=result)

        with self.assertRaisesRegex(
            NativeDarwinQualificationV2Error,
            "memory-excess workload was not resource-limited exactly",
        ):
            review_native_darwin_qualification_bundle_v2(bundle)

    def test_replay_rejects_timed_out_memory_excess_result(self) -> None:
        probe = self._memory_probe()
        blobs = {item.payload_digest: item for item in self.bundle.blobs}
        result = json.loads(blobs[probe.result_blob_digest].payload)
        result.update(exit_code=-9, exit_status="timed_out", timed_out=True)
        bundle = self._replace_memory_payloads(result=result)

        with self.assertRaisesRegex(
            NativeDarwinQualificationV2Error,
            "memory-excess workload was not resource-limited exactly",
        ):
            review_native_darwin_qualification_bundle_v2(bundle)


if __name__ == "__main__":
    unittest.main()
