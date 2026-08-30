from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import signal
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

from proofgraph.canonical import SCHEMA_VERSION, canonical_json_bytes, sha256_digest
from proofgraph.verification_native_darwin_qualification_v2 import (
    NATIVE_DARWIN_QUALIFICATION_SUITE_V2_PROFILE,
    NativeDarwinQualificationBundleV2,
    NativeDarwinQualificationV2Error,
    _NATIVE_DARWIN_QUALIFICATION_SOURCE_CLOSURE_V2,
    _internal_source_dependencies_v2,
    _memory_excess_request_object,
    _require_memory_excess_evidence,
    _require_memory_excess_policy_eligibility,
    native_darwin_qualification_suite_digest_v2,
    review_native_darwin_qualification_bundle_v2,
)
from proofgraph.verification_qualification_v2 import QualificationEvidenceBlobV2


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
        self.request_payload = canonical_json_bytes(
            _memory_excess_request_object(
                nonce=self.nonce,
                candidate_digest=self.candidate_digest,
                corpus=self.corpus,
            )
        )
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

    def _review(self, result: dict[str, object]) -> None:
        _require_memory_excess_evidence(
            request_payload=self.request_payload,
            result_payload=canonical_json_bytes(result),
            candidate_digest=self.candidate_digest,
            corpus=self.corpus,
            isolation_backend=self.isolation_backend,
        )

    def test_exact_resource_limited_result_replays(self) -> None:
        self._review(self.result)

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


@unittest.skipUnless(sys.platform == "darwin", "native Darwin qualification test")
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
