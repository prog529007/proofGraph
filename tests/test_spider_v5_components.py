from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.research import wrap_worker_outputs
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.models import ResearchCheckVerdict
from proofgraph_spider_research.end_to_end_v5_components import (
    V5_DECOMPOSE_ACTION_KIND,
    V5_DECOMPOSITION_REPORT_MEDIA_TYPE,
    V5_FINAL_AUDIT_ACTION_KIND,
    V5_FINAL_AUDIT_REPORT_MEDIA_TYPE,
    FourTwosV5ComponentError,
    V5DecompositionReport,
    V5DecompositionRequest,
    V5FinalAuditReport,
    V5FinalAuditRequest,
    V5StaticChecker,
    V5StaticWorker,
    build_v5_decomposition_action,
    build_v5_final_audit_action,
    v5_component_checker_identity,
    v5_component_worker_identity,
)
from proofgraph_spider_research.end_to_end_v5_wire import (
    FOUR_TWOS_V5_ASSEMBLY_SPEC,
    FOUR_TWOS_V5_OBLIGATION_MANIFEST,
    FOUR_TWOS_V5_PREASSEMBLY_SPECS,
    CheckedLeanModuleManifest,
    FourTwosV5ObligationSpec,
)


ADAPTER = "proofgraph.spiders.research.v5-components-test.v1"
FRONTIER = sha256_digest(b"v5-components-frontier")
TOOLCHAIN = sha256_digest(b"v5-components-toolchain")
BASE_PROJECT = sha256_digest(b"v5-components-base-project")


def _id(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def _receipt(
    spec: FourTwosV5ObligationSpec,
    *,
    suffix: str,
    toolchain_digest: str = TOOLCHAIN,
    base_project_payload_digest: str = BASE_PROJECT,
) -> CheckedLeanModuleManifest:
    return CheckedLeanModuleManifest(
        obligation_spec_digest=spec.payload_digest,
        source_payload_digest=_id(f"{suffix}:source"),
        source_archive_payload_digest=_id(f"{suffix}:archive"),
        v5_goal_payload_digest=_id(f"{suffix}:v5-goal"),
        lean_observation_payload_digest=_id(f"{suffix}:observation"),
        lean_check_result_digest=_id(f"{suffix}:check"),
        toolchain_digest=toolchain_digest,
        base_project_payload_digest=base_project_payload_digest,
    )


class _FinalAuditFixture:
    def __init__(
        self,
        store: FilesystemContentAddressedStore,
        *,
        preassembly: tuple[CheckedLeanModuleManifest, ...] | None = None,
        assembly: CheckedLeanModuleManifest | None = None,
    ) -> None:
        self.store = store
        self.preassembly = preassembly or tuple(
            _receipt(spec, suffix=f"preassembly-{index}")
            for index, spec in enumerate(FOUR_TWOS_V5_PREASSEMBLY_SPECS)
        )
        self.assembly = assembly or _receipt(
            FOUR_TWOS_V5_ASSEMBLY_SPEC,
            suffix="assembly",
        )
        self.campaign_payload = b'{"record":"v5-campaign"}'
        self.skeptic_payload = b'{"record":"v5-skeptic"}'
        self.campaign_digest = self._put(self.campaign_payload)
        self.skeptic_digest = self._put(self.skeptic_payload)
        self.manifest_digest = self._put(
            FOUR_TWOS_V5_OBLIGATION_MANIFEST.to_bytes()
        )
        for receipt in (*self.preassembly, self.assembly):
            self._put(receipt.to_bytes())

    def _put(self, payload: bytes) -> str:
        return self.store.put(payload)

    def request(
        self,
        *,
        preassembly_digests: tuple[str, ...] | None = None,
    ) -> V5FinalAuditRequest:
        return V5FinalAuditRequest(
            campaign_descriptor_digest=self.campaign_digest,
            obligation_manifest_digest=self.manifest_digest,
            preassembly_receipt_digests=(
                tuple(item.payload_digest for item in self.preassembly)
                if preassembly_digests is None
                else preassembly_digests
            ),
            assembly_receipt_digest=self.assembly.payload_digest,
            skeptic_payload_digest=self.skeptic_digest,
        )


class V5ComponentWireTests(unittest.TestCase):
    def test_all_records_round_trip_canonically(self) -> None:
        decomposition_request = V5DecompositionRequest(
            obligation_manifest_digest=(
                FOUR_TWOS_V5_OBLIGATION_MANIFEST.payload_digest
            ),
            falsification_payload_digest=_id("falsification"),
            selected_task_claim_digest=_id("selected-task"),
        )
        decomposition_report = V5DecompositionReport(
            obligation_manifest_digest=(
                decomposition_request.obligation_manifest_digest
            ),
            falsification_payload_digest=(
                decomposition_request.falsification_payload_digest
            ),
            selected_task_claim_digest=(
                decomposition_request.selected_task_claim_digest
            ),
        )
        receipts = tuple(_id(f"receipt-{index}") for index in range(6))
        audit_request = V5FinalAuditRequest(
            campaign_descriptor_digest=_id("campaign"),
            obligation_manifest_digest=(
                FOUR_TWOS_V5_OBLIGATION_MANIFEST.payload_digest
            ),
            preassembly_receipt_digests=receipts[:5],
            assembly_receipt_digest=receipts[5],
            skeptic_payload_digest=_id("skeptic"),
        )
        audit_report = V5FinalAuditReport(
            request_payload_digest=audit_request.payload_digest,
            checked_receipt_digests=audit_request.ordered_receipt_digests,
        )
        records = (
            decomposition_request,
            decomposition_report,
            audit_request,
            audit_report,
        )
        for record in records:
            with self.subTest(record=type(record).__name__):
                payload = record.to_bytes()
                self.assertEqual(payload, canonical_json_bytes(record.to_dict()))
                self.assertEqual(type(record).from_bytes(payload), record)
                self.assertEqual(record.payload_digest, sha256_digest(payload))
        audit_report.require_for(audit_request)

    def test_decoders_reject_noncanonical_extra_and_inexact_constants(self) -> None:
        request = V5DecompositionRequest(
            obligation_manifest_digest=(
                FOUR_TWOS_V5_OBLIGATION_MANIFEST.payload_digest
            ),
            falsification_payload_digest=_id("falsification"),
            selected_task_claim_digest=_id("selected-task"),
        )
        pretty = json.dumps(request.to_dict(), indent=2, sort_keys=True).encode()
        with self.assertRaises(FourTwosV5ComponentError):
            V5DecompositionRequest.from_bytes(pretty)
        value = request.to_dict()
        value["extra"] = None
        with self.assertRaises(FourTwosV5ComponentError):
            V5DecompositionRequest.from_bytes(canonical_json_bytes(value))
        value = request.to_dict()
        value["schema_version"] = True
        with self.assertRaises(FourTwosV5ComponentError):
            V5DecompositionRequest.from_bytes(canonical_json_bytes(value))

    def test_requests_reject_aliases_between_semantic_input_roles(self) -> None:
        receipts = tuple(_id(f"receipt-{index}") for index in range(5))
        with self.assertRaises(FourTwosV5ComponentError):
            V5DecompositionRequest(
                obligation_manifest_digest=(
                    FOUR_TWOS_V5_OBLIGATION_MANIFEST.payload_digest
                ),
                falsification_payload_digest=_id("same"),
                selected_task_claim_digest=_id("same"),
            )
        with self.assertRaises(FourTwosV5ComponentError):
            V5FinalAuditRequest(
                campaign_descriptor_digest=_id("campaign"),
                obligation_manifest_digest=(
                    FOUR_TWOS_V5_OBLIGATION_MANIFEST.payload_digest
                ),
                preassembly_receipt_digests=receipts,
                assembly_receipt_digest=receipts[0],
                skeptic_payload_digest=_id("skeptic"),
            )


class V5StaticComponentTests(unittest.TestCase):
    def test_decomposition_resolves_only_blob_backed_contexts(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            store = FilesystemContentAddressedStore(Path(temporary) / "store")
            manifest_payload = FOUR_TWOS_V5_OBLIGATION_MANIFEST.to_bytes()
            manifest_digest = store.put(manifest_payload)
            falsification_payload = b'{"result":"no-counterexample"}'
            falsification_digest = store.put(falsification_payload)
            # Claim identities are graph records, not CAS object identities.
            selected_task_digest = _id("selected-task-graph-record")
            action = build_v5_decomposition_action(
                adapter_id=ADAPTER,
                frontier_digest=FRONTIER,
                falsification_payload_digest=falsification_digest,
                selected_task_claim_digest=selected_task_digest,
            )
            request_blob = action.new_input_blobs[0]
            store.put(request_blob.payload, expected_id=request_blob.payload_digest)
            self.assertEqual(
                action.envelope.context_digests,
                tuple(
                    sorted(
                        (manifest_digest, falsification_digest)
                    )
                ),
            )
            worker = V5StaticWorker(V5_DECOMPOSE_ACTION_KIND, store)
            outputs = worker(action.envelope)
            self.assertEqual(outputs[0][0], V5_DECOMPOSITION_REPORT_MEDIA_TYPE)
            report = V5DecompositionReport.from_bytes(outputs[0][1])
            self.assertEqual(
                report.ordered_obligation_spec_digests,
                tuple(
                    item.payload_digest
                    for item in (
                        *FOUR_TWOS_V5_PREASSEMBLY_SPECS,
                        FOUR_TWOS_V5_ASSEMBLY_SPEC,
                    )
                ),
            )
            submission = wrap_worker_outputs(
                action.envelope,
                v5_component_worker_identity(V5_DECOMPOSE_ACTION_KIND),
                outputs,
            )
            resolved = {
                digest_value: store.get(digest_value)
                for digest_value in {
                    action.envelope.target_digest,
                    *action.envelope.context_digests,
                }
            }
            result = V5StaticChecker(V5_DECOMPOSE_ACTION_KIND).check(
                action.envelope,
                submission,
                resolved,
            )
            self.assertIs(result.verdict, ResearchCheckVerdict.VALID_CANDIDATE)

    def test_final_audit_preserves_semantic_receipt_order_and_all_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            store = FilesystemContentAddressedStore(Path(temporary) / "store")
            fixture = _FinalAuditFixture(store)
            request = fixture.request()
            action = build_v5_final_audit_action(
                adapter_id=ADAPTER,
                frontier_digest=FRONTIER,
                request=request,
            )
            request_blob = action.new_input_blobs[0]
            store.put(request_blob.payload, expected_id=request_blob.payload_digest)
            self.assertEqual(action.envelope.context_digests, request.context_digests)
            self.assertIn(request.campaign_descriptor_digest, request.context_digests)
            self.assertIn(request.obligation_manifest_digest, request.context_digests)

            worker = V5StaticWorker(V5_FINAL_AUDIT_ACTION_KIND, store)
            outputs = worker(action.envelope)
            self.assertEqual(outputs[0][0], V5_FINAL_AUDIT_REPORT_MEDIA_TYPE)
            report = V5FinalAuditReport.from_bytes(outputs[0][1])
            self.assertEqual(
                report.checked_receipt_digests,
                (
                    *(item.payload_digest for item in fixture.preassembly),
                    fixture.assembly.payload_digest,
                ),
            )
            report.require_for(request)

            submission = wrap_worker_outputs(
                action.envelope,
                v5_component_worker_identity(V5_FINAL_AUDIT_ACTION_KIND),
                outputs,
            )
            resolved = {
                digest_value: store.get(digest_value)
                for digest_value in {
                    action.envelope.target_digest,
                    *action.envelope.context_digests,
                }
            }
            result = V5StaticChecker(V5_FINAL_AUDIT_ACTION_KIND).check(
                action.envelope,
                submission,
                resolved,
            )
            self.assertIs(result.verdict, ResearchCheckVerdict.VALID_CANDIDATE)

            missing_manifest = dict(resolved)
            del missing_manifest[request.obligation_manifest_digest]
            invalid = V5StaticChecker(V5_FINAL_AUDIT_ACTION_KIND).check(
                action.envelope,
                submission,
                missing_manifest,
            )
            self.assertIs(
                invalid.verdict,
                ResearchCheckVerdict.INVALID_CANDIDATE,
            )

    def test_final_audit_rejects_cross_spliced_order_and_runtime(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            store = FilesystemContentAddressedStore(Path(temporary) / "store")
            fixture = _FinalAuditFixture(store)
            ordered = tuple(item.payload_digest for item in fixture.preassembly)
            swapped = (ordered[0], ordered[2], ordered[1], *ordered[3:])
            request = fixture.request(preassembly_digests=swapped)
            action = build_v5_final_audit_action(
                adapter_id=ADAPTER,
                frontier_digest=FRONTIER,
                request=request,
            )
            request_blob = action.new_input_blobs[0]
            store.put(request_blob.payload, expected_id=request_blob.payload_digest)
            with self.assertRaises(FourTwosV5ComponentError):
                V5StaticWorker(V5_FINAL_AUDIT_ACTION_KIND, store)(action.envelope)

        with tempfile.TemporaryDirectory() as temporary:
            store = FilesystemContentAddressedStore(Path(temporary) / "store")
            regular = tuple(
                _receipt(spec, suffix=f"regular-{index}")
                for index, spec in enumerate(FOUR_TWOS_V5_PREASSEMBLY_SPECS)
            )
            mixed = (
                *regular[:-1],
                replace(regular[-1], toolchain_digest=_id("other-toolchain")),
            )
            fixture = _FinalAuditFixture(store, preassembly=mixed)
            request = fixture.request()
            action = build_v5_final_audit_action(
                adapter_id=ADAPTER,
                frontier_digest=FRONTIER,
                request=request,
            )
            request_blob = action.new_input_blobs[0]
            store.put(request_blob.payload, expected_id=request_blob.payload_digest)
            with self.assertRaises(FourTwosV5ComponentError):
                V5StaticWorker(V5_FINAL_AUDIT_ACTION_KIND, store)(action.envelope)

    def test_report_order_binding_and_action_kinds_fail_closed(self) -> None:
        receipts = tuple(_id(f"receipt-{index}") for index in range(6))
        request = V5FinalAuditRequest(
            campaign_descriptor_digest=_id("campaign"),
            obligation_manifest_digest=(
                FOUR_TWOS_V5_OBLIGATION_MANIFEST.payload_digest
            ),
            preassembly_receipt_digests=receipts[:5],
            assembly_receipt_digest=receipts[5],
            skeptic_payload_digest=_id("skeptic"),
        )
        reordered = V5FinalAuditReport(
            request_payload_digest=request.payload_digest,
            checked_receipt_digests=(receipts[1], receipts[0], *receipts[2:]),
        )
        with self.assertRaises(FourTwosV5ComponentError):
            reordered.require_for(request)
        for constructor in (
            lambda: v5_component_worker_identity("unknown"),
            lambda: v5_component_checker_identity("unknown"),
            lambda: V5StaticChecker("unknown"),
        ):
            with self.subTest(constructor=constructor):
                with self.assertRaises(FourTwosV5ComponentError):
                    constructor()


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
