from __future__ import annotations

from dataclasses import replace
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph.verification_vm_lifecycle_v2 import (
    BASELINE_MAC_VM_LIFECYCLE_CASES,
    MAC_VM_HIGH_ASSURANCE_HOST_LIFECYCLE_CASES,
    MAC_VM_LIFECYCLE_SYNTHETIC_EXECUTION_CLASS,
    MAC_VM_OPTIONAL_LIVE_FAULT_CASES,
    MAC_VM_PORTABLE_RUNNER_REGRESSION_CASES,
    MacHostedLinuxVMLifecycleBundleV2,
    MacHostedLinuxVMLifecycleV2Error,
    assemble_retained_mac_hosted_linux_vm_lifecycle_evidence_v2,
    require_mac_hosted_linux_vm_lifecycle_evidence_for_deployment_v2,
    review_mac_hosted_linux_vm_lifecycle_evidence_v2,
)


def _digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class MacHostedLinuxVMLifecycleV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.bindings = {
            "profile_digest": _digest("profile"),
            "deployment_configuration_digest": _digest("configuration"),
            "image_manifest_digest": _digest("image"),
            "bootstrap_digest": _digest("bootstrap"),
            "host_adapter_implementation_digest": _digest("adapter"),
            "vm_runner_implementation_digest": _digest("runner-source"),
            "vm_runner_executable_digest": _digest("runner-executable"),
        }

    def bundle(self) -> MacHostedLinuxVMLifecycleBundleV2:
        cases = {
            case_id: (
                f"synthetic-trigger:{case_id}\n".encode("ascii"),
                f"synthetic-observation:{case_id}\n".encode("ascii"),
            )
            for case_id in BASELINE_MAC_VM_LIFECYCLE_CASES
        }
        return assemble_retained_mac_hosted_linux_vm_lifecycle_evidence_v2(
            case_evidence_payloads=cases,
            portable_regression_evidence_payloads=(
                b"strict-concurrency-debug-release-and-python-gates:pass\n",
            ),
            **self.bindings,
        )

    def test_synthetic_matrix_is_tiered_and_authority_inert(self) -> None:
        bundle = self.bundle()
        report = review_mac_hosted_linux_vm_lifecycle_evidence_v2(bundle)
        self.assertEqual(
            tuple(item.case_id for item in bundle.cases),
            BASELINE_MAC_VM_LIFECYCLE_CASES,
        )
        self.assertEqual(
            report.portable_runner_regression_case_ids,
            MAC_VM_PORTABLE_RUNNER_REGRESSION_CASES,
        )
        self.assertEqual(
            report.optional_live_fault_case_ids,
            MAC_VM_OPTIONAL_LIVE_FAULT_CASES,
        )
        self.assertEqual(
            report.excluded_high_assurance_host_cases,
            MAC_VM_HIGH_ASSURANCE_HOST_LIFECYCLE_CASES,
        )
        self.assertEqual(
            report.evidence_class,
            MAC_VM_LIFECYCLE_SYNTHETIC_EXECUTION_CLASS,
        )
        self.assertFalse(report.live_image_booted)
        self.assertEqual(report.authority_effect, "none")
        self.assertFalse(report.qualification_created)
        self.assertTrue(all(not item.passed for item in bundle.cases))
        self.assertTrue(
            all(item.termination_confirmed is None for item in bundle.cases)
        )
        self.assertTrue(
            all(item.runner_process_absent is None for item in bundle.cases)
        )

    def test_public_assembler_cannot_satisfy_live_deployment(self) -> None:
        with self.assertRaisesRegex(
            MacHostedLinuxVMLifecycleV2Error,
            "not observed through a live image",
        ):
            require_mac_hosted_linux_vm_lifecycle_evidence_for_deployment_v2(
                self.bundle(),
                **self.bindings,
            )

    def test_missing_case_and_reused_portable_payload_fail_closed(self) -> None:
        cases = {
            case_id: (
                f"trigger:{case_id}\n".encode("ascii"),
                f"observation:{case_id}\n".encode("ascii"),
            )
            for case_id in BASELINE_MAC_VM_LIFECYCLE_CASES[:-1]
        }
        with self.assertRaisesRegex(
            MacHostedLinuxVMLifecycleV2Error,
            "exactly cover",
        ):
            assemble_retained_mac_hosted_linux_vm_lifecycle_evidence_v2(
                case_evidence_payloads=cases,
                portable_regression_evidence_payloads=(b"portable\n",),
                **self.bindings,
            )

        complete = {
            case_id: (
                b"portable\n" if index == 0 else f"trigger:{case_id}\n".encode(),
                f"observation:{case_id}\n".encode(),
            )
            for index, case_id in enumerate(BASELINE_MAC_VM_LIFECYCLE_CASES)
        }
        with self.assertRaisesRegex(
            MacHostedLinuxVMLifecycleV2Error,
            "portable regression bytes cannot satisfy",
        ):
            assemble_retained_mac_hosted_linux_vm_lifecycle_evidence_v2(
                case_evidence_payloads=complete,
                portable_regression_evidence_payloads=(b"portable\n",),
                **self.bindings,
            )

    def test_tampered_case_or_blob_set_is_rejected(self) -> None:
        bundle = self.bundle()
        changed_case = replace(
            bundle.cases[0],
            evidence_digest=bundle.cases[1].evidence_digest,
        )
        forged = MacHostedLinuxVMLifecycleBundleV2(
            report=bundle.report,
            cases=(changed_case, *bundle.cases[1:]),
            blobs=bundle.blobs,
        )
        with self.assertRaisesRegex(
            MacHostedLinuxVMLifecycleV2Error,
            "case identity",
        ):
            review_mac_hosted_linux_vm_lifecycle_evidence_v2(forged)

        missing = MacHostedLinuxVMLifecycleBundleV2(
            report=bundle.report,
            cases=bundle.cases,
            blobs=bundle.blobs[:-1],
        )
        with self.assertRaisesRegex(
            MacHostedLinuxVMLifecycleV2Error,
            "blob set differs",
        ):
            review_mac_hosted_linux_vm_lifecycle_evidence_v2(missing)


if __name__ == "__main__":
    unittest.main()
