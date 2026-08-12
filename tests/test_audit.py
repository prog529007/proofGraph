from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from proofgraph.audit import audit_lean_sources, make_audit_record, require_audit_eligible
from proofgraph.canonical import sha256_digest
from proofgraph.errors import PolicyError
from proofgraph.models import (
    AcceptancePolicy,
    AuditRecord,
    AuditStatus,
    NativeDecidePolicy,
    TrustClassification,
    ValidatorEntry,
    ValidatorRegistry,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode())


def policy_and_registry() -> tuple[AcceptancePolicy, ValidatorRegistry]:
    registry = ValidatorRegistry(
        validator_entries=(
            ValidatorEntry(
                capability="core.audit.dependency",
                validator_digest=digest("auditor"),
                implementation_digest=digest("audit-implementation"),
                toolchain_digest=digest("toolchain"),
                supported_trust_classification=TrustClassification.EXTERNAL_CHECKED,
            ),
        ),
        reproducer_entries=(),
    ).with_digest()
    policy = AcceptancePolicy(
        version="1",
        validator_registry_digest=registry.digest,
        required_validation_capabilities=(),
        artifact_validation_requirements=(),
        minimum_trust_classification=TrustClassification.EXTERNAL_CHECKED,
        allowed_axioms=(),
        native_decide=NativeDecidePolicy.FORBIDDEN,
        lean_version="4.32.2",
        mathlib_revision="not-used",
        result_verification_required=True,
        build_reproduction_required=True,
        independent_second_check_required=False,
    ).with_digest()
    return policy, registry


class LeanAuditTests(unittest.TestCase):
    def test_exact_sources_and_axiom_report_pass(self) -> None:
        policy, registry = policy_and_registry()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "Main.lean"
            source.write_text("theorem target : True := by trivial\n", encoding="utf-8")
            expected = {"Main.lean": sha256_digest(source.read_bytes())}
            result = audit_lean_sources(
                source_root=root,
                expected_source_digests=expected,
                theorem_names=("Synthetic.target",),
                build_log=(
                    b"Synthetic.target : Synthetic.Target\n"
                    b"'Synthetic.target' does not depend on any axioms\n"
                ),
                policy=policy,
                expected_theorem_types={"Synthetic.target": "Synthetic.Target"},
            )
        self.assertEqual(result.status, AuditStatus.AUDITED)
        record = make_audit_record(
            result,
            subject_digest=digest("dependency"),
            policy=policy,
            auditor_digest=digest("auditor"),
            toolchain_digest=digest("toolchain"),
            environment_digest=digest("environment"),
            timestamp="2026-08-11T00:00:00Z",
        )
        entry = require_audit_eligible(
            record,
            subject_digest=digest("dependency"),
            policy=policy,
            registry=registry,
        )
        self.assertEqual(entry.validator_digest, digest("auditor"))

    def test_extra_source_hash_drift_forbidden_token_and_axiom_fail(self) -> None:
        policy, _ = policy_and_registry()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "Main.lean"
            source.write_text("axiom escape : False\n", encoding="utf-8")
            (root / "Hidden.lean").write_text("def hidden := 1\n", encoding="utf-8")
            result = audit_lean_sources(
                source_root=root,
                expected_source_digests={"Main.lean": digest("wrong")},
                theorem_names=("Synthetic.target",),
                build_log=b"'Synthetic.target' depends on axioms: [Classical.choice]\n",
                policy=policy,
                expected_theorem_types={"Synthetic.target": "Synthetic.Target"},
            )
        self.assertEqual(result.status, AuditStatus.AUDIT_FAILED)
        kinds = {finding["finding"] for finding in result.findings}
        self.assertTrue(
            {
                "source_path_set_mismatch",
                "source_digest_mismatch",
                "forbidden_lean_token",
                "unexpected_axioms",
                "theorem_type_mismatch",
            }
            <= kinds
        )

    def test_rendered_theorem_type_is_part_of_the_audit(self) -> None:
        policy, _ = policy_and_registry()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "Main.lean"
            source.write_text("theorem target : True := by trivial\n")
            result = audit_lean_sources(
                source_root=root,
                expected_source_digests={"Main.lean": sha256_digest(source.read_bytes())},
                theorem_names=("T",),
                build_log=b"T : False\n'T' does not depend on any axioms",
                policy=policy,
                expected_theorem_types={"T": "True"},
            )
        self.assertEqual(result.status, AuditStatus.AUDIT_FAILED)
        self.assertIn(
            "theorem_type_mismatch",
            {finding["finding"] for finding in result.findings},
        )

    def test_duplicate_or_contradictory_axiom_reports_fail_closed(self) -> None:
        policy, _ = policy_and_registry()
        reports = (
            (
                b"'T' does not depend on any axioms\n"
                b"'T' depends on axioms: [Classical.choice]\n"
            ),
            (
                b"'T' does not depend on any axioms\n"
                b"'T' does not depend on any axioms\n"
            ),
        )
        for index, build_log in enumerate(reports):
            with self.subTest(index=index), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                source = root / "Main.lean"
                source.write_text("theorem target : True := by trivial\n")
                result = audit_lean_sources(
                    source_root=root,
                    expected_source_digests={
                        "Main.lean": sha256_digest(source.read_bytes())
                    },
                    theorem_names=("T",),
                    build_log=build_log,
                    policy=policy,
                )
            self.assertEqual(result.status, AuditStatus.AUDIT_FAILED)
            self.assertIn(
                "ambiguous_axiom_report",
                {finding["finding"] for finding in result.findings},
            )

    def test_duplicate_or_contradictory_theorem_types_fail_closed(self) -> None:
        policy, _ = policy_and_registry()
        reports = (
            b"T : False\nT : True\n'T' does not depend on any axioms\n",
            b"T : True\nT : True\n'T' does not depend on any axioms\n",
        )
        for index, build_log in enumerate(reports):
            with self.subTest(index=index), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                source = root / "Main.lean"
                source.write_text("theorem target : True := by trivial\n")
                result = audit_lean_sources(
                    source_root=root,
                    expected_source_digests={
                        "Main.lean": sha256_digest(source.read_bytes())
                    },
                    theorem_names=("T",),
                    build_log=build_log,
                    policy=policy,
                    expected_theorem_types={"T": "True"},
                )
            self.assertEqual(result.status, AuditStatus.AUDIT_FAILED)
            self.assertIn(
                "ambiguous_theorem_type_report",
                {finding["finding"] for finding in result.findings},
            )

    def test_report_phrases_embedded_in_noise_are_not_evidence(self) -> None:
        policy, _ = policy_and_registry()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "Main.lean"
            source.write_text("theorem target : True := by trivial\n")
            result = audit_lean_sources(
                source_root=root,
                expected_source_digests={
                    "Main.lean": sha256_digest(source.read_bytes())
                },
                theorem_names=("T",),
                build_log=(
                    b"noise: T : True\n"
                    b"noise: 'T' does not depend on any axioms\n"
                ),
                policy=policy,
                expected_theorem_types={"T": "True"},
            )
        self.assertEqual(result.status, AuditStatus.AUDIT_FAILED)
        kinds = {finding["finding"] for finding in result.findings}
        self.assertIn("missing_axiom_report", kinds)
        self.assertIn("theorem_type_mismatch", kinds)

    def test_native_decide_is_explicitly_policy_controlled(self) -> None:
        policy, _ = policy_and_registry()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "Main.lean"
            source.write_text("example : True := by native_decide\n", encoding="utf-8")
            expected = {"Main.lean": sha256_digest(source.read_bytes())}
            blocked = audit_lean_sources(
                source_root=root,
                expected_source_digests=expected,
                theorem_names=("T",),
                build_log=b"'T' does not depend on any axioms",
                policy=policy,
            )
            allowed_policy = replace(
                policy,
                digest="",
                native_decide=NativeDecidePolicy.ALLOWED,
            ).with_digest()
            allowed = audit_lean_sources(
                source_root=root,
                expected_source_digests=expected,
                theorem_names=("T",),
                build_log=b"'T' does not depend on any axioms",
                policy=allowed_policy,
            )
        self.assertEqual(blocked.status, AuditStatus.AUDIT_FAILED)
        self.assertEqual(allowed.status, AuditStatus.AUDITED)

    def test_audit_binding_tamper_is_rejected(self) -> None:
        policy, registry = policy_and_registry()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "Main.lean"
            source.write_text("theorem target : True := by trivial\n")
            result = audit_lean_sources(
                source_root=root,
                expected_source_digests={"Main.lean": sha256_digest(source.read_bytes())},
                theorem_names=("T",),
                build_log=b"'T' does not depend on any axioms",
                policy=policy,
            )
        record = make_audit_record(
            result,
            subject_digest=digest("dependency"),
            policy=policy,
            auditor_digest=digest("auditor"),
            toolchain_digest=digest("toolchain"),
            environment_digest=digest("environment"),
            timestamp="2026-08-11T00:00:00Z",
        )
        with self.assertRaises(PolicyError):
            require_audit_eligible(
                record,
                subject_digest=digest("other"),
                policy=policy,
                registry=registry,
            )

    def test_empty_checks_and_blocking_findings_are_ineligible(self) -> None:
        policy, registry = policy_and_registry()
        base = AuditRecord(
            subject_digest=digest("dependency"),
            acceptance_policy_digest=policy.digest,
            check_results=({"check": "dependency_exact", "passed": True},),
            findings=(),
            result=AuditStatus.AUDITED,
            auditor_digest=digest("auditor"),
            toolchain_digest=digest("toolchain"),
            environment_digest=digest("environment"),
            timestamp="2026-08-11T00:00:00Z",
        ).with_digest()
        mutations = (
            replace(base, digest="", check_results=()).with_digest(),
            replace(
                base,
                digest="",
                findings=({"severity": "error", "message": "contradiction"},),
            ).with_digest(),
            replace(
                base,
                digest="",
                check_results=({"check": "dependency_exact"},),
            ).with_digest(),
        )
        for changed in mutations:
            with self.subTest(changed=changed.digest):
                with self.assertRaises(PolicyError):
                    require_audit_eligible(
                        changed,
                        subject_digest=digest("dependency"),
                        policy=policy,
                        registry=registry,
                    )


if __name__ == "__main__":
    unittest.main()
