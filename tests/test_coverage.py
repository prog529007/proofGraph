from __future__ import annotations

from dataclasses import replace
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph.coverage import (
    ExactScopeEqualityValidator,
    obligation_digest,
    validate_coverage_binding,
)
from proofgraph.errors import IntegrityError
from proofgraph.models import CoverageCertificate, CoverageObligation, ScopeRef


def digest(label: str) -> str:
    return sha256_digest(label.encode())


def scope(label: str) -> ScopeRef:
    return ScopeRef(
        domain_pack_and_version="core.synthetic-scope@1",
        normalized_scope_digest=digest(label),
        scope_payload={"label": label},
    )


class CoverageTests(unittest.TestCase):
    def test_exact_identity_is_checked_without_domain_inference(self) -> None:
        parent = scope("all")
        obligation = CoverageObligation(
            parent_scope=parent,
            child_scopes=(parent,),
            relation="equality",
        )
        payload = b'{"schema_version":1}'
        certificate = CoverageCertificate(
            obligation_digest=obligation_digest(obligation),
            certificate_type="core/ExactScopeIdentity@1",
            payload_digest=sha256_digest(payload),
        )
        result = validate_coverage_binding(
            obligation,
            certificate,
            payload,
            ExactScopeEqualityValidator(digest("validator")),
        )
        self.assertTrue(result.accepted)

    def test_nonidentical_scope_and_non_equality_do_not_pass(self) -> None:
        parent = scope("all")
        for relation, child in (("equality", scope("part")), ("containment", parent)):
            obligation = CoverageObligation(
                parent_scope=parent,
                child_scopes=(child,),
                relation=relation,
            )
            payload = b"{}"
            certificate = CoverageCertificate(
                obligation_digest=obligation_digest(obligation),
                certificate_type="core/ExactScopeIdentity@1",
                payload_digest=sha256_digest(payload),
            )
            result = validate_coverage_binding(
                obligation,
                certificate,
                payload,
                ExactScopeEqualityValidator(digest("validator")),
            )
            self.assertFalse(result.accepted)

    def test_wrong_obligation_payload_or_domain_fails_before_validator(self) -> None:
        parent = scope("all")
        obligation = CoverageObligation(
            parent_scope=parent,
            child_scopes=(parent,),
            relation="equality",
        )
        payload = b"{}"
        certificate = CoverageCertificate(
            obligation_digest=obligation_digest(obligation),
            certificate_type="core/ExactScopeIdentity@1",
            payload_digest=sha256_digest(payload),
        )
        with self.assertRaises(IntegrityError):
            validate_coverage_binding(
                obligation,
                replace(certificate, obligation_digest=digest("other")),
                payload,
                ExactScopeEqualityValidator(digest("validator")),
            )
        with self.assertRaises(IntegrityError):
            validate_coverage_binding(
                obligation,
                certificate,
                b"tampered",
                ExactScopeEqualityValidator(digest("validator")),
            )
        other = replace(
            parent,
            domain_pack_and_version="other@1",
        )
        mixed = CoverageObligation(
            parent_scope=parent,
            child_scopes=(other,),
            relation="equality",
        )
        mixed_certificate = CoverageCertificate(
            obligation_digest=obligation_digest(mixed),
            certificate_type="core/ExactScopeIdentity@1",
            payload_digest=sha256_digest(payload),
        )
        with self.assertRaises(ValueError):
            validate_coverage_binding(
                mixed,
                mixed_certificate,
                payload,
                ExactScopeEqualityValidator(digest("validator")),
            )


if __name__ == "__main__":
    unittest.main()

