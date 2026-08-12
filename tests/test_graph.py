from __future__ import annotations

from dataclasses import replace
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph.errors import IntegrityError
from proofgraph.graph import ClaimGraph
from proofgraph.models import Claim, ClaimStatus, EvidenceEdge, ScopeRef


def digest(label: str) -> str:
    return sha256_digest(label.encode())


def scope(label: str = "all") -> ScopeRef:
    return ScopeRef(
        domain_pack_and_version="synthetic@1",
        normalized_scope_digest=digest(f"scope:{label}"),
        scope_payload={"name": label},
    )


def claim(label: str) -> Claim:
    return Claim(
        problem_version="synthetic@1",
        kind="Goal",
        statement_artifact_digest=digest(f"statement:{label}"),
        logical_scope=scope(label),
    ).with_digest()


class ClaimGraphTests(unittest.TestCase):
    def test_verified_leaf_closes_only_with_valid_evidence(self) -> None:
        root = claim("root")
        edge = EvidenceEdge(
            kind="verified_by",
            parent_claim_digest=root.claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=(digest("proof"),),
        ).with_digest()
        graph = ClaimGraph((root,), (edge,))
        accepted = graph.structural_closure(
            claim_digest=root.claim_digest,
            supporting_edge_digest=edge.edge_digest,
            requested_status=ClaimStatus.PROVED,
            child_statuses={},
            evidence_valid=True,
            assembly_valid=True,
            coverage_valid=True,
        )
        rejected = graph.structural_closure(
            claim_digest=root.claim_digest,
            supporting_edge_digest=edge.edge_digest,
            requested_status=ClaimStatus.PROVED,
            child_statuses={},
            evidence_valid=False,
            assembly_valid=True,
            coverage_valid=True,
        )
        self.assertTrue(accepted.eligible)
        self.assertFalse(rejected.eligible)

    def test_refutation_cannot_be_recorded_as_proof(self) -> None:
        root = claim("root")
        edge = EvidenceEdge(
            kind="refutes",
            parent_claim_digest=root.claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=(digest("witness"),),
        ).with_digest()
        graph = ClaimGraph((root,), (edge,))
        wrong = graph.structural_closure(
            claim_digest=root.claim_digest,
            supporting_edge_digest=edge.edge_digest,
            requested_status=ClaimStatus.PROVED,
            child_statuses={},
            evidence_valid=True,
            assembly_valid=True,
            coverage_valid=True,
        )
        right = graph.structural_closure(
            claim_digest=root.claim_digest,
            supporting_edge_digest=edge.edge_digest,
            requested_status=ClaimStatus.DISPROVED,
            child_statuses={},
            evidence_valid=True,
            assembly_valid=True,
            coverage_valid=True,
        )
        self.assertFalse(wrong.eligible)
        self.assertTrue(right.eligible)

    def test_and_route_needs_all_children_assembly_and_coverage(self) -> None:
        root, left, right = claim("root"), claim("left"), claim("right")
        edge = EvidenceEdge(
            kind="decomposes_into",
            parent_claim_digest=root.claim_digest,
            child_claim_digests=(left.claim_digest, right.claim_digest),
            evidence_artifact_digests=(),
            assembly_artifact_digest=digest("assembly"),
            coverage_obligation_digest=digest("coverage"),
        ).with_digest()
        graph = ClaimGraph((root, left, right), (edge,))
        incomplete = graph.structural_closure(
            claim_digest=root.claim_digest,
            supporting_edge_digest=edge.edge_digest,
            requested_status=ClaimStatus.PROVED,
            child_statuses={left.claim_digest: ClaimStatus.PROVED},
            evidence_valid=True,
            assembly_valid=True,
            coverage_valid=True,
        )
        complete = graph.structural_closure(
            claim_digest=root.claim_digest,
            supporting_edge_digest=edge.edge_digest,
            requested_status=ClaimStatus.PROVED,
            child_statuses={
                left.claim_digest: ClaimStatus.PROVED,
                right.claim_digest: ClaimStatus.PROVED,
            },
            evidence_valid=True,
            assembly_valid=True,
            coverage_valid=True,
        )
        self.assertFalse(incomplete.eligible)
        self.assertTrue(complete.eligible)

    def test_dependency_closure_is_sorted_complete_and_digestible(self) -> None:
        root = claim("root")
        edge = EvidenceEdge(
            kind="verified_by",
            parent_claim_digest=root.claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=(digest("z"), digest("a")),
        ).with_digest()
        graph = ClaimGraph((root,), (edge,))
        closure = graph.dependency_closure(
            root_claim_digest=root.claim_digest,
            selected_edges={root.claim_digest: edge.edge_digest},
        )
        self.assertTrue(closure.verify_digest())
        self.assertEqual(closure.artifact_digests, tuple(sorted(closure.artifact_digests)))
        self.assertIn(root.statement_artifact_digest, closure.artifact_digests)

    def test_child_formalization_requires_assembly_and_coverage(self) -> None:
        root, child = claim("root"), claim("formal-child")
        incomplete = EvidenceEdge(
            kind="formalizes",
            parent_claim_digest=root.claim_digest,
            child_claim_digests=(child.claim_digest,),
            evidence_artifact_digests=(digest("lean-module"),),
        ).with_digest()
        with self.assertRaises(IntegrityError):
            ClaimGraph((root, child), (incomplete,))

        complete = replace(
            incomplete,
            edge_digest="",
            assembly_artifact_digest=digest("formal-assembly"),
            coverage_obligation_digest=digest("formal-coverage"),
        ).with_digest()
        graph = ClaimGraph((root, child), (complete,))
        result = graph.structural_closure(
            claim_digest=root.claim_digest,
            supporting_edge_digest=complete.edge_digest,
            requested_status=ClaimStatus.PROVED,
            child_statuses={child.claim_digest: ClaimStatus.PROVED},
            evidence_valid=True,
            assembly_valid=True,
            coverage_valid=True,
        )
        self.assertTrue(result.eligible)

    def test_dangling_reference_tamper_and_cycles_fail_closed(self) -> None:
        root, child = claim("root"), claim("child")
        dangling = EvidenceEdge(
            kind="depends_on",
            parent_claim_digest=root.claim_digest,
            child_claim_digests=(digest("missing"),),
            evidence_artifact_digests=(),
        ).with_digest()
        with self.assertRaises(IntegrityError):
            ClaimGraph((root,), (dangling,))

        valid = EvidenceEdge(
            kind="depends_on",
            parent_claim_digest=root.claim_digest,
            child_claim_digests=(child.claim_digest,),
            evidence_artifact_digests=(),
        ).with_digest()
        tampered = replace(valid, kind="tests")
        with self.assertRaises(Exception):
            ClaimGraph((root, child), (tampered,))

        reverse = EvidenceEdge(
            kind="depends_on",
            parent_claim_digest=child.claim_digest,
            child_claim_digests=(root.claim_digest,),
            evidence_artifact_digests=(),
        ).with_digest()
        with self.assertRaises(IntegrityError):
            ClaimGraph((root, child), (valid, reverse))


if __name__ == "__main__":
    unittest.main()
