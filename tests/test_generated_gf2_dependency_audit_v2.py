from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
for path in (ROOT, ROOT / "src"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.graph import ClaimGraph, DependencyClosure
from proofgraph.models import Claim, EvidenceEdge, ScopeRef


ADAPTER = ROOT / "tools/audit_generated_gf2_dependency_v2.py"
NONCE = "7" * 64


def route() -> tuple[DependencyClosure, Claim, EvidenceEdge]:
    scope = ScopeRef(
        domain_pack_and_version="proofgraph.gf2@1",
        normalized_scope_digest=sha256_digest(b"instance"),
        scope_payload={"columns": 1, "rows": 1},
    )
    claim = Claim(
        problem_version="2.0.0-canary.1",
        kind="existence",
        statement_artifact_digest=sha256_digest(b"statement"),
        logical_scope=scope,
    ).with_digest()
    edge = EvidenceEdge(
        kind="verified_by",
        parent_claim_digest=claim.claim_digest,
        child_claim_digests=(),
        evidence_artifact_digests=(sha256_digest(b"certificate"),),
    ).with_digest()
    closure = ClaimGraph((claim,), (edge,)).dependency_closure(
        root_claim_digest=claim.claim_digest,
        selected_edges={claim.claim_digest: edge.edge_digest},
    )
    return closure, claim, edge


class GeneratedGF2DependencyAuditV2Tests(unittest.TestCase):
    def run_adapter(
        self,
        closure_payload: bytes,
        claim_payload: bytes,
        edge_payload: bytes,
        *,
        nonce: str | None = NONCE,
        extra_arguments: tuple[str, ...] = (),
    ) -> subprocess.CompletedProcess[bytes]:
        with tempfile.TemporaryDirectory(prefix="gf2-dependency-audit-") as raw:
            work = Path(raw)
            subject = work / "dependency-closure.json"
            claim = work / "root-claim.json"
            edge = work / "supporting-edge.json"
            subject.write_bytes(closure_payload)
            claim.write_bytes(claim_payload)
            edge.write_bytes(edge_payload)
            environment = {
                "HOME": raw,
                "LANG": "C",
                "LC_ALL": "C",
                "PATH": "",
                "PYTHONHASHSEED": "0",
                "TZ": "UTC",
            }
            if nonce is not None:
                environment["PROOFGRAPH_RUN_NONCE"] = nonce
            return subprocess.run(
                (
                    Path(sys.executable).resolve(strict=True).as_posix(),
                    ADAPTER.as_posix(),
                    subject.as_posix(),
                    claim.as_posix(),
                    edge.as_posix(),
                    *extra_arguments,
                ),
                cwd=raw,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )

    def test_exact_leaf_route_emits_bound_audited_envelope(self) -> None:
        subject, claim, edge = route()
        completed = self.run_adapter(
            canonical_json_bytes(subject.to_dict()),
            canonical_json_bytes(claim.to_dict()),
            canonical_json_bytes(edge.to_dict()),
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stderr, b"")
        result = json.loads(completed.stdout)
        self.assertEqual(completed.stdout, canonical_json_bytes(result) + b"\n")
        self.assertEqual(
            set(result),
            {
                "check_results",
                "findings",
                "generation",
                "record_type",
                "result",
                "run_nonce",
                "schema_version",
                "stage",
                "subject_digest",
            },
        )
        self.assertEqual(result["record_type"], "proofgraph.audit-result/3")
        self.assertEqual(
            result["generation"], "proofgraph.verification-execution/3"
        )
        self.assertEqual(result["subject_digest"], subject.digest)
        self.assertEqual(result["stage"], "dependency_audit")
        self.assertEqual(result["run_nonce"], NONCE)
        self.assertEqual(result["result"], "audited")
        self.assertEqual(result["findings"], [])
        self.assertEqual(len(result["check_results"]), 4)
        self.assertTrue(
            all(check["passed"] is True for check in result["check_results"])
        )

    def test_well_formed_inexact_closure_emits_audit_failed(self) -> None:
        subject, claim, edge = route()
        inexact = DependencyClosure(
            root_claim_digest=claim.claim_digest,
            claim_digests=(claim.claim_digest,),
            edge_digests=(edge.edge_digest,),
            artifact_digests=(claim.statement_artifact_digest,),
            child_closure_digests=(),
        ).with_digest()
        completed = self.run_adapter(
            canonical_json_bytes(inexact.to_dict()),
            canonical_json_bytes(claim.to_dict()),
            canonical_json_bytes(edge.to_dict()),
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stderr, b"")
        result = json.loads(completed.stdout)
        self.assertNotEqual(subject.digest, inexact.digest)
        self.assertEqual(result["subject_digest"], inexact.digest)
        self.assertEqual(result["result"], "audit_failed")
        self.assertEqual(
            [check["passed"] for check in result["check_results"]],
            [True, True, True, False],
        )
        self.assertEqual(
            [item["code"] for item in result["findings"]],
            ["dependency_reconstruction_mismatch"],
        )

    def test_well_formed_cross_paired_records_emit_audit_failed(self) -> None:
        subject, claim, edge = route()
        other_claim = Claim(
            problem_version=claim.problem_version,
            kind=claim.kind,
            statement_artifact_digest=sha256_digest(b"other-statement"),
            logical_scope=claim.logical_scope,
        ).with_digest()
        completed = self.run_adapter(
            canonical_json_bytes(subject.to_dict()),
            canonical_json_bytes(other_claim.to_dict()),
            canonical_json_bytes(edge.to_dict()),
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        result = json.loads(completed.stdout)
        self.assertEqual(result["result"], "audit_failed")
        self.assertEqual(
            [item["code"] for item in result["findings"]],
            [
                "route_record_pairing_mismatch",
                "dependency_reconstruction_mismatch",
            ],
        )

    def test_malformed_or_rebound_records_fail_with_no_stdout(self) -> None:
        subject, claim, edge = route()
        subject_value = subject.to_dict()
        claim_value = claim.to_dict()
        edge_value = edge.to_dict()
        cases = {
            "noncanonical-subject": (
                canonical_json_bytes(subject_value) + b"\n",
                canonical_json_bytes(claim_value),
                canonical_json_bytes(edge_value),
            ),
            "rebound-claim": (
                canonical_json_bytes(subject_value),
                canonical_json_bytes(
                    {**claim_value, "claim_digest": sha256_digest(b"wrong")}
                ),
                canonical_json_bytes(edge_value),
            ),
            "non-leaf-edge": (
                canonical_json_bytes(subject_value),
                canonical_json_bytes(claim_value),
                canonical_json_bytes(
                    {**edge_value, "child_claim_digests": [claim.claim_digest]}
                ),
            ),
            "extra-field": (
                canonical_json_bytes({**subject_value, "unexpected": True}),
                canonical_json_bytes(claim_value),
                canonical_json_bytes(edge_value),
            ),
            "duplicate-key": (
                b'{"schema_version":1,"schema_version":1}',
                canonical_json_bytes(claim_value),
                canonical_json_bytes(edge_value),
            ),
        }
        for label, payloads in cases.items():
            with self.subTest(case=label):
                completed = self.run_adapter(*payloads)
                self.assertEqual(completed.returncode, 2)
                self.assertEqual(completed.stdout, b"")
                diagnostic = json.loads(completed.stderr)
                self.assertEqual(
                    diagnostic["record_type"],
                    "proofgraph.audit-process-rejection/1",
                )

    def test_nonce_and_exact_argument_count_fail_closed(self) -> None:
        subject, claim, edge = route()
        payloads = (
            canonical_json_bytes(subject.to_dict()),
            canonical_json_bytes(claim.to_dict()),
            canonical_json_bytes(edge.to_dict()),
        )
        cases = (
            (None, ()),
            ("0" * 64, ()),
            ("not-a-nonce", ()),
            (NONCE, ("unexpected",)),
        )
        for nonce, extra in cases:
            with self.subTest(nonce=nonce, extra=extra):
                completed = self.run_adapter(
                    *payloads,
                    nonce=nonce,
                    extra_arguments=extra,
                )
                self.assertEqual(completed.returncode, 2)
                self.assertEqual(completed.stdout, b"")

        completed = subprocess.run(
            (Path(sys.executable).resolve(strict=True).as_posix(), ADAPTER.as_posix()),
            cwd=ROOT,
            env={
                "LANG": "C",
                "LC_ALL": "C",
                "PATH": "",
                "PROOFGRAPH_RUN_NONCE": NONCE,
                "PYTHONHASHSEED": "0",
                "TZ": "UTC",
            },
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(completed.stdout, b"")


if __name__ == "__main__":
    unittest.main()
