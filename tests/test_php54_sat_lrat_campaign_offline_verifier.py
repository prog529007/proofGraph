from __future__ import annotations

import copy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from typing import Callable


ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT, ROOT / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from proofgraph.canonical import canonical_json_bytes, sha256_digest  # noqa: E402
from tests.test_php54_sat_lrat_campaign_e2e import (  # noqa: E402
    _exact_cadical,
    explicit_authority,
)
from tools.lock_php54_sat_lrat_package import PACKAGE_RELATIVE  # noqa: E402
from tools.run_php54_sat_lrat_campaign import (  # noqa: E402
    prepare_php54_sat_lrat_campaign,
    run_php54_sat_lrat_campaign,
)
from tests.historical_v1_test_support import (  # noqa: E402
    requires_historical_v1_campaign_runtime,
)


VERIFIER_PATH = ROOT / "tools" / "verify_php54_sat_lrat_result.py"
SPEC = importlib.util.spec_from_file_location("php54_offline_verifier", VERIFIER_PATH)
assert SPEC is not None and SPEC.loader is not None
VERIFIER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFIER)


def _load_object(path: Path) -> dict[str, object]:
    value = json.loads(path.read_bytes())
    if type(value) is not dict:
        raise AssertionError(f"{path.name} is not an object")
    return value


def _identify(value: dict[str, object], field: str = "digest") -> None:
    material = dict(value)
    material.pop(field)
    value[field] = sha256_digest(canonical_json_bytes(material))


def _write(path: Path, payload: bytes) -> None:
    path.chmod(0o600)
    path.write_bytes(payload)


def _write_object(path: Path, value: dict[str, object]) -> bytes:
    payload = canonical_json_bytes(value)
    _write(path, payload)
    return payload


@requires_historical_v1_campaign_runtime
class PHP54SATLRATOfflineVerifierTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cadical = _exact_cadical()
        if cls.cadical is None:
            raise unittest.SkipTest("exact reviewed static CaDiCaL is unavailable")
        cls.temporary = tempfile.TemporaryDirectory(prefix="php54-offline-suite-")
        base = Path(cls.temporary.name)
        cls.preparation = prepare_php54_sat_lrat_campaign(
            ROOT / PACKAGE_RELATIVE,
            base / "published",
            requested_by="offline-verifier test coordinator",
            requested_at="2026-08-16T12:00:00Z",
        )
        cls.authority = explicit_authority(cls.preparation)
        cls.result = run_php54_sat_lrat_campaign(
            cls.preparation,
            base / "run",
            cadical_path=cls.cadical,
            legacy_approval=cls.authority[0],
            semantic_review_approval=cls.authority[1],
            preflight=cls.authority[2],
            activation=cls.authority[3],
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def _extract(self, parent: Path) -> Path:
        capsule = parent / "capsule"
        self.result.route.bundle.extract_to(capsule)
        return capsule

    def _run(self, capsule: Path) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            [sys.executable, "-I", "-S", "verify_result.py", "result"],
            cwd=capsule,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )

    def _assert_rejected(self, capsule: Path) -> None:
        completed = self._run(capsule)
        self.assertEqual(completed.returncode, 1, completed.stderr.decode())
        self.assertEqual(completed.stdout, b"")
        diagnostic = json.loads(completed.stderr)
        self.assertIs(diagnostic["accepted"], False)
        self.assertEqual(diagnostic["schema_version"], 1)
        self.assertEqual(
            completed.stderr,
            canonical_json_bytes(diagnostic) + b"\n",
        )

    def _rebind_capsule_and_manifest(
        self,
        capsule_root: Path,
        mutate_capsule: Callable[[dict[str, object]], None],
        *,
        changed_payloads: tuple[str, ...] = (),
        mutate_manifest: Callable[[dict[str, object]], None] | None = None,
    ) -> None:
        capsule_path = capsule_root / "capsule.json"
        capsule = _load_object(capsule_path)
        payload_digests = capsule["payload_digests"]
        self.assertIs(type(payload_digests), dict)
        for relative in changed_payloads:
            payload = (capsule_root / relative).read_bytes()
            payload_digests[relative] = sha256_digest(payload)  # type: ignore[index]
        mutate_capsule(capsule)
        _identify(capsule)
        capsule_payload = _write_object(capsule_path, capsule)

        manifest_path = capsule_root / "manifest.json"
        manifest = _load_object(manifest_path)
        files = manifest["files"]
        self.assertIs(type(files), list)
        changed = set(changed_payloads) | {"capsule.json"}
        for descriptor in files:  # type: ignore[union-attr]
            self.assertIs(type(descriptor), dict)
            relative = descriptor["path"]
            if relative in changed:
                payload = (capsule_root / relative).read_bytes()
                descriptor["payload_digest"] = sha256_digest(payload)
                descriptor["size_bytes"] = len(payload)
        provenance = manifest["provenance"]
        self.assertIs(type(provenance), dict)
        provenance["capsule_digest"] = capsule["digest"]  # type: ignore[index]
        if mutate_manifest is not None:
            mutate_manifest(manifest)
        _identify(manifest)
        _write_object(manifest_path, manifest)

    def test_baseline_standalone_result_and_no_cache(self) -> None:
        with tempfile.TemporaryDirectory(prefix="php54-offline-positive-") as raw:
            capsule = self._extract(Path(raw))
            completed = self._run(capsule)
            expected = {
                "accepted": True,
                "candidate_artifact_digest": self.result.candidate.artifact_digest,
                "candidate_payload_digest": self.result.candidate.payload_digest,
                "independent_reason": (
                    "independent native normalization and LRAT semantic replay accepted"
                ),
                "mode": "result",
                "primary_reason": (
                    "primary native normalization and LRAT semantic replay accepted"
                ),
                "route_subject_digest": self.result.route.route_subject.digest,
                "schema_version": 1,
                "status": "disproved",
            }
            self.assertEqual(completed.returncode, 0, completed.stderr.decode())
            self.assertEqual(completed.stderr, b"")
            self.assertEqual(completed.stdout, canonical_json_bytes(expected) + b"\n")
            self.assertFalse(any(capsule.rglob("*.pyc")))
            self.assertFalse(
                any(path.name == "__pycache__" for path in capsule.rglob("*"))
            )

    def test_exact_inventory_rejects_extra_missing_nested_and_symlink(self) -> None:
        def extra(root: Path) -> None:
            (root / "extra.bin").write_bytes(b"extra")

        def missing(root: Path) -> None:
            (root / "audit.json").unlink()

        def nested(root: Path) -> None:
            directory = root / "undeclared"
            directory.mkdir()
            (directory / "nested.bin").write_bytes(b"nested")

        def symlink(root: Path) -> None:
            (root / "undeclared-link").symlink_to("candidate.lrat")

        mutations = {
            "extra": extra,
            "missing": missing,
            "nested": nested,
            "symlink": symlink,
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory(
                prefix=f"php54-offline-inventory-{name}-"
            ) as raw:
                capsule = self._extract(Path(raw))
                mutate(capsule)
                self._assert_rejected(capsule)

    def test_raw_proof_bit_truncation_and_noncanonical_bytes_reject(self) -> None:
        def bit(payload: bytes) -> bytes:
            replacement = b"2" if payload[:1] == b"1" else b"1"
            return replacement + payload[1:]

        mutations = {
            "bit": bit,
            "truncate": lambda payload: payload[:-1],
            "carriage-return": lambda payload: payload.replace(b"\n", b"\r\n", 1),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory(
                prefix=f"php54-offline-proof-{name}-"
            ) as raw:
                capsule = self._extract(Path(raw))
                proof_path = capsule / "candidate.lrat"
                _write(proof_path, mutate(proof_path.read_bytes()))
                self._assert_rejected(capsule)

    def test_rebound_capsule_action_receipt_and_manifest_reject(self) -> None:
        with self.subTest(name="capsule authority"), tempfile.TemporaryDirectory(
            prefix="php54-offline-rebind-capsule-"
        ) as raw:
            capsule_root = self._extract(Path(raw))

            def mutate_capsule(capsule: dict[str, object]) -> None:
                authority = capsule["authority"]
                self.assertIs(type(authority), dict)
                authority["executor_authority_digest"] = "sha256:" + "00" * 32  # type: ignore[index]

            self._rebind_capsule_and_manifest(capsule_root, mutate_capsule)
            self._assert_rejected(capsule_root)

        for name, field, value in (
            ("action negative zero", "diversity_bonus", -0.0),
            ("action bool alias", "root_leverage", True),
        ):
            with self.subTest(name=name), tempfile.TemporaryDirectory(
                prefix="php54-offline-rebind-action-"
            ) as raw:
                capsule_root = self._extract(Path(raw))

                def mutate_action(
                    capsule: dict[str, object],
                    *,
                    selected_field: str = field,
                    selected_value: object = value,
                ) -> None:
                    action = capsule["producer_action"]
                    self.assertIs(type(action), dict)
                    action[selected_field] = selected_value  # type: ignore[index]
                    _identify(action, "action_digest")  # type: ignore[arg-type]

                self._rebind_capsule_and_manifest(capsule_root, mutate_action)
                self._assert_rejected(capsule_root)

        for name, field, value in (
            ("producer raw exit", "raw_exit_code", 0),
            (
                "producer repository-withheld bool alias",
                "repository_package_withheld",
                1,
            ),
        ):
            with self.subTest(name=name), tempfile.TemporaryDirectory(
                prefix="php54-offline-rebind-receipt-"
            ) as raw:
                capsule_root = self._extract(Path(raw))
                receipt_path = capsule_root / "producer-isolation-receipt.json"
                receipt = _load_object(receipt_path)
                receipt[field] = value
                _identify(receipt)
                _write_object(receipt_path, receipt)

                audit_path = capsule_root / "audit.json"
                audit = _load_object(audit_path)
                checks = audit["check_results"]
                self.assertIs(type(checks), list)
                check = checks[0]  # type: ignore[index]
                self.assertIs(type(check), dict)
                check["producer_isolation_receipt_digest"] = receipt["digest"]  # type: ignore[index]
                _identify(audit)
                _write_object(audit_path, audit)

                def bind_receipt(capsule: dict[str, object]) -> None:
                    capsule["producer_receipt_digest"] = receipt["digest"]
                    route = capsule["route"]
                    self.assertIs(type(route), dict)
                    route["audit_digest"] = audit["digest"]  # type: ignore[index]

                def bind_manifest(manifest: dict[str, object]) -> None:
                    provenance = manifest["provenance"]
                    self.assertIs(type(provenance), dict)
                    provenance["producer_isolation_receipt_digest"] = receipt["digest"]  # type: ignore[index]

                self._rebind_capsule_and_manifest(
                    capsule_root,
                    bind_receipt,
                    changed_payloads=(
                        "audit.json",
                        "producer-isolation-receipt.json",
                    ),
                    mutate_manifest=bind_manifest,
                )
                self._assert_rejected(capsule_root)

        with self.subTest(name="manifest authority"), tempfile.TemporaryDirectory(
            prefix="php54-offline-rebind-manifest-"
        ) as raw:
            capsule_root = self._extract(Path(raw))
            manifest_path = capsule_root / "manifest.json"
            manifest = _load_object(manifest_path)
            manifest["problem_id"] = "proofgraph.sat.php54.rebound"
            _identify(manifest)
            _write_object(manifest_path, manifest)
            self._assert_rejected(capsule_root)

    def test_rebound_audit_environment_and_package_metadata_reject(self) -> None:
        with self.subTest(name="audit environment"), tempfile.TemporaryDirectory(
            prefix="php54-offline-rebind-audit-environment-"
        ) as raw:
            capsule_root = self._extract(Path(raw))
            audit_path = capsule_root / "audit.json"
            audit = _load_object(audit_path)
            audit["environment_digest"] = "sha256:" + "00" * 32
            _identify(audit)
            _write_object(audit_path, audit)

            def bind_audit(capsule: dict[str, object]) -> None:
                authority = capsule["authority"]
                route = capsule["route"]
                self.assertIs(type(authority), dict)
                self.assertIs(type(route), dict)
                authority["audit_environment_digest"] = audit["environment_digest"]  # type: ignore[index]
                route["audit_digest"] = audit["digest"]  # type: ignore[index]

            self._rebind_capsule_and_manifest(
                capsule_root,
                bind_audit,
                changed_payloads=("audit.json",),
            )
            self._assert_rejected(capsule_root)

        with self.subTest(name="capsule citation"), tempfile.TemporaryDirectory(
            prefix="php54-offline-rebind-citation-"
        ) as raw:
            capsule_root = self._extract(Path(raw))

            def mutate_citation(capsule: dict[str, object]) -> None:
                citation = capsule["citation"]
                self.assertIs(type(citation), dict)
                citation["citation"] = "rebound citation"  # type: ignore[index]

            def bind_citation(manifest: dict[str, object]) -> None:
                manifest["citation"] = {"citation": "rebound citation"}

            self._rebind_capsule_and_manifest(
                capsule_root,
                mutate_citation,
                mutate_manifest=bind_citation,
            )
            self._assert_rejected(capsule_root)

        with self.subTest(name="capsule license"), tempfile.TemporaryDirectory(
            prefix="php54-offline-rebind-license-"
        ) as raw:
            capsule_root = self._extract(Path(raw))

            def mutate_license(capsule: dict[str, object]) -> None:
                license_record = capsule["license"]
                self.assertIs(type(license_record), dict)
                license_record["use"] = "rebound use"  # type: ignore[index]

            def bind_license(manifest: dict[str, object]) -> None:
                license_record = manifest["license"]
                self.assertIs(type(license_record), dict)
                license_record["use"] = "rebound use"  # type: ignore[index]

            self._rebind_capsule_and_manifest(
                capsule_root,
                mutate_license,
                mutate_manifest=bind_license,
            )
            self._assert_rejected(capsule_root)

        for name, field, value in (
            ("source citation", "citation", "rebound source citation"),
            ("source review date", "open_status_checked_at", "2026-08-17"),
        ):
            with self.subTest(name=name), tempfile.TemporaryDirectory(
                prefix="php54-offline-rebind-source-"
            ) as raw:
                capsule_root = self._extract(Path(raw))
                problem_path = capsule_root / "problem.json"
                problem = _load_object(problem_path)
                source = problem["source"]
                self.assertIs(type(source), dict)
                source[field] = value  # type: ignore[index]
                problem_payload = _write_object(problem_path, problem)
                problem_digest = sha256_digest(problem_payload)

                def bind_problem(capsule: dict[str, object]) -> None:
                    authority = capsule["authority"]
                    self.assertIs(type(authority), dict)
                    authority["problem_manifest_digest"] = problem_digest  # type: ignore[index]

                def bind_problem_manifest(manifest: dict[str, object]) -> None:
                    manifest["problem_manifest_digest"] = problem_digest

                self._rebind_capsule_and_manifest(
                    capsule_root,
                    bind_problem,
                    changed_payloads=("problem.json",),
                    mutate_manifest=bind_problem_manifest,
                )
                self._assert_rejected(capsule_root)

    def test_nested_json_numeric_aliases_are_type_exact(self) -> None:
        pairs = (
            (True, 1),
            (False, 0),
            (-0.0, 0.0),
            ({"process_limit": True}, {"process_limit": 1}),
            ({"schema_version": True}, {"schema_version": 1}),
            ({"passed": 1}, {"passed": True}),
        )
        for observed, expected in pairs:
            with self.subTest(observed=observed, expected=expected):
                self.assertFalse(VERIFIER.same_json(observed, expected))


if __name__ == "__main__":
    unittest.main()
