from __future__ import annotations

import ast
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


# Match the checker CLI's source-only import boundary for repository modules.
sys.dont_write_bytecode = True
sys.pycache_prefix = "/dev/null/proofgraph-calibration-registry-tests"


ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT, ROOT / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from proofgraph.calibration_registry import (  # noqa: E402
    CalibrationRegistryError,
    parse_calibration_registry,
)
from proofgraph.canonical import canonical_json_bytes, record_digest, sha256_digest  # noqa: E402
from tools.check_calibration_registry import (  # noqa: E402
    CalibrationRegistryEnvironmentError,
    check_calibration_registry,
    render_registry_report,
)
from tools.check_historical_calibration_packages import (  # noqa: E402
    historical_calibration_specs,
)


REGISTRY = ROOT / "calibrations" / "registry.json"
CHECKER = ROOT / "tools" / "check_calibration_registry.py"
SCHEMA = ROOT / "src" / "proofgraph" / "calibration_registry.py"


def _baseline() -> dict[str, object]:
    value = json.loads(REGISTRY.read_text(encoding="utf-8"))
    assert isinstance(value, dict)
    return value


def _redigest(value: dict[str, object]) -> dict[str, object]:
    result = copy.deepcopy(value)
    entries = result["entries"]
    assert isinstance(entries, list)
    for entry in entries:
        assert isinstance(entry, dict)
        entry["entry_digest"] = ""
        entry["entry_digest"] = record_digest(
            entry, identity_field="entry_digest"
        )
    result["registry_digest"] = ""
    result["registry_digest"] = record_digest(
        result, identity_field="registry_digest"
    )
    return result


def _wire(value: dict[str, object], *, redigest: bool = True) -> bytes:
    exact = _redigest(value) if redigest else copy.deepcopy(value)
    return canonical_json_bytes(exact) + b"\n"


def _entry(value: dict[str, object], calibration_id: str) -> dict[str, object]:
    entries = value["entries"]
    assert isinstance(entries, list)
    for item in entries:
        assert isinstance(item, dict)
        if item["calibration_id"] == calibration_id:
            return item
    raise AssertionError(calibration_id)


class CalibrationRegistryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.payload = REGISTRY.read_bytes()
        cls.registry = parse_calibration_registry(cls.payload)
        paths = [REGISTRY]
        for entry in cls.registry.entries:
            package = ROOT / entry.package_binding.package_path
            paths.extend(
                package / item.relative_path for item in entry.package_binding.files
            )
        for spec in historical_calibration_specs().values():
            package = ROOT / spec.package_path
            paths.extend(package / relative for relative in spec.expected_files)
            paths.extend((ROOT / spec.locker_path, ROOT / spec.verifier_path))
        cls.bound_paths = tuple(sorted(set(paths)))
        before = {path: sha256_digest(path.read_bytes()) for path in cls.bound_paths}
        cls.report = check_calibration_registry(ROOT, REGISTRY)
        after = {path: sha256_digest(path.read_bytes()) for path in cls.bound_paths}
        cls.check_was_read_only = before == after

    def test_checked_in_registry_is_canonical_current_and_non_authorizing(self) -> None:
        self.assertEqual(
            self.payload,
            canonical_json_bytes(self.registry.to_dict()) + b"\n",
        )
        self.assertEqual(len(self.registry.entries), 5)
        self.assertEqual(len({entry.family_id for entry in self.registry.entries}), 4)
        self.assertEqual(
            {
                entry.calibration_id: entry.calibration_level
                for entry in self.registry.entries
            },
            {
                "generated-gf2-negative": 4,
                "generated-gf2-positive": 4,
                "php54-negative": 3,
                "ramsey-r33": 1,
                "spider-s2x6": 2,
            },
        )
        self.assertEqual(
            tuple(entry.calibration_id for entry in self.registry.entries),
            tuple(sorted(entry.calibration_id for entry in self.registry.entries)),
        )
        expected_gf2_controls = (
            ("malformed-candidate", "rejected_non_authorizing"),
            ("operation-limit-exhausted", "unresolved_result"),
            ("timeout-after-valid-output", "unresolved_result"),
            ("validator-disagreement", "rejected_non_authorizing"),
        )
        for entry in self.registry.entries:
            if entry.family_id == "generated-gf2":
                self.assertEqual(
                    tuple(
                        (control.control_id, control.disposition.value)
                        for control in entry.failure_controls
                    ),
                    expected_gf2_controls,
                )
        self.assertTrue(self.report.valid)
        self.assertEqual(self.report.authority_effect, "none")
        self.assertEqual(
            dict(self.report.coverage),
            {
                "disproved_entries": 2,
                "entry_count": 5,
                "family_count": 4,
                "proved_entries": 3,
                "unresolved_controls": 6,
            },
        )
        self.assertTrue(
            all(item.drift_status == "current" for item in self.report.entries)
        )
        self.assertTrue(
            all(not item.package_eligible_for_search for item in self.report.entries)
        )
        for item in self.report.entries:
            self.assertIn(
                "historical_package_tree_bytes", item.mechanically_verified
            )
            self.assertIn(
                "historical_replay_verifier_bytes", item.mechanically_verified
            )
            self.assertIn(
                "historical_producer_boundary_declarations",
                item.mechanically_verified,
            )
            self.assertNotIn("official_locker_current", item.mechanically_verified)
            self.assertNotIn("producer_command_boundary", item.mechanically_verified)
        self.assertIn(
            "producer_context_declarations",
            self.report.declarations_not_mechanically_inferred,
        )
        self.assertIn(
            "failure_control_outcomes",
            self.report.declarations_not_mechanically_inferred,
        )
        self.assertNotIn(
            "producer_visible_context",
            self.report.declarations_not_mechanically_inferred,
        )
        rendered = render_registry_report(self.report)
        self.assertEqual(rendered, canonical_json_bytes(json.loads(rendered)) + b"\n")

    def test_self_digests_bind_entries_and_registry(self) -> None:
        value = _baseline()
        value["authority_effect"] = "descriptive"
        with self.assertRaises(CalibrationRegistryError):
            parse_calibration_registry(_wire(value, redigest=False))

        value = _baseline()
        entry = _entry(value, "spider-s2x6")
        entry["title"] = "Changed title"
        value["registry_digest"] = ""
        value["registry_digest"] = record_digest(
            value, identity_field="registry_digest"
        )
        with self.assertRaises(CalibrationRegistryError):
            parse_calibration_registry(canonical_json_bytes(value) + b"\n")

    def test_duplicate_keys_are_rejected_at_top_and_nested(self) -> None:
        body = self.payload[:-1]
        top = body.replace(
            b'{"authority_effect":"none",',
            b'{"authority_effect":"none","authority_effect":"none",',
            1,
        )
        nested = body.replace(
            b'{"calibration_id":"generated-gf2-negative",',
            b'{"calibration_id":"generated-gf2-negative",'
            b'"calibration_id":"generated-gf2-negative",',
            1,
        )
        for name, payload in (("top", top + b"\n"), ("nested", nested + b"\n")):
            with self.subTest(name=name), self.assertRaises(CalibrationRegistryError):
                parse_calibration_registry(payload)

    def test_noncanonical_and_invalid_wire_bytes_are_rejected(self) -> None:
        cases = {
            "missing_lf": self.payload[:-1],
            "double_lf": self.payload + b"\n",
            "crlf": self.payload[:-1] + b"\r\n",
            "leading_space": b" " + self.payload,
            "bom": b"\xef\xbb\xbf" + self.payload,
            "invalid_utf8": b"\xff" + self.payload,
            "concatenated": self.payload[:-1] + b"{}\n",
            "array": b"[]\n",
            "nan": b'{"x":NaN}\n',
        }
        for name, payload in cases.items():
            with self.subTest(name=name), self.assertRaises(CalibrationRegistryError):
                parse_calibration_registry(payload)

    def test_exact_schema_rejects_unknown_missing_null_and_alias_types(self) -> None:
        mutations = []

        def unknown(value: dict[str, object]) -> None:
            value["unknown"] = 1

        def missing(value: dict[str, object]) -> None:
            del value["authority_effect"]

        def explicit_null(value: dict[str, object]) -> None:
            value["authority_effect"] = None

        def bool_version(value: dict[str, object]) -> None:
            value["schema_version"] = True

        def float_level(value: dict[str, object]) -> None:
            _entry(value, "ramsey-r33")["calibration_level"] = 1.0

        def int_boolean(value: dict[str, object]) -> None:
            boundary = _entry(value, "spider-s2x6")["producer_boundary"]
            assert isinstance(boundary, dict)
            boundary["originality_claimed"] = 0

        mutations.extend(
            [unknown, missing, explicit_null, bool_version, float_level, int_boolean]
        )
        for mutation in mutations:
            value = _baseline()
            mutation(value)
            with self.subTest(mutation=mutation.__name__), self.assertRaises(
                CalibrationRegistryError
            ):
                parse_calibration_registry(_wire(value))

    def test_ordering_uniqueness_and_safe_paths_are_enforced(self) -> None:
        def reversed_entries(value: dict[str, object]) -> None:
            entries = value["entries"]
            assert isinstance(entries, list)
            entries.reverse()

        def duplicate_capability(value: dict[str, object]) -> None:
            validation = _entry(value, "php54-negative")["validation"]
            assert isinstance(validation, dict)
            capabilities = validation["validator_capabilities"]
            assert isinstance(capabilities, list)
            capabilities.append(capabilities[-1])

        def duplicate_auxiliary(value: dict[str, object]) -> None:
            package = _entry(value, "spider-s2x6")["package_binding"]
            assert isinstance(package, dict)
            auxiliary = package["auxiliary_bindings"]
            assert isinstance(auxiliary, list)
            auxiliary.append(copy.deepcopy(auxiliary[-1]))

        def context_overlap(value: dict[str, object]) -> None:
            boundary = _entry(value, "php54-negative")["producer_boundary"]
            assert isinstance(boundary, dict)
            visible = boundary["visible_context"]
            withheld = boundary["withheld_context"]
            assert isinstance(visible, list) and isinstance(withheld, list)
            withheld.append(visible[0])
            withheld.sort()

        mutations = [reversed_entries, duplicate_capability, duplicate_auxiliary, context_overlap]
        for mutation in mutations:
            value = _baseline()
            mutation(value)
            with self.subTest(mutation=mutation.__name__), self.assertRaises(
                CalibrationRegistryError
            ):
                parse_calibration_registry(_wire(value))

        for path in ("", "/tmp/x", "../x", "a/../b", "./a", "a//b", "a\\b"):
            value = _baseline()
            package = _entry(value, "ramsey-r33")["package_binding"]
            assert isinstance(package, dict)
            package["package_path"] = path
            with self.subTest(path=path), self.assertRaises(CalibrationRegistryError):
                parse_calibration_registry(_wire(value))

    def test_classification_lifecycle_and_nonclaims_fail_closed(self) -> None:
        def fully_capsuled(value: dict[str, object]) -> None:
            _entry(value, "spider-s2x6")["classification"] = "fully_capsuled"

        def golden_claims_receipt(value: dict[str, object]) -> None:
            boundary = _entry(value, "ramsey-r33")["producer_boundary"]
            assert isinstance(boundary, dict)
            boundary["receipt_protocol"] = "producer_isolation_v1"

        def ambient_frozen(value: dict[str, object]) -> None:
            boundary = _entry(value, "php54-negative")["producer_boundary"]
            assert isinstance(boundary, dict)
            boundary["ambient_runtime_content_frozen"] = True

        def grants_authority(value: dict[str, object]) -> None:
            nonclaims = _entry(value, "generated-gf2-positive")["nonclaims"]
            assert isinstance(nonclaims, dict)
            nonclaims["registry_confers_authority"] = True

        def lifecycle_eligible(value: dict[str, object]) -> None:
            lifecycle = _entry(value, "spider-s2x6")["lifecycle"]
            assert isinstance(lifecycle, dict)
            lifecycle["eligible_for_search"] = True

        for mutation in (
            fully_capsuled,
            golden_claims_receipt,
            ambient_frozen,
            grants_authority,
            lifecycle_eligible,
        ):
            value = _baseline()
            mutation(value)
            with self.subTest(mutation=mutation.__name__), self.assertRaises(
                CalibrationRegistryError
            ):
                parse_calibration_registry(_wire(value))

    def test_route_failure_and_outcome_coverage_invariants(self) -> None:
        value = _baseline()
        _entry(value, "php54-negative")["route_polarity"] = "verified_by"
        with self.assertRaises(CalibrationRegistryError):
            parse_calibration_registry(_wire(value))

        value = _baseline()
        controls = _entry(value, "spider-s2x6")["failure_controls"]
        assert isinstance(controls, list)
        assert isinstance(controls[0], dict)
        controls[0]["disposition"] = "disproved"
        with self.assertRaises(CalibrationRegistryError):
            parse_calibration_registry(_wire(value))

        value = _baseline()
        entries = value["entries"]
        assert isinstance(entries, list)
        for entry in entries:
            assert isinstance(entry, dict)
            controls = entry["failure_controls"]
            assert isinstance(controls, list)
            for control in controls:
                assert isinstance(control, dict)
                if control["disposition"] == "unresolved_result":
                    control["disposition"] = "rejected_non_authorizing"
        with self.assertRaises(CalibrationRegistryError):
            parse_calibration_registry(_wire(value))

    def test_php_runtime_v2_reproduction_cannot_become_closure_authority(self) -> None:
        value = _baseline()
        reproduction = _entry(value, "php54-negative")["reproduction"]
        assert isinstance(reproduction, dict)
        reproduction["closure_required_levels"] = [
            "post_discovery_exact_output_v2",
            "result_verification",
        ]
        reproduction["non_authorizing_levels"] = []
        with self.assertRaises(CalibrationRegistryError):
            parse_calibration_registry(_wire(value))

    def test_redigested_declaration_mutations_are_reported_as_drift(self) -> None:
        value = _baseline()
        package = _entry(value, "ramsey-r33")["package_binding"]
        assert isinstance(package, dict)
        package["acceptance_policy_digest"] = "sha256:" + "0" * 64
        validation = _entry(value, "generated-gf2-positive")["validation"]
        assert isinstance(validation, dict)
        capabilities = validation["validator_capabilities"]
        assert isinstance(capabilities, list)
        capabilities.pop()
        package = _entry(value, "php54-negative")["package_binding"]
        assert isinstance(package, dict)
        auxiliary = package["auxiliary_bindings"]
        assert isinstance(auxiliary, list)
        target = next(item for item in auxiliary if item["name"] == "producer_command")
        target["digest"] = "sha256:" + "1" * 64
        spider = _entry(value, "spider-s2x6")
        spider["route_polarity"] = "refutes"
        spider["rehearsed_status"] = "disproved"
        boundary = _entry(value, "generated-gf2-negative")["producer_boundary"]
        assert isinstance(boundary, dict)
        boundary["receipt_protocol"] = "producer_isolation_v1"
        boundary["visible_context"] = ["fabricated producer context"]
        negative_controls = _entry(value, "generated-gf2-negative")[
            "failure_controls"
        ]
        assert isinstance(negative_controls, list)
        negative_controls[:] = [
            control
            for control in negative_controls
            if control["control_id"] != "timeout-after-valid-output"
        ]
        positive_controls = _entry(value, "generated-gf2-positive")[
            "failure_controls"
        ]
        assert isinstance(positive_controls, list)
        malformed = next(
            control
            for control in positive_controls
            if control["control_id"] == "malformed-candidate"
        )
        malformed["disposition"] = "quarantined_non_authorizing"
        php_boundary = _entry(value, "php54-negative")["producer_boundary"]
        assert isinstance(php_boundary, dict)
        php_boundary["withheld_context"] = ["nothing"]
        _entry(value, "ramsey-r33")["calibration_level"] = 999
        ramsey_boundary = _entry(value, "ramsey-r33")["producer_boundary"]
        assert isinstance(ramsey_boundary, dict)
        ramsey_boundary["declared_artifact_input_count"] = 1
        ramsey_boundary["expected_process_result"] = "succeeded/0"
        controls = _entry(value, "spider-s2x6")["failure_controls"]
        assert isinstance(controls, list)
        controls[0] = {
            "schema_version": 1,
            "control_id": "fabricated-control",
            "disposition": "unresolved_result",
        }
        controls.sort(key=lambda item: item["control_id"])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "registry.json"
            path.write_bytes(_wire(value))
            report = check_calibration_registry(ROOT, path)
        self.assertFalse(report.valid)
        drifted = {
            item.calibration_id
            for item in report.entries
            if item.drift_status == "drift"
        }
        self.assertEqual(
            drifted,
            {
                "generated-gf2-negative",
                "generated-gf2-positive",
                "php54-negative",
                "ramsey-r33",
                "spider-s2x6",
            },
        )
        by_id = {item.calibration_id: item for item in report.entries}
        self.assertIn(
            "calibration level differs from the closed adapter",
            by_id["ramsey-r33"].errors,
        )
        self.assertIn(
            "declared Artifact input count differs from the closed adapter",
            by_id["ramsey-r33"].errors,
        )
        self.assertIn(
            "expected process result differs from the closed adapter",
            by_id["ramsey-r33"].errors,
        )
        self.assertIn(
            "failure controls differ from the closed adapter",
            by_id["spider-s2x6"].errors,
        )
        self.assertIn(
            "visible producer context differs from the closed adapter",
            by_id["generated-gf2-negative"].errors,
        )
        self.assertIn(
            "failure controls differ from the closed adapter",
            by_id["generated-gf2-negative"].errors,
        )
        self.assertIn(
            "failure controls differ from the closed adapter",
            by_id["generated-gf2-positive"].errors,
        )
        self.assertNotIn(
            "historical_producer_boundary_declarations",
            by_id["generated-gf2-negative"].mechanically_verified,
        )
        self.assertIn(
            "withheld producer context differs from the closed adapter",
            by_id["php54-negative"].errors,
        )

    def test_redigested_historical_locker_binding_drift_is_reported(self) -> None:
        value = _baseline()
        entries = value["entries"]
        assert isinstance(entries, list)
        for entry in entries:
            assert isinstance(entry, dict)
            package = entry["package_binding"]
            assert isinstance(package, dict)
            auxiliary = package["auxiliary_bindings"]
            assert isinstance(auxiliary, list)
            target = next(
                item for item in auxiliary if item["name"] == "locker_payload"
            )
            target["digest"] = "sha256:" + "2" * 64

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "registry.json"
            path.write_bytes(_wire(value))
            report = check_calibration_registry(ROOT, path)
        self.assertFalse(report.valid)
        php = next(
            item for item in report.entries if item.calibration_id == "php54-negative"
        )
        self.assertIn(
            "historical auxiliary binding declaration drift", php.errors
        )
        self.assertIn("historical_locker_payload_bytes", php.mechanically_verified)

    def test_registry_path_symlink_is_rejected_before_following(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target.json"
            target.write_bytes(self.payload)
            link = root / "registry.json"
            try:
                link.symlink_to(target)
            except OSError as exc:
                self.skipTest(f"symlinks unavailable: {exc}")
            with self.assertRaises(CalibrationRegistryEnvironmentError):
                check_calibration_registry(ROOT, link)

    def test_cli_is_deterministic_and_has_closed_exit_codes(self) -> None:
        rendered = render_registry_report(self.report)
        self.assertEqual(rendered, render_registry_report(self.report))
        self.assertEqual(rendered, canonical_json_bytes(json.loads(rendered)) + b"\n")

        for option in ("--write", "--approval", "--activation", "--workspace"):
            rejected = subprocess.run(
                [sys.executable, "-B", str(CHECKER), option],
                check=False,
                capture_output=True,
            )
            with self.subTest(option=option):
                self.assertEqual(rejected.returncode, 2)
                self.assertEqual(rejected.stdout, b"")

        missing = subprocess.run(
            [
                sys.executable,
                "-B",
                str(CHECKER),
                "--root",
                str(ROOT),
                "--registry",
                str(ROOT / "does-not-exist.json"),
            ],
            check=False,
            capture_output=True,
        )
        self.assertEqual(missing.returncode, 4)
        self.assertEqual(missing.stderr, b"")
        message = json.loads(missing.stdout)
        self.assertEqual(message["authority_effect"], "none")
        self.assertEqual(message["error_category"], "environment")

        invalid = _baseline()
        invalid["registry_digest"] = "sha256:" + "0" * 64
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "invalid.json"
            path.write_bytes(canonical_json_bytes(invalid) + b"\n")
            rejected = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(CHECKER),
                    "--root",
                    str(ROOT),
                    "--registry",
                    str(path),
                ],
                check=False,
                capture_output=True,
            )
        self.assertEqual(rejected.returncode, 3)
        self.assertEqual(rejected.stderr, b"")
        message = json.loads(rejected.stdout)
        self.assertEqual(message["authority_effect"], "none")
        self.assertEqual(message["error_category"], "schema_or_digest")

    def test_checker_does_not_mutate_registry_or_bound_package_files(self) -> None:
        self.assertTrue(self.report.valid)
        self.assertTrue(self.check_was_read_only)

    def test_registry_surface_is_not_part_of_authority_runtime(self) -> None:
        schema_tree = ast.parse(SCHEMA.read_text(encoding="utf-8"))
        checker_tree = ast.parse(CHECKER.read_text(encoding="utf-8"))
        forbidden_modules = {
            "proofgraph.closure",
            "proofgraph.ledger",
            "proofgraph.runtime",
            "proofgraph.storage",
        }
        for tree in (schema_tree, checker_tree):
            imported: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.update(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported.add(node.module)
            self.assertTrue(forbidden_modules.isdisjoint(imported))
        checker_source = CHECKER.read_text(encoding="utf-8")
        for forbidden in (
            "official_locker_current",
            "importlib.import_module",
            "_derived_auxiliary",
            "discovery_command_spec",
            "production_profile(",
            "load_campaign_package",
            "publish_campaign_package",
            "SemanticLockApproval",
            "RuntimeWorkspace",
            "write_outputs",
        ):
            self.assertNotIn(forbidden, checker_source)
        init_source = (ROOT / "src" / "proofgraph" / "__init__.py").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("calibration_registry", init_source)


if __name__ == "__main__":
    unittest.main()
