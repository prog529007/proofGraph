from __future__ import annotations

from dataclasses import FrozenInstanceError
import json
from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import (
    DigestValidationError,
    canonical_json_bytes,
    record_digest,
    sha256_digest,
)
from proofgraph.manifest import (
    ApprovalValidationError,
    LoadedProblemPackage,
    PackageDriftError,
    PackagePathError,
    ProblemPackageError,
    SEMANTIC_APPROVAL_DECISION,
    SEMANTIC_APPROVAL_TYPE,
    SemanticLockApproval,
    SpecificationMismatchError,
    compute_semantic_fingerprint,
    load_problem_package,
)
from proofgraph.models import (
    AcceptancePolicy,
    NativeDecidePolicy,
    ProblemManifest,
    TrustClassification,
    ValidatorRegistry,
)


def _json_bytes(value: object) -> bytes:
    return canonical_json_bytes(value)


class PackageFixture:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.root.mkdir(parents=True)
        (self.root / "source").mkdir()
        (self.root / "models").mkdir()
        (self.root / "sanity").mkdir()

        self.statement_path = "source/statement.md"
        self.executable_path = "models/model.py"
        self.lean_path = "Spec.lean"
        self.statement_bytes = b"For every finite graph G, P(G) holds.\n"
        self.executable_bytes = b"def predicate(graph):\n    return True\n"
        self.lean_bytes = (
            b"namespace Example\n"
            b"def P : Prop := True\n"
            b"theorem target : P := by trivial\n"
            b"end Example\n"
        )
        self.counterexample_bytes = _json_bytes(
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "exact_negation": "exists G, not P(G)",
                "properties": {"vertices": {"type": "array"}},
                "required": ["vertices"],
                "schema_version": 1,
                "type": "object",
            }
        )
        self.sanity_bytes = _json_bytes(
            {
                "negative": [{"id": "negative-one", "vertices": [0]}],
                "positive": [{"id": "positive-one", "vertices": []}],
                "schema_version": 1,
            }
        )
        self.parameters = {
            "conventions": {"loops": False},
            "target_region": {"n": {"minimum": 1}},
            "variables": [{"name": "n", "type": "Nat"}],
        }
        self.symmetries = [
            {"action": "vertex_relabeling", "group": "symmetric"}
        ]
        self.formal_module = "ProofGraph.Example.Spec"
        self.formal_theorem = "Example.target"

        self._write(self.statement_path, self.statement_bytes)
        self._write(self.executable_path, self.executable_bytes)
        self._write(self.lean_path, self.lean_bytes)
        self._write("counterexample.schema.json", self.counterexample_bytes)
        self._write("sanity/examples.json", self.sanity_bytes)
        self._write("literature.md", b"# Literature snapshot\n\nOpen as checked.\n")

        self.registry = ValidatorRegistry(
            validator_entries=(), reproducer_entries=()
        ).with_digest()
        self.policy = AcceptancePolicy(
            version="policy-v1",
            validator_registry_digest=self.registry.digest,
            required_validation_capabilities=(),
            artifact_validation_requirements=(),
            minimum_trust_classification=TrustClassification.UNVERIFIED,
            allowed_axioms=(),
            native_decide=NativeDecidePolicy.FORBIDDEN,
            lean_version="4.32.2",
            mathlib_revision="test-revision",
            result_verification_required=True,
            build_reproduction_required=True,
            independent_second_check_required=True,
        ).with_digest()
        self._write("validator_registry.yaml", _json_bytes(self.registry.to_dict()))
        self._write("acceptance_policy.yaml", _json_bytes(self.policy.to_dict()))
        self.manifest_data = self._manifest_data()
        self.write_manifest()

    def _write(self, relative: str, payload: bytes) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)

    def specification_hash(self) -> str:
        return compute_semantic_fingerprint(
            source_snapshot_bytes=self.statement_bytes,
            executable_model_bytes=self.executable_bytes,
            lean_spec_bytes=self.lean_bytes,
            parameters=self.parameters,
            formal_module=self.formal_module,
            formal_theorem=self.formal_theorem,
            executable_model_path=self.executable_path,
            lean_model_path=self.lean_path,
            symmetries=self.symmetries,
            counterexample_schema_bytes=self.counterexample_bytes,
            sanity_suite_bytes=self.sanity_bytes,
        )

    def _manifest_data(self) -> dict[str, object]:
        return {
            "acceptance_policy_digest": self.policy.digest,
            "formal_target": {
                "module": self.formal_module,
                "specification_hash": self.specification_hash(),
                "theorem": self.formal_theorem,
            },
            "id": "example-problem",
            "models": {
                "executable": self.executable_path,
                "lean": self.lean_path,
            },
            "parameters": self.parameters,
            "schema_version": 1,
            "source": {
                "citation": "Example, A Test Conjecture",
                "open_status_checked_at": "2026-08-11",
                "statement_snapshot": self.statement_path,
            },
            "symmetries": self.symmetries,
            "version": "1.0.0",
        }

    def write_manifest(self) -> None:
        self._write("problem.yaml", _json_bytes(self.manifest_data))

    def make_approval(
        self, loaded: LoadedProblemPackage | None = None
    ) -> SemanticLockApproval:
        if loaded is None:
            loaded = load_problem_package(self.root)
        return SemanticLockApproval(
            type=SEMANTIC_APPROVAL_TYPE,
            decision=SEMANTIC_APPROVAL_DECISION,
            problem_id=loaded.manifest.id,
            problem_version=loaded.manifest.version,
            semantic_fingerprint=loaded.semantic_fingerprint,
            acceptance_policy_digest=loaded.acceptance_policy.digest,
            validator_registry_digest=loaded.validator_registry.digest,
            approved_by="test-reviewer",
            approved_at="2026-08-11T00:00:00Z",
        ).with_digest()


class ManifestLoadingTests(unittest.TestCase):
    def make_fixture(self) -> tuple[tempfile.TemporaryDirectory[str], PackageFixture]:
        temporary = tempfile.TemporaryDirectory()
        fixture = PackageFixture(Path(temporary.name) / "package")
        return temporary, fixture

    def test_pending_package_is_frozen_inventoried_and_not_eligible(self) -> None:
        temporary, fixture = self.make_fixture()
        self.addCleanup(temporary.cleanup)

        loaded = load_problem_package(fixture.root)
        self.assertIsInstance(loaded.manifest, ProblemManifest)
        self.assertIsInstance(loaded.acceptance_policy, AcceptancePolicy)
        self.assertIsInstance(loaded.validator_registry, ValidatorRegistry)
        self.assertEqual(
            loaded.semantic_fingerprint,
            loaded.manifest.formal_target["specification_hash"],
        )
        self.assertFalse(loaded.eligible_for_search)
        self.assertIsNone(loaded.approval)
        self.assertEqual(
            {entry.path for entry in loaded.inventory},
            {
                "Spec.lean",
                "acceptance_policy.yaml",
                "counterexample.schema.json",
                "literature.md",
                "models/model.py",
                "problem.yaml",
                "sanity/examples.json",
                "source/statement.md",
                "validator_registry.yaml",
            },
        )
        for entry in loaded.inventory:
            self.assertTrue(entry.digest.startswith("sha256:"))
            self.assertEqual(entry.byte_length, (fixture.root / entry.path).stat().st_size)
        self.assertIs(loaded.reverify(), loaded)
        with self.assertRaises(FrozenInstanceError):
            loaded.eligible_for_search = True  # type: ignore[misc]

    def test_digest_valid_bound_approval_makes_package_eligible(self) -> None:
        temporary, fixture = self.make_fixture()
        self.addCleanup(temporary.cleanup)

        pending = LoadedProblemPackage.load(fixture.root)
        approval = fixture.make_approval(pending)
        loaded = load_problem_package(fixture.root, approval=approval.to_dict())
        self.assertTrue(loaded.eligible_for_search)
        self.assertEqual(loaded.approval, approval)
        self.assertTrue(approval.verify_digest())
        self.assertIs(loaded.reverify(), loaded)

    def test_tampered_or_stale_approval_is_rejected(self) -> None:
        temporary, fixture = self.make_fixture()
        self.addCleanup(temporary.cleanup)

        pending = load_problem_package(fixture.root)
        approval = fixture.make_approval(pending)
        tampered = approval.to_dict()
        tampered["approved_by"] = "someone-else"
        with self.assertRaises(ApprovalValidationError):
            load_problem_package(fixture.root, approval=tampered)

        stale = approval.to_dict()
        stale["semantic_fingerprint"] = sha256_digest(b"different semantics")
        stale["digest"] = record_digest(stale)
        with self.assertRaisesRegex(ApprovalValidationError, "semantic_fingerprint"):
            load_problem_package(fixture.root, approval=stale)

    def test_semantic_drift_breaks_fresh_load_and_reverify(self) -> None:
        temporary, fixture = self.make_fixture()
        self.addCleanup(temporary.cleanup)
        loaded = load_problem_package(fixture.root)

        (fixture.root / fixture.statement_path).write_bytes(
            fixture.statement_bytes + b"Changed.\n"
        )
        with self.assertRaises(SpecificationMismatchError):
            load_problem_package(fixture.root)
        with self.assertRaises(PackageDriftError):
            loaded.reverify()

    def test_nonsemantic_file_drift_is_still_detected_by_inventory(self) -> None:
        temporary, fixture = self.make_fixture()
        self.addCleanup(temporary.cleanup)
        loaded = load_problem_package(fixture.root)

        (fixture.root / "literature.md").write_bytes(b"A newer literature snapshot.\n")
        fresh = load_problem_package(fixture.root)
        self.assertEqual(fresh.semantic_fingerprint, loaded.semantic_fingerprint)
        with self.assertRaises(PackageDriftError):
            loaded.reverify()

    def test_policy_and_registry_self_digests_are_required(self) -> None:
        for relative, field in (
            ("acceptance_policy.yaml", "version"),
            ("validator_registry.yaml", "validator_entries"),
        ):
            with self.subTest(relative=relative):
                temporary, fixture = self.make_fixture()
                try:
                    path = fixture.root / relative
                    data = json.loads(path.read_text(encoding="utf-8"))
                    if field == "version":
                        data[field] = "tampered"
                    else:
                        data[field] = [
                            {
                                "capability": "tampered",
                                "implementation_digest": sha256_digest(b"i"),
                                "supported_trust_classification": "unverified",
                                "toolchain_digest": sha256_digest(b"t"),
                                "validator_digest": sha256_digest(b"v"),
                            }
                        ]
                    path.write_bytes(_json_bytes(data))
                    with self.assertRaises(ProblemPackageError):
                        load_problem_package(fixture.root)
                finally:
                    temporary.cleanup()

    def test_manifest_to_policy_link_must_match_exactly(self) -> None:
        temporary, fixture = self.make_fixture()
        self.addCleanup(temporary.cleanup)
        fixture.manifest_data["acceptance_policy_digest"] = sha256_digest(b"other")
        fixture.write_manifest()
        with self.assertRaisesRegex(DigestValidationError, "acceptance_policy_digest"):
            load_problem_package(fixture.root)

    def test_policy_to_registry_link_and_capabilities_must_match(self) -> None:
        for mode in ("wrong_registry", "missing_capability"):
            with self.subTest(mode=mode):
                temporary, fixture = self.make_fixture()
                try:
                    policy_data = fixture.policy.to_dict()
                    if mode == "wrong_registry":
                        policy_data["validator_registry_digest"] = sha256_digest(
                            b"other registry"
                        )
                    else:
                        policy_data["required_validation_capabilities"] = [
                            "missing.capability"
                        ]
                    policy_data["digest"] = record_digest(policy_data)
                    (fixture.root / "acceptance_policy.yaml").write_bytes(
                        _json_bytes(policy_data)
                    )
                    fixture.manifest_data["acceptance_policy_digest"] = policy_data[
                        "digest"
                    ]
                    fixture.write_manifest()
                    expected_error = (
                        DigestValidationError
                        if mode == "wrong_registry"
                        else ProblemPackageError
                    )
                    with self.assertRaises(expected_error):
                        load_problem_package(fixture.root)
                finally:
                    temporary.cleanup()

    def test_required_nested_fields_and_strict_nested_keys(self) -> None:
        cases = (
            ("missing source citation", lambda d: d["source"].pop("citation")),
            (
                "missing target region",
                lambda d: d["parameters"].pop("target_region"),
            ),
            (
                "missing theorem",
                lambda d: d["formal_target"].pop("theorem"),
            ),
            (
                "missing executable model",
                lambda d: d["models"].pop("executable"),
            ),
            (
                "unknown formal field",
                lambda d: d["formal_target"].update({"silent_drift": True}),
            ),
        )
        for label, mutate in cases:
            with self.subTest(label=label):
                temporary, fixture = self.make_fixture()
                try:
                    mutate(fixture.manifest_data)  # type: ignore[arg-type]
                    fixture.write_manifest()
                    with self.assertRaises(ProblemPackageError):
                        load_problem_package(fixture.root)
                finally:
                    temporary.cleanup()

    def test_paths_reject_absolute_traversal_nonfiles_and_symlink_escape(self) -> None:
        for mode in ("absolute", "traversal", "directory", "symlink_escape"):
            with self.subTest(mode=mode):
                temporary, fixture = self.make_fixture()
                try:
                    if mode == "absolute":
                        replacement = "/etc/passwd"
                    elif mode == "traversal":
                        replacement = "../outside.py"
                    elif mode == "directory":
                        replacement = "models"
                    else:
                        outside = fixture.root.parent / "outside.py"
                        outside.write_bytes(b"outside\n")
                        (fixture.root / "escape.py").symlink_to(outside)
                        replacement = "escape.py"
                    fixture.manifest_data["models"]["executable"] = replacement  # type: ignore[index]
                    fixture.write_manifest()
                    with self.assertRaises(PackagePathError):
                        load_problem_package(fixture.root)
                finally:
                    temporary.cleanup()

    def test_required_package_files_must_be_regular_files(self) -> None:
        for relative in (
            "sanity/examples.json",
            "counterexample.schema.json",
            "literature.md",
        ):
            with self.subTest(relative=relative):
                temporary, fixture = self.make_fixture()
                try:
                    (fixture.root / relative).unlink()
                    with self.assertRaises(PackagePathError):
                        load_problem_package(fixture.root)
                finally:
                    temporary.cleanup()

    def test_sanity_polarities_and_exact_negation_are_required(self) -> None:
        for relative, mutation in (
            (
                "sanity/examples.json",
                lambda value: value.pop("negative"),
            ),
            (
                "counterexample.schema.json",
                lambda value: value.pop("exact_negation"),
            ),
        ):
            with self.subTest(relative=relative):
                temporary, fixture = self.make_fixture()
                try:
                    path = fixture.root / relative
                    value = json.loads(path.read_text(encoding="utf-8"))
                    mutation(value)
                    path.write_bytes(_json_bytes(value))
                    with self.assertRaises(ProblemPackageError):
                        load_problem_package(fixture.root)
                finally:
                    temporary.cleanup()

    def test_duplicate_json_keys_are_rejected(self) -> None:
        temporary, fixture = self.make_fixture()
        self.addCleanup(temporary.cleanup)
        (fixture.root / "problem.yaml").write_bytes(
            b'{"schema_version":1,"schema_version":1}'
        )
        with self.assertRaisesRegex(ProblemPackageError, "duplicate JSON"):
            load_problem_package(fixture.root)

    def test_fingerprint_covers_every_semantic_component_exactly(self) -> None:
        temporary, fixture = self.make_fixture()
        self.addCleanup(temporary.cleanup)
        base = {
            "source_snapshot_bytes": fixture.statement_bytes,
            "executable_model_bytes": fixture.executable_bytes,
            "lean_spec_bytes": fixture.lean_bytes,
            "parameters": fixture.parameters,
            "formal_module": fixture.formal_module,
            "formal_theorem": fixture.formal_theorem,
            "executable_model_path": fixture.executable_path,
            "lean_model_path": fixture.lean_path,
            "symmetries": fixture.symmetries,
            "counterexample_schema_bytes": fixture.counterexample_bytes,
            "sanity_suite_bytes": fixture.sanity_bytes,
        }
        expected = compute_semantic_fingerprint(**base)
        mutations = {
            "source_snapshot_bytes": fixture.statement_bytes + b"x",
            "executable_model_bytes": fixture.executable_bytes + b"x",
            "lean_spec_bytes": fixture.lean_bytes + b"x",
            "parameters": {**fixture.parameters, "new_parameter": 1},
            "formal_module": fixture.formal_module + ".Changed",
            "formal_theorem": fixture.formal_theorem + "Changed",
            "executable_model_path": "models/other.py",
            "lean_model_path": "OtherSpec.lean",
            "symmetries": [*fixture.symmetries, {"action": "reflection"}],
            "counterexample_schema_bytes": fixture.counterexample_bytes + b" ",
            "sanity_suite_bytes": fixture.sanity_bytes + b" ",
        }
        for name, value in mutations.items():
            with self.subTest(component=name):
                changed = dict(base)
                changed[name] = value
                self.assertNotEqual(compute_semantic_fingerprint(**changed), expected)

        reordered_parameters = {
            "variables": fixture.parameters["variables"],
            "target_region": fixture.parameters["target_region"],
            "conventions": fixture.parameters["conventions"],
        }
        normalized = dict(base)
        normalized["parameters"] = reordered_parameters
        self.assertEqual(compute_semantic_fingerprint(**normalized), expected)


if __name__ == "__main__":
    unittest.main()
