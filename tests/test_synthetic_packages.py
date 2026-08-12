from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from proofgraph.bundle import BundleCommand
from proofgraph.canonical import (
    canonical_json_bytes,
    record_digest,
    sha256_digest,
)
from proofgraph.manifest import load_problem_package
from proofgraph.models import (
    Artifact,
    NativeDecidePolicy,
    ReproductionLevel,
    ScopeRef,
    TrustClassification,
    ValidationRecord,
    ValidatorCommandSpec,
    ValidatorWorkflowSpec,
)
from proofgraph.errors import PolicyError
from proofgraph.policy import (
    require_validation_eligible,
    resolve_required_validators,
)


ROOT = Path(__file__).resolve().parents[1]
LOCK_TOOL = ROOT / "tools" / "lock_synthetic_packages.py"
PACKAGE_NAMES = ("synthetic_true", "synthetic_false")
APPROVAL_PATHS = {
    "synthetic_true": ROOT
    / "approvals/v1/sha256/ca8154c19cbc9d3a1ae90fb0dbb38ac92433b723a6de08faffc7b9d39f93dea1.json",
    "synthetic_false": ROOT
    / "approvals/v1/sha256/db0d3d2ea5363b6352ac20053143d33969ba12f300254c43819897eafa267a9a.json",
}
GENERATED_NAMES = (
    "problem.yaml",
    "acceptance_policy.yaml",
    "validator_registry.yaml",
    "validator_implementations.lock.json",
    "reproduction_commands.lock.json",
)
SEMANTIC_CAPABILITY = "synthetic.semantic_triangle.external"
CANDIDATE_CAPABILITY = "synthetic.candidate.external"
LEAN_CAPABILITY = "synthetic.claim.lean_kernel"
VALIDATION_CAPABILITIES = {
    SEMANTIC_CAPABILITY,
    CANDIDATE_CAPABILITY,
    LEAN_CAPABILITY,
}
CORE_CAPABILITIES = {
    "core.audit.dependency",
    "core.closure.validate",
}


def strict_json(path: Path) -> dict[str, object]:
    payload = path.read_bytes()
    value = json.loads(payload.decode("utf-8"))
    if not isinstance(value, dict):
        raise AssertionError(f"{path} is not a JSON object")
    if canonical_json_bytes(value) != payload:
        raise AssertionError(f"{path} is not canonical JSON")
    return value


def run_tool(root: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(root / "tools" / LOCK_TOOL.name), *arguments],
        cwd=root,
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


class SyntheticPackageLockTests(unittest.TestCase):
    def package(self, name: str) -> Path:
        return ROOT / "problems" / name

    def test_packages_load_strictly_but_remain_pending_without_approval(self) -> None:
        review = (ROOT / "docs" / "SEMANTIC_REVIEW.md").read_text(encoding="utf-8")
        for name in PACKAGE_NAMES:
            with self.subTest(package=name):
                package_root = self.package(name)
                loaded = load_problem_package(package_root)
                self.assertFalse(loaded.eligible_for_search)
                self.assertIsNone(loaded.approval)
                loaded.acceptance_policy.require_valid_digest()
                loaded.validator_registry.require_valid_digest()
                self.assertEqual(
                    loaded.semantic_fingerprint,
                    loaded.manifest.formal_target["specification_hash"],
                )
                self.assertEqual(loaded.reverify(), loaded)
                approval_files = tuple(
                    path
                    for path in package_root.rglob("*")
                    if path.is_file() and "approval" in path.name.casefold()
                )
                self.assertEqual(approval_files, ())
                self.assertIn(loaded.manifest.id, review)
                self.assertIn(loaded.semantic_fingerprint, review)
                self.assertIn(loaded.acceptance_policy.digest, review)
                self.assertIn(loaded.validator_registry.digest, review)

    def test_repository_human_approvals_are_canonical_bound_and_explicit(self) -> None:
        for name in PACKAGE_NAMES:
            with self.subTest(package=name):
                approval_path = APPROVAL_PATHS[name]
                approval = strict_json(approval_path)
                self.assertEqual(approval["approved_by"], "abhi")
                self.assertEqual(approval["decision"], "approve_for_search")
                self.assertEqual(
                    approval["type"], "proofgraph.semantic_lock.approval.v1"
                )
                self.assertEqual(
                    approval_path.stem,
                    str(approval["digest"]).removeprefix("sha256:"),
                )

                loaded = load_problem_package(self.package(name), approval=approval)
                self.assertTrue(loaded.eligible_for_search)
                self.assertIsNotNone(loaded.approval)
                self.assertEqual(loaded.approval.digest, approval["digest"])
                self.assertEqual(loaded.reverify(), loaded)

    def test_policy_pins_two_independent_checks_and_core_boundaries(self) -> None:
        for name in PACKAGE_NAMES:
            with self.subTest(package=name):
                loaded = load_problem_package(self.package(name))
                policy = loaded.acceptance_policy
                registry = loaded.validator_registry
                self.assertEqual(
                    policy.minimum_trust_classification,
                    TrustClassification.LEAN_KERNEL_VERIFIED,
                )
                self.assertTrue(policy.independent_second_check_required)
                self.assertTrue(policy.result_verification_required)
                self.assertTrue(policy.build_reproduction_required)
                self.assertEqual(policy.allowed_axioms, ())
                self.assertIs(policy.native_decide, NativeDecidePolicy.FORBIDDEN)

                by_capability = {
                    entry.capability: entry for entry in registry.validator_entries
                }
                self.assertEqual(
                    len(by_capability), len(registry.validator_entries)
                )
                self.assertEqual(
                    set(by_capability),
                    VALIDATION_CAPABILITIES | CORE_CAPABILITIES,
                )
                self.assertEqual(
                    by_capability[
                        SEMANTIC_CAPABILITY
                    ].supported_trust_classification,
                    TrustClassification.EXTERNAL_CHECKED,
                )
                self.assertEqual(
                    by_capability[
                        CANDIDATE_CAPABILITY
                    ].supported_trust_classification,
                    TrustClassification.EXTERNAL_CHECKED,
                )
                self.assertEqual(
                    by_capability[LEAN_CAPABILITY].supported_trust_classification,
                    TrustClassification.LEAN_KERNEL_VERIFIED,
                )

                requirements = {
                    requirement.artifact_kind: set(
                        requirement.required_capabilities
                    )
                    for requirement in policy.artifact_validation_requirements
                }
                evidence_kind = (
                    "synthetic/BoundedSquareCertificate@1"
                    if name == "synthetic_true"
                    else "synthetic/BoundedSquareCounterexample@1"
                )
                self.assertEqual(
                    requirements,
                    {
                        "core/FormalStatement@1": {
                            SEMANTIC_CAPABILITY,
                            LEAN_CAPABILITY,
                        },
                        evidence_kind: {
                            CANDIDATE_CAPABILITY,
                            LEAN_CAPABILITY,
                        },
                    },
                )
                for requirement in policy.artifact_validation_requirements:
                    resolved = resolve_required_validators(
                        policy, registry, requirement.artifact_kind
                    )
                    self.assertEqual(
                        {entry.capability for entry in resolved},
                        set(requirement.required_capabilities),
                    )
                    self.assertEqual(len({e.validator_digest for e in resolved}), 2)
                    self.assertEqual(
                        len({e.implementation_digest for e in resolved}), 2
                    )

                statement_scope = ScopeRef(
                    domain_pack_and_version="synthetic@1",
                    normalized_scope_digest=sha256_digest(b"statement scope"),
                    scope_payload={"n": {"maximum": 8, "minimum": 0}},
                )
                statement = Artifact(
                    payload_digest=sha256_digest(b"statement"),
                    kind="core/FormalStatement@1",
                    problem_version=loaded.manifest.version,
                    domain_pack_and_version="synthetic@1",
                    logical_scope=statement_scope,
                    producer_attempt="test-statement",
                    parent_artifact_digests=(),
                    declared_trust_requirements={"minimum": "lean_kernel_verified"},
                    provenance={"test": True},
                    media_type="text/markdown",
                ).with_digest()
                candidate_validator = by_capability[CANDIDATE_CAPABILITY]
                candidate_record = ValidationRecord(
                    artifact_digest=statement.artifact_digest,
                    validator_digest=candidate_validator.validator_digest,
                    logical_scope=statement_scope,
                    result=True,
                    supported_trust_classification=(
                        candidate_validator.supported_trust_classification
                    ),
                    toolchain_digest=candidate_validator.toolchain_digest,
                    acceptance_policy_digest=policy.digest,
                    timestamp="2026-08-11T00:00:00Z",
                ).with_digest()
                with self.assertRaisesRegex(PolicyError, "not required"):
                    require_validation_eligible(
                        candidate_record,
                        artifact=statement,
                        capability=CANDIDATE_CAPABILITY,
                        policy=policy,
                        registry=registry,
                        execution_resolver=object(),  # unreachable: wrong capability
                        problem_manifest_digest=sha256_digest(
                            canonical_json_bytes(loaded.manifest.to_dict())
                        ),
                    )

    def test_lock_records_are_canonical_exact_and_registry_bound(self) -> None:
        for name in PACKAGE_NAMES:
            with self.subTest(package=name):
                package = self.package(name)
                registry = load_problem_package(package).validator_registry
                validator_lock = strict_json(
                    package / "validator_implementations.lock.json"
                )
                reproduction_lock = strict_json(
                    package / "reproduction_commands.lock.json"
                )
                for lock in (validator_lock, reproduction_lock):
                    self.assertEqual(lock["schema_version"], 1)
                    self.assertEqual(lock["digest"], record_digest(lock))
                    self.assertRegex(
                        str(lock["digest"]), r"\Asha256:[0-9a-f]{64}\Z"
                    )

                components = validator_lock["components"]
                self.assertIsInstance(components, list)
                roles: set[str] = set()
                for component in components:  # type: ignore[assignment]
                    self.assertIsInstance(component, dict)
                    relative = component["path"]
                    self.assertIsInstance(relative, str)
                    payload = (ROOT / relative).read_bytes()
                    self.assertEqual(component["digest"], sha256_digest(payload))
                    self.assertEqual(component["byte_length"], len(payload))
                    roles.add(component["role"])
                self.assertTrue(
                    {
                        "core_audit",
                        "core_bundle",
                        "core_closure",
                        "artifact_validator",
                        "executable_model",
                        "external_checker",
                        "lean_source",
                        "lean_toolchain",
                        "package_toolchain_lock",
                        "lean_audit_wrapper",
                        "reproduction_lean",
                    }
                    <= roles
                )

                locked_validators = []
                for locked in validator_lock["validator_entries"]:  # type: ignore[union-attr]
                    entry = dict(locked)
                    entry.pop("implementation_paths")
                    entry.pop("toolchain_paths")
                    locked_validators.append(entry)
                self.assertEqual(
                    locked_validators,
                    [entry.to_dict() for entry in registry.validator_entries],
                )
                command_specs = tuple(
                    ValidatorCommandSpec.from_dict(item)
                    for item in validator_lock["command_specs"]
                )
                workflows = tuple(
                    ValidatorWorkflowSpec.from_dict(item)
                    for item in validator_lock["workflow_specs"]
                )
                self.assertEqual(len(command_specs), 5)
                self.assertEqual(len(workflows), 3)
                command_ids = {item.digest for item in command_specs}
                self.assertEqual(
                    {
                        digest
                        for workflow in workflows
                        for digest in workflow.command_spec_digests
                    },
                    command_ids,
                )
                entries = {
                    entry.capability: entry
                    for entry in registry.validator_entries
                }
                for workflow in workflows:
                    matching = [
                        entry
                        for entry in entries.values()
                        if entry.validator_digest == workflow.validator_digest
                    ]
                    self.assertEqual(len(matching), 1)
                    self.assertEqual(
                        matching[0].implementation_digest,
                        workflow.digest,
                    )
                    self.assertEqual(
                        matching[0].toolchain_digest,
                        workflow.toolchain_digest,
                    )

                lean_workflow = next(
                    workflow
                    for workflow in workflows
                    if workflow.validator_digest
                    == entries[LEAN_CAPABILITY].validator_digest
                )
                lean_commands = tuple(
                    next(
                        command
                        for command in command_specs
                        if command.digest == digest
                    )
                    for digest in lean_workflow.command_spec_digests
                )
                self.assertEqual(
                    tuple(command.stage for command in lean_commands),
                    ("lean_build", "lean_audit", "artifact_binding"),
                )
                build_validation, audit_validation, binding_validation = (
                    lean_commands
                )
                self.assertEqual(build_validation.passive_input_roles, ())
                self.assertEqual(
                    audit_validation.passive_input_roles,
                    ("compiled_spec",),
                )
                self.assertEqual(binding_validation.passive_input_roles, ())
                self.assertEqual(
                    audit_validation.required_upstream_bindings[
                        "compiled_spec"
                    ].stage,
                    "lean_build",
                )
                self.assertEqual(
                    binding_validation.required_upstream_bindings[
                        "build_output"
                    ].stage,
                    "lean_audit",
                )
                self.assertTrue(
                    all(
                        command.passive_input_roles == ()
                        for command in command_specs
                        if command.stage != "lean_audit"
                    )
                )

                commands = tuple(
                    BundleCommand.from_dict(command)
                    for command in reproduction_lock["commands"]  # type: ignore[union-attr]
                )
                for command in commands:
                    command.require_valid_digest()
                self.assertEqual(
                    tuple(command.level for command in commands),
                    (
                        ReproductionLevel.RESULT_VERIFICATION,
                        ReproductionLevel.BUILD_REPRODUCTION,
                    ),
                )
                result, build = commands
                self.assertEqual(result.argv, ("python3", "verify_result.py"))
                self.assertEqual(result.timeout_seconds, 10)
                self.assertEqual(result.memory_bytes, 268_435_456)
                self.assertEqual(
                    build.argv, ("lean", "-j", "1", "Verification.lean")
                )
                self.assertEqual(build.timeout_seconds, 30)
                self.assertEqual(build.memory_bytes, 8_589_934_592)
                self.assertTrue(all(command.process_limit == 1 for command in commands))

                locked_reproducers = []
                for locked in reproduction_lock[  # type: ignore[union-attr]
                    "reproducer_entries"
                ]:
                    entry = dict(locked)
                    entry.pop("implementation_paths")
                    entry.pop("toolchain_paths")
                    locked_reproducers.append(entry)
                self.assertEqual(
                    locked_reproducers,
                    [entry.to_dict() for entry in registry.reproducer_entries],
                )
                self.assertEqual(
                    len({entry.level for entry in registry.reproducer_entries}), 2
                )
                self.assertEqual(
                    len(
                        {
                            entry.toolchain_digest
                            for entry in registry.reproducer_entries
                        }
                    ),
                    1,
                )
                locked_toolchains = {
                    tuple(entry["toolchain_paths"])
                    for entry in reproduction_lock[  # type: ignore[union-attr]
                        "reproducer_entries"
                    ]
                }
                self.assertEqual(
                    locked_toolchains,
                    {
                        (
                            "lakefile.toml",
                            "lean-toolchain",
                            f"problems/{name}/toolchain.lock.json",
                        )
                    },
                )
                self.assertEqual(
                    {
                        digest
                        for entry in registry.reproducer_entries
                        for digest in entry.allowed_command_digests
                    },
                    {command.command_digest for command in commands},
                )

    def test_default_check_is_read_only_and_relocking_is_byte_stable(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            clone = Path(directory) / "proofgraph"
            self._copy_lock_inputs(clone)
            generated = self._generated_bytes(clone)

            checked = run_tool(clone)
            self.assertEqual(checked.returncode, 0, checked.stderr)
            self.assertEqual(self._generated_bytes(clone), generated)

            written = run_tool(clone, "--write")
            self.assertEqual(written.returncode, 0, written.stderr)
            self.assertEqual(self._generated_bytes(clone), generated)
            checked_again = run_tool(clone, "--check")
            self.assertEqual(checked_again.returncode, 0, checked_again.stderr)

    def test_implementation_drift_fails_closed_and_approval_blocks_write(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            clone = Path(directory) / "proofgraph"
            self._copy_lock_inputs(clone)
            checker = clone / "problems/synthetic_true/verify_certificate.py"
            checker.write_bytes(checker.read_bytes() + b"\n# drift\n")

            drifted = run_tool(clone)
            self.assertEqual(drifted.returncode, 1)
            self.assertIn("frozen bytes differ", drifted.stderr)

            relocked = run_tool(clone, "--write")
            self.assertEqual(relocked.returncode, 0, relocked.stderr)
            self.assertEqual(run_tool(clone).returncode, 0)

            approval = (
                clone
                / "problems/synthetic_true/semantic_lock.approval.json"
            )
            approval.write_bytes(b"{}")
            checker.write_bytes(checker.read_bytes() + b"# more drift\n")
            before = self._generated_bytes(clone)
            refused = run_tool(clone, "--write")
            self.assertEqual(refused.returncode, 2)
            self.assertIn("approval record exists", refused.stderr)
            self.assertEqual(self._generated_bytes(clone), before)

    def test_every_bound_implementation_dependency_is_drift_sensitive(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            clone = Path(directory) / "proofgraph"
            self._copy_lock_inputs(clone)
            bound_paths: set[str] = set()
            for package_name in PACKAGE_NAMES:
                package = clone / "problems" / package_name
                for lock_name, entries_name in (
                    ("validator_implementations.lock.json", "validator_entries"),
                    ("reproduction_commands.lock.json", "reproducer_entries"),
                ):
                    lock = strict_json(package / lock_name)
                    for entry in lock[entries_name]:  # type: ignore[union-attr]
                        bound_paths.update(entry["implementation_paths"])

            self.assertIn("src/proofgraph/executor.py", bound_paths)
            self.assertIn("src/proofgraph/coverage.py", bound_paths)
            self.assertIn("tools/lock_synthetic_packages.py", bound_paths)
            self.assertIn("tools/run_synthetic_campaign.py", bound_paths)
            self.assertIn("tools/verify_synthetic_result.py", bound_paths)
            self.assertIn("tools/validate_synthetic_artifact.py", bound_paths)
            for relative in sorted(bound_paths):
                with self.subTest(path=relative):
                    target = clone / relative
                    original = target.read_bytes()
                    try:
                        target.write_bytes(original + b"\n# dependency drift\n")
                        checked = run_tool(clone)
                        self.assertEqual(checked.returncode, 1, checked.stderr)
                        self.assertIn("frozen bytes differ", checked.stderr)
                    finally:
                        target.write_bytes(original)
            self.assertEqual(run_tool(clone).returncode, 0)

    @staticmethod
    def _generated_bytes(root: Path) -> dict[str, bytes]:
        return {
            f"{package}/{name}": (
                root / "problems" / package / name
            ).read_bytes()
            for package in PACKAGE_NAMES
            for name in GENERATED_NAMES
        }

    @staticmethod
    def _copy_lock_inputs(destination: Path) -> None:
        destination.mkdir(parents=True)
        shutil.copytree(ROOT / "src", destination / "src")
        shutil.copytree(ROOT / "problems", destination / "problems")
        (destination / "tools").mkdir()
        shutil.copy2(LOCK_TOOL, destination / "tools" / LOCK_TOOL.name)
        shutil.copy2(
            ROOT / "tools" / "run_synthetic_campaign.py",
            destination / "tools" / "run_synthetic_campaign.py",
        )
        shutil.copy2(
            ROOT / "tools" / "verify_synthetic_result.py",
            destination / "tools" / "verify_synthetic_result.py",
        )
        shutil.copy2(
            ROOT / "tools" / "validate_synthetic_artifact.py",
            destination / "tools" / "validate_synthetic_artifact.py",
        )
        for name in ("lakefile.toml", "lean-toolchain"):
            shutil.copy2(ROOT / name, destination / name)


if __name__ == "__main__":
    unittest.main()
