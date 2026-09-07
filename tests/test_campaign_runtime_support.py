from __future__ import annotations

import copy
from dataclasses import replace
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from proofgraph.canonical import canonical_json_bytes, record_digest, sha256_digest
from proofgraph.executor import LocalExecutor
from proofgraph.graph import ClaimGraph
from proofgraph.manifest import (
    SEMANTIC_APPROVAL_DECISION,
    SEMANTIC_APPROVAL_TYPE,
    SemanticLockApproval,
    load_problem_package,
)
from proofgraph.models import Claim, ClaimStatus, EvidenceEdge, ScopeRef
from proofgraph.runtime import RuntimeWorkspace
from tests.historical_source_test_support import (
    SYNTHETIC_SOURCE_COMMIT,
    historical_source_bytes,
)
from tools.campaign_runtime_support import (
    CampaignRuntimeSupportError,
    LockedFileComponent,
    execute_artifact_validation,
    execution_timestamp,
    make_execution_request,
    parse_reproduction_lock,
    parse_validator_workflow_lock,
    recompute_leaf_route_subject,
    resolve_locked_component_payloads,
    resolve_pinned_lean,
    strict_json_object_bytes,
)


ROOT = Path(__file__).resolve().parents[1]
SYNTHETIC_FALSE = ROOT / "problems" / "synthetic_false"
SYNTHETIC_INTERFACE = "proofgraph.synthetic-package-lock/1"
SYNTHETIC_CAPABILITIES = (
    "synthetic.semantic_triangle.external",
    "synthetic.candidate.external",
    "synthetic.claim.lean_kernel",
)


class StrictInputTests(unittest.TestCase):
    def test_strict_json_requires_one_canonical_object(self) -> None:
        expected = {"a": [1, True], "z": None}
        payload = canonical_json_bytes(expected)
        self.assertEqual(
            strict_json_object_bytes(payload, label="fixture"), expected
        )
        for invalid in (
            b'{"z":null,"a":[1,true]}',
            payload + b"\n",
            b'{"a":1,"a":2}',
            b"[]",
            b'{"a":NaN}',
        ):
            with self.subTest(payload=invalid):
                with self.assertRaises(CampaignRuntimeSupportError):
                    strict_json_object_bytes(invalid, label="fixture")

    def test_execution_timestamp_never_predates_approval(self) -> None:
        approval = SemanticLockApproval(
            type=SEMANTIC_APPROVAL_TYPE,
            decision=SEMANTIC_APPROVAL_DECISION,
            problem_id="example.problem",
            problem_version="1",
            semantic_fingerprint=sha256_digest(b"semantic"),
            acceptance_policy_digest=sha256_digest(b"policy"),
            validator_registry_digest=sha256_digest(b"registry"),
            approved_by="test fixture",
            approved_at="2026-08-12T00:00:00Z",
        ).with_digest()
        self.assertEqual(
            execution_timestamp(approval, "2026-08-11T00:00:00Z"),
            approval.approved_at,
        )
        self.assertEqual(
            execution_timestamp(approval, "2026-08-13T00:00:00Z"),
            "2026-08-13T00:00:00Z",
        )
        with self.assertRaises(CampaignRuntimeSupportError):
            execution_timestamp(approval, "2026-08-13T00:00:00+00:00")

    def test_pinned_lean_uses_exact_elan_path_identity(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-support-lean-"
        ) as directory:
            temporary = Path(directory).resolve(strict=True)
            declaration = temporary / "lean-toolchain"
            declaration.write_bytes(b"leanprover/lean4:v4.32.2\n")
            pinned = (
                temporary
                / "elan"
                / "toolchains"
                / "leanprover--lean4---v4.32.2"
                / "bin"
                / "lean"
            )
            pinned.parent.mkdir(parents=True)
            pinned.write_bytes(b"#!/bin/sh\nexit 0\n")
            pinned.chmod(0o755)
            lookalike = temporary / "lookalike-lean"
            lookalike.write_bytes(pinned.read_bytes())
            lookalike.chmod(0o755)
            with patch.dict(
                os.environ, {"ELAN_HOME": str(temporary / "elan")}
            ):
                self.assertEqual(resolve_pinned_lean(declaration), pinned)
                self.assertEqual(
                    resolve_pinned_lean(declaration, supplied=pinned), pinned
                )
                with self.assertRaisesRegex(
                    CampaignRuntimeSupportError, "exact pinned"
                ):
                    resolve_pinned_lean(declaration, supplied=lookalike)

    def test_direct_execution_request_is_single_process_and_fresh(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-support-exec-"
        ) as directory:
            root = Path(directory) / "request"
            request = make_execution_request(root, ("python3", "check.py"))
            self.assertEqual(request.process_limit, 1)
            self.assertEqual(request.network_policy, "disabled")
            self.assertEqual(request.working_directory, root / "work")
            self.assertEqual(request.output_directory, root / "output")
            with self.assertRaises(CampaignRuntimeSupportError):
                make_execution_request(root, ("python3", "check.py"))
            with self.assertRaises(CampaignRuntimeSupportError):
                make_execution_request(
                    Path(directory) / "parallel",
                    ("python3", "check.py"),
                    process_limit=2,
                )
            with self.assertRaises(CampaignRuntimeSupportError):
                make_execution_request(
                    Path(directory) / "bad-environment",
                    ("python3", "check.py"),
                    environment=[],  # type: ignore[arg-type]
                )


class LockedPackageTests(unittest.TestCase):
    def write_mutated_validator_lock(self, mutation) -> Path:
        temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-support-lock-"
        )
        self.addCleanup(temporary.cleanup)
        package = Path(temporary.name)
        value = strict_json_object_bytes(
            (SYNTHETIC_FALSE / "validator_implementations.lock.json").read_bytes(),
            label="validator lock fixture",
        )
        mutation(value)
        value["digest"] = record_digest(value)
        (package / "validator_implementations.lock.json").write_bytes(
            canonical_json_bytes(value)
        )
        return package

    def test_frozen_lock_structure_resolves_with_historical_source_and_declared_tools(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="proofgraph-historical-source-")
        self.addCleanup(temporary.cleanup)
        historical_root = Path(temporary.name)
        value = strict_json_object_bytes(
            (SYNTHETIC_FALSE / "validator_implementations.lock.json").read_bytes(),
            label="frozen validator lock",
        )
        for component in value["components"]:
            payload = historical_source_bytes(SYNTHETIC_SOURCE_COMMIT, component["path"])
            self.assertEqual(len(payload), component["byte_length"])
            self.assertEqual(sha256_digest(payload), component["digest"])
            target = historical_root / component["path"]
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(payload)
        historical_package = historical_root / "problems/synthetic_false"
        for name in ("validator_implementations.lock.json", "reproduction_commands.lock.json"):
            (historical_package / name).write_bytes(historical_source_bytes(
                SYNTHETIC_SOURCE_COMMIT, "problems/synthetic_false/" + name,
            ))
        declared_tools = {}
        for command in value["command_specs"]:
            alias, digest = command["executable_alias"], command["executable_digest"]
            self.assertEqual(declared_tools.setdefault(alias, digest), digest)
        self.assertEqual(set(declared_tools), {"python3", "lean"})
        # This is a structural parser test, not execution or qualification of
        # the old binaries. Real host identities remain mandatory in the
        # production parser; the current-source rejection test does not mock it.
        def declared_executable(alias, _toolchain_payloads):
            return declared_tools[alias]

        loaded = load_problem_package(SYNTHETIC_FALSE)
        with patch("tools.campaign_runtime_support._resolved_executable_digest", side_effect=declared_executable):
            validators = parse_validator_workflow_lock(
                historical_package,
                loaded,
                repository_root=historical_root,
                required_capabilities=SYNTHETIC_CAPABILITIES,
                expected_interface_version=SYNTHETIC_INTERFACE,
            )
        self.assertEqual(
            set(validators.workflows_by_capability),
            set(SYNTHETIC_CAPABILITIES),
        )
        self.assertEqual(len(validators.command_specs), 5)
        component_payloads = resolve_locked_component_payloads(
            validators.components, historical_root
        )
        self.assertTrue(component_payloads)
        for component in validators.components:
            self.assertEqual(
                sha256_digest(component_payloads[component.digest]),
                component.digest,
            )
        referenced = {
            path
            for paths in validators.paths_by_capability.values()
            for path in (*paths.implementation_paths, *paths.toolchain_paths)
        }
        inventory = {component.path for component in validators.components}
        # The component inventory intentionally covers reproductions and the
        # untrusted generator in addition to validator-entry paths.
        self.assertTrue(referenced < inventory)
        self.assertIn(
            "problems/synthetic_false/reproduction/Verification.lean",
            inventory - referenced,
        )

        with patch("tools.campaign_runtime_support._resolved_executable_digest", side_effect=declared_executable):
            reproduction = parse_reproduction_lock(
                historical_package,
                loaded,
                repository_root=historical_root,
                expected_interface_version=SYNTHETIC_INTERFACE,
            )
        self.assertEqual(
            tuple(command.level.value for command in reproduction.commands),
            ("result_verification", "build_reproduction"),
        )
        self.assertEqual(len(reproduction.entries_by_level), 2)

    def test_frozen_package_rejects_the_changed_current_source(self) -> None:
        loaded = load_problem_package(SYNTHETIC_FALSE)
        for parser in (parse_validator_workflow_lock, parse_reproduction_lock):
            options = {"required_capabilities": SYNTHETIC_CAPABILITIES} if parser is parse_validator_workflow_lock else {}
            with self.subTest(parser=parser.__name__), self.assertRaisesRegex(
                CampaignRuntimeSupportError, "(?:locked component bytes|reproducer implementation) drifted",
            ):
                parser(
                    SYNTHETIC_FALSE, loaded, repository_root=ROOT,
                    expected_interface_version=SYNTHETIC_INTERFACE, **options,
                )

    def test_lock_parsers_fail_closed_on_interface_or_capability(self) -> None:
        loaded = load_problem_package(SYNTHETIC_FALSE)
        with self.assertRaises(CampaignRuntimeSupportError):
            parse_validator_workflow_lock(
                SYNTHETIC_FALSE,
                loaded,
                repository_root=ROOT,
                required_capabilities=SYNTHETIC_CAPABILITIES,
                expected_interface_version="proofgraph.package-lock/1",
            )
        with self.assertRaises(CampaignRuntimeSupportError):
            parse_validator_workflow_lock(
                SYNTHETIC_FALSE,
                loaded,
                repository_root=ROOT,
                required_capabilities=(*SYNTHETIC_CAPABILITIES, "unknown"),
                expected_interface_version=SYNTHETIC_INTERFACE,
            )

    def test_bool_schema_and_resource_values_fail_closed(self) -> None:
        loaded = load_problem_package(SYNTHETIC_FALSE)

        schema_package = self.write_mutated_validator_lock(
            lambda value: value.__setitem__("schema_version", True)
        )
        with self.assertRaises(CampaignRuntimeSupportError):
            parse_validator_workflow_lock(
                schema_package,
                loaded,
                repository_root=ROOT,
                required_capabilities=SYNTHETIC_CAPABILITIES,
                expected_interface_version=SYNTHETIC_INTERFACE,
            )

        def bool_resource(value) -> None:
            value["command_specs"][0]["resource_limits"]["process_limit"] = True

        resource_package = self.write_mutated_validator_lock(bool_resource)
        with self.assertRaises(CampaignRuntimeSupportError):
            parse_validator_workflow_lock(
                resource_package,
                loaded,
                repository_root=ROOT,
                required_capabilities=SYNTHETIC_CAPABILITIES,
                expected_interface_version=SYNTHETIC_INTERFACE,
            )

    def test_orphan_command_and_workflow_fail_closed(self) -> None:
        loaded = load_problem_package(SYNTHETIC_FALSE)

        def orphan_command(value) -> None:
            orphan = copy.deepcopy(value["command_specs"][0])
            orphan["stage"] = "orphan_stage"
            orphan["digest"] = record_digest(orphan)
            value["command_specs"].append(orphan)

        command_package = self.write_mutated_validator_lock(orphan_command)
        with self.assertRaises(CampaignRuntimeSupportError):
            parse_validator_workflow_lock(
                command_package,
                loaded,
                repository_root=ROOT,
                required_capabilities=SYNTHETIC_CAPABILITIES,
                expected_interface_version=SYNTHETIC_INTERFACE,
            )

        def orphan_workflow(value) -> None:
            orphan = copy.deepcopy(value["workflow_specs"][0])
            orphan["validator_digest"] = sha256_digest(b"orphan validator")
            orphan["digest"] = record_digest(orphan)
            value["workflow_specs"].append(orphan)

        workflow_package = self.write_mutated_validator_lock(orphan_workflow)
        with self.assertRaises(CampaignRuntimeSupportError):
            parse_validator_workflow_lock(
                workflow_package,
                loaded,
                repository_root=ROOT,
                required_capabilities=SYNTHETIC_CAPABILITIES,
                expected_interface_version=SYNTHETIC_INTERFACE,
            )

    def test_component_symlink_and_byte_drift_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-support-components-"
        ) as directory:
            root = Path(directory)
            actual = root / "actual"
            actual.mkdir()
            payload = b"locked bytes"
            (actual / "component.py").write_bytes(payload)
            (root / "linked").symlink_to(actual, target_is_directory=True)
            linked = LockedFileComponent(
                path="linked/component.py",
                role="fixture",
                byte_length=len(payload),
                digest=sha256_digest(payload),
            )
            with self.assertRaisesRegex(
                CampaignRuntimeSupportError, "symlink"
            ):
                resolve_locked_component_payloads((linked,), root)

            drifted_size = replace(
                linked,
                path="actual/component.py",
                byte_length=len(payload) + 1,
            )
            with self.assertRaisesRegex(
                CampaignRuntimeSupportError, "drifted"
            ):
                resolve_locked_component_payloads((drifted_size,), root)
            drifted_digest = replace(
                linked,
                path="actual/component.py",
                digest=sha256_digest(b"other bytes"),
            )
            with self.assertRaisesRegex(
                CampaignRuntimeSupportError, "drifted"
            ):
                resolve_locked_component_payloads((drifted_digest,), root)
            bool_size = replace(
                linked,
                path="actual/component.py",
                byte_length=True,  # type: ignore[arg-type]
            )
            with self.assertRaisesRegex(
                CampaignRuntimeSupportError, "byte_length"
            ):
                resolve_locked_component_payloads((bool_size,), root)

    def test_workflow_helper_rejects_executor_lookalike(self) -> None:
        class ExecutorLookalike:
            interface_version = LocalExecutor.interface_version

        with tempfile.TemporaryDirectory(
            prefix="proofgraph-support-workspace-"
        ) as directory:
            with RuntimeWorkspace(Path(directory)) as workspace:
                with self.assertRaisesRegex(
                    CampaignRuntimeSupportError, "exact LocalExecutor"
                ):
                    execute_artifact_validation(
                        workspace=workspace,
                        activation=object(),  # type: ignore[arg-type]
                        artifact=object(),  # type: ignore[arg-type]
                        artifact_payload=b"",
                        capability="fixture.validator",
                        workflow=object(),  # type: ignore[arg-type]
                        command_specs={},
                        fixed_payloads={},
                        dynamic_payloads={},
                        executor=ExecutorLookalike(),  # type: ignore[arg-type]
                        telemetry_factory=(
                            lambda _spec, _index: object()  # type: ignore[return-value]
                        ),
                        attempt_id_prefix="fixture",
                        scheduled_at="2026-08-12T00:00:00Z",
                    )

    def test_leaf_route_recomputation_binds_polarity_and_dependency(self) -> None:
        loaded = load_problem_package(SYNTHETIC_FALSE)
        scope_payload = {"n": {"minimum": 0}}
        scope = ScopeRef(
            domain_pack_and_version="synthetic@1",
            normalized_scope_digest=sha256_digest(
                canonical_json_bytes(scope_payload)
            ),
            scope_payload=scope_payload,
        )
        claim = Claim(
            problem_version=loaded.manifest.version,
            kind="theorem",
            statement_artifact_digest=sha256_digest(b"statement"),
            logical_scope=scope,
        ).with_digest()
        edge = EvidenceEdge(
            kind="refutes",
            parent_claim_digest=claim.claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=(sha256_digest(b"counterexample"),),
        ).with_digest()
        dependency = ClaimGraph((claim,), (edge,)).dependency_closure(
            root_claim_digest=claim.claim_digest,
            selected_edges={claim.claim_digest: edge.edge_digest},
        )
        route = recompute_leaf_route_subject(
            claim, edge, dependency, ClaimStatus.DISPROVED, loaded
        )
        route.require_valid_digest()
        self.assertEqual(route.dependency_closure_digest, dependency.digest)
        self.assertIs(route.derived_status, ClaimStatus.DISPROVED)

        with self.assertRaises(CampaignRuntimeSupportError):
            recompute_leaf_route_subject(
                claim, edge, dependency, ClaimStatus.PROVED, loaded
            )
        drifted = replace(dependency, artifact_digests=())
        with self.assertRaises(CampaignRuntimeSupportError):
            recompute_leaf_route_subject(
                claim, edge, drifted, ClaimStatus.DISPROVED, loaded
            )


if __name__ == "__main__":
    unittest.main()
