from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT, ROOT / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from proofgraph.canonical import (  # noqa: E402
    canonical_json_bytes,
    record_digest,
    sha256_digest,
)
from proofgraph.campaign import NodeCommandSpecV2  # noqa: E402
from proofgraph.manifest import load_problem_package  # noqa: E402
from proofgraph.models import NativeDecidePolicy, TrustClassification  # noqa: E402
from proofgraph.onboarding import load_campaign_package  # noqa: E402
from tools.lock_php54_sat_lrat_package import (  # noqa: E402
    CADICAL_EXECUTABLE_DIGEST,
    CORE_RECORD_PATHS,
    FORMULA_BYTES,
    FORMULA_DIGEST,
    GENERATED_NAMES,
    INDEPENDENT_CAPABILITY,
    INDEPENDENT_SAT_PATHS,
    LOCKER_PATH,
    LOCK_INTERFACE_VERSION,
    LockError,
    PACKAGE_ID,
    PACKAGE_RELATIVE,
    PRIMARY_CAPABILITY,
    PRIMARY_SAT_PATHS,
    PROFILE_PACKAGE_PATHS,
    RAW_MEDIA_TYPE,
    STATEMENT_KIND,
    VALIDATOR_PATH,
    _require_closed_local_imports,
    _source_definition,
    build_outputs,
    check_outputs,
    discovery_command_spec,
    production_profile,
    statement_artifact,
)
from tools.run_php54_sat_lrat_campaign import (  # noqa: E402
    prepare_php54_sat_lrat_campaign,
)
from tools.validate_php54_lrat_artifact import (  # noqa: E402
    CANDIDATE_KIND,
    DOMAIN,
    check_binding,
)


PACKAGE = ROOT / PACKAGE_RELATIVE
FORMULA = PACKAGE / "instance.cnf"
FORBIDDEN_PROOF_DIGEST_TOKENS = (
    b"48af7ef8461ac63263c9d99a561b40428349890f6bd7dd3f21e8d061faa8aa72",
    b"38cf4cfafe7e4e93970566711bb60154c95bbec746903c47f1eac5d7452df534",
)


def _redigest_artifact(value: dict[str, object]) -> bytes:
    selected = dict(value)
    selected["artifact_digest"] = ""
    selected["artifact_digest"] = record_digest(
        selected, identity_field="artifact_digest"
    )
    return canonical_json_bytes(selected)


def _candidate_envelope(payload: bytes) -> dict[str, object]:
    statement = statement_artifact(ROOT)
    attempt = "php54-hostile-envelope-attempt"
    digest = lambda label: sha256_digest(label.encode("ascii"))
    value: dict[str, object] = {
        "artifact_digest": "",
        "declared_trust_requirements": {
            "required_validation_capabilities": sorted(
                (PRIMARY_CAPABILITY, INDEPENDENT_CAPABILITY)
            )
        },
        "domain_pack_and_version": DOMAIN,
        "kind": CANDIDATE_KIND,
        "logical_scope": statement.to_dict()["logical_scope"],
        "media_type": RAW_MEDIA_TYPE,
        "parent_artifact_digests": [statement.artifact_digest],
        "payload_digest": sha256_digest(payload),
        "problem_version": "1.0.0",
        "producer_attempt": attempt,
        "provenance": {
            "campaign_plan_digest": digest("campaign-plan"),
            "command_spec_digest": digest("command-spec"),
            "node_spec_digest": digest("node-spec"),
            "output_role": "candidate",
            "producer_attempt": attempt,
            "quarantined_payload_digest": sha256_digest(payload),
            "selected_action_digest": digest("selected-action"),
        },
        "schema_version": 1,
    }
    return value


class PHP54CampaignPackageTests(unittest.TestCase):
    def test_generated_locks_are_deterministic_current_and_exact(self) -> None:
        first = build_outputs(ROOT)
        second = build_outputs(ROOT)
        self.assertEqual(first, second)
        self.assertEqual(
            {path.name for path in first},
            set(GENERATED_NAMES),
        )
        for relative, expected in first.items():
            with self.subTest(relative=relative.as_posix()):
                self.assertEqual((ROOT / relative).read_bytes(), expected)
                self.assertEqual(expected, canonical_json_bytes(json.loads(expected)))
        self.assertEqual(check_outputs(ROOT), ())

    def test_locker_check_cli_and_interface_version(self) -> None:
        completed = subprocess.run(
            [sys.executable, "-B", str(ROOT / LOCKER_PATH), "--check"],
            cwd=ROOT,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            # Exact x86 package derivation can exceed one minute when this
            # suite runs through architecture emulation on an arm64 host.
            timeout=300,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr.decode())
        self.assertEqual(
            completed.stdout,
            b"PHP54 SAT/LRAT campaign package locks are current\n",
        )
        self.assertEqual(LOCK_INTERFACE_VERSION, "proofgraph.package-lock/2")

    def test_package_policy_requires_both_semantic_routes_without_build_reproduction(
        self,
    ) -> None:
        loaded = load_problem_package(PACKAGE)
        self.assertEqual(loaded.manifest.id, PACKAGE_ID)
        self.assertFalse(loaded.eligible_for_search)
        self.assertIsNone(loaded.approval)
        policy = loaded.acceptance_policy
        self.assertIs(
            policy.minimum_trust_classification,
            TrustClassification.EXTERNAL_CHECKED,
        )
        self.assertIs(policy.native_decide, NativeDecidePolicy.FORBIDDEN)
        self.assertTrue(policy.independent_second_check_required)
        self.assertTrue(policy.result_verification_required)
        self.assertFalse(policy.build_reproduction_required)
        required = tuple(sorted((PRIMARY_CAPABILITY, INDEPENDENT_CAPABILITY)))
        requirements = {
            item.artifact_kind: item.required_capabilities
            for item in policy.artifact_validation_requirements
        }
        self.assertEqual(
            requirements,
            {
                STATEMENT_KIND: required,
                CANDIDATE_KIND: required,
            },
        )

    def test_preparation_publishes_semantics_but_mints_no_authority(self) -> None:
        with tempfile.TemporaryDirectory(prefix="php54-package-preparation-") as raw:
            preparation = prepare_php54_sat_lrat_campaign(
                PACKAGE,
                Path(raw) / "published",
                requested_by="test-only package coordinator",
                requested_at="2026-08-16T12:00:00Z",
            )
            loaded = load_campaign_package(
                preparation.published_root,
                registry=preparation.profile_registry,
            )
            self.assertTrue(loaded.semantic_valid)
            self.assertFalse(loaded.approved)
            self.assertFalse(loaded.execution_ready)
            self.assertIsNone(loaded.approval)
            self.assertIsNone(loaded.preflight)
            self.assertIsNone(loaded.activation)

    def test_v2_producer_gets_only_the_exact_formula_and_binds_refutation(self) -> None:
        statement = statement_artifact(ROOT)
        command = discovery_command_spec(ROOT, statement)
        profile = production_profile(ROOT, statement)
        self.assertIs(type(command), NodeCommandSpecV2)
        self.assertEqual(command.executable_alias, "sealed-cadical")
        self.assertEqual(command.executable_source, "sealed_external")
        self.assertEqual(command.executable_digest, CADICAL_EXECUTABLE_DIGEST)
        self.assertEqual(command.environment, {})
        self.assertEqual(command.expected_exit_code, 20)
        self.assertEqual(
            command.argv_template,
            (
                "sealed-cadical",
                "--strict",
                "--lrat",
                "--no-binary",
                "--factor=false",
                "--seed=0",
                "{formula}",
                "../output/candidate.lrat",
            ),
        )
        self.assertEqual(len(command.declared_problem_inputs), 1)
        declared = command.declared_problem_inputs[0]
        self.assertEqual(declared.role, "formula")
        self.assertEqual(declared.artifact_kind, STATEMENT_KIND)
        self.assertEqual(declared.artifact_digest, statement.artifact_digest)
        self.assertEqual(
            declared.relative_path,
            f"../inputs/0000-{FORMULA_DIGEST[7:]}.bin",
        )
        self.assertEqual(len(command.outputs), 1)
        self.assertEqual(command.outputs[0].role, "candidate")
        self.assertEqual(command.outputs[0].artifact_kind, CANDIDATE_KIND)
        self.assertEqual(command.outputs[0].relative_path, "candidate.lrat")
        self.assertEqual(command.outputs[0].media_type, RAW_MEDIA_TYPE)
        self.assertEqual(command.node_spec.network_policy, {"mode": "disabled"})
        self.assertEqual(command.node_spec.resource_limits["process_limit"], 1)
        self.assertEqual(len(profile.strategy_command_bindings), 1)
        binding = profile.strategy_command_bindings[0]
        self.assertEqual(binding.command_spec_digest, command.digest)
        self.assertEqual(binding.expected_edge_kind, "refutes")

    def test_source_polarity_formal_spec_and_witness_free_sanity_are_exact(self) -> None:
        formula = FORMULA.read_bytes()
        self.assertEqual(len(formula), FORMULA_BYTES)
        self.assertEqual(sha256_digest(formula), FORMULA_DIGEST)
        source_payload = (PACKAGE / "problem.source.json").read_bytes()
        source = json.loads(source_payload)
        self.assertEqual(source_payload, canonical_json_bytes(source) + b"\n")
        self.assertEqual(source["id"], PACKAGE_ID)
        self.assertEqual(source["expected_edge_kind"], "refutes")
        self.assertEqual(source["expected_status"], "disproved")
        self.assertEqual(
            source["formal_target"],
            "there exists a satisfying assignment for the exact canonical PHP(5,4) CNF",
        )
        sanity_payload = (PACKAGE / "sanity/examples.json").read_bytes()
        sanity = json.loads(sanity_payload)
        self.assertEqual(sanity_payload, canonical_json_bytes(sanity) + b"\n")
        self.assertEqual(
            sanity,
            {
                "negative": [
                    {
                        "expected_accepted": False,
                        "id": "supports-is-the-wrong-polarity",
                        "proposed_edge_kind": "verified_by",
                        "schema_version": 1,
                    }
                ],
                "positive": [
                    {
                        "expected_edge_kind": "refutes",
                        "expected_root_claim_holds": False,
                        "expected_status": "disproved",
                        "formula_payload_digest": FORMULA_DIGEST,
                        "id": "canonical-php54-formula-and-polarity",
                        "schema_version": 1,
                    }
                ],
                "schema_version": 1,
            },
        )
        formal = (PACKAGE / "formal_spec.txt").read_text(encoding="utf-8")
        self.assertIn(
            "root_claim exists assignment : Fin 20 -> Bool, "
            "satisfies_exact_php54_cnf assignment",
            formal,
        )
        self.assertIn("evidence_route refutes root_claim", formal)
        statement = (PACKAGE / "statement.md").read_text(encoding="utf-8")
        negation = (PACKAGE / "exact_negation.md").read_text(encoding="utf-8")
        self.assertIn("existence of a satisfying assignment", statement)
        self.assertIn("no complete assignment", negation)
        model_namespace: dict[str, object] = {"__name__": "php54_package_model"}
        model_path = PACKAGE / "executable_model.py"
        exec(
            compile(model_path.read_bytes(), str(model_path), "exec"),
            model_namespace,
        )
        self.assertIs(model_namespace["root_claim_holds"](), False)  # type: ignore[operator]
        self.assertIs(model_namespace["exact_negation_holds"](), True)  # type: ignore[operator]

    def test_package_contains_no_proof_binary_or_authority_residue(self) -> None:
        files = tuple(path for path in PACKAGE.rglob("*") if path.is_file())
        self.assertEqual(
            {path.relative_to(PACKAGE).as_posix() for path in files},
            set(PROFILE_PACKAGE_PATHS),
        )
        forbidden_name = re.compile(
            r"(?:approval|activation|preflight|receipt|oracle|candidate|cadical|"
            r"(?:raw|normalized)\.lrat|runtime|cache)",
            re.IGNORECASE,
        )
        self.assertFalse(
            any(forbidden_name.search(path.name) for path in files),
            [path.relative_to(PACKAGE).as_posix() for path in files],
        )
        self.assertFalse(any("__pycache__" in path.parts for path in PACKAGE.rglob("*")))
        self.assertFalse(any(path.suffix in {".pyc", ".lrat"} for path in files))
        for path in files:
            payload = path.read_bytes()
            self.assertFalse(payload.startswith(b"\x7fELF"), path.name)
            self.assertNotIn(b"s UNSATISFIABLE\n", payload, path.name)
            for token in FORBIDDEN_PROOF_DIGEST_TOKENS:
                self.assertNotIn(token, payload, path.name)

    def test_recursive_import_guard_detects_each_inverse_omission(self) -> None:
        complete = tuple(
            dict.fromkeys(
                (
                    *CORE_RECORD_PATHS,
                    VALIDATOR_PATH,
                    *PRIMARY_SAT_PATHS,
                    *INDEPENDENT_SAT_PATHS,
                )
            )
        )
        _require_closed_local_imports(ROOT, complete, label="complete PHP54 fixture")
        omissions = (
            "src/proofgraph/scheduler.py",
            LOCKER_PATH,
            "src/proofgraph_sat_php54/models.py",
            "src/proofgraph_sat/lrat.py",
            "src/proofgraph/report.py",
        )
        for missing in omissions:
            with self.subTest(missing=missing):
                incomplete = tuple(path for path in complete if path != missing)
                with self.assertRaisesRegex(LockError, re.escape(missing)):
                    _require_closed_local_imports(
                        ROOT,
                        incomplete,
                        label="deliberately incomplete PHP54 fixture",
                    )

    def test_locker_rejects_boolean_integer_aliases_in_source_and_sanity(self) -> None:
        mutations = {
            "source schema": ("problem.source.json", lambda value: value.__setitem__("schema_version", True)),
            "scope schema": (
                "problem.source.json",
                lambda value: value["parameters"]["logical_scope"].__setitem__(  # type: ignore[index]
                    "schema_version", True
                ),
            ),
            "sanity schema": (
                "sanity/examples.json",
                lambda value: value.__setitem__("schema_version", True),
            ),
        }
        for label, (relative, mutate) in mutations.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory(
                prefix="php54-source-alias-"
            ) as raw:
                temporary = Path(raw)
                copied = temporary / PACKAGE_RELATIVE
                copied.parent.mkdir(parents=True)
                shutil.copytree(PACKAGE, copied)
                selected = copied / relative
                value = json.loads(selected.read_bytes())
                mutate(value)
                selected.write_bytes(canonical_json_bytes(value) + b"\n")
                with self.assertRaises(LockError):
                    _source_definition(temporary)

    def test_validator_rejects_extra_rebound_trust_and_producer_provenance(
        self,
    ) -> None:
        formula = FORMULA.read_bytes()
        raw = b"hostile envelope payload; semantic replay must not run\n"
        statement_bytes = canonical_json_bytes(statement_artifact(ROOT).to_dict())
        baseline = _candidate_envelope(raw)

        extra_trust = json.loads(canonical_json_bytes(baseline))
        extra_trust["declared_trust_requirements"]["policy_digest"] = sha256_digest(  # type: ignore[index]
            b"forged-policy"
        )
        rebound_trust = json.loads(canonical_json_bytes(baseline))
        rebound_trust["declared_trust_requirements"] = {
            "required_validation_capabilities": [PRIMARY_CAPABILITY]
        }
        extra_provenance = json.loads(canonical_json_bytes(baseline))
        extra_provenance["provenance"]["ambient_repository_digest"] = sha256_digest(  # type: ignore[index]
            b"forbidden-ambient-binding"
        )
        rebound_attempt = json.loads(canonical_json_bytes(baseline))
        rebound_attempt["producer_attempt"] = "different-producer-attempt"
        boolean_schema = json.loads(canonical_json_bytes(baseline))
        boolean_schema["schema_version"] = True
        boolean_scope_schema = json.loads(canonical_json_bytes(baseline))
        boolean_scope_schema["logical_scope"]["schema_version"] = True
        boolean_scope_payload_schema = json.loads(canonical_json_bytes(baseline))
        boolean_scope_payload_schema["logical_scope"]["scope_payload"][  # type: ignore[index]
            "schema_version"
        ] = True

        cases = {
            "extra trust": extra_trust,
            "rebound trust": rebound_trust,
            "extra provenance": extra_provenance,
            "producer attempt mismatch": rebound_attempt,
            "boolean outer schema": boolean_schema,
            "boolean scope schema": boolean_scope_schema,
            "boolean scope payload schema": boolean_scope_payload_schema,
        }
        for route in ("primary", "independent"):
            for label, candidate in cases.items():
                with self.subTest(route=route, mutation=label):
                    accepted, reason = check_binding(
                        route,
                        str(ROOT / "src"),
                        formula,
                        statement_bytes,
                        _redigest_artifact(candidate),
                        raw,
                    )
                    self.assertFalse(accepted)
                    self.assertIn(
                        reason,
                        {
                            "candidate Artifact authority envelope differs",
                            "candidate Artifact has an inexact Artifact schema",
                            "raw LRAT Artifact differs from the exact route",
                        },
                    )

    def test_validator_rejects_statement_trust_problem_version_and_media_rebinding(
        self,
    ) -> None:
        formula = FORMULA.read_bytes()
        raw = b"hostile envelope payload; semantic replay must not run\n"
        statement = statement_artifact(ROOT).to_dict()
        statement_bytes = canonical_json_bytes(statement)

        bad_candidate_version = _candidate_envelope(raw)
        bad_candidate_version["problem_version"] = "1.0.0-rebound"
        bad_statement_version = dict(statement)
        bad_statement_version["problem_version"] = "1.0.0-rebound"
        bad_statement_media = dict(statement)
        bad_statement_media["media_type"] = "application/octet-stream"
        bad_statement_trust = json.loads(statement_bytes)
        bad_statement_trust["declared_trust_requirements"][  # type: ignore[index]
            "semantic_fingerprint"
        ] = sha256_digest(b"rebound-semantic-fingerprint")

        for route in ("primary", "independent"):
            with self.subTest(route=route, mutation="candidate problem_version"):
                accepted, reason = check_binding(
                    route,
                    str(ROOT / "src"),
                    formula,
                    statement_bytes,
                    _redigest_artifact(bad_candidate_version),
                    raw,
                )
                self.assertFalse(accepted)
                self.assertEqual(reason, "raw LRAT Artifact differs from the exact route")
            for label, changed, expected_reason in (
                (
                    "statement problem_version",
                    bad_statement_version,
                    "statement Artifact authority envelope differs",
                ),
                (
                    "statement media_type",
                    bad_statement_media,
                    "statement Artifact differs from the exact formula",
                ),
                (
                    "statement trust fingerprint",
                    bad_statement_trust,
                    "statement semantic fingerprint is rebound",
                ),
            ):
                with self.subTest(route=route, mutation=label):
                    envelope = _redigest_artifact(changed)
                    accepted, reason = check_binding(
                        route,
                        str(ROOT / "src"),
                        formula,
                        envelope,
                        envelope,
                        formula,
                    )
                    self.assertFalse(accepted)
                    self.assertEqual(reason, expected_reason)


if __name__ == "__main__":
    unittest.main()
