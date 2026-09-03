from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT, ROOT / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from proofgraph.canonical import sha256_digest  # noqa: E402
from proofgraph.manifest import load_problem_package  # noqa: E402
from proofgraph.models import NativeDecidePolicy, TrustClassification  # noqa: E402
from proofgraph.onboarding import load_campaign_package  # noqa: E402
from tools.lock_generated_gf2_package import (  # noqa: E402
    CASES,
    CORE_RECORD_PATHS,
    INDEPENDENT_CAPABILITY,
    LOCKER_PATH,
    LOCK_INTERFACE_VERSION,
    LockError,
    PACKAGE_RELATIVE,
    PRIMARY_CAPABILITY,
    VALIDATOR_PATH,
    _require_closed_local_imports,
    check_outputs,
    discovery_command_spec,
    production_profile,
    statement_artifact,
)
from tools.run_generated_gf2_campaign import (  # noqa: E402
    prepare_generated_gf2_campaign,
)
from tools.check_historical_calibration_packages import (  # noqa: E402
    check_historical_calibration_package,
)
from tests.historical_v1_test_support import (  # noqa: E402
    requires_historical_v1_campaign_runtime,
)


EXPECTED_INPUTS = {
    "positive": "sha256:194ebaf2510c7d4917da0ad91b4f72935d48f35099e699bc4d7631b84fa2c6ec",
    "negative": "sha256:93438e6dd41248534d801a514bc7735b4637815c3e691ca36ada33f6d411c02e",
}
EXPECTED_SOURCES = {
    "discover.py": "sha256:0cc80a1790c20791d7f8da55bf0f4015f9de59a079cbc8d0b5a787128b1e37e0",
    "verify_certificate.py": "sha256:8c40bf6ca8eaa7d0169102b446a5c7108bef7cda7a7dfc2bfa13cad300ad2012",
    "verify_certificate_independent.py": "sha256:bd278be81ea6ddf34f29497604d2a2b4369a26c76663e6977b683dbeab363c0c",
}


class GeneratedGF2CampaignPackageTests(unittest.TestCase):
    def test_locks_and_exact_phase1_assets_are_frozen(self) -> None:
        for calibration_id in (
            "generated-gf2-negative",
            "generated-gf2-positive",
        ):
            check = check_historical_calibration_package(ROOT, calibration_id)
            self.assertTrue(check.valid, check.errors)
            self.assertEqual(check.authority_effect, "none")
        observed_discoveries = set()
        for case in sorted(CASES):
            package = ROOT / PACKAGE_RELATIVE / case
            instance = (package / "instance.json").read_bytes()
            self.assertEqual(len(instance), 478)
            self.assertEqual(sha256_digest(instance), EXPECTED_INPUTS[case])
            for name, expected in EXPECTED_SOURCES.items():
                payload = (package / name).read_bytes()
                self.assertEqual(sha256_digest(payload), expected)
                if name == "discover.py":
                    observed_discoveries.add(payload)
            loaded = load_problem_package(package)
            self.assertFalse(loaded.eligible_for_search)
            self.assertEqual(
                loaded.acceptance_policy.minimum_trust_classification,
                TrustClassification.EXTERNAL_CHECKED,
            )
            self.assertTrue(
                loaded.acceptance_policy.independent_second_check_required
            )
            self.assertTrue(loaded.acceptance_policy.result_verification_required)
            self.assertTrue(loaded.acceptance_policy.build_reproduction_required)
            self.assertIs(
                loaded.acceptance_policy.native_decide,
                NativeDecidePolicy.FORBIDDEN,
            )
            requirements = {
                item.artifact_kind: set(item.required_capabilities)
                for item in loaded.acceptance_policy.artifact_validation_requirements
            }
            self.assertEqual(
                set.intersection(*requirements.values()),
                {PRIMARY_CAPABILITY, INDEPENDENT_CAPABILITY},
            )
        self.assertEqual(len(observed_discoveries), 1)

    def test_v2_command_exposes_only_the_root_statement_artifact(self) -> None:
        commands = {}
        for case, config in CASES.items():
            statement = statement_artifact(ROOT, case)
            command = discovery_command_spec(ROOT, case, statement)
            profile = production_profile(ROOT, case, statement)
            commands[case] = command
            self.assertEqual(command.executable_alias, "sealed-python")
            self.assertEqual(command.executable_source, "sealed_external")
            self.assertEqual(command.environment, {})
            self.assertEqual(command.expected_exit_code, 0)
            self.assertEqual(command.argv_template[-1], "{instance}")
            self.assertEqual(len(command.declared_problem_inputs), 1)
            declared = command.declared_problem_inputs[0]
            self.assertEqual(declared.artifact_digest, statement.artifact_digest)
            self.assertEqual(declared.artifact_kind, statement.kind)
            self.assertEqual(
                declared.relative_path,
                f"../inputs/0000-{statement.payload_digest[7:]}.bin",
            )
            self.assertEqual(command.outputs[0].relative_path, "candidate.json")
            self.assertEqual(command.outputs[0].artifact_kind, config["candidate_kind"])
            self.assertEqual(
                profile.strategy_command_bindings[0].expected_edge_kind,
                config["edge_kind"],
            )
            self.assertEqual(
                profile.strategy_command_bindings[0].command_spec_digest,
                command.digest,
            )
        # The reviewed algorithm and argv shape are identical; exact Artifact
        # and output-kind bindings intentionally make the full records differ.
        self.assertEqual(commands["positive"].argv_template, commands["negative"].argv_template)
        self.assertNotEqual(commands["positive"].digest, commands["negative"].digest)

    def test_source_package_has_no_private_generation_or_authority_fixtures(self) -> None:
        forbidden_names = re.compile(
            r"(?:oracle|commitment|seed|candidate|approval|activation|preflight|receipt)",
            re.IGNORECASE,
        )
        for case in CASES:
            package = ROOT / PACKAGE_RELATIVE / case
            files = tuple(path for path in package.rglob("*") if path.is_file())
            self.assertFalse(any("__pycache__" in path.parts for path in files))
            self.assertFalse(any(path.suffix == ".pyc" for path in files))
            self.assertFalse(
                any(forbidden_names.search(path.name) for path in files),
                [path.name for path in files],
            )
            source = json.loads((package / "problem.source.json").read_bytes())
            self.assertNotIn("seed", source)
            self.assertNotIn("certificate", source)
            discover = (package / "discover.py").read_text(encoding="utf-8")
            self.assertNotRegex(
                discover,
                r"generated_gf2_calibration|oracle|commitment|urllib|requests|socket",
            )

    @requires_historical_v1_campaign_runtime
    def test_preparation_is_semantically_valid_but_authority_inert(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gf2-package-preparation-") as raw:
            root = Path(raw)
            for case in sorted(CASES):
                preparation = prepare_generated_gf2_campaign(
                    case,
                    ROOT / PACKAGE_RELATIVE / case,
                    root / f"published-{case}",
                    requested_by="test-only coordinator",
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

    def test_current_locker_fails_closed_after_executor_authority_rotation(
        self,
    ) -> None:
        expected = (
            "lock derivation failed: offline verifier executor authority is "
            "stale or ambiguous"
        )
        self.assertEqual(check_outputs(ROOT), (expected,))
        completed = subprocess.run(
            [sys.executable, "tools/lock_generated_gf2_package.py", "--check"],
            cwd=ROOT,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(completed.returncode, 1)
        self.assertEqual(completed.stdout, b"")
        self.assertEqual(completed.stderr.decode().strip(), expected)
        self.assertEqual(LOCK_INTERFACE_VERSION, "proofgraph.package-lock/2")

    def test_recursive_import_guard_detects_an_unlocked_scheduler(self) -> None:
        deliberately_incomplete = tuple(
            path
            for path in CORE_RECORD_PATHS
            if path != "src/proofgraph/scheduler.py"
        ) + (
            VALIDATOR_PATH,
            "problems/generated_gf2_campaign_calibration/positive/verify_certificate.py",
        )
        with self.assertRaisesRegex(LockError, r"src/proofgraph/scheduler\.py"):
            _require_closed_local_imports(
                ROOT,
                deliberately_incomplete,
                label="deliberately incomplete regression fixture",
            )

    def test_recursive_import_guard_detects_an_unlocked_locker(self) -> None:
        deliberately_incomplete = tuple(
            path for path in CORE_RECORD_PATHS if path != LOCKER_PATH
        ) + (
            VALIDATOR_PATH,
            "problems/generated_gf2_campaign_calibration/positive/verify_certificate.py",
        )
        with self.assertRaisesRegex(LockError, re.escape(LOCKER_PATH)):
            _require_closed_local_imports(
                ROOT,
                deliberately_incomplete,
                label="deliberately incomplete regression fixture",
            )

    def test_recursive_import_guard_detects_an_unlocked_domain_module(self) -> None:
        missing = "src/proofgraph_gf2/models.py"
        deliberately_incomplete = tuple(
            path for path in CORE_RECORD_PATHS if path != missing
        ) + (
            VALIDATOR_PATH,
            "problems/generated_gf2_campaign_calibration/positive/verify_certificate.py",
        )
        with self.assertRaisesRegex(LockError, re.escape(missing)):
            _require_closed_local_imports(
                ROOT,
                deliberately_incomplete,
                label="deliberately incomplete regression fixture",
            )


if __name__ == "__main__":
    unittest.main()
