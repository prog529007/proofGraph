from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "problems" / "spider_s2x6_discovery_calibration"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from proofgraph.canonical import canonical_json_bytes, sha256_digest  # noqa: E402
from proofgraph.campaign import BoundedLocalCampaignExecutor  # noqa: E402
from tests.historical_v1_test_support import (  # noqa: E402
    requires_historical_v1_campaign_runtime,
)
from tools import lock_spider_s2x6_package as locker  # noqa: E402
from tools.check_historical_calibration_packages import (  # noqa: E402
    check_historical_calibration_package,
)


def load(name: str):
    path = PACKAGE / name
    spec = importlib.util.spec_from_file_location("test_spider_" + path.stem, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class SpiderS2X6DiscoveryPackageTests(unittest.TestCase):
    @requires_historical_v1_campaign_runtime
    def test_build_is_pure_and_profile_inventory_is_closed(self) -> None:
        first = locker.build_outputs(ROOT)
        second = locker.build_outputs(ROOT)
        self.assertEqual(first, second)
        self.assertEqual(
            {path.name for path in first}, set(locker.GENERATED_NAMES)
        )
        profile = locker.production_profile(ROOT)
        paths = tuple(item.path for item in profile.required_inputs)
        self.assertEqual(paths, tuple(sorted(locker.PROFILE_PACKAGE_PATHS)))
        self.assertNotIn("lake-manifest.json", paths)
        self.assertFalse(any("__pycache__" in path or path.endswith(".pyc") for path in paths))
        self.assertEqual(profile.root_claim_kind, "existence")
        self.assertEqual(
            profile.strategy_command_bindings[0].expected_edge_kind, "verified_by"
        )
        self.assertEqual(
            locker._result_replay_executor_authority(ROOT),
            BoundedLocalCampaignExecutor.authority_digest(),
        )

    def test_historical_package_bytes_and_authority_remain_frozen(self) -> None:
        check = check_historical_calibration_package(ROOT, "spider-s2x6")
        self.assertTrue(check.valid, check.errors)
        self.assertEqual(check.authority_effect, "none")

    def test_current_derivation_fails_closed_after_executor_authority_rotation(
        self,
    ) -> None:
        with self.assertRaisesRegex(
            locker.LockError,
            "offline result verifier production executor authority is stale",
        ):
            locker.build_outputs(ROOT)

    @requires_historical_v1_campaign_runtime
    def test_lock_derivation_rejects_stale_offline_executor_authority(self) -> None:
        stale = sha256_digest(b"stale production executor authority")
        with mock.patch.object(
            locker, "_result_replay_executor_authority", return_value=stale
        ):
            with self.assertRaisesRegex(
                locker.LockError,
                "offline result verifier production executor authority is stale",
            ):
                locker.build_outputs(ROOT)

    def test_locked_python_implementation_closures_reject_missing_imports(self) -> None:
        locker._require_closed_local_imports(
            ROOT,
            locker.CORE_RECORD_PATHS,
            label="complete core closure",
        )
        for missing in ("src/proofgraph/scheduler.py", locker.LOCKER_PATH):
            with self.subTest(missing=missing):
                incomplete = tuple(
                    path for path in locker.CORE_RECORD_PATHS if path != missing
                )
                with self.assertRaisesRegex(
                    locker.LockError,
                    "unlocked local imports",
                ):
                    locker._require_closed_local_imports(
                        ROOT,
                        incomplete,
                        label="intentionally incomplete core closure",
                    )

    def test_discovery_command_embeds_only_reviewed_source_and_instance(self) -> None:
        command = locker.discovery_command_spec(ROOT)
        self.assertEqual(command.node_spec.input_types, ())
        self.assertEqual(command.argv[:2], ("python3", "-c"))
        self.assertEqual(command.argv[2].encode("utf-8"), (PACKAGE / "discover.py").read_bytes())
        self.assertNotIn("KNOWN_WITNESS", command.argv[2])
        self.assertNotIn("EXPECTED_LABELS", command.argv[2])
        self.assertEqual(command.outputs[0].relative_path, "candidate.json")
        with tempfile.TemporaryDirectory() as raw:
            environment = os.environ.copy()
            environment["PROOFGRAPH_OUTPUT_DIR"] = raw
            completed = subprocess.run(
                command.argv,
                cwd=raw,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr.decode())
            payload = Path(raw, "candidate.json").read_bytes()
            self.assertTrue(load("verify_certificate.py").check(payload)[0])
            self.assertTrue(load("verify_certificate_independent.py").check(payload)[0])

    def test_checkers_and_lean_renderer_accept_another_valid_certificate(self) -> None:
        discover = load("discover.py")
        labels, _nodes, status = discover.search(1000)
        self.assertEqual(status, "found")
        assert labels is not None
        alternate = tuple(12 - label for label in labels)
        self.assertNotEqual(alternate, labels)
        payload = canonical_json_bytes(
            {
                "graph_payload_digest": discover.EXPECTED_GRAPH_DIGEST,
                "instance_payload_digest": discover.EXPECTED_INSTANCE_DIGEST,
                "schema_version": 1,
                "vertex_labels": list(alternate),
            }
        )
        self.assertTrue(load("verify_certificate.py").check(payload)[0])
        self.assertTrue(load("verify_certificate_independent.py").check(payload)[0])
        source = load("render_candidate_lean.py").render(payload)
        self.assertIn(
            f"def candidateLabels : List Nat := [{', '.join(map(str, alternate))}]".encode(),
            source,
        )
        self.assertIn(sha256_digest(payload).encode(), source)

    def test_generic_lean_binder_does_not_pin_dfs_candidate(self) -> None:
        discover = load("discover.py")
        labels, _nodes, _status = discover.search(1000)
        assert labels is not None
        alternate = tuple(12 - label for label in labels)
        payload = canonical_json_bytes(
            {
                "graph_payload_digest": discover.EXPECTED_GRAPH_DIGEST,
                "instance_payload_digest": discover.EXPECTED_INSTANCE_DIGEST,
                "schema_version": 1,
                "vertex_labels": list(alternate),
            }
        )
        renderer = load("render_candidate_lean.py")
        binder = load("lean_artifact_validator.py")
        source = renderer.render(payload)
        audit = (
            f"{binder.THEOREM_NAME} : {binder.THEOREM_TYPE}\n"
            f"'{binder.THEOREM_NAME}' does not depend on any axioms\n"
        ).encode()
        artifact = {
            "schema_version": 1,
            "artifact_digest": "",
            "payload_digest": sha256_digest(payload),
            "kind": locker.CANDIDATE_KIND,
            "problem_version": "1.0.0",
            "domain_pack_and_version": locker.DOMAIN_PACK_AND_VERSION,
            "logical_scope": None,
            "producer_attempt": "test",
            "parent_artifact_digests": [],
            "declared_trust_requirements": {},
            "provenance": {},
            "media_type": "application/json",
        }
        identity = dict(artifact)
        del identity["artifact_digest"]
        artifact["artifact_digest"] = sha256_digest(canonical_json_bytes(identity))
        context = {
            "schema_version": 1,
            "artifact_role": "candidate",
            "expected_artifact_kind": locker.CANDIDATE_KIND,
            "expected_payload_digest": sha256_digest(payload),
            "expected_payload_value": sha256_digest(payload),
            "semantic_fingerprint": sha256_digest(b"semantic"),
            "validator_digest": sha256_digest(b"validator"),
            "validator_implementation_digest": sha256_digest(b"implementation"),
            "toolchain_digest": sha256_digest(b"toolchain"),
            "policy_digest": sha256_digest(b"policy"),
            "locked_spec_digest": sha256_digest(source),
            "theorem_name": binder.THEOREM_NAME,
            "theorem_type": binder.THEOREM_TYPE,
            "build_output_digest": sha256_digest(audit),
            "command_digest": sha256_digest(canonical_json_bytes(binder.COMMAND_SPEC)),
        }
        result = binder.validate(
            canonical_json_bytes(artifact),
            payload,
            source,
            audit,
            canonical_json_bytes(context),
            PACKAGE / "render_candidate_lean.py",
        )
        self.assertTrue(result["accepted"])
        self.assertEqual(result["payload_digest"], sha256_digest(payload))


if __name__ == "__main__":
    unittest.main()
