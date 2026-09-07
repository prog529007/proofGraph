from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.reproduction import reproduction_runner_implementation_digest
from tests import historical_source_test_support as historical


class HistoricalSourceBoundaryTests(unittest.TestCase):
    def test_frozen_v1_core_bytes_remain_exact_in_the_pinned_source(self) -> None:
        for relative, expected in historical.V1_SOURCE_HASHES.items():
            with self.subTest(path=relative):
                self.assertEqual(
                    sha256_digest(historical.historical_source_bytes(
                        historical.V1_SOURCE_COMMIT, relative,
                    )), "sha256:" + expected,
                )

    def test_frozen_issuer_is_recomputed_from_old_bytes_not_live_imports(self) -> None:
        hashes = {
            name: sha256_digest(historical.historical_source_bytes(
                historical.V1_SOURCE_COMMIT, "src/proofgraph/" + name,
            ))
            for name in ("bundle.py", "canonical.py", "models.py", "reproduction.py")
        }
        self.assertEqual(sha256_digest(canonical_json_bytes({
            "schema_version": 1, "authority": "proofgraph.reproduction/1",
            "source_digests": hashes,
        })), historical.V1_REPRODUCTION_ISSUER)
        self.assertNotEqual(
            reproduction_runner_implementation_digest(), historical.V1_REPRODUCTION_ISSUER,
            "successor code must not reuse the historical source-bound issuer",
        )

    def test_synthetic_package_locks_are_still_the_original_exact_bytes(self) -> None:
        for name in ("validator_implementations.lock.json", "reproduction_commands.lock.json"):
            relative = "problems/synthetic_false/" + name
            frozen = historical.historical_source_bytes(historical.SYNTHETIC_SOURCE_COMMIT, relative)
            self.assertEqual((historical.ROOT / relative).read_bytes(), frozen)
            self.assertEqual(canonical_json_bytes(json.loads(frozen)), frozen)

    def test_moving_refs_and_unsafe_paths_are_rejected_without_git(self) -> None:
        with patch.object(historical.subprocess, "run") as run:
            for commit, relative in (
                ("HEAD", "src/proofgraph/models.py"),
                (historical.V1_SOURCE_COMMIT, "../secret"),
                (historical.V1_SOURCE_COMMIT, "/secret"),
                (historical.V1_SOURCE_COMMIT, "src//file.py"),
                (historical.V1_SOURCE_COMMIT, "src/./file.py"),
            ):
                with self.subTest(commit=commit, path=relative), self.assertRaises(ValueError):
                    historical.historical_source_bytes(commit, relative)
            run.assert_not_called()

    def test_missing_history_is_a_failure_not_a_skip_or_automatic_fetch(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "pinned historical source is unavailable"):
            historical.historical_source_bytes(historical.V1_SOURCE_COMMIT, "missing-file")

    def test_explicit_frozen_replay_fails_on_current_source(self) -> None:
        with patch.dict(historical.os.environ, {"PROOFGRAPH_RUN_FROZEN_V1_RECEIPT": "1"}):
            with self.assertRaisesRegex(AssertionError, "refuses successor source"):
                historical.require_frozen_v1_receipt_runtime(self)

    def test_old_host_receipt_is_not_reissued_by_default(self) -> None:
        with patch.dict(historical.os.environ, {"PROOFGRAPH_RUN_FROZEN_V1_RECEIPT": "0"}):
            with self.assertRaises(unittest.SkipTest):
                historical.require_frozen_v1_receipt_runtime(self)


if __name__ == "__main__":
    unittest.main()
