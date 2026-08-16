from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest

from tests.test_onboarding import SOURCE, campaign_build, external_gate_records, profile


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = REPOSITORY_ROOT / "src"


class OnboardingCliTests(unittest.TestCase):
    def run_cli(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        environment = os.environ.copy()
        environment["PYTHONPATH"] = str(SOURCE_ROOT)
        return subprocess.run(
            [sys.executable, "-m", "proofgraph.cli", *arguments],
            cwd=REPOSITORY_ROOT,
            env=environment,
            check=False,
            capture_output=True,
            text=True,
        )

    def decode(self, completed: subprocess.CompletedProcess[str]) -> dict[str, object]:
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stderr, "")
        value = json.loads(completed.stdout)
        self.assertEqual(
            completed.stdout,
            canonical_json_bytes(value).decode("utf-8") + "\n",
        )
        return value

    def test_build_and_check_never_issue_lifecycle_authority(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            destination = root / "published"
            profile_path = root / "profile.json"
            configuration_path = root / "campaign.json"
            selected = profile()
            profile_path.write_bytes(canonical_json_bytes(selected.to_dict()))
            configuration_path.write_bytes(
                canonical_json_bytes(
                    {
                        "budget": {
                            "max_attempts": 8,
                            "max_retries_per_action": 1,
                            "max_wall_time_seconds": 60,
                        },
                        "campaign_id": "synthetic-false-discovery",
                        "campaign_version": "1.0.0",
                        "requested_at": "2026-08-13T00:00:00Z",
                        "requested_by": "test-review-coordinator",
                        "root_claim": {
                            "claim_digest": sha256_digest(b"synthetic root claim")
                        },
                        "stop_policy": {
                            "budget_exhaustion_outcome": "unresolved",
                            "stop_on_first_eligible_route": True,
                            "strategy_exhaustion_outcome": "unresolved",
                        },
                    }
                )
            )

            built = self.decode(
                self.run_cli(
                    "problem",
                    "build-campaign",
                    str(SOURCE),
                    str(destination),
                    "--profile",
                    str(profile_path),
                    "--configuration",
                    str(configuration_path),
                )
            )
            self.assertTrue(built["semantic_valid"])
            self.assertFalse(built["approved"])
            self.assertFalse(built["execution_ready"])
            package = Path(str(built["package_root"]))
            self.assertFalse(any("approval" in path.name for path in package.rglob("*")))
            self.assertFalse(any("activation" in path.name for path in package.rglob("*")))

            plain = self.decode(
                self.run_cli(
                    "problem",
                    "campaign-check",
                    str(package),
                    "--profile",
                    str(profile_path),
                )
            )
            self.assertTrue(plain["semantic_valid"])
            self.assertFalse(plain["approved"])
            self.assertFalse(plain["execution_ready"])

            build = campaign_build()
            approval, preflight, activation = external_gate_records(build)
            paths: dict[str, Path] = {}
            for name, model in (
                ("approval", approval),
                ("preflight", preflight),
                ("activation", activation),
            ):
                path = root / f"{name}.json"
                path.write_bytes(canonical_json_bytes(model.to_dict()))
                paths[name] = path
            ready = self.decode(
                self.run_cli(
                    "problem",
                    "campaign-check",
                    str(package),
                    "--profile",
                    str(profile_path),
                    "--approval",
                    str(paths["approval"]),
                    "--preflight",
                    str(paths["preflight"]),
                    "--activation",
                    str(paths["activation"]),
                )
            )
            self.assertTrue(ready["approved"])
            self.assertTrue(ready["execution_ready"])

    def test_control_files_must_be_exact_canonical_json(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            profile_path = root / "profile.json"
            # Valid JSON and model content, but the trailing LF is not part of
            # the exact canonical registration bytes.
            profile_path.write_bytes(
                canonical_json_bytes(profile().to_dict()) + b"\n"
            )
            config_path = root / "config.json"
            config_path.write_bytes(b"{}")
            failed = self.run_cli(
                "problem",
                "build-campaign",
                str(SOURCE),
                str(root / "out"),
                "--profile",
                str(profile_path),
                "--configuration",
                str(config_path),
            )
            self.assertEqual(failed.returncode, 3)
            self.assertEqual(failed.stdout, "")
            self.assertIn("exact canonical JSON", failed.stderr)


if __name__ == "__main__":
    unittest.main()
