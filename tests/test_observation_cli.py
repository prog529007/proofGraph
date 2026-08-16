from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes

from tests.test_campaign_observation import ObservationFixture


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = REPOSITORY_ROOT / "src"


class ObservationCliTests(unittest.TestCase):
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
        decoded = json.loads(completed.stdout)
        self.assertIsInstance(decoded, dict)
        self.assertEqual(
            completed.stdout,
            canonical_json_bytes(decoded).decode("utf-8") + "\n",
        )
        return decoded

    def test_snapshot_events_and_record_lookup_share_one_read_contract(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "workspace"
            fixture = ObservationFixture(root)
            fixture.append_attempt()
            fixture.append_event("attempt-1", 0, "started")
            fixture.append_event("attempt-1", 1, "succeeded")
            campaign_digest = fixture.campaign.digest
            claim_digest = fixture.claim.claim_digest
            fixture.close()

            snapshot_result = self.decode(
                self.run_cli(
                    "workspace",
                    "snapshot",
                    str(root),
                    "--campaign",
                    campaign_digest,
                )
            )
            snapshot = snapshot_result["snapshot"]
            self.assertIsInstance(snapshot, dict)
            assert isinstance(snapshot, dict)
            self.assertEqual(snapshot["authority"], "observational_non_authoritative")
            self.assertEqual(snapshot["root_claim_digest"], claim_digest)
            self.assertEqual(snapshot["frontier"], [claim_digest])
            self.assertEqual(snapshot["attempts"][0]["status"], "succeeded")

            first_page = self.decode(
                self.run_cli(
                    "workspace",
                    "events",
                    str(root),
                    "--campaign",
                    campaign_digest,
                    "--after",
                    "0",
                    "--limit",
                    "2",
                )
            )
            self.assertTrue(first_page["has_more"])
            self.assertEqual(len(first_page["changes"]), 2)
            self.assertEqual(first_page["through_cursor"], 2)
            second_page = self.decode(
                self.run_cli(
                    "workspace",
                    "events",
                    str(root),
                    "--campaign",
                    campaign_digest,
                    "--after",
                    "2",
                )
            )
            cursors = [item["cursor"] for item in second_page["changes"]]
            self.assertEqual(cursors, list(range(3, second_page["ledger_tail_cursor"] + 1)))
            self.assertFalse(second_page["has_more"])

            record = self.decode(
                self.run_cli("workspace", "get", str(root), claim_digest)
            )["record"]
            self.assertEqual(record["kind"], "Claim")
            self.assertEqual(record["record_id"], claim_digest)
            self.assertEqual(record["envelope"]["claim_digest"], claim_digest)

    def test_read_commands_reject_wrong_campaign_and_bad_cursor(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "workspace"
            fixture = ObservationFixture(root)
            fixture.close()

            wrong = self.run_cli(
                "workspace",
                "snapshot",
                str(root),
                "--campaign",
                "sha256:" + "0" * 64,
            )
            self.assertEqual(wrong.returncode, 3)
            self.assertEqual(wrong.stdout, "")

            negative = self.run_cli(
                "workspace", "events", str(root), "--after", "-1"
            )
            self.assertEqual(negative.returncode, 3)
            self.assertEqual(negative.stdout, "")

    def test_dossier_command_is_explicitly_non_authoritative(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "workspace"
            fixture = ObservationFixture(root)
            dossier = fixture.append_dossier()
            fixture.close()
            result = self.decode(
                self.run_cli(
                    "workspace", "dossier", str(root), dossier.digest
                )
            )
            self.assertEqual(
                result["authority"], "observational_non_authoritative"
            )

            beyond_tail = self.run_cli(
                "workspace", "events", str(root), "--after", "999"
            )
            self.assertEqual(beyond_tail.returncode, 3)
            self.assertEqual(beyond_tail.stdout, "")
            self.assertIn("beyond observation tail", beyond_tail.stderr)

            missing_digest = "sha256:" + "0" * 64
            missing_record = self.run_cli(
                "workspace", "get", str(root), missing_digest
            )
            self.assertEqual(missing_record.returncode, 3)
            self.assertEqual(missing_record.stdout, "")
            self.assertIn("ledger record not found", missing_record.stderr)

            missing_dossier = self.run_cli(
                "workspace", "dossier", str(root), missing_digest
            )
            self.assertEqual(missing_dossier.returncode, 3)
            self.assertEqual(missing_dossier.stdout, "")
            self.assertIn("campaign dossier not found", missing_dossier.stderr)


if __name__ == "__main__":
    unittest.main()
