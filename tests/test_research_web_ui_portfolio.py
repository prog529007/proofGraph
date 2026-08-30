from __future__ import annotations

import http.client
import json
from pathlib import Path
import tempfile
import threading
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.journal import (
    ResearchCampaignSpec,
    ResearchCampaignTerminal,
    ResearchInitialGraph,
    ResearchJournal,
    ResearchStopReason,
)
from proofgraph_research.models import ResearchCampaignLimits
from proofgraph_research.web_ui import create_server


def _digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class ResearchWebUIPortfolioTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.store_path = self.root / "objects"
        store = FilesystemContentAddressedStore(self.store_path)
        self.ledger_path = self.root / "journal.sqlite3"
        ledger = SQLiteLedger(self.ledger_path)
        journal = ResearchJournal(ledger, store)
        self.campaigns: list[ResearchCampaignSpec] = []
        for index in range(2):
            initial = ResearchInitialGraph(
                root_question_digest=_digest(f"portfolio-question-{index}"),
                artifacts=(),
                claims=(),
                edges=(),
                assessments=(),
                opaque_observation_digests=(),
            ).with_digest()
            spec = ResearchCampaignSpec(
                root_question_digest=initial.root_question_digest,
                initial_state_digest=initial.initial_state_digest,
                initial_frontier_digest=initial.initial_state_digest,
                adapter_id=f"portfolio-adapter-{index}",
                limits=ResearchCampaignLimits(
                    max_steps=4,
                    max_failures=2,
                    max_wall_time_ms=10_000,
                    max_total_output_bytes=1_000_000,
                ),
            ).with_digest()
            journal.persist_initial_graph(initial)
            journal.append_campaign(spec)
            self.campaigns.append(spec)
        journal.append_campaign_terminal(
            ResearchCampaignTerminal(
                campaign_digest=self.campaigns[1].campaign_digest,
                completed_steps=0,
                failed_steps=0,
                total_output_bytes=0,
                total_wall_time_ms=0,
                stop_reason=ResearchStopReason.COMPLETED,
            ).with_digest()
        )
        ledger.close()

        primary, secondary = (item.campaign_digest for item in self.campaigns)
        self.server = create_server(
            ledger_path=self.ledger_path,
            store_path=self.store_path,
            campaign_digest=primary,
            portfolio_campaign_digests=tuple(sorted((primary, secondary))),
            portfolio_campaign_labels=tuple(
                sorted(
                    (
                        (primary, "Local obligation alpha"),
                        (secondary, "Grouped synthesis beta"),
                    )
                )
            ),
            observation_index_path=self.root / "observation.sqlite3",
            port=0,
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.thread.join(timeout=3)
        self.server.server_close()
        self.temporary.cleanup()

    def request(self, target: str) -> tuple[int, bytes]:
        host, port = self.server.server_address[:2]
        connection = http.client.HTTPConnection(host, port, timeout=5)
        try:
            connection.request("GET", target)
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def test_aggregate_and_campaign_selection_share_one_read_only_ui(self) -> None:
        status, payload = self.request("/api/v1/portfolio")
        self.assertEqual(status, 200)
        portfolio = json.loads(payload)
        self.assertEqual(payload, canonical_json_bytes(portfolio))
        self.assertEqual(portfolio["campaign_count"], 2)
        self.assertFalse(portfolio["cross_campaign_atomic"])
        self.assertEqual(
            {item["campaign_label"] for item in portfolio["campaigns"]},
            {"Local obligation alpha", "Grouped synthesis beta"},
        )
        self.assertEqual(
            {item["lifecycle_status"] for item in portfolio["campaigns"]},
            {"in_progress", "terminal"},
        )

        secondary = self.campaigns[1].campaign_digest
        status, payload = self.request(f"/api/v1/live-view?campaign={secondary}")
        self.assertEqual(status, 200)
        view = json.loads(payload)
        self.assertEqual(view["campaign_digest"], secondary)
        self.assertEqual(view["snapshot"]["lifecycle_status"], "terminal")
        self.assertEqual(view["portfolio"]["campaign_count"], 2)

        status, payload = self.request(
            f"/api/v1/events?after=0&limit=500&campaign={secondary}"
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(payload)["campaign_digest"], secondary)
        status, body = self.request(f"/?campaign={secondary}")
        self.assertEqual(status, 200)
        self.assertIn(b'id="campaign-select"', body)

    def test_unknown_or_malformed_campaign_fails_closed(self) -> None:
        for campaign, expected in (("bad", 400), (_digest("absent"), 404)):
            with self.subTest(campaign=campaign):
                status, payload = self.request(
                    f"/api/v1/snapshot?campaign={campaign}"
                )
                self.assertEqual(status, expected)
                self.assertEqual(payload, canonical_json_bytes(json.loads(payload)))


if __name__ == "__main__":
    unittest.main()
