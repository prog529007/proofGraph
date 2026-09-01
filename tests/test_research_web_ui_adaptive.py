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
from proofgraph_research.adaptive import AdaptiveJournal
from proofgraph_research.adaptive_observer import AdaptiveExplorationObserver
from proofgraph_research.journal import (
    ResearchCampaignSpec,
    ResearchInitialGraph,
    ResearchJournal,
)
from proofgraph_research.models import ResearchCampaignLimits
from proofgraph_research.web_ui import create_server

from tests.test_research_adaptive_observer import (
    _activation,
    _child,
    _digest,
    _proposal,
    _root,
    _spec,
    _terminal,
)
from proofgraph_research.adaptive import AdaptiveNodeTerminalDisposition


def _tree(root: Path) -> tuple[tuple[str, int], ...]:
    return tuple(
        (item.relative_to(root).as_posix(), item.stat().st_size)
        for item in sorted(root.rglob("*"))
        if item.is_file()
    )


class ResearchWebUIAdaptiveTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.store_path = self.root / "objects"
        store = FilesystemContentAddressedStore(self.store_path)
        self.ledger_path = self.root / "journal.sqlite3"
        ledger = SQLiteLedger(self.ledger_path)
        journal = ResearchJournal(ledger, store)
        initial = ResearchInitialGraph(
            root_question_digest=sha256_digest(b"adaptive-ui-campaign-question"),
            artifacts=(),
            claims=(),
            edges=(),
            assessments=(),
            opaque_observation_digests=(),
        ).with_digest()
        self.campaign = ResearchCampaignSpec(
            root_question_digest=initial.root_question_digest,
            initial_state_digest=initial.initial_state_digest,
            initial_frontier_digest=initial.initial_state_digest,
            adapter_id="adaptive-ui-fixture",
            limits=ResearchCampaignLimits(
                max_steps=4,
                max_failures=2,
                max_wall_time_ms=100_000,
                max_total_output_bytes=1_000_000,
            ),
        ).with_digest()
        journal.persist_initial_graph(initial)
        journal.append_campaign(self.campaign)

        adaptive = AdaptiveJournal(ledger)
        self.spec = _spec()
        adaptive.append_exploration(self.spec)
        root_node = _root(self.spec)
        adaptive.append_node(root_node)
        activation = _activation(
            self.spec,
            root_node,
            ordinal=0,
            previous=None,
        )
        adaptive.append_activation(activation)
        terminal = _terminal(
            self.spec,
            root_node,
            activation,
            ordinal=0,
            previous=None,
            disposition=AdaptiveNodeTerminalDisposition.PROGRESS,
        )
        adaptive.append_node_terminal(terminal)
        pending = _child(self.spec, root_node, "Runtime successor")
        adaptive.append_node(pending)
        adaptive.append_proposal(
            _proposal(
                self.spec,
                root_node,
                terminal,
                pending,
                ordinal=0,
                previous=None,
            )
        )
        ledger.close()

        self.before_store = _tree(self.store_path)
        self.server = create_server(
            ledger_path=self.ledger_path,
            store_path=self.store_path,
            campaign_digest=self.campaign.campaign_digest,
            adaptive_exploration_digest=self.spec.exploration_digest,
            observation_index_path=self.root / "observation.sqlite3",
            port=0,
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.thread.join(timeout=3)
        self.server.server_close()

    def request(self, target: str) -> tuple[int, bytes]:
        host, port = self.server.server_address[:2]
        connection = http.client.HTTPConnection(host, port, timeout=5)
        try:
            connection.request("GET", target)
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def test_exploration_route_and_live_view_are_additive_and_read_only(self) -> None:
        before_records = tuple(self.server.application.observer.journal.ledger.records())
        status, payload = self.request("/api/v1/exploration")
        self.assertEqual(status, 200)
        exploration = json.loads(payload)
        self.assertEqual(payload, canonical_json_bytes(exploration))
        self.assertEqual(exploration["state"], "ready")
        self.assertTrue(exploration["configured"])
        self.assertEqual(exploration["authority_effect"], "none")
        self.assertEqual(exploration["counts"]["total_nodes"], 2)
        self.assertEqual(exploration["counts"]["ordinary_node_limit"], 4)
        self.assertEqual(exploration["counts"]["handoff_reserve_nodes"], 0)
        self.assertEqual(exploration["counts"]["handoff_reserve_used"], 0)
        self.assertEqual(exploration["nodes"][0]["allocation_pool"], "ordinary")
        self.assertEqual(
            exploration["nodes"][1]["allocation_pool"],
            "not_materialized",
        )
        self.assertEqual(exploration["proposals"][0]["disposition"], "pending")
        self.assertFalse(exploration["polling_complete"])

        status, payload = self.request("/api/v1/live-view")
        self.assertEqual(status, 200)
        view = json.loads(payload)
        self.assertEqual(view["snapshot"]["campaign_digest"], self.campaign.campaign_digest)
        self.assertEqual(view["adaptive"], exploration)
        status, payload = self.request("/api/v1/health")
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(payload)["adaptive_exploration_configured"])
        self.assertEqual(
            tuple(self.server.application.observer.journal.ledger.records()),
            before_records,
        )
        self.assertEqual(_tree(self.store_path), self.before_store)

        status, _ = self.request("/api/v1/exploration?campaign=bad")
        self.assertEqual(status, 400)

    def test_unconfigured_and_unavailable_states_are_explicit(self) -> None:
        observer = self.server.application.adaptive_observer
        assert observer is not None
        self.server.application.adaptive_observer = None
        try:
            status, payload = self.request("/api/v1/exploration")
        finally:
            self.server.application.adaptive_observer = observer
        self.assertEqual(status, 200)
        unconfigured = json.loads(payload)
        self.assertEqual(unconfigured["state"], "unconfigured")
        self.assertTrue(unconfigured["polling_complete"])

        missing = AdaptiveExplorationObserver(
            observer.journal,
            exploration_digest=_digest("missing-adaptive-exploration"),
        )
        self.server.application.adaptive_observer = missing
        try:
            status, payload = self.request("/api/v1/exploration")
        finally:
            self.server.application.adaptive_observer = observer
        self.assertEqual(status, 200)
        unavailable = json.loads(payload)
        self.assertEqual(unavailable["state"], "unavailable")
        self.assertFalse(unavailable["polling_complete"])
        self.assertEqual(unavailable["authority_effect"], "none")


if __name__ == "__main__":
    unittest.main()
