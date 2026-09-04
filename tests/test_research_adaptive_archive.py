from __future__ import annotations

from pathlib import Path
import unittest

from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.adaptive import (
    AdaptiveJournal,
    AdaptiveNodeActivation,
    AdaptiveNodeKind,
    AdaptiveNodeTerminal,
    AdaptiveNodeTerminalDisposition,
)
from proofgraph_research.adaptive_archive import (
    AdaptiveArchiveIntegrityError,
    persist_adaptive_archive_index,
    verify_adaptive_archive_index,
)
from proofgraph_research.journal import (
    ResearchCampaignTerminal,
    ResearchJournal,
    ResearchStopReason,
)

from tests import test_research_adaptive_runtime as runtime_fixtures


class AdaptiveArchiveTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = runtime_fixtures.AdaptiveRuntimeTests(methodName="runTest")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def test_index_detects_change_and_reopens_terminal_child_journal(self) -> None:
        spec = self.fixture.exploration(max_nodes=4, max_concurrent=2)
        root = self.fixture.node(
            spec,
            kind=AdaptiveNodeKind.ROOT,
            label="Root",
            parents=(),
            depth=0,
            root_digest=None,
            priority=1_000,
        )
        self.fixture.coordinator.initialize(spec, root)
        activated = self.fixture.coordinator.activate_ready(
            spec.exploration_digest,
            self.fixture.factory,
        )
        self.assertEqual(len(activated), 1)
        activation = activated[0].activation

        active_index = persist_adaptive_archive_index(
            self.fixture.adaptive_journal,
            self.fixture.research_journal,
            spec.exploration_digest,
        )
        self.assertEqual(active_index.child_campaign_count, 1)
        self.assertEqual(active_index.terminal_child_campaign_count, 0)
        self.assertEqual(active_index.index.active_node_digests, (root.node_digest,))

        campaign_terminal = ResearchCampaignTerminal(
            campaign_digest=activation.node_campaign_digest,
            completed_steps=0,
            failed_steps=0,
            total_output_bytes=0,
            total_wall_time_ms=0,
            stop_reason=ResearchStopReason.NO_ACTIONS,
        ).with_digest()
        self.fixture.research_journal.append_campaign_terminal(campaign_terminal)
        adaptive_terminal = AdaptiveNodeTerminal(
            exploration_digest=spec.exploration_digest,
            ordinal=0,
            node_digest=root.node_digest,
            activation_digest=activation.activation_digest,
            campaign_digest=activation.node_campaign_digest,
            campaign_terminal_digest=campaign_terminal.campaign_terminal_digest,
            final_step_terminal_digest=None,
            checked_packet_digest=None,
            check_result_digests=(),
            output_digests=(),
            disposition=AdaptiveNodeTerminalDisposition.EXHAUSTED,
            actual_wall_time_ms=0,
            actual_tool_calls=0,
            actual_search_events=0,
            actual_output_bytes=0,
        ).with_digest()
        self.fixture.adaptive_journal.append_node_terminal(adaptive_terminal)

        with self.assertRaisesRegex(
            AdaptiveArchiveIntegrityError,
            "changed after",
        ):
            verify_adaptive_archive_index(
                self.fixture.adaptive_journal,
                self.fixture.research_journal,
                active_index.index.index_digest,
            )

        terminal_index = persist_adaptive_archive_index(
            self.fixture.adaptive_journal,
            self.fixture.research_journal,
            spec.exploration_digest,
        )
        self.assertEqual(terminal_index.terminal_child_campaign_count, 1)
        self.assertEqual(terminal_index.index.active_node_digests, ())

        # A second SQLite/CAS instance models semantic reopen after the generic
        # distributed archive has restored these exact bytes.
        root_path = Path(self.fixture.temporary.name)
        reopened_ledger = SQLiteLedger(root_path / "journal.sqlite3")
        self.addCleanup(reopened_ledger.close)
        reopened_store = FilesystemContentAddressedStore(root_path / "objects")
        reopened = verify_adaptive_archive_index(
            AdaptiveJournal(reopened_ledger),
            ResearchJournal(reopened_ledger, reopened_store),
            terminal_index.index.index_digest,
        )
        self.assertEqual(reopened, terminal_index)

    def test_index_refuses_activation_without_durable_child_campaign(self) -> None:
        spec = self.fixture.exploration(max_nodes=2, max_concurrent=1)
        root = self.fixture.node(
            spec,
            kind=AdaptiveNodeKind.ROOT,
            label="Root",
            parents=(),
            depth=0,
            root_digest=None,
        )
        self.fixture.coordinator.initialize(spec, root)
        activation = AdaptiveNodeActivation(
            exploration_digest=spec.exploration_digest,
            ordinal=0,
            node_digest=root.node_digest,
            node_campaign_digest=runtime_fixtures.digest("missing-child-campaign"),
            prerequisite_terminals=(),
        ).with_digest()
        self.fixture.adaptive_journal.append_activation(activation)
        with self.assertRaisesRegex(
            AdaptiveArchiveIntegrityError,
            "activated child campaign",
        ):
            persist_adaptive_archive_index(
                self.fixture.adaptive_journal,
                self.fixture.research_journal,
                spec.exploration_digest,
            )


if __name__ == "__main__":
    unittest.main()
