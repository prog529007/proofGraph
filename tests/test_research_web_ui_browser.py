from __future__ import annotations

import hashlib
import os
from pathlib import Path
import tempfile
import threading
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.adaptive import (
    AdaptiveJournal,
    AdaptiveNodeTerminalDisposition,
)
from proofgraph_research.journal import (
    ResearchCampaignSpec,
    ResearchCampaignTerminal,
    ResearchInitialGraph,
    ResearchJournal,
    ResearchStopReason,
)
from proofgraph_research.models import ResearchCampaignLimits
from proofgraph_research.web_ui import create_server
from proofgraph_spider_research.experiment import (
    RUNTIME_LEDGER_NAME,
    RUNTIME_STORE_NAME,
    run_exact16_experiment,
)

from tests.test_research_adaptive_observer import (
    _activation,
    _child,
    _proposal,
    _root,
    _spec,
    _terminal,
)


_REQUIRE_BROWSER = os.environ.get("PROOFGRAPH_REQUIRE_BROWSER") == "1"
try:
    from playwright.sync_api import Error as PlaywrightError
    from playwright.sync_api import sync_playwright
except ModuleNotFoundError:
    PlaywrightError = RuntimeError  # type: ignore[assignment,misc]
    sync_playwright = None  # type: ignore[assignment]


def _tree_manifest(root: Path) -> tuple[tuple[str, int, str], ...]:
    return tuple(
        (
            item.relative_to(root).as_posix(),
            item.stat().st_size,
            hashlib.sha256(item.read_bytes()).hexdigest(),
        )
        for item in sorted(root.rglob("*"))
        if item.is_file()
    )


class ResearchWebUIBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if sync_playwright is None:
            message = "Playwright is not installed"
            if _REQUIRE_BROWSER:
                raise RuntimeError(message)
            raise unittest.SkipTest(message)

        cls.temporary = tempfile.TemporaryDirectory(prefix="proofgraph-browser-")
        cls.root = Path(cls.temporary.name) / "runtime"
        cls.result = run_exact16_experiment(cls.root)
        cls.ledger_path = cls.root / RUNTIME_LEDGER_NAME
        cls.store_path = cls.root / RUNTIME_STORE_NAME
        secondary_ledger = SQLiteLedger(cls.ledger_path)
        try:
            secondary_journal = ResearchJournal(
                secondary_ledger,
                FilesystemContentAddressedStore(cls.store_path),
            )
            secondary_initial = ResearchInitialGraph(
                root_question_digest=sha256_digest(
                    b"browser-portfolio-secondary-question"
                ),
                artifacts=(),
                claims=(),
                edges=(),
                assessments=(),
                opaque_observation_digests=(),
            ).with_digest()
            cls.secondary_spec = ResearchCampaignSpec(
                root_question_digest=secondary_initial.root_question_digest,
                initial_state_digest=secondary_initial.initial_state_digest,
                initial_frontier_digest=secondary_initial.initial_state_digest,
                adapter_id="browser-portfolio-fixture",
                limits=ResearchCampaignLimits(
                    max_steps=1,
                    max_failures=1,
                    max_wall_time_ms=10_000,
                    max_total_output_bytes=1024,
                ),
            ).with_digest()
            secondary_journal.persist_initial_graph(secondary_initial)
            secondary_journal.append_campaign(cls.secondary_spec)
            secondary_journal.append_campaign_terminal(
                ResearchCampaignTerminal(
                    campaign_digest=cls.secondary_spec.campaign_digest,
                    completed_steps=0,
                    failed_steps=0,
                    total_output_bytes=0,
                    total_wall_time_ms=0,
                    stop_reason=ResearchStopReason.COMPLETED,
                ).with_digest()
            )

            adaptive_journal = AdaptiveJournal(secondary_ledger)
            cls.adaptive_spec = _spec()
            adaptive_journal.append_exploration(cls.adaptive_spec)
            adaptive_root = _root(cls.adaptive_spec)
            adaptive_journal.append_node(adaptive_root)
            adaptive_activation = _activation(
                cls.adaptive_spec,
                adaptive_root,
                ordinal=0,
                previous=None,
            )
            adaptive_journal.append_activation(adaptive_activation)
            adaptive_terminal = _terminal(
                cls.adaptive_spec,
                adaptive_root,
                adaptive_activation,
                ordinal=0,
                previous=None,
                disposition=AdaptiveNodeTerminalDisposition.PROGRESS,
            )
            adaptive_journal.append_node_terminal(adaptive_terminal)
            pending = _child(
                cls.adaptive_spec,
                adaptive_root,
                "Browser runtime successor",
            )
            adaptive_journal.append_node(pending)
            adaptive_journal.append_proposal(
                _proposal(
                    cls.adaptive_spec,
                    adaptive_root,
                    adaptive_terminal,
                    pending,
                    ordinal=0,
                    previous=None,
                )
            )
        finally:
            secondary_ledger.close()
        cls.ledger_before = cls.ledger_path.read_bytes()
        cls.store_before = _tree_manifest(cls.store_path)
        cls.server = create_server(
            ledger_path=cls.ledger_path,
            store_path=cls.store_path,
            campaign_digest=cls.result.spec.campaign_digest,
            adaptive_exploration_digest=cls.adaptive_spec.exploration_digest,
            portfolio_campaign_digests=(cls.secondary_spec.campaign_digest,),
            observation_index_path=Path(cls.temporary.name) / "browser-observation.sqlite3",
            host="127.0.0.1",
            port=0,
        )
        cls.server_thread = threading.Thread(
            target=cls.server.serve_forever,
            name="proofgraph-browser-test-server",
            daemon=True,
        )
        cls.server_thread.start()
        cls.playwright = sync_playwright().start()
        try:
            cls.browser = cls.playwright.chromium.launch(headless=True)
        except PlaywrightError as exc:
            cls.playwright.stop()
            cls.server.shutdown()
            cls.server_thread.join(timeout=5)
            cls.server.server_close()
            cls.temporary.cleanup()
            message = f"Playwright Chromium is unavailable: {exc}"
            if _REQUIRE_BROWSER:
                raise RuntimeError(message) from exc
            raise unittest.SkipTest(message) from exc

    @classmethod
    def tearDownClass(cls) -> None:
        cls.browser.close()
        cls.playwright.stop()
        cls.server.shutdown()
        cls.server_thread.join(timeout=5)
        cls.server.server_close()
        if cls.server_thread.is_alive():
            raise AssertionError("browser test server did not stop")
        cls.temporary.cleanup()

    def test_real_browser_loads_and_operates_the_read_only_explorer(self) -> None:
        page = self.browser.new_page(viewport={"width": 1440, "height": 1000})
        console_errors: list[str] = []
        page_errors: list[str] = []
        page.on(
            "console",
            lambda message: console_errors.append(message.text)
            if message.type == "error"
            else None,
        )
        page.on("pageerror", lambda error: page_errors.append(str(error)))
        try:
            response = page.goto(self.server.local_url, wait_until="domcontentloaded")
            self.assertIsNotNone(response)
            assert response is not None
            self.assertTrue(response.ok)
            page.locator('#connection-status[data-state="live"]').wait_for(timeout=15_000)

            self.assertEqual(page.title(), "ProofGraph · Research explorer")
            self.assertEqual(page.locator("#lifecycle-badge").inner_text(), "Terminal")
            self.assertEqual(
                page.locator("#connection-status .connection-label").inner_text(),
                "Sealed",
            )
            self.assertFalse(page.locator("#load-error").is_visible())
            self.assertGreater(page.locator("#graph-nodes .graph-node").count(), 0)
            self.assertGreater(page.locator("#execution-lane .timeline-entry").count(), 0)
            self.assertEqual(
                page.locator("#graph-mode-exploration").get_attribute("aria-pressed"),
                "true",
            )
            exploration_node = page.locator("#graph-nodes .graph-node").first
            original_element = exploration_node.element_handle()
            self.assertIsNotNone(original_element)
            exploration_node.focus()
            exploration_node.press("Enter")
            self.assertIn(
                page.locator("#inspector-kicker").text_content(),
                {"Root", "Deepen"},
            )
            self.assertTrue(original_element.evaluate("node => node === document.activeElement"))
            frontier_before_refresh = page.locator("#frontier-list > *").first.element_handle()
            self.assertIsNotNone(frontier_before_refresh)
            with page.expect_response(lambda response: "/api/v1/live-view" in response.url):
                page.locator("#refresh-button").click()
            page.wait_for_function("node => !node.isConnected", arg=frontier_before_refresh)
            self.assertTrue(original_element.evaluate("node => node.isConnected"))
            self.assertGreater(
                page.locator("#frontier-list [data-proposal-digest]").count(),
                0,
            )
            page.locator("#graph-mode-evidence").click()
            self.assertEqual(
                page.locator("#graph-mode-evidence").get_attribute("aria-pressed"),
                "true",
            )
            page.wait_for_function(
                "() => document.querySelectorAll('#graph-nodes .graph-node').length > 0"
            )

            campaign_select = page.locator("#campaign-select")
            self.assertTrue(campaign_select.is_visible())
            self.assertEqual(campaign_select.locator("option").count(), 2)
            campaign_select.select_option(self.secondary_spec.campaign_digest)
            page.wait_for_function(
                "digest => document.querySelector('#campaign-digest').dataset.fullDigest === digest",
                arg=self.secondary_spec.campaign_digest,
            )
            self.assertEqual(
                page.evaluate(
                    "() => new URL(window.location.href).searchParams.get('campaign')"
                ),
                self.secondary_spec.campaign_digest,
            )
            campaign_select.select_option(self.result.spec.campaign_digest)
            page.wait_for_function(
                "digest => document.querySelector('#campaign-digest').dataset.fullDigest === digest",
                arg=self.result.spec.campaign_digest,
            )

            # Hold one old-campaign response across a selector change.  The
            # stale poll must not overwrite the user's newer selection.
            page.evaluate(
                """({primary}) => {
                  const original = window.fetch.bind(window);
                  let delayNextPrimaryView = true;
                  window.fetch = (...args) => {
                    const target = String(args[0]);
                    if (
                      delayNextPrimaryView
                      && target.includes('/api/v1/live-view')
                      && target.includes(encodeURIComponent(primary))
                    ) {
                      delayNextPrimaryView = false;
                      return new Promise((resolve, reject) => {
                        window.setTimeout(
                          () => original(...args).then(resolve, reject),
                          350,
                        );
                      });
                    }
                    return original(...args);
                  };
                }""",
                {"primary": self.result.spec.campaign_digest},
            )
            page.locator("#refresh-button").click()
            campaign_select.select_option(self.secondary_spec.campaign_digest)
            page.wait_for_function(
                "digest => document.querySelector('#campaign-digest').dataset.fullDigest === digest",
                arg=self.secondary_spec.campaign_digest,
            )
            page.wait_for_timeout(700)
            self.assertEqual(
                page.locator("#campaign-digest").get_attribute("data-full-digest"),
                self.secondary_spec.campaign_digest,
            )
            campaign_select.select_option(self.result.spec.campaign_digest)
            page.wait_for_function(
                "digest => document.querySelector('#campaign-digest').dataset.fullDigest === digest",
                arg=self.result.spec.campaign_digest,
            )

            page.locator("#fit-graph").click()
            self.assertEqual(
                page.locator("#graph-camera").get_attribute("transform"),
                "translate(0 0) scale(1)",
            )
            for _ in range(10):
                page.locator("#zoom-out").click()
            zoomed_transform = page.locator("#graph-camera").get_attribute(
                "transform"
            )
            self.assertIsNotNone(zoomed_transform)
            assert zoomed_transform is not None
            self.assertTrue(zoomed_transform.endswith("scale(0.04)"))
            page.locator("#fit-graph").click()
            viewport = page.locator("#graph-viewport")
            bounds = viewport.bounding_box()
            self.assertIsNotNone(bounds)
            assert bounds is not None
            start_x = bounds["x"] + bounds["width"] / 2
            start_y = bounds["y"] + bounds["height"] / 2
            page.mouse.move(start_x, start_y)
            page.mouse.down()
            page.mouse.move(start_x + 120, start_y + 70, steps=4)
            page.mouse.up()
            dragged = page.locator("#graph-camera").get_attribute("transform")
            self.assertIsNotNone(dragged)
            self.assertNotEqual(dragged, "translate(0 0) scale(1)")
            self.assertFalse(viewport.evaluate("node => node.classList.contains('is-panning')"))
            page.locator("#fit-graph").click()

            graph_node = page.locator("#graph-nodes .graph-node").first
            graph_node.focus()
            graph_node.press("Enter")
            self.assertEqual(page.locator("#inspector-kicker").text_content(), "Question")
            self.assertEqual(graph_node.get_attribute("aria-current"), "true")

            frontier = page.locator("#frontier-list .frontier-item").first
            frontier.click()
            self.assertEqual(page.locator("#inspector-kicker").text_content(), "Action")
            selected_digest = frontier.get_attribute("data-action-digest")
            self.assertIsNotNone(selected_digest)
            assert selected_digest is not None
            self.assertEqual(page.evaluate("location.hash"), f"#{selected_digest}")
            page.locator("#fit-graph").click()

            self.assertEqual(console_errors, [])
            self.assertEqual(page_errors, [])
            self.assertEqual(self.ledger_path.read_bytes(), self.ledger_before)
            self.assertEqual(_tree_manifest(self.store_path), self.store_before)
        finally:
            page.close()


if __name__ == "__main__":
    unittest.main()
