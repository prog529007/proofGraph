from __future__ import annotations

import hashlib
import os
from pathlib import Path
import tempfile
import threading
import unittest

from proofgraph_research.web_ui import create_server
from proofgraph_spider_research.experiment import (
    RUNTIME_LEDGER_NAME,
    RUNTIME_STORE_NAME,
    run_exact16_experiment,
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
        cls.ledger_before = cls.ledger_path.read_bytes()
        cls.store_before = _tree_manifest(cls.store_path)
        cls.server = create_server(
            ledger_path=cls.ledger_path,
            store_path=cls.store_path,
            campaign_digest=cls.result.spec.campaign_digest,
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
