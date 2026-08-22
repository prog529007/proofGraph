from __future__ import annotations

import http.client
import json
from pathlib import Path
import tempfile
import threading
import unittest

from proofgraph.canonical import canonical_json_bytes
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.web_ui import ResearchWebUIError, create_server
from proofgraph_spider_research.experiment import (
    RUNTIME_LEDGER_NAME,
    RUNTIME_STORE_NAME,
    run_exact16_experiment,
)


class ResearchWebUIBackendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temporary.name) / "runtime"
        cls.result = run_exact16_experiment(cls.root)
        cls.static_root = Path(cls.temporary.name) / "static"
        cls.static_root.mkdir()
        (cls.static_root / "index.html").write_text(
            "<!doctype html><title>ProofGraph</title>", encoding="utf-8"
        )
        (cls.static_root / "app.js").write_text("void 0;\n", encoding="utf-8")
        (cls.static_root / "styles.css").write_text("body{}\n", encoding="utf-8")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def setUp(self) -> None:
        self.server = create_server(
            ledger_path=self.root / RUNTIME_LEDGER_NAME,
            store_path=self.root / RUNTIME_STORE_NAME,
            campaign_digest=self.result.spec.campaign_digest,
            observation_index_path=Path(self.temporary.name) / "web-observation.sqlite3",
            static_root=self.static_root,
            port=0,
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.thread.join(timeout=3)
        self.server.server_close()

    def request(
        self,
        method: str,
        target: str,
    ) -> tuple[int, dict[str, str], bytes]:
        host, port = self.server.server_address[:2]
        connection = http.client.HTTPConnection(host, port, timeout=5)
        try:
            connection.request(method, target)
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()

    def test_snapshot_events_and_scoped_preview_are_canonical_and_read_only(self) -> None:
        status, headers, payload = self.request("GET", "/api/v1/snapshot")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Cache-Control"], "no-store")
        snapshot = json.loads(payload)
        self.assertEqual(payload, canonical_json_bytes(snapshot))
        self.assertEqual(snapshot["campaign_digest"], self.result.spec.campaign_digest)

        status, _, event_payload = self.request(
            "GET", "/api/v1/events?after=0&limit=3"
        )
        self.assertEqual(status, 200)
        page = json.loads(event_payload)
        self.assertEqual(len(page["events"]), 3)
        self.assertTrue(page["has_more"])

        digest = snapshot["artifacts"][0]["payload_digest"]
        status, preview_headers, preview_payload = self.request(
            "GET", f"/api/v1/preview/{digest}"
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            preview_headers["Content-Type"], "application/json; charset=utf-8"
        )
        preview = json.loads(preview_payload)
        self.assertEqual(preview_payload, canonical_json_bytes(preview))
        self.assertEqual(preview["payload_digest"], digest)
        self.assertIn("artifact_payload", preview["roles"])
        self.assertFalse(preview["authoritative_status_created"])

        hidden = FilesystemContentAddressedStore(
            self.root / RUNTIME_STORE_NAME
        ).put(b"not referenced by the campaign")
        status, _, _ = self.request("GET", f"/api/v1/preview/{hidden}")
        self.assertEqual(status, 404)

    def test_head_static_and_method_boundaries(self) -> None:
        status, headers, payload = self.request("HEAD", "/api/v1/health")
        self.assertEqual(status, 200)
        self.assertEqual(payload, b"")
        self.assertGreater(int(headers["Content-Length"]), 0)

        status, headers, payload = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", headers["Content-Type"])
        self.assertIn(b"ProofGraph", payload)
        self.assertIn("default-src 'self'", headers["Content-Security-Policy"])

        status, headers, _ = self.request("POST", "/api/v1/snapshot")
        self.assertEqual(status, 405)
        self.assertEqual(headers["Allow"], "GET, HEAD")
        status, _, _ = self.request("GET", "/%2e%2e/observer.py")
        self.assertEqual(status, 404)

    def test_event_queries_and_bind_address_fail_closed(self) -> None:
        for target in (
            "/api/v1/events?limit=0",
            "/api/v1/events?limit=1&limit=2",
            "/api/v1/events?unknown=1",
            "/api/v1/events?after=-1",
            "/api/v1/preview/not-a-digest",
        ):
            with self.subTest(target=target):
                status, _, payload = self.request("GET", target)
                self.assertEqual(status, 400)
                self.assertEqual(payload, canonical_json_bytes(json.loads(payload)))

        with self.assertRaises(ResearchWebUIError):
            create_server(
                ledger_path=self.root / RUNTIME_LEDGER_NAME,
                store_path=self.root / RUNTIME_STORE_NAME,
                campaign_digest=self.result.spec.campaign_digest,
                observation_index_path=Path(self.temporary.name) / "unused.sqlite3",
                static_root=self.static_root,
                host="0.0.0.0",
                port=0,
            )


if __name__ == "__main__":
    unittest.main()
