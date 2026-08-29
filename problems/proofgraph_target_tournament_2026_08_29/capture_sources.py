#!/usr/bin/env python3
"""Capture bounded HTTP retrieval receipts for the frozen evidence ledger.

The script deliberately retains hashes and metadata, not copyrighted source
bodies.  A successful receipt proves which exact response was reviewed when
the paraphrase snapshot was frozen; it does not prove the mathematical claim.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import ssl
import urllib.error
import urllib.request

from proofgraph.canonical import canonical_json_bytes, sha256_digest

from build import CANDIDATES, CUTOFF


ROOT = Path(__file__).resolve().parent
MAX_SOURCE_BYTES = 16 * 1024 * 1024


def capture(item: tuple[str, dict[str, object]]) -> dict[str, object]:
    candidate_id, source = item
    url = str(source["url"])
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "text/html,application/pdf;q=0.8,*/*;q=0.5",
            "User-Agent": "ProofGraph-evidence-capture/1 (+https://github.com/prog529007/proofGraph)",
        },
    )
    try:
        with urllib.request.urlopen(
            request,
            timeout=30,
            context=ssl.create_default_context(),
        ) as response:
            payload = response.read(MAX_SOURCE_BYTES + 1)
            if len(payload) > MAX_SOURCE_BYTES:
                raise ValueError("response exceeded 16 MiB capture limit")
            return {
                "byte_length": len(payload),
                "candidate_id": candidate_id,
                "content_type": response.headers.get_content_type(),
                "final_url": response.geturl(),
                "http_status": response.status,
                "retrieval_date": CUTOFF,
                "source_payload_digest": sha256_digest(payload),
                "source_url": url,
                "state": "retrieved",
            }
    except (OSError, ValueError, urllib.error.URLError) as exc:
        return {
            "candidate_id": candidate_id,
            "error_class": type(exc).__name__,
            "retrieval_date": CUTOFF,
            "source_url": url,
            "state": "unavailable",
        }


def main() -> int:
    requests = [
        (candidate["candidate_id"], source)
        for candidate in CANDIDATES
        for source in candidate["sources"]
    ]
    with ThreadPoolExecutor(max_workers=8) as pool:
        receipts = list(pool.map(capture, requests))
    receipts.sort(key=lambda value: (value["candidate_id"], value["source_url"]))
    output = {
        "body_retention": "digest-and-metadata-only",
        "capture_limit_bytes": MAX_SOURCE_BYTES,
        "receipts": receipts,
        "schema_version": 1,
        "type": "ProofGraphTournamentSourceRetrievalLedger@1",
    }
    (ROOT / "source-retrieval-ledger.json").write_bytes(canonical_json_bytes(output))
    print(
        json.dumps(
            {
                "retrieved": sum(item["state"] == "retrieved" for item in receipts),
                "unavailable": sum(item["state"] != "retrieved" for item in receipts),
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
