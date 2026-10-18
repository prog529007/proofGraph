#!/usr/bin/env python3
"""Replay retained local-campaign evidence through new packaging, without models.

This is a post-hoc engineering check, NOT a new benchmark score. The original
journal and CAS are read-only; all derived objects go to the fresh output root.
"""
from __future__ import annotations

import argparse
from io import BytesIO
import json
from pathlib import Path
import sqlite3
import sys
import time
import zipfile

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.adaptive import AdaptiveJournal
from proofgraph_research.adaptive_local import AdaptiveLocalPaths
from proofgraph_research.deadline_synthesis import accumulator_questions, build_snapshot, export_findings, synthesis_question
from proofgraph_research.journal import ResearchJournal
from proofgraph_research.proof_package import checked_bytes, load_records, reporting_inputs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--shards", type=int, default=8)
    parser.add_argument("--expect-digest", action="append", default=[])
    args = parser.parse_args()
    paths = AdaptiveLocalPaths.under(args.run_root)
    if not paths.ledger.is_file() or not paths.manifest.is_file():
        parser.error("run root must contain a retained campaign journal and launch manifest")
    manifest = json.loads(paths.manifest.read_bytes())
    args.output.mkdir(parents=True, exist_ok=False)
    copied = args.output / "authority-snapshot.sqlite3"
    original = sqlite3.connect(paths.ledger.as_uri() + "?mode=ro", uri=True)
    destination = sqlite3.connect(copied)
    try:
        original.backup(destination)
    finally:
        original.close()
        destination.close()
    source = FilesystemContentAddressedStore(paths.store)
    class Overlay(FilesystemContentAddressedStore):
        def get(self, digest):
            return super().get(digest) if super().contains(digest) else source.get(digest)
        def contains(self, digest):
            return super().contains(digest) or source.contains(digest)
        def get_quarantined(self, digest):
            try:
                return super().get_quarantined(digest)
            except FileNotFoundError:
                return source.get_quarantined(digest)
    store = Overlay(args.output / "derived-objects")
    ledger = SQLiteLedger(copied)
    try:
        snapshot = build_snapshot(exploration_digest=manifest["exploration_digest"],
            adaptive_journal=AdaptiveJournal(ledger), research_journal=ResearchJournal(ledger, store),
            store=store, observed_at_unix_ms=time.time_ns() // 1_000_000)
        old_path = args.run_root / "synthesis/findings.json"
        old = json.loads(old_path.read_bytes()) if old_path.is_file() else {}
        questions = accumulator_questions(snapshot, max_shards=args.shards,
            cutoff_unix_ms=snapshot["observed_at_unix_ms"] + 60_000, store=store)
        final_question = synthesis_question(snapshot, old.get("accumulator_results", []),
            cutoff_unix_ms=snapshot["observed_at_unix_ms"] + 120_000, store=store)
        final = json.loads(final_question)
        inputs = {role: payload for role, _, payload in reporting_inputs(final, store)}
        index = json.loads(inputs["proof_package_index"])
        records = load_records(snapshot, store)
        markdown = {a["digest"] for row in records for a in row["artifacts"]
                    if "markdown" in a["media_type"] or str(a.get("path", "")).endswith((".md", ".tex"))}
        receipts = []
        for payload in (*questions, final_question):
            question = json.loads(payload)
            receipt = {"role": question["role"], **question["proof_package"]["coverage"]}
            receipts.append(receipt)
        with zipfile.ZipFile(BytesIO(inputs["proof_package_archive"])) as archive:
            bundled = {"sha256:" + name for name in archive.namelist()}
            for digest in bundled:
                if sha256_digest(archive.read(digest[7:])) != digest:
                    raise ValueError("exported proof bytes changed")
            expected = {digest: digest in bundled and archive.read(digest[7:]) == checked_bytes(store, digest)
                        for digest in args.expect_digest}
        result = export_findings(args.output / "replayed-synthesis", snapshot, store=store,
            accumulator_results=old.get("accumulator_results", []), synthesis_result=old.get("synthesis_result"))
        package_source = Path(__file__).resolve().parent.parent / "src/proofgraph_research"
        # Also works when this utility is copied alongside a src/ tree for replay.
        if not package_source.is_dir():
            import proofgraph_research.proof_package as implementation
            package_source = Path(implementation.__file__).parent
        receipt = {"profile": "proofgraph.proof-package-replay/1", "post_hoc_not_a_new_benchmark": True,
            "source_exploration_digest": manifest["exploration_digest"], "source_snapshot_digest": snapshot["snapshot_digest"],
            "model_calls": 0, "original_evidence_modified": False, "reporters": receipts,
            "source_markdown_artifacts": len(markdown), "markdown_available_to_editor": len(markdown & bundled),
            "expected_exact_artifacts": expected, "package": result["proof_package"],
            "preview_omissions": snapshot["coverage"]["snapshot_artifact_excerpts_omitted"],
            "editor_claim_states": len(index["claim_states"]), "python_version": sys.version,
            "implementation_files": {name: sha256_digest((package_source / name).read_bytes()) for name in (
                "proof_package.py", "discovery_memory.py", "discovery_memory_tool.py", "deadline_synthesis.py",
                "deadline_campaign.py", "adaptive_node_campaign.py", "discovery_prompt.py")}}
        (args.output / "receipt.json").write_bytes(canonical_json_bytes(receipt))
        print(json.dumps(receipt, indent=2))
        return 0 if all(expected.values()) else 1
    finally:
        ledger.close()


if __name__ == "__main__":
    raise SystemExit(main())
