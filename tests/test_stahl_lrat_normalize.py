from __future__ import annotations

import hashlib
import importlib.util
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/proofgraph_research/stahl_lrat_normalize.py"
SPEC = importlib.util.spec_from_file_location("stahl_lrat_normalize", SOURCE)
assert SPEC is not None and SPEC.loader is not None
NORMALIZER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(NORMALIZER)


class StahlLratNormalizationTests(unittest.TestCase):
    def normalize(self, raw: bytes, count=3):
        sink = BytesIO()
        report = NORMALIZER.normalize_stream(BytesIO(raw), sink, initial_clause_count=count)
        return sink.getvalue(), report

    def test_pinned_php_and_ramsey_native_proofs_match_existing_fixtures(self):
        directory = ROOT / "sat_cadical/fixtures"
        for name in ("php_5_4", "r33_k6"):
            formula = (directory / f"{name}.cnf").read_bytes()
            count = int(formula.splitlines()[0].split()[3])
            raw = (directory / f"{name}.raw.lrat").read_bytes()
            expected = (directory / f"{name}.normalized.lrat").read_bytes()
            with self.subTest(name=name):
                normalized, report = self.normalize(raw, count)
                self.assertEqual(normalized, expected)
                self.assertEqual(report["authority"], "none-producer-side-normalization-only")
                self.assertEqual(report["raw_proof_digest"], "sha256:" + hashlib.sha256(raw).hexdigest())
                self.assertEqual(report["normalized_proof_digest"], "sha256:" + hashlib.sha256(expected).hexdigest())
                self.assertEqual(report["final_empty_clause_id"], count + report["addition_count"])

    def test_additions_preserved_and_deletions_sorted_deduplicated(self):
        raw = b"4 -2 0 1 3 0\n4 d 3 1 3 0\n5 0 2 4 0\n"
        normalized, report = self.normalize(raw)
        self.assertEqual(normalized, b"4 -2 0 1 3 0\n1 d 1 3 0\n5 0 2 4 0\n")
        self.assertEqual(report["duplicate_deletion_ids_removed"], 1)
        self.assertEqual(report["proof_step_count"], 3)
        self.assertEqual(report["deletion_count"], 1)

    def test_normalization_does_not_provide_semantic_authority(self):
        # With a SAT initial CNF, these hints cannot establish conflict.  This
        # tool deliberately knows only the initial count; replay must reject.
        normalized, report = self.normalize(b"4 0 1 2 0\n")
        self.assertEqual(normalized, b"4 0 1 2 0\n")
        self.assertEqual(report["authority"], "none-producer-side-normalization-only")

    def test_old_formula_clause_cap_and_large_proof_are_not_inherited(self):
        normalized, report = self.normalize(b"1000002 0 1 0\n", 1_000_001)
        self.assertEqual(normalized, b"1000002 0 1 0\n")
        self.assertEqual(report["initial_clause_count"], 1_000_001)
        literals = " ".join(map(str, range(1, 2001))).encode()
        raw = b"".join(str(index + 4).encode() + b" " + literals + b" 0 2 0\n"
                       for index in range(2000)) + b"2004 0 1 0\n"
        self.assertGreater(len(raw), 16 * 1024 * 1024)
        normalized, report = self.normalize(raw)
        self.assertEqual(normalized, raw)
        self.assertEqual(report["raw_proof_bytes"], len(raw))

    def test_hostile_native_grammar_activity_and_eof_reject(self):
        for raw in (
            b"", b"4 0 1 0", b"4 0 1 0\n\n", b"4 0 1 0\r\n",
            b"4  0 1 0\n", b"04 0 1 0\n", b"4\t0 1 0\n",
            b"4 0 1\x00 0\n", b"4 0 1\xff 0\n", b"4 0 +1 0\n",
            b"4 0 -1 0\n", b"4 0 4 0\n", b"5 0 1 0\n",
            b"4 1 1 0 2 0\n", b"4 1 -1 0 2 0\n", b"4 -0 0 2 0\n",
            b"4 0 0\n", b"4 1 0 2 0\n", b"4 d 1 0\n5 0 2 0\n",
            b"2 d 1 0\n4 0 2 0\n", b"3 d 4 0\n4 0 2 0\n",
            b"3 d 1 0\n3 d 1 0\n4 0 2 0\n",
            b"4 0 1 0\n4 d 2 0\n", b"3 d 0\n4 0 2 0\n",
        ):
            with self.subTest(raw=raw), self.assertRaises(NORMALIZER.NormalizationError):
                self.normalize(raw)

    def test_exact_initial_count_line_and_id_bounds(self):
        for count in (True, -1, 6_000_001, 1.0, "3"):
            with self.subTest(count=count), self.assertRaises(NORMALIZER.NormalizationError):
                self.normalize(b"4 0 1 0\n", count)
        for raw in (b"9" * (2 * 1024 * 1024 + 1) + b"\n",
                    b"16000001 0 1 0\n", b"4 2000001 0 1 0\n"):
            with self.assertRaises(NORMALIZER.NormalizationError):
                self.normalize(raw)

    def test_cumulative_bounds_reject_small_controls(self):
        # Tightening only in the test exercises each accounting branch cheaply.
        controls = (
            ("MAX_BYTES", 7, b"4 0 1 0\n"),
            ("MAX_ACTIONS", 1, b"4 1 0 1 0\n5 0 1 0\n"),
            ("MAX_TOKENS", 3, b"4 0 1 0\n"),
            ("MAX_LEARNED_LITERALS", 1, b"4 1 2 0 1 0\n5 0 1 0\n"),
            ("MAX_HINTS", 1, b"4 0 1 2 0\n"),
            ("MAX_DELETION_IDS", 1, b"3 d 1 2 0\n4 0 3 0\n"),
            ("MAX_LIVE_CLAUSES", 3, b"4 0 1 0\n"),
        )
        for field, maximum, raw in controls:
            with self.subTest(field=field), patch.object(NORMALIZER, field, maximum):
                with self.assertRaises(NORMALIZER.NormalizationError):
                    self.normalize(raw)

    def test_stream_types_and_short_write_reject(self):
        class TextSource:
            def readline(self, _):
                return "4 0 1 0\n"

        class ShortSink:
            def write(self, data):
                return len(data) - 1

        for source, sink in ((TextSource(), BytesIO()), (BytesIO(b"4 0 1 0\n"), ShortSink())):
            with self.assertRaises(NORMALIZER.NormalizationError):
                NORMALIZER.normalize_stream(source, sink, initial_clause_count=3)

    def test_file_cli_is_standalone_and_partial_output_is_removed(self):
        with tempfile.TemporaryDirectory(prefix="stahl-normalize-cli-") as temporary:
            raw = Path(temporary) / "raw.lrat"
            output = Path(temporary) / "normalized.lrat"
            raw.write_bytes(b"4 -2 0 1 3 0\n5 0 2 4 0\n")
            command = [sys.executable, str(SOURCE), "--input", str(raw),
                       "--output", str(output), "--initial-clause-count", "3"]
            completed = subprocess.run(command, capture_output=True, check=False,
                                       env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, timeout=10)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(output.read_bytes(), raw.read_bytes())
            self.assertEqual(json.loads(completed.stdout)["normalized_profile"], "stahl-full-lrat-text-v1")
            failed = subprocess.run(command, capture_output=True, check=False, timeout=10)
            self.assertNotEqual(failed.returncode, 0)  # Existing output never overwritten.
            self.assertEqual(output.read_bytes(), raw.read_bytes())
            partial = Path(temporary) / "partial.lrat"
            raw.write_bytes(b"4 -2 0 1 3 0\nBAD\n")
            with self.assertRaises(NORMALIZER.NormalizationError):
                NORMALIZER.normalize_file(raw, partial, initial_clause_count=3)
            self.assertFalse(partial.exists())

    def test_file_symlink_fifo_and_oversize_reject(self):
        with tempfile.TemporaryDirectory(prefix="stahl-normalize-files-") as temporary:
            raw = Path(temporary) / "raw"
            raw.write_bytes(b"4 0 1 0\n")
            link = Path(temporary) / "link"
            link.symlink_to(raw)
            fifo = Path(temporary) / "fifo"
            os.mkfifo(fifo)
            for selected in (link, fifo):
                with self.subTest(selected=selected), self.assertRaises((OSError, NORMALIZER.NormalizationError)):
                    NORMALIZER.normalize_file(selected, Path(temporary) / "output", initial_clause_count=3)
            with raw.open("r+b") as stream:
                stream.truncate(NORMALIZER.MAX_BYTES + 1)
            with self.assertRaises(NORMALIZER.NormalizationError):
                NORMALIZER.normalize_file(raw, Path(temporary) / "output", initial_clause_count=3)


if __name__ == "__main__":
    unittest.main()
