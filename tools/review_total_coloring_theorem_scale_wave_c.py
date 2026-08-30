#!/usr/bin/env python3
"""Record one exact post-run human credibility review for Wave C."""

from __future__ import annotations

import argparse
from pathlib import Path
import stat
from typing import Sequence

from proofgraph.canonical import canonical_json_bytes
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_target_pilots.theorem_scale_distributed import (
    load_total_coloring_theorem_scale_wave,
)
from proofgraph_target_pilots.theorem_scale_plan import WAVE_C
from proofgraph_target_pilots.theorem_scale_review import (
    TOTAL_COLORING_WAVE_C_REVIEW_FILENAME,
    create_total_coloring_wave_c_human_review,
    retain_total_coloring_wave_c_human_review,
)
from proofgraph_target_pilots.theorem_scale_runner import (
    MAX_THEOREM_SCALE_REPORT_BYTES,
    TotalColoringTheoremScaleWaveReport,
)


def _regular_bytes(path: Path, maximum: int, label: str) -> bytes:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise ValueError(f"{label} is unavailable") from exc
    if not stat.S_ISREG(metadata.st_mode) or path.is_symlink() or metadata.st_size > maximum:
        raise ValueError(f"{label} is unsafe or oversized")
    payload = path.read_bytes()
    if not payload or len(payload) != metadata.st_size:
        raise ValueError(f"{label} changed while reading")
    return payload


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Bind a human follow-up-credibility judgment to exact Wave C outputs; "
            "this creates no proof authority"
        )
    )
    parser.add_argument("--run-root", required=True, type=Path)
    parser.add_argument("--expected-report-digest", required=True)
    parser.add_argument("--expected-revised-architecture-digest", required=True)
    parser.add_argument("--reviewer-id", required=True)
    parser.add_argument("--notes-file", required=True, type=Path)
    verdict = parser.add_mutually_exclusive_group(required=True)
    verdict.add_argument("--credible-for-followup", action="store_true")
    verdict.add_argument("--not-credible", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    deployment = load_total_coloring_theorem_scale_wave(args.run_root)
    if deployment.wave.wave_id != WAVE_C or deployment.wave.fixture:
        raise ValueError("human review requires one completed live Wave C deployment")
    report_payload = _regular_bytes(
        deployment.report_path,
        MAX_THEOREM_SCALE_REPORT_BYTES,
        "Wave C terminal report",
    )
    report = TotalColoringTheoremScaleWaveReport.from_bytes(report_payload)
    notes = _regular_bytes(args.notes_file, 64 * 1024, "review notes").decode(
        "utf-8", errors="strict"
    )
    store = FilesystemContentAddressedStore(
        deployment.launch.paths.authority_store_root
    )
    review = create_total_coloring_wave_c_human_review(
        deployment.plan,
        report,
        store,
        expected_terminal_report_digest=args.expected_report_digest,
        expected_revised_architecture_digest=(
            args.expected_revised_architecture_digest
        ),
        reviewer_id=args.reviewer_id,
        review_notes=notes,
        credible_for_followup=args.credible_for_followup,
    )
    owner_path = deployment.run_root / TOTAL_COLORING_WAVE_C_REVIEW_FILENAME
    retain_total_coloring_wave_c_human_review(review, store, owner_path)
    print(
        canonical_json_bytes(
            {
                "authority_effect": "none",
                "base_report_digest": report.payload_digest,
                "base_report_unchanged": report.to_bytes() == report_payload,
                "credible_for_followup": review.credible_for_followup,
                "effective_promotion_passed": review.promotion_passed,
                "mathematical_authority": False,
                "review_digest": review.payload_digest,
                "review_path": owner_path.as_posix(),
                "review_scope": review.review_scope,
                "stop_rules": list(review.stop_rules),
            }
        ).decode("utf-8")
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
