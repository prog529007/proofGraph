#!/usr/bin/env python3
"""Run the bounded no-model Total Coloring campaign plumbing canary."""

from __future__ import annotations

import argparse
from pathlib import Path
import tempfile
import time

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_graphs.models import SimpleGraph
from proofgraph_research.campaign import ResearchCampaignRunner
from proofgraph_research.components import (
    InProcessResearchExecutor,
    ResearchComponentRegistry,
)
from proofgraph_research.journal import ResearchJournal
from proofgraph_target_pilots.campaign import (
    TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE,
    TOTAL_COLORING_HANDOFF_MEDIA_TYPE,
    TotalColoringCampaignExecutor,
    TotalColoringCandidateChecker,
    TotalColoringResearchCampaignAdapter,
    fixture_total_coloring_candidate_route,
    prepare_total_coloring_campaign_seed,
)
from proofgraph_target_pilots.research import TotalColoringRecoloringHandoff
from proofgraph_target_pilots.theorem import (
    LEMMA_STAGE,
    SKEPTIC_STAGE,
    TOTAL_COLORING_LEMMA_ACTION_KIND,
    TOTAL_COLORING_LEMMA_MEDIA_TYPE,
    TOTAL_COLORING_SKEPTIC_ACTION_KIND,
    TOTAL_COLORING_SKEPTIC_MEDIA_TYPE,
    TotalColoringLemmaCandidate,
    TotalColoringLemmaChecker,
    TotalColoringLemmaTask,
    TotalColoringSkepticChecker,
    TotalColoringSkepticReport,
    TotalColoringSkepticTask,
    fixture_total_coloring_theorem_route_template,
)
from proofgraph_target_pilots.total_coloring import (
    decode_target_model,
    encode_total_coloring_cnf,
    require_found_assignment,
    run_cadical_candidate_producer,
)


REPOSITORY = Path(__file__).resolve().parent.parent
REPORT_PROFILE = "proofgraph.targets/TotalColoringCampaignCanaryReport@1"


def _graph() -> SimpleGraph:
    return SimpleGraph(
        vertex_count=7,
        edges=tuple((0, leaf) for leaf in range(1, 7)),
    )


class _FixtureModelExecutor:
    """Emit fixed structured outputs to exercise routing, never discovery."""

    def __init__(self, certificate_payload: bytes) -> None:
        self.certificate_payload = certificate_payload

    def execute(self, action, resolved_inputs):  # type: ignore[no-untyped-def]
        kind = action.binding.action_kind
        if kind == "total-coloring-candidate":
            payload = self.certificate_payload
            media_type = TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE
            checker = TotalColoringCandidateChecker()
        elif kind == TOTAL_COLORING_LEMMA_ACTION_KIND:
            task = TotalColoringLemmaTask.from_bytes(
                resolved_inputs[action.envelope.target_digest]
            )
            payload = TotalColoringLemmaCandidate(
                task_payload_digest=task.payload_digest,
                source_handoff_payload_digests=(
                    task.source_handoff_payload_digests
                ),
                candidate_id="missing-color-fan-extension",
                hypotheses=(
                    "A degree-six vertex has a missing color in its closed "
                    "total-color neighborhood.",
                ),
                conclusion=(
                    "A bounded alternating fan either extends the partial total "
                    "coloring or exposes a smaller obstruction."
                ),
                mechanism=(
                    "Fixture-only causal record: rotate colors along a fan "
                    "represented by the checked missing-color profile."
                ),
                proof_obligations=(
                    "Define a decreasing obstruction measure.",
                    "Prove every fan rotation preserves total-color conflicts.",
                ),
            ).to_bytes()
            media_type = TOTAL_COLORING_LEMMA_MEDIA_TYPE
            checker = TotalColoringLemmaChecker()
        elif kind == TOTAL_COLORING_SKEPTIC_ACTION_KIND:
            task = TotalColoringSkepticTask.from_bytes(
                resolved_inputs[action.envelope.target_digest]
            )
            payload = TotalColoringSkepticReport(
                task_payload_digest=task.payload_digest,
                lemma_candidate_payload_digest=task.lemma_candidate_payload_digest,
                disposition="blocked",
                blocking_obligations=(
                    "The fixture does not prove that its obstruction measure decreases.",
                ),
                generalization_risks=(
                    "A single star does not model interacting degree-six neighborhoods.",
                ),
                recommended_next_actions=(
                    "Run live research on two-center local configurations.",
                ),
            ).to_bytes()
            media_type = TOTAL_COLORING_SKEPTIC_MEDIA_TYPE
            checker = TotalColoringSkepticChecker()
        else:
            raise ValueError(f"unsupported fixture model action {kind!r}")

        def worker(_envelope):  # type: ignore[no-untyped-def]
            return ((media_type, payload),)

        executor = InProcessResearchExecutor(
            ResearchComponentRegistry(
                workers={action.binding.worker_identity_digest: worker},
                checkers={action.binding.checker_identity_digest: checker},
            )
        )
        return executor.execute(action, resolved_inputs)


def _artifact(report_state, media_type: str):  # type: ignore[no-untyped-def]
    matches = tuple(
        item for item in report_state.artifacts if item.media_type == media_type
    )
    if len(matches) != 1:
        raise RuntimeError(f"campaign did not retain exactly one {media_type} artifact")
    return matches[0]


def run(args: argparse.Namespace) -> dict[str, object]:
    graph = _graph()
    snapshot = (
        REPOSITORY / "problems/total_coloring_delta6_pilot/target.json"
    ).read_bytes()[:-1]
    encoding = encode_total_coloring_cnf(graph)
    solver_run = run_cadical_candidate_producer(
        encoding,
        executable=args.solver,
        timeout_seconds=args.timeout_seconds,
    )
    model = require_found_assignment(solver_run)
    certificate = decode_target_model(graph, encoding, model)

    candidate_worker = sha256_digest(b"total-coloring-canary-candidate-worker-v1")
    lemma_worker = sha256_digest(b"total-coloring-canary-lemma-worker-v1")
    skeptic_worker = sha256_digest(b"total-coloring-canary-skeptic-worker-v1")
    candidate_route = fixture_total_coloring_candidate_route(
        worker_identity_digest=candidate_worker
    )
    lemma_template = fixture_total_coloring_theorem_route_template(
        stage=LEMMA_STAGE,
        worker_identity_digest=lemma_worker,
    )
    skeptic_template = fixture_total_coloring_theorem_route_template(
        stage=SKEPTIC_STAGE,
        worker_identity_digest=skeptic_worker,
    )
    started = time.monotonic_ns()
    with tempfile.TemporaryDirectory(prefix="proofgraph-total-campaign-") as temporary:
        root = Path(temporary)
        store = FilesystemContentAddressedStore(root / "objects")
        ledger = SQLiteLedger(root / "research.sqlite3")
        try:
            seed = prepare_total_coloring_campaign_seed(
                target_snapshot_payload=snapshot,
                graph=graph,
                store=store,
                max_steps=6,
                max_wall_time_ms=5 * 60 * 1000,
            )
            adapter = TotalColoringResearchCampaignAdapter(
                seed,
                (candidate_route,),
                lemma_route_templates=(lemma_template,),
                skeptic_route_templates=(skeptic_template,),
            )
            journal = ResearchJournal(ledger, store)
            result = ResearchCampaignRunner(
                journal,
                TotalColoringCampaignExecutor(
                    _FixtureModelExecutor(certificate.to_bytes())
                ),
            ).run(seed.spec, seed.initial_graph, adapter)
            certificate_artifact = _artifact(
                result.state, TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE
            )
            handoff_artifact = _artifact(
                result.state, TOTAL_COLORING_HANDOFF_MEDIA_TYPE
            )
            lemma_artifact = _artifact(
                result.state, TOTAL_COLORING_LEMMA_MEDIA_TYPE
            )
            skeptic_artifact = _artifact(
                result.state, TOTAL_COLORING_SKEPTIC_MEDIA_TYPE
            )
            handoff = TotalColoringRecoloringHandoff.from_bytes(
                store.get(handoff_artifact.payload_digest)
            )
            lemma = TotalColoringLemmaCandidate.from_bytes(
                store.get(lemma_artifact.payload_digest)
            )
            skeptic = TotalColoringSkepticReport.from_bytes(
                store.get(skeptic_artifact.payload_digest)
            )
            binding_by_digest = {
                item.action_digest: item for item in result.state.completed_actions
            }
            action_kinds = [
                binding_by_digest[item.selected_action_digest].action_kind
                for item in result.journal_state.decisions
            ]
            report = {
                "authority_effect": "none",
                "campaign": {
                    "action_kinds_in_order": action_kinds,
                    "campaign_digest": seed.spec.campaign_digest,
                    "completed_steps": result.state.completed_steps,
                    "failed_steps": result.state.failed_steps,
                    "final_frontier_digest": result.state.frontier_digest,
                    "stop_reason": result.terminal.stop_reason.value,
                },
                "causal_bindings": {
                    "candidate_certificate_payload_digest": (
                        certificate_artifact.payload_digest
                    ),
                    "handoff_certificate_payload_digest": (
                        handoff.certificate_payload_digest
                    ),
                    "handoff_payload_digest": handoff_artifact.payload_digest,
                    "lemma_source_handoff_payload_digests": list(
                        lemma.source_handoff_payload_digests
                    ),
                    "lemma_payload_digest": lemma_artifact.payload_digest,
                    "skeptic_lemma_payload_digest": (
                        skeptic.lemma_candidate_payload_digest
                    ),
                    "skeptic_payload_digest": skeptic_artifact.payload_digest,
                },
                "fixture_limit": (
                    "The lemma and skeptic text are fixed plumbing controls, not "
                    "model discoveries or mathematical evidence."
                ),
                "graph_payload_digest": graph.payload_digest,
                "mathematical_authority": False,
                "profile": REPORT_PROFILE,
                "run_date": args.run_date,
                "schema_version": 1,
                "solver": {
                    "binary_digest": solver_run.solver_binary_digest,
                    "candidate_authority": solver_run.producer_authority,
                    "model_payload_digest": model.payload_digest,
                    "path": solver_run.solver_path,
                    "version": solver_run.solver_version,
                    "wall_time_ms": solver_run.wall_time_ms,
                },
                "target_snapshot_digest": sha256_digest(snapshot),
                "wall_time_ms": (
                    time.monotonic_ns() - started + 999_999
                )
                // 1_000_000,
            }
        finally:
            ledger.close()
    return report


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--solver", type=Path, default=Path("/usr/bin/cadical"))
    parser.add_argument("--timeout-seconds", type=int, default=10)
    parser.add_argument("--run-date", required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if not args.solver.is_absolute():
        parser.error("--solver must be an absolute path")
    if not 1 <= args.timeout_seconds <= 60:
        parser.error("--timeout-seconds must be in 1..60")
    return args


def main() -> int:
    args = parse_args()
    report = run(args)
    payload = canonical_json_bytes(report) + b"\n"
    if args.output is None:
        print(payload.decode("utf-8"), end="")
    else:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_bytes(payload)
        print(args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
