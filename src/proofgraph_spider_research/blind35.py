"""Committed adapter for the preregistered 35-edge spider experiment.

The preregistration is the experiment plan, not merely documentation.  This
module accepts only its exact committed bytes, revalidates every bound source,
constructs the already-existing single-spider configuration, and delegates to
the generic one-action campaign.  It adds no search or checking algorithm.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from proofgraph.canonical import (
    canonical_json_bytes,
    record_digest,
    sha256_digest,
    validate_digest,
)
from proofgraph_graphs.wire import decode_canonical_object, require_exact_keys
from proofgraph_spiders.models import SixArmSpiderInstance

from .single_experiment import (
    INDEPENDENT_CHECKER_SOURCE_DIGEST,
    PRIMARY_CHECKER_SOURCE_DIGEST,
    SEARCH_SOURCE_DIGEST,
    SINGLE_EXPERIMENT_REPORT_TYPE,
    SingleSpiderExperimentConfig,
    SingleSpiderExperimentRun,
    build_single_spider_experiment_report,
    run_single_spider_experiment,
)


class Blind35ExperimentError(ValueError):
    """The committed blind-35 experiment binding is invalid."""


_REPOSITORY_ROOT: Final[Path] = Path(__file__).resolve().parents[2]
PREREGISTRATION_PATH: Final[Path] = (
    _REPOSITORY_ROOT
    / "benchmarks"
    / "prospective"
    / "spider_blind_35"
    / "preregistration.json"
)
PREREGISTRATION_COMMIT: Final[str] = (
    "47153ea7a64102057698fdd150f97be6c5f6916f"
)
PREREGISTRATION_DIGEST: Final[str] = (
    "sha256:5c0e177561474ce12a4b535452c52a2aca2e7525863ee42265027f0e37899122"
)
PREREGISTRATION_PAYLOAD_DIGEST: Final[str] = (
    "sha256:bc7592144d69ec1528f714ba20be76ddd006c22324867884398ab0b1763f00bc"
)
TARGET_INSTANCE_PAYLOAD_DIGEST: Final[str] = (
    "sha256:f39741f8c8b0c644c8628ba50a142b29d3c0915ef0c9904b09e8fd2340e74fd9"
)
BASE_COMMIT: Final[str] = "d7e91f34c2aaee3e36fc04837cd4f1fdcc41c802"
BASE_TREE: Final[str] = "49648673d2499f54d06bfbfd37f6449aed2700d1"
BLIND35_EXPERIMENT_ID: Final[str] = (
    "proofgraph.spiders.research.blind35-single/1"
)
BLIND35_CLASSIFICATION: Final[str] = "precommitted-outcome-hidden"
BLIND35_NODE_LIMIT: Final[int] = 100_000
BLIND35_REPORT_TYPE: Final[str] = "proofgraph.spider-research.blind35-report/1"

_DOCUMENT_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "acceptance",
        "authority_effect",
        "campaign",
        "config",
        "execution_boundary",
        "experiment_id",
        "larger_budget_requires_new_preregistration",
        "nonclaims",
        "preregistration_digest",
        "registered_before_target_execution",
        "schema_version",
        "source_snapshot",
        "target",
        "type",
    }
)
_ACCEPTANCE: Final[dict[str, object]] = {
    "checker_disagreement": "failed_inconclusive_non_authorizing",
    "execution_error": "failed_inconclusive_non_authorizing",
    "exhausted": "unresolved_non_authorizing",
    "found": "dual_checked_singleton_research_evidence",
    "malformed_output": "failed_inconclusive_non_authorizing",
    "negative_evidence_from_search": False,
    "node_limit": "unresolved_non_authorizing",
    "wall_time_overrun_or_external_timeout": (
        "failed_inconclusive_non_authorizing"
    ),
}
_CAMPAIGN: Final[dict[str, object]] = {
    "adaptive": False,
    "fallback_algorithms": [],
    "max_failures": 2,
    "max_steps": 2,
    "max_total_output_bytes": 32_768,
    "max_wall_time_ms": 10_000,
    "network_requests_allowed": 0,
    "proposal_count": 1,
    "retry_count": 0,
    "target_substitution_allowed": False,
    "tool_calls_allowed": 0,
}
_EXECUTION_BOUNDARY: Final[dict[str, object]] = {
    "ambient_runtime_content_frozen": False,
    "hard_timeout_enforced": False,
    "mode": "in_process_poc",
    "python_runtime_binding": "ambient_unfrozen",
    "repository_contents_withheld": False,
    "wall_time_enforcement": "post_execution_metered_no_preemption",
}
_NONCLAIMS: Final[dict[str, object]] = {
    "adaptive_result_claimed": False,
    "authoritative_status_created": False,
    "closure_created": False,
    "family_coverage_claimed": False,
    "formalization_claimed": False,
    "literature_status_refreshed": False,
    "literature_through_34_locally_replayed": False,
    "mathematical_novelty_claimed": False,
    "negative_result_created": False,
    "originality_claimed": False,
    "repository_withholding_claimed": False,
    "sandbox_isolation_claimed": False,
    "universal_claim_created": False,
}
_SOURCE_DIGESTS: Final[dict[str, str]] = {
    "proofgraph_spider_research/single_experiment.py": (
        "sha256:e008072914d281136a87c9d05d87a87f70f4d3852a9ac86bb38e4aa5bd188654"
    ),
    "proofgraph_spider_research/single_wire.py": (
        "sha256:075836e79326a763bc70cacde21b7f28053dc415f11801c78acab43fe411bfda"
    ),
    "proofgraph_spiders/graceful.py": PRIMARY_CHECKER_SOURCE_DIGEST,
    "proofgraph_spiders/independent.py": INDEPENDENT_CHECKER_SOURCE_DIGEST,
    "proofgraph_spiders/search.py": SEARCH_SOURCE_DIGEST,
}
_TARGET: Final[dict[str, object]] = {
    "arm_lengths": [2, 2, 5, 8, 9, 9],
    "edge_count": 35,
    "instance_payload_digest": TARGET_INSTANCE_PAYLOAD_DIGEST,
    "selection_basis": "human_selected_before_execution_from_35_edge_frontier",
    "target_search_executed_during_preregistration": False,
    "vertex_count": 36,
}
_GENERIC_REPORT_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "ambient_runtime_content_frozen",
        "authority_effect",
        "authoritative_status_created",
        "campaign_digest",
        "checker_identity_digest",
        "classification",
        "closure_created",
        "completed_steps",
        "configured_certificate_verification_paths",
        "config_payload_digest",
        "evidence",
        "execution_boundary",
        "experiment_id",
        "failed_steps",
        "independent_checker_source_digest",
        "instance_payload_digest",
        "mathematical_novelty_claimed",
        "negative_evidence_created",
        "node_limit",
        "nodes_visited",
        "observation_payload_digest",
        "originality_claimed",
        "outcome",
        "plan_payload_digest",
        "primary_checker_source_digest",
        "protocol_completed",
        "python_executable_digest",
        "python_implementation",
        "python_version",
        "repository_contents_withheld",
        "root_claim_digest",
        "schema_version",
        "search_source_digest",
        "statement_artifact_digest",
        "statement_payload_digest",
        "stop_reason",
        "type",
        "universal_claim_created",
        "verification_paths",
        "worker_identity_digest",
    }
)


@dataclass(frozen=True, slots=True)
class Blind35Preregistration:
    """Validated committed plan bytes and their generic experiment config."""

    payload: bytes
    config: SingleSpiderExperimentConfig
    preregistration_digest: str = PREREGISTRATION_DIGEST
    payload_digest: str = PREREGISTRATION_PAYLOAD_DIGEST
    commit: str = PREREGISTRATION_COMMIT

    def __post_init__(self) -> None:
        if type(self.payload) is not bytes:
            raise Blind35ExperimentError("blind-35 plan payload must be bytes")
        if type(self.config) is not SingleSpiderExperimentConfig:
            raise Blind35ExperimentError("blind-35 plan config has wrong type")
        if (
            sha256_digest(self.payload) != self.payload_digest
            or self.config != _expected_config()
            or self.preregistration_digest != PREREGISTRATION_DIGEST
            or self.payload_digest != PREREGISTRATION_PAYLOAD_DIGEST
            or self.commit != PREREGISTRATION_COMMIT
        ):
            raise Blind35ExperimentError("blind-35 plan identities changed")


def _expected_config() -> SingleSpiderExperimentConfig:
    return SingleSpiderExperimentConfig(
        experiment_id=BLIND35_EXPERIMENT_ID,
        classification=BLIND35_CLASSIFICATION,
        instance=SixArmSpiderInstance((2, 2, 5, 8, 9, 9)),
        node_limit=BLIND35_NODE_LIMIT,
    )


def _same_json(actual: object, expected: object) -> bool:
    try:
        return canonical_json_bytes(actual) == canonical_json_bytes(expected)
    except (TypeError, ValueError):
        return False


def load_blind35_preregistration(
    path: str | Path = PREREGISTRATION_PATH,
) -> Blind35Preregistration:
    """Load and fully revalidate the result-free committed plan."""

    try:
        payload = Path(path).read_bytes()
    except (OSError, TypeError, ValueError) as exc:
        raise Blind35ExperimentError(
            "blind-35 preregistration could not be read"
        ) from exc
    if not payload or len(payload) > 16_384:
        raise Blind35ExperimentError(
            "blind-35 preregistration exceeds its byte bound"
        )
    if sha256_digest(payload) != PREREGISTRATION_PAYLOAD_DIGEST:
        raise Blind35ExperimentError(
            "blind-35 preregistration payload digest changed"
        )
    if not payload.endswith(b"\n"):
        raise Blind35ExperimentError(
            "blind-35 preregistration must end in exactly one LF"
        )
    try:
        value = decode_canonical_object(
            payload[:-1],
            label="blind-35 preregistration",
        )
        require_exact_keys(
            value,
            _DOCUMENT_FIELDS,
            label="blind-35 preregistration",
        )
    except (TypeError, ValueError) as exc:
        raise Blind35ExperimentError(
            "blind-35 preregistration is not exact canonical JSON plus one LF"
        ) from exc
    if payload != canonical_json_bytes(value) + b"\n":
        raise Blind35ExperimentError(
            "blind-35 preregistration is not canonical plus one LF"
        )
    if (
        value.get("preregistration_digest") != PREREGISTRATION_DIGEST
        or record_digest(value, "preregistration_digest")
        != PREREGISTRATION_DIGEST
    ):
        raise Blind35ExperimentError(
            "blind-35 preregistration semantic digest changed"
        )

    fixed_values: dict[str, object] = {
        "acceptance": _ACCEPTANCE,
        "authority_effect": "none",
        "campaign": _CAMPAIGN,
        "execution_boundary": _EXECUTION_BOUNDARY,
        "experiment_id": BLIND35_EXPERIMENT_ID,
        "larger_budget_requires_new_preregistration": True,
        "nonclaims": _NONCLAIMS,
        "preregistration_digest": PREREGISTRATION_DIGEST,
        "registered_before_target_execution": True,
        "schema_version": 1,
        "target": _TARGET,
        "type": "proofgraph.spider-research.blind-preregistration/1",
    }
    if any(
        not _same_json(value.get(key), expected)
        for key, expected in fixed_values.items()
    ):
        raise Blind35ExperimentError(
            "blind-35 preregistration schema, campaign, or nonclaims changed"
        )

    expected_config = _expected_config()
    try:
        config = SingleSpiderExperimentConfig.from_dict(value["config"])
    except (KeyError, TypeError, ValueError) as exc:
        raise Blind35ExperimentError(
            "blind-35 preregistration config is invalid"
        ) from exc
    if config != expected_config or not _same_json(
        value["config"], expected_config.to_dict()
    ):
        raise Blind35ExperimentError(
            "blind-35 preregistration config changed"
        )
    if (
        config.instance.payload_digest != TARGET_INSTANCE_PAYLOAD_DIGEST
        or config.instance.edge_count != 35
        or config.instance.vertex_count != 36
    ):
        raise Blind35ExperimentError(
            "blind-35 preregistration target identity changed"
        )

    expected_snapshot = {
        "base_commit": BASE_COMMIT,
        "base_tree": BASE_TREE,
        "implementation_source_digests": _SOURCE_DIGESTS,
        "target_identity_occurrences_at_base": 0,
    }
    if not _same_json(value.get("source_snapshot"), expected_snapshot):
        raise Blind35ExperimentError(
            "blind-35 preregistration source snapshot changed"
        )
    for relative_path, expected_digest in _SOURCE_DIGESTS.items():
        source_path = _REPOSITORY_ROOT / "src" / relative_path
        try:
            source_payload = source_path.read_bytes()
        except OSError as exc:
            raise Blind35ExperimentError(
                f"blind-35 bound source is unreadable: {relative_path}"
            ) from exc
        if sha256_digest(source_payload) != expected_digest:
            raise Blind35ExperimentError(
                f"blind-35 bound source digest changed: {relative_path}"
            )

    return Blind35Preregistration(payload=payload, config=config)


def run_blind35(runtime_root: str | Path) -> SingleSpiderExperimentRun:
    """Run exactly one fresh invocation of the committed experiment.

    A pre-existing runtime is refused even when it is empty.  The generic
    campaign journal intentionally supports recovery, but this preregistration
    commits to zero retries: an ambiguous crash therefore leaves a runtime that
    cannot be reused by this entry point.
    """

    preregistration = load_blind35_preregistration()
    try:
        root = Path(runtime_root)
        resolved_root = root.resolve(strict=False)
        resolved_repository = _REPOSITORY_ROOT.resolve(strict=True)
        if (
            resolved_root == resolved_repository
            or resolved_repository in resolved_root.parents
            or resolved_root in resolved_repository.parents
        ):
            raise Blind35ExperimentError(
                "blind-35 runtime must be separate from the repository"
            )
        root.mkdir(parents=True, exist_ok=False)
    except Blind35ExperimentError:
        raise
    except (FileExistsError, OSError, RuntimeError, TypeError, ValueError) as exc:
        raise Blind35ExperimentError(
            "blind-35 requires a fresh, previously nonexistent runtime root"
        ) from exc
    try:
        run = run_single_spider_experiment(
            root,
            preregistration.config,
            plan_payload=preregistration.payload,
        )
    except Exception as exc:
        raise Blind35ExperimentError(
            "blind-35 execution failed or is ambiguous; the runtime must not "
            "be reused"
        ) from exc
    if type(run) is not SingleSpiderExperimentRun or run.worker_call_count != 1:
        raise Blind35ExperimentError(
            "blind-35 did not execute exactly one fresh worker call"
        )
    return run


def _require_digest_field(report: Mapping[str, Any], key: str) -> None:
    try:
        validate_digest(report[key])
    except (KeyError, TypeError, ValueError) as exc:
        raise Blind35ExperimentError(
            f"blind-35 generic report has invalid {key}"
        ) from exc


def _require_generic_report(
    report: object,
    preregistration: Blind35Preregistration,
) -> str:
    if type(report) is not dict:
        raise Blind35ExperimentError(
            "blind-35 generic report must be exactly an object"
        )
    try:
        require_exact_keys(
            report,
            _GENERIC_REPORT_FIELDS,
            label="blind-35 generic report",
        )
    except (TypeError, ValueError) as exc:
        raise Blind35ExperimentError(
            "blind-35 generic report fields changed"
        ) from exc

    config = preregistration.config
    fixed = {
        "ambient_runtime_content_frozen": False,
        "authority_effect": "none",
        "authoritative_status_created": False,
        "checker_identity_digest": config.checker_identity_digest(
            PREREGISTRATION_PAYLOAD_DIGEST
        ),
        "classification": BLIND35_CLASSIFICATION,
        "closure_created": False,
        "configured_certificate_verification_paths": ["independent", "primary"],
        "config_payload_digest": config.payload_digest,
        "execution_boundary": "in_process_poc",
        "experiment_id": BLIND35_EXPERIMENT_ID,
        "independent_checker_source_digest": INDEPENDENT_CHECKER_SOURCE_DIGEST,
        "instance_payload_digest": TARGET_INSTANCE_PAYLOAD_DIGEST,
        "mathematical_novelty_claimed": False,
        "negative_evidence_created": False,
        "node_limit": BLIND35_NODE_LIMIT,
        "originality_claimed": False,
        "plan_payload_digest": PREREGISTRATION_PAYLOAD_DIGEST,
        "primary_checker_source_digest": PRIMARY_CHECKER_SOURCE_DIGEST,
        "repository_contents_withheld": False,
        "schema_version": 1,
        "search_source_digest": SEARCH_SOURCE_DIGEST,
        "type": SINGLE_EXPERIMENT_REPORT_TYPE,
        "universal_claim_created": False,
        "worker_identity_digest": config.worker_identity_digest(
            PREREGISTRATION_PAYLOAD_DIGEST
        ),
    }
    if any(
        not _same_json(report.get(key), expected)
        for key, expected in fixed.items()
    ):
        raise Blind35ExperimentError(
            "blind-35 generic report differs from its preregistration"
        )
    for key in (
        "campaign_digest",
        "checker_identity_digest",
        "config_payload_digest",
        "instance_payload_digest",
        "plan_payload_digest",
        "python_executable_digest",
        "root_claim_digest",
        "search_source_digest",
        "statement_artifact_digest",
        "statement_payload_digest",
        "worker_identity_digest",
    ):
        _require_digest_field(report, key)
    if (
        type(report["completed_steps"]) is not int
        or not 0 <= report["completed_steps"] <= 2
        or type(report["failed_steps"]) is not int
        or not 0 <= report["failed_steps"] <= 2
        or type(report["python_implementation"]) is not str
        or not report["python_implementation"]
        or type(report["python_version"]) is not str
        or not report["python_version"]
        or type(report["stop_reason"]) is not str
        or not report["stop_reason"]
    ):
        raise Blind35ExperimentError(
            "blind-35 generic report has invalid runtime fields"
        )

    outcome = report["outcome"]
    if outcome == "found":
        evidence = report["evidence"]
        if type(evidence) is not dict or set(evidence) != {
            "certificate_artifact_digest",
            "certificate_payload_digest",
            "edge_digest",
        }:
            raise Blind35ExperimentError(
                "blind-35 found report lacks exact singleton evidence"
            )
        for key in evidence:
            try:
                validate_digest(evidence[key])
            except (TypeError, ValueError) as exc:
                raise Blind35ExperimentError(
                    "blind-35 found report has invalid evidence identity"
                ) from exc
        if (
            report["protocol_completed"] is not True
            or report["completed_steps"] != 1
            or report["failed_steps"] != 0
            or report["stop_reason"] != "no_actions"
            or report["verification_paths"] != ["independent", "primary"]
            or type(report["nodes_visited"]) is not int
            or not 1 <= report["nodes_visited"] <= BLIND35_NODE_LIMIT
        ):
            raise Blind35ExperimentError(
                "blind-35 found report does not satisfy its acceptance route"
            )
        _require_digest_field(report, "observation_payload_digest")
        return _ACCEPTANCE["found"]  # type: ignore[return-value]

    if outcome in {"node_limit", "exhausted"}:
        expected_nodes = (
            BLIND35_NODE_LIMIT if outcome == "node_limit" else report["nodes_visited"]
        )
        if (
            report["protocol_completed"] is not True
            or report["completed_steps"] != 1
            or report["failed_steps"] != 1
            or report["stop_reason"] != "no_actions"
            or report["evidence"] is not None
            or report["verification_paths"] != []
            or type(report["nodes_visited"]) is not int
            or not 1 <= report["nodes_visited"] <= BLIND35_NODE_LIMIT
            or report["nodes_visited"] != expected_nodes
        ):
            raise Blind35ExperimentError(
                "blind-35 inconclusive report does not satisfy its acceptance route"
            )
        _require_digest_field(report, "observation_payload_digest")
        return _ACCEPTANCE[outcome]  # type: ignore[return-value]

    if outcome == "failed_without_checked_observation":
        if (
            report["protocol_completed"] is not False
            or report["completed_steps"] != 1
            or report["failed_steps"] != 1
            or report["stop_reason"] != "no_actions"
            or report["evidence"] is not None
            or report["verification_paths"] != []
            or report["nodes_visited"] is not None
            or report["observation_payload_digest"] is not None
        ):
            raise Blind35ExperimentError(
                "blind-35 failed report is not fail-closed"
            )
        return "failed_inconclusive_non_authorizing"

    raise Blind35ExperimentError("blind-35 generic report outcome is unsupported")


def build_blind35_report(
    run: SingleSpiderExperimentRun,
    runtime_root: str | Path,
) -> dict[str, Any]:
    """Build a generic report and bind it back to the committed plan."""

    preregistration = load_blind35_preregistration()
    if getattr(run, "worker_call_count", None) != 1:
        raise Blind35ExperimentError(
            "blind-35 report requires exactly one fresh worker call"
        )
    generic = build_single_spider_experiment_report(run, runtime_root)
    interpretation = _require_generic_report(generic, preregistration)
    report = dict(generic)
    report.update(
        {
            "generic_report_type": SINGLE_EXPERIMENT_REPORT_TYPE,
            "larger_budget_requires_new_preregistration": True,
            "nonclaims": dict(_NONCLAIMS),
            "preregistered_acceptance": interpretation,
            "preregistration_commit": PREREGISTRATION_COMMIT,
            "preregistration_digest": PREREGISTRATION_DIGEST,
            "preregistration_payload_digest": PREREGISTRATION_PAYLOAD_DIGEST,
            "registered_before_target_execution": True,
            "type": BLIND35_REPORT_TYPE,
            "worker_call_count": 1,
        }
    )
    return report


def render_blind35_report(
    run: SingleSpiderExperimentRun,
    runtime_root: str | Path,
) -> bytes:
    """Render the preregistration-bound report as canonical JSON plus one LF."""

    return canonical_json_bytes(build_blind35_report(run, runtime_root)) + b"\n"


__all__ = [
    "BASE_COMMIT",
    "BASE_TREE",
    "BLIND35_CLASSIFICATION",
    "BLIND35_EXPERIMENT_ID",
    "BLIND35_NODE_LIMIT",
    "BLIND35_REPORT_TYPE",
    "Blind35ExperimentError",
    "Blind35Preregistration",
    "PREREGISTRATION_COMMIT",
    "PREREGISTRATION_DIGEST",
    "PREREGISTRATION_PATH",
    "PREREGISTRATION_PAYLOAD_DIGEST",
    "TARGET_INSTANCE_PAYLOAD_DIGEST",
    "build_blind35_report",
    "load_blind35_preregistration",
    "render_blind35_report",
    "run_blind35",
]
