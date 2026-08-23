"""Live Codex boundary for cubic 3-decomposition research stages.

This module deliberately reuses the inspected Spider deployment boundary and
the generic Codex executor.  Exploration emits both a structured candidate
certificate and a memo that binds its exact bytes.  Skepticism emits a
structured clear-or-blocked report over the exact proof-bearing inventory.
The live checker validates canonical bytes and provenance and dual-verifies
candidate semantics; downstream promotion repeats that semantic check before
using the exact bytes.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
import re
from typing import Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchOutputBlob,
    ResearchResourceBudget,
    ResearchSubmission,
    ResearchToolPolicy,
)
from proofgraph.storage import ContentAddressedStore
import proofgraph_graphs.models as graph_models_module
import proofgraph_research.codex_executor as codex_executor_module
from proofgraph_research.codex_executor import (
    CODEX_RUN_OBSERVATION_MEDIA_TYPE,
    CodexCliResearchExecutor,
    CodexRunObservation,
)
import proofgraph_research.codex_worker as codex_worker_module
from proofgraph_research.codex_worker import (
    CODEX_COMMAND_TOOL,
    CODEX_FILE_CHANGE_TOOL,
    CODEX_WEB_SEARCH_TOOL,
    CodexCliResearchWorker,
    CodexOutputRoleSpec,
)
from proofgraph_research.models import (
    ProposedResearchAction,
    RawResearchCheckOutcome,
    ResearchCheckVerdict,
)
import proofgraph_research.strategy as strategy_module
from proofgraph_research.strategy import (
    RESEARCH_STRATEGY_SELECTION_MEDIA_TYPE,
    RESEARCH_STRATEGY_SELECTION_TYPE,
    ResearchStrategyCapsule,
    ResearchStrategySelection,
    research_strategy_catalog_text,
)
from proofgraph_spider_research.end_to_end_codex import CODEX_ROLE_CONSTRUCTOR
import proofgraph_spider_research.end_to_end_live as live_module
from proofgraph_spider_research.end_to_end_live import (
    SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_PROFILE,
    SpiderLiveCodexBoundaryConfig,
    SpiderLiveCodexBoundaryManifest,
    SpiderLiveCodexExecutorFactory,
)

import proofgraph_cubic3dc.independent as cubic3dc_independent_module
from proofgraph_cubic3dc.independent import (
    verify_three_decomposition_independent,
)
import proofgraph_cubic3dc.models as cubic3dc_models_module
from proofgraph_cubic3dc.models import ThreeDecompositionCertificate
import proofgraph_cubic3dc.predicates as cubic3dc_primary_module
from proofgraph_cubic3dc.predicates import verify_three_decomposition
import proofgraph_cubic3dc_research.components as components_module
from proofgraph_cubic3dc_research.components import (
    CERTIFICATE_MEDIA_TYPE,
    EXPLORE_ACTION_KIND,
    SKEPTIC_ACTION_KIND,
    SKEPTIC_REPORT_MEDIA_TYPE,
    STAGE_MEMO_MEDIA_TYPE,
    build_stage_action,
    validate_cubic3dc_stage_inputs,
)
from proofgraph_cubic3dc_research.problem import (
    Cubic3DCProblemPackage,
    default_cubic3dc_problem_package,
)
import proofgraph_cubic3dc_research.wire as wire_module
from proofgraph_cubic3dc_research.wire import (
    CUBIC3DC_STAGE_MEMO_TYPE,
    CUBIC3DC_SKEPTIC_REPORT_TYPE,
    MAX_WIRE_BYTES,
    SKEPTIC_DISPOSITION_BLOCKED,
    SKEPTIC_DISPOSITION_CLEAR,
    STAGE_EXPLORATION,
    STAGE_SKEPTIC,
    Cubic3DCSkepticReport,
    Cubic3DCStageMemo,
    Cubic3DCStageRequest,
    hog_id_for_scope,
)


class Cubic3DCCodexBoundaryError(ValueError):
    """A cubic3dc live action, result, or deployment binding is malformed."""


CUBIC3DC_CODEX_PROMPT_PROFILE: Final[str] = (
    "proofgraph.cubic3dc.research/live-causal-stage-prompt@7"
)
CUBIC3DC_CODEX_IMPLEMENTATION_PROFILE: Final[str] = (
    "proofgraph.cubic3dc.research/live-codex-stage-implementation@7"
)
CUBIC3DC_CODEX_SOURCE_CLOSURE_PROFILE: Final[str] = (
    "proofgraph.cubic3dc.research/live-codex-source-closure@7"
)
CUBIC3DC_CODEX_OUTPUT_ROLE: Final[str] = "cubic3dc_stage_memo"
CUBIC3DC_CODEX_OUTPUT_PATH: Final[str] = "stage_memo.json"
CUBIC3DC_CODEX_CERTIFICATE_OUTPUT_ROLE: Final[str] = (
    "cubic3dc_certificate_candidate"
)
CUBIC3DC_CODEX_CERTIFICATE_OUTPUT_PATH: Final[str] = "certificate.json"
CUBIC3DC_CODEX_STRATEGY_OUTPUT_ROLE: Final[str] = "strategy_recipe_selection"
CUBIC3DC_CODEX_STRATEGY_OUTPUT_PATH: Final[str] = "strategy_selection.json"
CUBIC3DC_CODEX_SKEPTIC_OUTPUT_ROLE: Final[str] = "cubic3dc_skeptic_report"
CUBIC3DC_CODEX_SKEPTIC_OUTPUT_PATH: Final[str] = "skeptic_report.json"

CUBIC3DC_CODEX_MAX_WALL_TIME_MS: Final[int] = 2 * 60 * 60 * 1000
CUBIC3DC_CODEX_MAX_TOOL_CALLS: Final[int] = 4096
CUBIC3DC_CODEX_MAX_NETWORK_REQUESTS: Final[int] = 4096

_SUPPORTED_STAGE_ACTIONS: Final[dict[str, str]] = {
    STAGE_EXPLORATION: EXPLORE_ACTION_KIND,
    STAGE_SKEPTIC: SKEPTIC_ACTION_KIND,
}
_ALLOWED_TOOLS: Final[tuple[str, ...]] = tuple(
    sorted((CODEX_COMMAND_TOOL, CODEX_FILE_CHANGE_TOOL, CODEX_WEB_SEARCH_TOOL))
)
_MODEL = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.:/@+-]{0,127}\Z")


def _fail(message: str) -> None:
    raise Cubic3DCCodexBoundaryError(message)


def _source_digest(module: object) -> str:
    source_path = getattr(module, "__file__", None)
    if type(source_path) is not str:
        _fail("cubic3dc Codex source closure contains a non-file module")
    return sha256_digest(Path(source_path).read_bytes())


_SOURCE_CLOSURE_DIGEST: Final[str] = sha256_digest(
    canonical_json_bytes(
        {
            "codex_executor_source": _source_digest(codex_executor_module),
            "codex_worker_source": _source_digest(codex_worker_module),
            "components_source": _source_digest(components_module),
            "cubic3dc_independent_source": _source_digest(
                cubic3dc_independent_module
            ),
            "cubic3dc_models_source": _source_digest(cubic3dc_models_module),
            "cubic3dc_primary_source": _source_digest(cubic3dc_primary_module),
            "graph_models_source": _source_digest(graph_models_module),
            "live_boundary_source": _source_digest(live_module),
            "strategy_wire_source": _source_digest(strategy_module),
            "profile": CUBIC3DC_CODEX_SOURCE_CLOSURE_PROFILE,
            "stage_codex_source": sha256_digest(Path(__file__).read_bytes()),
            "wire_source": _source_digest(wire_module),
        }
    )
)


def _stage(stage: object) -> str:
    if type(stage) is not str or stage not in _SUPPORTED_STAGE_ACTIONS:
        _fail("cubic3dc Codex supports only exploration and skeptic stages")
    return stage


def _model(model: object) -> str:
    if type(model) is not str or _MODEL.fullmatch(model) is None:
        _fail("cubic3dc Codex model must be a bounded identifier")
    return model


def _problem_package(
    value: Cubic3DCProblemPackage | None = None,
) -> Cubic3DCProblemPackage:
    selected = default_cubic3dc_problem_package() if value is None else value
    if type(selected) is not Cubic3DCProblemPackage:
        _fail("cubic3dc Codex boundary requires an exact problem package")
    selected.__post_init__()
    return selected


def _boundary(
    *,
    boundary_manifest_digest: object,
    boundary_profile: object,
) -> tuple[str, str]:
    try:
        digest = validate_digest(boundary_manifest_digest)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise Cubic3DCCodexBoundaryError(
            "cubic3dc Codex boundary manifest digest is invalid"
        ) from exc
    expected = f"{SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_PROFILE}@{digest}"
    if type(boundary_profile) is not str or boundary_profile != expected:
        _fail("cubic3dc Codex boundary profile differs from its manifest digest")
    return digest, boundary_profile


def cubic3dc_codex_output_role_specs(
    stage: str,
) -> tuple[CodexOutputRoleSpec, ...]:
    """Return the required, role-sorted output contract for one live stage."""

    selected = _stage(stage)
    if selected == STAGE_EXPLORATION:
        specs = [
            CodexOutputRoleSpec(
                role=CUBIC3DC_CODEX_OUTPUT_ROLE,
                min_count=1,
                max_count=1,
                media_types=(STAGE_MEMO_MEDIA_TYPE,),
            ),
            CodexOutputRoleSpec(
                role=CUBIC3DC_CODEX_CERTIFICATE_OUTPUT_ROLE,
                min_count=1,
                max_count=1,
                media_types=(CERTIFICATE_MEDIA_TYPE,),
            ),
            CodexOutputRoleSpec(
                role=CUBIC3DC_CODEX_STRATEGY_OUTPUT_ROLE,
                min_count=1,
                max_count=1,
                media_types=(RESEARCH_STRATEGY_SELECTION_MEDIA_TYPE,),
            ),
        ]
    else:
        specs = [
            CodexOutputRoleSpec(
                role=CUBIC3DC_CODEX_SKEPTIC_OUTPUT_ROLE,
                min_count=1,
                max_count=1,
                media_types=(SKEPTIC_REPORT_MEDIA_TYPE,),
            )
        ]
    return tuple(sorted(specs, key=lambda item: item.role))


def cubic3dc_codex_implementation_identity(
    *,
    stage: str,
    model: str,
    boundary_manifest_digest: str,
    boundary_profile: str,
    problem_package: Cubic3DCProblemPackage | None = None,
) -> str:
    """Bind one injected worker identity to its exact live implementation."""

    selected = _stage(stage)
    selected_model = _model(model)
    package = _problem_package(problem_package)
    manifest_digest, profile = _boundary(
        boundary_manifest_digest=boundary_manifest_digest,
        boundary_profile=boundary_profile,
    )
    return sha256_digest(
        canonical_json_bytes(
            {
                "action_kind": _SUPPORTED_STAGE_ACTIONS[selected],
                "boundary_manifest_digest": manifest_digest,
                "boundary_profile": profile,
                "manifest_payload_digest": package.manifest_payload_digest,
                "model": selected_model,
                "output_paths": (
                    [
                        CUBIC3DC_CODEX_CERTIFICATE_OUTPUT_PATH,
                        CUBIC3DC_CODEX_OUTPUT_PATH,
                        CUBIC3DC_CODEX_STRATEGY_OUTPUT_PATH,
                    ]
                    if selected == STAGE_EXPLORATION
                    else [CUBIC3DC_CODEX_SKEPTIC_OUTPUT_PATH]
                ),
                "output_role_specs": [
                    item.to_dict()
                    for item in cubic3dc_codex_output_role_specs(selected)
                ],
                "output_wire_types": (
                    [
                        CUBIC3DC_STAGE_MEMO_TYPE,
                        RESEARCH_STRATEGY_SELECTION_TYPE,
                        "proofgraph.cubic3dc/ThreeDecompositionCertificate@1",
                    ]
                    if selected == STAGE_EXPLORATION
                    else [CUBIC3DC_SKEPTIC_REPORT_TYPE]
                ),
                "profile": CUBIC3DC_CODEX_IMPLEMENTATION_PROFILE,
                "prompt_profile": CUBIC3DC_CODEX_PROMPT_PROFILE,
                "problem_package_identity_digest": (
                    package.package_identity_digest
                ),
                "source_closure_digest": _SOURCE_CLOSURE_DIGEST,
                "stage": selected,
            }
        )
    )


def _budget(
    *,
    stage: str,
    max_wall_time_ms: int,
    max_tool_calls: int,
    max_network_requests: int,
) -> ResearchResourceBudget:
    if (
        type(max_wall_time_ms) is not int
        or not 1 <= max_wall_time_ms <= CUBIC3DC_CODEX_MAX_WALL_TIME_MS
    ):
        _fail("cubic3dc Codex wall-time budget is outside its bound")
    if (
        type(max_tool_calls) is not int
        or not 1 <= max_tool_calls <= CUBIC3DC_CODEX_MAX_TOOL_CALLS
    ):
        _fail("cubic3dc Codex tool-call budget is outside its bound")
    if (
        type(max_network_requests) is not int
        or not 1
        <= max_network_requests
        <= CUBIC3DC_CODEX_MAX_NETWORK_REQUESTS
    ):
        _fail("cubic3dc Codex network-request budget is outside its bound")
    selected = _stage(stage)
    return ResearchResourceBudget(
        # Model outputs plus the executor-owned CodexRunObservation.
        max_output_blobs=4 if selected == STAGE_EXPLORATION else 2,
        max_output_blob_bytes=1024 * 1024,
        max_total_output_bytes=(
            4 * 1024 * 1024
            if selected == STAGE_EXPLORATION
            else 2 * 1024 * 1024
        ),
        max_wall_time_ms=max_wall_time_ms,
        max_peak_memory_bytes=4 << 30,
        max_tool_calls=max_tool_calls,
        max_network_requests=max_network_requests,
    )


def _instruction(
    request: Cubic3DCStageRequest,
    *,
    model: str,
    problem_package: Cubic3DCProblemPackage | None = None,
) -> str:
    request.__post_init__()
    selected_model = _model(model)
    package = _problem_package(problem_package)
    if request.stage == STAGE_EXPLORATION:
        graph = package.graph_for_house_of_graphs_id(
            hog_id_for_scope(request.scope)
        )
        mathematical_task = (
            f"Investigate this exact {graph.vertex_count}-vertex "
            "cubic House of Graphs instance. "
            "Research the Hoffmann--Ostenhof 3-Decomposition conjecture and "
            "develop concrete, instance-specific routes to a spanning-tree / "
            "matching / cycle decomposition. Inspect the supplied canonical "
            "graph bytes, compute useful invariants, and record attempted or "
            "promising certificate constructions. Any reusable strategy "
            "capsules occur after the manifest and graph in "
            "ordered_input_digests[2:]. Treat them as non-authoritative method "
            "recipes: look up each recipe_id in the closed coordinator-owned "
            "catalog below, but independently re-check every conclusion for "
            "this graph. Capsule bytes contain no worker prose, parameters, "
            "source/result digests, or witness material.\n\n"
            f"{research_strategy_catalog_text()}"
        )
        output_contract = (
            "Create exactly three output files. First create "
            f"outputs/{CUBIC3DC_CODEX_CERTIFICATE_OUTPUT_PATH} with semantic "
            f"role {CUBIC3DC_CODEX_CERTIFICATE_OUTPUT_ROLE!r} and media type "
            f"{CERTIFICATE_MEDIA_TYPE!r}. It must be exactly one canonical "
            "ThreeDecompositionCertificate JSON value with precisely the fields "
            "edge_colors, edge_order, graph_payload_digest, and schema_version. "
            "Serialize it as UTF-8 with no trailing newline, sorted keys, "
            "separators ',' and ':', and ensure_ascii=False. "
            "Set graph_payload_digest to ordered_input_digests[1], edge_order to "
            "'simple-graph-lexicographic-edges-g-r-b-v1', schema_version to 1, "
            "and set edge_colors to a JSON array with one element per graph edge "
            "in canonical edge order (exactly "
            f"{len(graph.edges)} elements for this graph). Each "
            "element must be exactly one of the one-character strings 'G', 'R', "
            "or 'B'. edge_colors must never be a compact JSON string such as "
            "\"GRBG...\". If a search routine represents its colors as a compact "
            "string, convert it with list(colors) before constructing the record. "
            "The candidate must actually decompose the exact graph: G must be a "
            "spanning tree, R a vertex-disjoint union of cycles, and B a matching. "
            "Before hashing, parse certificate.json back and require "
            "type(parsed_certificate['edge_colors']) is list, its length equals "
            "len(graph['edges']), and every element is a one-character G/R/B "
            "string. After that local type/length check, hash the final exact "
            "certificate bytes with SHA-256. "
            f"Then create outputs/{CUBIC3DC_CODEX_OUTPUT_PATH} with semantic role "
            f"{CUBIC3DC_CODEX_OUTPUT_ROLE!r} and media type "
            f"{STAGE_MEMO_MEDIA_TYPE!r}. Set "
            "candidate_certificate_payload_digest in the memo to that exact "
            "certificate digest in sha256:<lowercase hex> form. Do not rewrite "
            "certificate.json after computing the digest. Finally create "
            f"outputs/{CUBIC3DC_CODEX_STRATEGY_OUTPUT_PATH} with semantic role "
            f"{CUBIC3DC_CODEX_STRATEGY_OUTPUT_ROLE!r} and media type "
            f"{RESEARCH_STRATEGY_SELECTION_MEDIA_TYPE!r}. Select exactly one "
            "recipe_id from the closed coordinator-owned catalog printed above. "
            "The selection must contain no prose, arbitrary parameters, arrays, "
            "graph or result identifiers, certificate bytes, edge-color "
            "sequence, or sha256 digest. Record any free-form method discussion "
            "only in the quarantined stage memo; it will not be consumed by "
            "later exploration nodes."
        )
        record_contract = (
            "The stage memo must be exactly one canonical Cubic3DCStageMemo "
            "JSON value: UTF-8, no trailing newline, keys sorted, separators "
            "',' and ':', and ensure_ascii=False. Construct it from the parsed "
            "inputs/target.bin request: copy stage, scope, subject_claim_digest, "
            "and ordered_input_digests unchanged; set request_payload_digest to "
            "SHA-256 of the exact target bytes in sha256:<lowercase hex> form; "
            "set result_kind to 'exploration-memo', type to "
            f"{CUBIC3DC_STAGE_MEMO_TYPE!r}, schema_version to 2, and "
            "candidate_certificate_payload_digest to the SHA-256 of the exact "
            "outputs/certificate.json bytes; set authority_effect to 'none', "
            "and authoritative_status_created, closure_created, and "
            "universal_claim_created all to false. Set body to exactly one "
            "nonempty JSON string containing the complete mathematical research "
            "memo; body must not be a JSON object or array. Before hashing, "
            "parse stage_memo.json back and assert "
            "isinstance(parsed_memo['body'], str); its UTF-8 encoding must be at "
            "most 262144 bytes. The recipe selection must be exactly one "
            "canonical ResearchStrategySelection JSON value with precisely the "
            "fields arbitrary_parameters_included, authoritative_status_created, "
            "authority_effect, closure_created, recipe_id, schema_version, type, "
            "and witness_material_included. Set type to "
            f"{RESEARCH_STRATEGY_SELECTION_TYPE!r}, schema_version to 1, "
            "authority_effect to 'none', closure_created and "
            "authoritative_status_created to false, and both "
            "arbitrary_parameters_included and witness_material_included to "
            "false. recipe_id must be exactly one identifier from the printed "
            "catalog. No additional field is permitted. The coordinator will "
            "translate that identifier to fixed recipe text; it will never copy "
            "worker-authored memo prose into a consumable strategy capsule."
        )
    else:
        mathematical_task = (
            "Act as a mathematical skeptic for the three exact-instance leaf "
            "artifacts and their assembly. You are supplied the frozen "
            "manifest, three exploration memos, the three exact graph "
            "payloads, three G/R/B certificates, the Lean base archive, the "
            "three generated leaf sources/goals/observations/receipts, and "
            "the assembly source/goal/observation, in exactly that grouped "
            "order in ordered_input_digests. Inspect the actual bytes. Check "
            "that every decomposition has the intended spanning-tree, "
            "matching, and 2-regular/cycle semantics; check that generated "
            "Lean statements match those finite claims and that the assembly "
            "uses all three leaves; identify cross-splices, unchecked "
            "assumptions, and any gap between the finite certificates and the "
            "campaign claim."
        )
        output_contract = (
            f"Create exactly outputs/{CUBIC3DC_CODEX_SKEPTIC_OUTPUT_PATH} with "
            f"semantic role {CUBIC3DC_CODEX_SKEPTIC_OUTPUT_ROLE!r} and media "
            f"type {SKEPTIC_REPORT_MEDIA_TYPE!r}. Do not create stage_memo.json, "
            "certificate.json, or any other deliverable."
        )
        record_contract = (
            "The skeptic report must be exactly one canonical "
            "Cubic3DCSkepticReport JSON value with precisely the fields "
            "authoritative_status_created, authority_effect, blocking_issues, "
            "body, closure_created, disposition, ordered_input_digests, "
            "request_payload_digest, schema_version, subject_claim_digest, "
            "type, and universal_claim_created. Serialize it as UTF-8 with no "
            "trailing newline, sorted keys, separators ',' and ':', and "
            "ensure_ascii=False. Construct it from the parsed inputs/target.bin "
            "request: copy subject_claim_digest and ordered_input_digests "
            "unchanged; set request_payload_digest to SHA-256 of the exact "
            "target bytes in sha256:<lowercase hex> form; set type to "
            f"{CUBIC3DC_SKEPTIC_REPORT_TYPE!r} and schema_version to 1; set "
            "authority_effect to 'none', and authoritative_status_created, "
            "closure_created, and universal_claim_created all to false. Set "
            f"disposition to {SKEPTIC_DISPOSITION_CLEAR!r} if and only if there "
            "are zero unresolved issues, with blocking_issues set to []. Set "
            f"disposition to {SKEPTIC_DISPOSITION_BLOCKED!r} if and only if "
            "there is at least one unresolved issue, and put each distinct "
            "blocking issue in blocking_issues (at most 32 nonempty strings, "
            "each at most 4096 UTF-8 bytes). Treat any unchecked assumption, "
            "semantic mismatch, cross-splice, or gap that could invalidate the "
            "campaign claim as unresolved; do not silently downgrade it to a "
            "comment. Set body to exactly one nonempty JSON string containing "
            "the complete skeptical analysis; body must not be a JSON object "
            "or array. Before hashing, parse skeptic_report.json back and assert "
            "isinstance(parsed_report['body'], str); its UTF-8 encoding must be "
            "at most 262144 bytes. A structurally "
            "valid blocked report is accepted and prevents certification."
        )
    return (
        f"{CUBIC3DC_CODEX_PROMPT_PROFILE}\n"
        f"Configured model identity: {selected_model}\n"
        f"Exact stage: {request.stage}; exact scope: {request.scope}.\n\n"
        f"{mathematical_task}\n\n"
        "Internet research is enabled. Use hosted web search and networked "
        "commands when useful; cite URLs in the output and distinguish external "
        "claims from your deductions. The supplied target and contexts remain "
        "the only digest-bound campaign inputs.\n\n"
        "Read inputs/target.bin as UTF-8 JSON. It is the exact canonical "
        "Cubic3DCStageRequest. Read control/request.json to locate every "
        "digest-named context file, and inspect those context bytes directly. "
        "Do substantive mathematical research before writing the result.\n\n"
        f"{output_contract} {record_contract} A safe way to obtain exact bytes "
        "is Python json.dumps(record, ensure_ascii=False, sort_keys=True, "
        "separators=(',', ':')).encode('utf-8'). Return no other deliverable. "
        "The exact input inventory and any exploration candidate are checked "
        "independently; the model output itself creates no proof authority."
    )


def build_cubic3dc_codex_stage_action(
    *,
    adapter_id: str,
    frontier_digest: str,
    request: Cubic3DCStageRequest,
    model: str,
    boundary_manifest_digest: str,
    boundary_profile: str,
    max_wall_time_ms: int = 60 * 60 * 1000,
    max_tool_calls: int = 256,
    max_network_requests: int = 256,
    problem_package: Cubic3DCProblemPackage | None = None,
) -> ProposedResearchAction:
    """Build an exact exploration or skeptic action for the live boundary."""

    if type(request) is not Cubic3DCStageRequest:
        _fail("cubic3dc Codex action requires an exact stage request")
    selected = _stage(request.stage)
    package = _problem_package(problem_package)
    implementation = cubic3dc_codex_implementation_identity(
        stage=selected,
        model=model,
        boundary_manifest_digest=boundary_manifest_digest,
        boundary_profile=boundary_profile,
        problem_package=package,
    )
    sandbox_digest = sha256_digest(
        canonical_json_bytes(
            {
                "allowed_tools": list(_ALLOWED_TOOLS),
                "boundary_manifest_digest": boundary_manifest_digest,
                "profile": "proofgraph.cubic3dc.research/live-codex-tools@1",
                "stage": selected,
            }
        )
    )
    return build_stage_action(
        adapter_id=adapter_id,
        frontier_digest=frontier_digest,
        request=request,
        implementation_identity_digest=implementation,
        instruction=_instruction(
            request, model=model, problem_package=package
        ),
        budget=_budget(
            stage=selected,
            max_wall_time_ms=max_wall_time_ms,
            max_tool_calls=max_tool_calls,
            max_network_requests=max_network_requests,
        ),
        tool_policy=ResearchToolPolicy(
            sandbox_policy_digest=sandbox_digest,
            allowed_tool_ids=_ALLOWED_TOOLS,
        ),
        network_policy=ResearchNetworkPolicy(mode="unrestricted"),
        problem_package=package,
    )


def _invalid(reason: str) -> RawResearchCheckOutcome:
    return RawResearchCheckOutcome(
        ResearchCheckVerdict.INVALID_CANDIDATE,
        (),
        (reason,),
    )


def _inconclusive(
    observation_output: ResearchOutputBlob,
    reason: str,
) -> RawResearchCheckOutcome:
    return RawResearchCheckOutcome(
        ResearchCheckVerdict.INCONCLUSIVE,
        (observation_output.payload_digest,),
        (reason,),
    )


def _exact_inputs(
    action: ProposedResearchAction,
    resolved_inputs: Mapping[str, bytes],
) -> dict[str, bytes]:
    if not isinstance(resolved_inputs, Mapping):
        _fail("cubic3dc Codex resolved inputs must be a mapping")
    required = {
        action.envelope.target_digest,
        *action.envelope.context_digests,
    }
    if set(resolved_inputs) != required:
        _fail("cubic3dc Codex resolved inputs differ from the envelope")
    result = dict(resolved_inputs)
    for digest, payload in result.items():
        if type(payload) is not bytes or sha256_digest(payload) != digest:
            _fail("cubic3dc Codex resolved input bytes differ from their digest")
    return result


def _canonical_request_for_action(
    action: ProposedResearchAction,
    inputs: Mapping[str, bytes],
    *,
    model: str,
    boundary_manifest_digest: str,
    boundary_profile: str,
    problem_package: Cubic3DCProblemPackage | None = None,
) -> tuple[Cubic3DCStageRequest, ProposedResearchAction]:
    package = _problem_package(problem_package)
    try:
        request = Cubic3DCStageRequest.from_bytes(
            inputs[action.envelope.target_digest]
        )
        _stage(request.stage)
        budget = action.envelope.budget
        expected = build_cubic3dc_codex_stage_action(
            adapter_id=action.binding.adapter_id,
            frontier_digest=action.envelope.frontier_digest,
            request=request,
            model=model,
            boundary_manifest_digest=boundary_manifest_digest,
            boundary_profile=boundary_profile,
            max_wall_time_ms=budget.max_wall_time_ms,
            max_tool_calls=budget.max_tool_calls,
            max_network_requests=budget.max_network_requests,
            problem_package=package,
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise Cubic3DCCodexBoundaryError(
            "cubic3dc Codex target is not a canonical supported task"
        ) from exc
    if (
        action.binding != expected.binding
        or action.envelope != expected.envelope
        or action.new_input_blobs not in ((), expected.new_input_blobs)
    ):
        _fail("cubic3dc Codex action differs from its canonical task binding")
    return request, expected


def _stage_output_contract(
    stage: str,
) -> tuple[tuple[str, str, str], ...]:
    """Return output path, semantic role, and media type in path order."""

    selected = _stage(stage)
    if selected == STAGE_EXPLORATION:
        items = [
            (
                f"outputs/{CUBIC3DC_CODEX_OUTPUT_PATH}",
                CUBIC3DC_CODEX_OUTPUT_ROLE,
                STAGE_MEMO_MEDIA_TYPE,
            ),
            (
                f"outputs/{CUBIC3DC_CODEX_CERTIFICATE_OUTPUT_PATH}",
                CUBIC3DC_CODEX_CERTIFICATE_OUTPUT_ROLE,
                CERTIFICATE_MEDIA_TYPE,
            ),
            (
                f"outputs/{CUBIC3DC_CODEX_STRATEGY_OUTPUT_PATH}",
                CUBIC3DC_CODEX_STRATEGY_OUTPUT_ROLE,
                RESEARCH_STRATEGY_SELECTION_MEDIA_TYPE,
            ),
        ]
    else:
        items = [
            (
                f"outputs/{CUBIC3DC_CODEX_SKEPTIC_OUTPUT_PATH}",
                CUBIC3DC_CODEX_SKEPTIC_OUTPUT_ROLE,
                SKEPTIC_REPORT_MEDIA_TYPE,
            )
        ]
    return tuple(sorted(items))


class Cubic3DCCodexStageChecker:
    """Check causal stage outputs and exact Codex run provenance."""

    interface_version = "research.checker/1"

    def __init__(
        self,
        action: ProposedResearchAction,
        *,
        model: str,
        boundary_manifest_digest: str,
        boundary_profile: str,
        problem_package: Cubic3DCProblemPackage | None = None,
    ) -> None:
        if type(action) is not ProposedResearchAction:
            _fail("cubic3dc Codex checker action has another type")
        action.__post_init__()
        self.action = action
        self.problem_package = _problem_package(problem_package)
        self.model = _model(model)
        self.boundary_manifest_digest, self.boundary_profile = _boundary(
            boundary_manifest_digest=boundary_manifest_digest,
            boundary_profile=boundary_profile,
        )
        self.capability = action.binding.checker_capability

    def check(
        self,
        envelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome:
        try:
            if envelope != self.action.envelope:
                _fail("cubic3dc Codex checker received another envelope")
            if type(submission) is not ResearchSubmission:
                _fail("cubic3dc Codex submission has another type")
            submission.require_for(envelope)
            inputs = _exact_inputs(self.action, resolved_inputs)
            request, expected = _canonical_request_for_action(
                self.action,
                inputs,
                model=self.model,
                boundary_manifest_digest=self.boundary_manifest_digest,
                boundary_profile=self.boundary_profile,
                problem_package=self.problem_package,
            )
            validate_cubic3dc_stage_inputs(
                request, inputs, problem_package=self.problem_package
            )
            if (
                submission.worker_identity_digest
                != expected.binding.worker_identity_digest
            ):
                _fail("cubic3dc Codex submission worker binding changed")

            observation_indexes = tuple(
                index
                for index, output in enumerate(submission.outputs)
                if output.media_type == CODEX_RUN_OBSERVATION_MEDIA_TYPE
            )
            if observation_indexes != (len(submission.outputs) - 1,):
                _fail("cubic3dc Codex observation must occur exactly once and last")
            observation_output = submission.outputs[-1]
            observation = CodexRunObservation.from_bytes(
                observation_output.payload
            )
            if (
                observation.action_digest != expected.binding.action_digest
                or observation.node_envelope_digest != envelope.payload_digest
                or observation.worker_identity_digest
                != expected.binding.worker_identity_digest
                or observation.worker_identity_digest
                != submission.worker_identity_digest
                or observation.checker_identity_digest
                != expected.binding.checker_identity_digest
            ):
                _fail("cubic3dc Codex observation binding changed")

            output_artifacts = tuple(
                item
                for item in observation.retained_artifacts
                if item.path.startswith("outputs/")
            )
            if observation.status != "succeeded":
                if (
                    len(submission.outputs) != 1
                    or observation.submission_mode
                    != "observation_only_worker_failure"
                    or observation.declared_output_digests
                    or output_artifacts
                    or observation.telemetry.output_files != 0
                    or observation.telemetry.output_bytes != 0
                ):
                    _fail("cubic3dc Codex failed observation has another shape")
                return _inconclusive(
                    observation_output,
                    "cubic3dc-codex-run-failed-inconclusive",
                )

            if (
                observation.submission_mode
                not in {
                    "declared_outputs_and_observation",
                    "observation_only_output_budget",
                    "observation_only_resource_budget",
                }
            ):
                _fail("cubic3dc Codex successful observation mode changed")
            contract = _stage_output_contract(request.stage)
            if len(output_artifacts) != len(contract):
                _fail("cubic3dc Codex retained output count changed")
            retained_by_path = {item.path: item for item in output_artifacts}
            if len(retained_by_path) != len(output_artifacts):
                _fail("cubic3dc Codex retained output paths are not unique")
            retained_in_path_order = []
            for path, role, media_type in contract:
                retained = retained_by_path.get(path)
                if (
                    retained is None
                    or retained.role != role
                    or retained.media_type != media_type
                    or not 0 < retained.size_bytes <= MAX_WIRE_BYTES
                ):
                    _fail("cubic3dc Codex retained output contract changed")
                retained_in_path_order.append(retained)
            expected_declared_digests = tuple(
                item.payload_digest for item in retained_in_path_order
            )
            if (
                observation.declared_output_digests
                != expected_declared_digests
                or observation.telemetry.output_files != len(contract)
                or observation.telemetry.output_bytes
                != sum(item.size_bytes for item in retained_in_path_order)
            ):
                _fail("cubic3dc Codex output telemetry or digest inventory changed")
            model_indexes = tuple(
                index
                for index, argument in enumerate(observation.invocation_argv)
                if argument == "--model"
            )
            if (
                len(model_indexes) != 1
                or model_indexes[0] + 1 >= len(observation.invocation_argv)
                or observation.invocation_argv[model_indexes[0] + 1]
                != self.model
            ):
                _fail("cubic3dc Codex observation model binding changed")
            if observation.submission_mode != "declared_outputs_and_observation":
                if len(submission.outputs) != 1:
                    _fail("cubic3dc Codex omitted-output submission has another shape")
                return _inconclusive(
                    observation_output,
                    "cubic3dc-codex-run-output-omitted-inconclusive",
                )
            model_outputs = submission.outputs[:-1]
            if len(model_outputs) != len(contract):
                _fail("cubic3dc Codex successful submission output count changed")
            outputs_by_media = {item.media_type: item for item in model_outputs}
            if len(outputs_by_media) != len(model_outputs):
                _fail("cubic3dc Codex model output media types are not unique")
            if tuple(item.payload_digest for item in model_outputs) != (
                observation.declared_output_digests
            ):
                _fail("cubic3dc Codex declared output order changed")
            for retained in retained_in_path_order:
                output = outputs_by_media.get(retained.media_type)
                if (
                    output is None
                    or output.payload_digest != retained.payload_digest
                    or output.size_bytes != retained.size_bytes
                ):
                    _fail("cubic3dc Codex retained and submitted bytes differ")

            if request.stage == STAGE_EXPLORATION:
                memo_output = outputs_by_media.get(STAGE_MEMO_MEDIA_TYPE)
                if memo_output is None:
                    _fail("cubic3dc Codex stage memo output is missing")
                memo = Cubic3DCStageMemo.from_bytes(memo_output.payload)
                memo.require_for(request)
                certificate_output = outputs_by_media.get(CERTIFICATE_MEDIA_TYPE)
                if certificate_output is None:
                    _fail("cubic3dc Codex exploration candidate is missing")
                certificate = ThreeDecompositionCertificate.from_bytes(
                    certificate_output.payload
                )
                strategy_output = outputs_by_media.get(
                    RESEARCH_STRATEGY_SELECTION_MEDIA_TYPE
                )
                if strategy_output is None:
                    _fail("cubic3dc Codex strategy recipe selection is missing")
                strategy = ResearchStrategySelection.from_bytes(
                    strategy_output.payload
                )
                graph_digest = request.ordered_input_digests[1]
                if (
                    memo.candidate_certificate_payload_digest
                    != certificate_output.payload_digest
                    or certificate.graph_payload_digest != graph_digest
                ):
                    _fail("cubic3dc Codex candidate causal binding changed")
                graph = self.problem_package.graph_for_house_of_graphs_id(
                    hog_id_for_scope(request.scope)
                )
                if graph.to_bytes() != inputs[graph_digest]:
                    _fail("cubic3dc Codex candidate graph package changed")
                if (
                    not verify_three_decomposition(graph, certificate)
                    or not verify_three_decomposition_independent(
                        graph, certificate
                    )
                ):
                    _fail("cubic3dc Codex candidate failed dual semantics")
                if not ResearchStrategyCapsule.from_selection(strategy).accepts(
                    domain_pack_and_version="proofgraph.cubic3dc@1",
                    problem_family="cubic-3-decomposition",
                    tags=("connected", "cubic", "finite", "simple"),
                    size=graph.vertex_count,
                ):
                    _fail("cubic3dc Codex strategy recipe is inapplicable to its source")
            else:
                report_output = outputs_by_media.get(SKEPTIC_REPORT_MEDIA_TYPE)
                if report_output is None:
                    _fail("cubic3dc Codex skeptic report output is missing")
                report = Cubic3DCSkepticReport.from_bytes(report_output.payload)
                report.require_for(request)
                # A blocked report is a valid skeptical result.  This boundary
                # authenticates its exact disposition and inventory; the final
                # audit is responsible for preventing blocked certification.

        except Exception:
            return _invalid("cubic3dc-codex-stage-output-invalid")
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.VALID_CANDIDATE,
            tuple(sorted(item.payload_digest for item in submission.outputs)),
            ("cubic3dc-codex-stage-output-bound",),
        )


class Cubic3DCLiveCodexExecutorFactory(SpiderLiveCodexExecutorFactory):
    """Recover an exact cubic3dc task from CAS and compose the shared worker."""

    __slots__ = ("problem_package",)

    def __init__(
        self,
        config: SpiderLiveCodexBoundaryConfig,
        *,
        expected_boundary_profile: str,
        campaign_digest: str | None = None,
        runtime_activity_path: Path | None = None,
        problem_package: Cubic3DCProblemPackage | None = None,
    ) -> None:
        super().__init__(
            config,
            expected_boundary_profile=expected_boundary_profile,
            campaign_digest=campaign_digest,
            runtime_activity_path=runtime_activity_path,
        )
        self.problem_package = _problem_package(problem_package)

    @staticmethod
    def _request_for_action(
        action: ProposedResearchAction,
        inputs: Mapping[str, bytes],
        *,
        model: str,
        boundary_manifest_digest: str,
        boundary_profile: str,
        problem_package: Cubic3DCProblemPackage | None = None,
    ) -> Cubic3DCStageRequest:
        exact_inputs = _exact_inputs(action, inputs)
        request, _expected = _canonical_request_for_action(
            action,
            exact_inputs,
            model=model,
            boundary_manifest_digest=boundary_manifest_digest,
            boundary_profile=boundary_profile,
            problem_package=problem_package,
        )
        return request

    def __call__(
        self,
        action: ProposedResearchAction,
        store: ContentAddressedStore,
    ) -> CodexCliResearchExecutor:
        if type(action) is not ProposedResearchAction:
            _fail("cubic3dc live factory action has another type")
        action.__post_init__()
        if not isinstance(store, ContentAddressedStore):
            _fail("cubic3dc live factory requires a content-addressed store")
        self._require_current_boundary()
        self._install_manifest(store)
        inputs = self._store_inputs(action, store)
        request = self._request_for_action(
            action,
            inputs,
            model=self.manifest.model,
            boundary_manifest_digest=self.manifest.payload_digest,
            boundary_profile=self.manifest.boundary_profile,
            problem_package=self.problem_package,
        )

        # Preserve every inspected deployment setting.  Only the semantic
        # output role differs from the existing constructor configuration.
        constructor_config = self.config.worker_config_for_role(
            CODEX_ROLE_CONSTRUCTOR
        )
        worker_config = replace(
            constructor_config,
            output_role_specs=cubic3dc_codex_output_role_specs(request.stage),
        )
        if not worker_config.internet_access:
            _fail("cubic3dc live worker unexpectedly lost internet access")
        worker = CodexCliResearchWorker(
            worker_config,
            environment={},
            progress_sink=self._progress_sink(action),
        )
        checker = Cubic3DCCodexStageChecker(
            action,
            model=self.manifest.model,
            boundary_manifest_digest=self.manifest.payload_digest,
            boundary_profile=self.manifest.boundary_profile,
            problem_package=self.problem_package,
        )
        return CodexCliResearchExecutor(
            worker,
            worker_identity_digest=action.binding.worker_identity_digest,
            store=store,
            checkers={action.binding.checker_identity_digest: checker},
        )


def boundary_fields(
    manifest: SpiderLiveCodexBoundaryManifest,
) -> tuple[str, str, str]:
    """Return the model, manifest digest, and profile for action construction."""

    if type(manifest) is not SpiderLiveCodexBoundaryManifest:
        _fail("cubic3dc Codex boundary fields require an exact manifest")
    manifest.__post_init__()
    if SpiderLiveCodexBoundaryManifest.from_bytes(manifest.to_bytes()) != manifest:
        _fail("cubic3dc Codex boundary manifest is not canonical")
    return manifest.model, manifest.payload_digest, manifest.boundary_profile


__all__ = [
    "CUBIC3DC_CODEX_IMPLEMENTATION_PROFILE",
    "CUBIC3DC_CODEX_MAX_NETWORK_REQUESTS",
    "CUBIC3DC_CODEX_MAX_TOOL_CALLS",
    "CUBIC3DC_CODEX_MAX_WALL_TIME_MS",
    "CUBIC3DC_CODEX_CERTIFICATE_OUTPUT_PATH",
    "CUBIC3DC_CODEX_CERTIFICATE_OUTPUT_ROLE",
    "CUBIC3DC_CODEX_OUTPUT_PATH",
    "CUBIC3DC_CODEX_OUTPUT_ROLE",
    "CUBIC3DC_CODEX_PROMPT_PROFILE",
    "CUBIC3DC_CODEX_SKEPTIC_OUTPUT_PATH",
    "CUBIC3DC_CODEX_SKEPTIC_OUTPUT_ROLE",
    "CUBIC3DC_CODEX_STRATEGY_OUTPUT_PATH",
    "CUBIC3DC_CODEX_STRATEGY_OUTPUT_ROLE",
    "Cubic3DCCodexBoundaryError",
    "Cubic3DCCodexStageChecker",
    "Cubic3DCLiveCodexExecutorFactory",
    "SpiderLiveCodexBoundaryConfig",
    "boundary_fields",
    "build_cubic3dc_codex_stage_action",
    "cubic3dc_codex_implementation_identity",
    "cubic3dc_codex_output_role_specs",
]
