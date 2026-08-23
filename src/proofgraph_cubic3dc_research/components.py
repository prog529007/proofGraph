"""Checked action components for the exact cubic 3DC research POC.

The opaque memo stages validate routing and byte bindings only.  Certificate
promotion is stronger: its submitted certificate is replayed through both
Python semantic checkers.  The aggregate audit accepts only the real ordered
Lean leaf receipts and the passing assembly observation.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Final, Protocol

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchOutputBlob,
    ResearchResourceBudget,
    ResearchSubmission,
    ResearchToolPolicy,
)
from proofgraph.storage import ContentAddressedStore
from proofgraph_graphs.models import SimpleGraph
from proofgraph_research.models import (
    ProposedResearchAction,
    RawResearchCheckOutcome,
    ResearchActionBinding,
    ResearchCheckVerdict,
)
from proofgraph_research.strategy import ResearchStrategyCapsule

import proofgraph_cubic3dc.independent as independent_module
import proofgraph_cubic3dc.predicates as primary_module
from proofgraph_cubic3dc.independent import verify_three_decomposition_independent
from proofgraph_cubic3dc.models import ThreeDecompositionCertificate
from proofgraph_cubic3dc.predicates import verify_three_decomposition

from .lean import (
    CUBIC3DC_ASSEMBLY_GOAL_KIND,
    CUBIC3DC_LEAF_GOAL_KIND,
    Cubic3DCCheckedLeafReceipt,
    Cubic3DCLeanGoal,
    Cubic3DCLeanObservation,
)
from .problem import (
    Cubic3DCProblemPackage,
    default_cubic3dc_problem_package,
)

from .wire import (
    CAMPAIGN_SCOPE,
    MAX_WIRE_BYTES,
    MEMO_STAGES,
    SKEPTIC_DISPOSITION_BLOCKED,
    STAGE_ASSEMBLY,
    STAGE_CERTIFICATE_FALLBACK,
    STAGE_CERTIFICATE_PROMOTION,
    STAGE_EXPLORATION,
    STAGE_LEAF_CHECK_PLACEHOLDER,
    STAGE_LEAF_FORMALIZATION,
    STAGE_SKEPTIC,
    Cubic3DCFinalAuditReport,
    Cubic3DCFinalAuditRequest,
    Cubic3DCSkepticReport,
    Cubic3DCStageMemo,
    Cubic3DCStageRequest,
    hog_id_for_scope,
    scope_for_hog_id,
)


class Cubic3DCResearchComponentError(ValueError):
    """A cubic 3DC action, worker, checker, or resolved input is malformed."""


EXPLORE_ACTION_KIND: Final[str] = "explore-cubic3dc-instance"
PROMOTE_ACTION_KIND: Final[str] = "promote-cubic3dc-certificate"
FIND_FALLBACK_ACTION_KIND: Final[str] = "find-cubic3dc-certificate-fallback"
FORMALIZE_ACTION_KIND: Final[str] = "formalize-cubic3dc-leaf"
LEAF_CHECK_PLACEHOLDER_ACTION_KIND: Final[str] = "prepare-cubic3dc-leaf-check"
ASSEMBLY_ACTION_KIND: Final[str] = "assemble-cubic3dc-candidate"
SKEPTIC_ACTION_KIND: Final[str] = "skeptic-cubic3dc-candidate"
FINAL_AUDIT_ACTION_KIND: Final[str] = "audit-cubic3dc-poc"

_ACTION_KIND_BY_STAGE: Final[Mapping[str, str]] = {
    STAGE_EXPLORATION: EXPLORE_ACTION_KIND,
    STAGE_CERTIFICATE_PROMOTION: PROMOTE_ACTION_KIND,
    STAGE_CERTIFICATE_FALLBACK: FIND_FALLBACK_ACTION_KIND,
    STAGE_LEAF_FORMALIZATION: FORMALIZE_ACTION_KIND,
    STAGE_LEAF_CHECK_PLACEHOLDER: LEAF_CHECK_PLACEHOLDER_ACTION_KIND,
    STAGE_ASSEMBLY: ASSEMBLY_ACTION_KIND,
    STAGE_SKEPTIC: SKEPTIC_ACTION_KIND,
}
_STAGE_BY_ACTION_KIND: Final[Mapping[str, str]] = {
    action_kind: stage for stage, action_kind in _ACTION_KIND_BY_STAGE.items()
}
ACTION_KINDS: Final[frozenset[str]] = frozenset(
    {*_STAGE_BY_ACTION_KIND, FINAL_AUDIT_ACTION_KIND}
)
MEMO_ACTION_KINDS: Final[frozenset[str]] = frozenset(
    _ACTION_KIND_BY_STAGE[stage] for stage in MEMO_STAGES
)

_CAPABILITY_BY_ACTION_KIND: Final[Mapping[str, str]] = {
    EXPLORE_ACTION_KIND: "check-cubic3dc-exploration-handoff",
    PROMOTE_ACTION_KIND: "check-cubic3dc-certificate-promotion-exact",
    FIND_FALLBACK_ACTION_KIND: "check-cubic3dc-certificate-fallback-dual",
    FORMALIZE_ACTION_KIND: "check-cubic3dc-leaf-candidate-binding",
    LEAF_CHECK_PLACEHOLDER_ACTION_KIND: "check-cubic3dc-leaf-check-handoff",
    ASSEMBLY_ACTION_KIND: "check-cubic3dc-assembly-binding",
    SKEPTIC_ACTION_KIND: "check-cubic3dc-skeptic-report",
    FINAL_AUDIT_ACTION_KIND: "check-cubic3dc-aggregate-poc",
}
_STRATEGY_VERSION_BY_ACTION_KIND: Final[Mapping[str, int]] = {
    EXPLORE_ACTION_KIND: 4,
    PROMOTE_ACTION_KIND: 1,
    FIND_FALLBACK_ACTION_KIND: 1,
    FORMALIZE_ACTION_KIND: 2,
    LEAF_CHECK_PLACEHOLDER_ACTION_KIND: 2,
    ASSEMBLY_ACTION_KIND: 2,
    SKEPTIC_ACTION_KIND: 2,
    FINAL_AUDIT_ACTION_KIND: 2,
}

STAGE_REQUEST_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.cubic3dc-stage-request+json"
)
STAGE_MEMO_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.cubic3dc-stage-memo+json"
)
SKEPTIC_REPORT_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.cubic3dc-skeptic-report+json"
)
CERTIFICATE_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.cubic3dc-certificate+json"
)
FINAL_AUDIT_REQUEST_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.cubic3dc-final-audit-request+json"
)
FINAL_AUDIT_REPORT_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.cubic3dc-final-audit+json"
)

_STRATEGY_DOMAIN: Final[str] = "proofgraph.cubic3dc@1"
_STRATEGY_FAMILY: Final[str] = "cubic-3-decomposition"
_STRATEGY_TAGS: Final[tuple[str, ...]] = (
    "connected",
    "cubic",
    "finite",
    "simple",
)


def _source_digest(path: str) -> str:
    return sha256_digest(Path(path).read_bytes())


_CHECKER_CLOSURE_DIGEST: Final[str] = sha256_digest(
    canonical_json_bytes(
        {
            "component_source": _source_digest(__file__),
            "independent_source": _source_digest(independent_module.__file__),
            "primary_source": _source_digest(primary_module.__file__),
            "wire_source": _source_digest(
                str(Path(__file__).with_name("wire.py"))
            ),
        }
    )
)


class StageBodyProducer(Protocol):
    def __call__(
        self,
        request: Cubic3DCStageRequest,
        resolved_inputs: Mapping[str, bytes],
    ) -> str: ...


class CertificateFinder(Protocol):
    def __call__(
        self, graph: SimpleGraph
    ) -> ThreeDecompositionCertificate | None: ...


def _fail(message: str) -> None:
    raise Cubic3DCResearchComponentError(message)


def _digest(value: object, *, label: str) -> str:
    if type(value) is not str:
        _fail(f"{label} must be a canonical digest")
    try:
        return validate_digest(value)
    except (TypeError, ValueError) as exc:
        raise Cubic3DCResearchComponentError(
            f"{label} must be a canonical digest"
        ) from exc


def _action_kind(value: object) -> str:
    if type(value) is not str or value not in ACTION_KINDS:
        _fail("cubic 3DC component action kind is unsupported")
    return value


def _stage_action_kind(stage: str) -> str:
    try:
        return _ACTION_KIND_BY_STAGE[stage]
    except (KeyError, TypeError) as exc:
        raise Cubic3DCResearchComponentError(
            "cubic 3DC request stage has no action kind"
        ) from exc


def _implementation_digest(value: object) -> str:
    return _digest(value, label="component implementation identity")


def _problem_package(
    value: Cubic3DCProblemPackage | None = None,
) -> Cubic3DCProblemPackage:
    selected = default_cubic3dc_problem_package() if value is None else value
    if type(selected) is not Cubic3DCProblemPackage:
        _fail("cubic 3DC component requires an exact problem package")
    selected.__post_init__()
    return selected


def cubic3dc_worker_identity(
    action_kind: str,
    implementation_identity_digest: str | None = None,
    *,
    problem_package: Cubic3DCProblemPackage | None = None,
) -> str:
    selected = _action_kind(action_kind)
    package = _problem_package(problem_package)
    if selected in {PROMOTE_ACTION_KIND, FINAL_AUDIT_ACTION_KIND}:
        if implementation_identity_digest is not None:
            _fail("static cubic 3DC worker does not accept an injected implementation")
        implementation = _CHECKER_CLOSURE_DIGEST
        worker_profile = (
            "proofgraph.cubic3dc.research/static-certificate-promotion-worker@1"
            if selected == PROMOTE_ACTION_KIND
            else "proofgraph.cubic3dc.research/static-audit-worker@1"
        )
    else:
        implementation = _implementation_digest(implementation_identity_digest)
        worker_profile = "proofgraph.cubic3dc.research/injected-worker@1"
    return sha256_digest(
        canonical_json_bytes(
            {
                "action_kind": selected,
                "component_closure_digest": _CHECKER_CLOSURE_DIGEST,
                "implementation_identity_digest": implementation,
                "manifest_payload_digest": package.manifest_payload_digest,
                "problem_package_identity_digest": (
                    package.package_identity_digest
                ),
                "profile": worker_profile,
            }
        )
    )


def cubic3dc_checker_identity(
    action_kind: str,
    worker_identity_digest: str,
    *,
    problem_package: Cubic3DCProblemPackage | None = None,
) -> str:
    selected = _action_kind(action_kind)
    package = _problem_package(problem_package)
    worker = _digest(worker_identity_digest, label="checked worker identity")
    return sha256_digest(
        canonical_json_bytes(
            {
                "action_kind": selected,
                "capability": _CAPABILITY_BY_ACTION_KIND[selected],
                "component_closure_digest": _CHECKER_CLOSURE_DIGEST,
                "manifest_payload_digest": package.manifest_payload_digest,
                "problem_package_identity_digest": (
                    package.package_identity_digest
                ),
                "profile": "proofgraph.cubic3dc.research/checker@1",
                "worker_identity_digest": worker,
            }
        )
    )


def _sandbox_policy_digest(action_kind: str) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "action_kind": _action_kind(action_kind),
                "network": "caller-selected",
                "profile": "proofgraph.cubic3dc.research/action-sandbox@1",
                "tools": "caller-selected",
            }
        )
    )


def _default_budget(action_kind: str) -> ResearchResourceBudget:
    # A live exploration publishes its memo and the exact certificate bytes it
    # binds.  Every later stage emits one artifact.
    output_count = 2 if action_kind == EXPLORE_ACTION_KIND else 1
    return ResearchResourceBudget(
        max_output_blobs=output_count,
        max_output_blob_bytes=MAX_WIRE_BYTES,
        max_total_output_bytes=output_count * MAX_WIRE_BYTES,
        max_wall_time_ms=60_000,
        max_peak_memory_bytes=1 << 30,
        max_tool_calls=0,
        max_network_requests=0,
    )


def _exact_inputs(
    envelope: ResearchNodeEnvelope, resolved_inputs: Mapping[str, bytes]
) -> dict[str, bytes]:
    if type(envelope) is not ResearchNodeEnvelope:
        _fail("cubic 3DC component envelope has wrong type")
    envelope.__post_init__()
    required = {envelope.target_digest, *envelope.context_digests}
    if not isinstance(resolved_inputs, Mapping) or set(resolved_inputs) != required:
        _fail("cubic 3DC component inputs differ from its exact envelope")
    result = dict(resolved_inputs)
    for digest_value, payload in result.items():
        if type(payload) is not bytes or sha256_digest(payload) != digest_value:
            _fail("cubic 3DC component input bytes differ from their digest")
    return result


def _require_problem_manifest(
    problem_package: Cubic3DCProblemPackage, payload: bytes
) -> None:
    if payload != problem_package.manifest_payload:
        _fail("cubic 3DC component resolved another instance manifest")


def _require_problem_graph(
    problem_package: Cubic3DCProblemPackage,
    scope: str,
    payload: bytes,
) -> SimpleGraph:
    observed = SimpleGraph.from_bytes(payload)
    try:
        expected = problem_package.graph_for_house_of_graphs_id(
            hog_id_for_scope(scope)
        )
    except (KeyError, ValueError) as exc:
        raise Cubic3DCResearchComponentError(
            "cubic 3DC component scope is outside its problem package"
        ) from exc
    if observed != expected or observed.to_bytes() != payload:
        _fail("cubic 3DC component resolved another exact graph")
    return observed


def _require_memo(
    payload: bytes,
    *,
    stage: str,
    scope: str,
    ordered_inputs: tuple[str, ...] | None = None,
    subject_claim_digest: str | None = None,
) -> Cubic3DCStageMemo:
    memo = Cubic3DCStageMemo.from_bytes(payload)
    bound_request = Cubic3DCStageRequest(
        stage=memo.stage,
        scope=memo.scope,
        subject_claim_digest=memo.subject_claim_digest,
        ordered_input_digests=memo.ordered_input_digests,
    )
    memo.require_for(bound_request)
    if memo.stage != stage or memo.scope != scope:
        _fail("cubic 3DC memo is cross-spliced across stage or scope")
    if ordered_inputs is not None and memo.ordered_input_digests != ordered_inputs:
        _fail("cubic 3DC memo is cross-spliced across semantic inputs")
    if (
        subject_claim_digest is not None
        and memo.subject_claim_digest != subject_claim_digest
    ):
        _fail("cubic 3DC memo is cross-spliced across subject claims")
    return memo


def _require_canonical_certificate(
    graph: SimpleGraph, payload: bytes
) -> ThreeDecompositionCertificate:
    certificate = ThreeDecompositionCertificate.from_bytes(payload)
    if certificate.to_bytes() != payload:
        _fail("cubic 3DC certificate is not canonical")
    if certificate.graph_payload_digest != graph.payload_digest:
        _fail("cubic 3DC certificate names another graph")
    return certificate


def _dual_verify(graph: SimpleGraph, payload: bytes) -> ThreeDecompositionCertificate:
    certificate = _require_canonical_certificate(graph, payload)
    primary_valid = verify_three_decomposition(graph, certificate)
    independent_valid = verify_three_decomposition_independent(graph, certificate)
    if not primary_valid or not independent_valid:
        _fail("cubic 3DC certificate failed dual semantic replay")
    return certificate


def _require_memo_certificate_handoff(
    memo: Cubic3DCStageMemo, certificate_payload_digest: str
) -> None:
    """Require causal identity when exploration published a certificate.

    A null binding is the explicit deterministic-fallback route.  Once an
    exploration memo names candidate bytes, every proof-bearing downstream
    stage must use those exact bytes rather than merely another valid witness.
    """

    selected = _digest(
        certificate_payload_digest, label="causal certificate handoff"
    )
    candidate = memo.candidate_certificate_payload_digest
    if candidate is not None and candidate != selected:
        _fail("cubic 3DC exploration candidate was replaced downstream")


def _validate_stage_inputs(
    request: Cubic3DCStageRequest,
    inputs: Mapping[str, bytes],
    problem_package: Cubic3DCProblemPackage,
) -> None:
    request.__post_init__()
    ordered = request.ordered_input_digests
    if request.stage == STAGE_EXPLORATION:
        manifest_digest, graph_digest, *strategy_digests = ordered
        _require_problem_manifest(problem_package, inputs[manifest_digest])
        graph = _require_problem_graph(
            problem_package, request.scope, inputs[graph_digest]
        )
        for strategy_digest in strategy_digests:
            capsule = ResearchStrategyCapsule.from_bytes(inputs[strategy_digest])
            if not capsule.accepts(
                domain_pack_and_version=_STRATEGY_DOMAIN,
                problem_family=_STRATEGY_FAMILY,
                tags=_STRATEGY_TAGS,
                size=graph.vertex_count,
            ):
                _fail("cubic 3DC exploration received an inapplicable strategy capsule")
        return
    if request.stage == STAGE_CERTIFICATE_PROMOTION:
        manifest_digest, graph_digest, memo_digest, candidate_digest = ordered
        _require_problem_manifest(problem_package, inputs[manifest_digest])
        graph = _require_problem_graph(
            problem_package, request.scope, inputs[graph_digest]
        )
        memo = _require_memo(
            inputs[memo_digest],
            stage=STAGE_EXPLORATION,
            scope=request.scope,
            subject_claim_digest=request.subject_claim_digest,
        )
        if memo.ordered_input_digests[:2] != (manifest_digest, graph_digest):
            _fail("cubic 3DC promotion memo names another base graph")
        if memo.candidate_certificate_payload_digest != candidate_digest:
            _fail("cubic 3DC promotion candidate differs from exploration memo")
        _require_canonical_certificate(graph, inputs[candidate_digest])
        return
    if request.stage == STAGE_CERTIFICATE_FALLBACK:
        manifest_digest, graph_digest, memo_digest = ordered
        _require_problem_manifest(problem_package, inputs[manifest_digest])
        _require_problem_graph(
            problem_package, request.scope, inputs[graph_digest]
        )
        memo = _require_memo(
            inputs[memo_digest],
            stage=STAGE_EXPLORATION,
            scope=request.scope,
            subject_claim_digest=request.subject_claim_digest,
        )
        if memo.ordered_input_digests[:2] != (manifest_digest, graph_digest):
            _fail("cubic 3DC fallback memo names another base graph")
        if memo.candidate_certificate_payload_digest is not None:
            _fail("cubic 3DC finder fallback requires a null candidate binding")
        return
    if request.stage == STAGE_LEAF_FORMALIZATION:
        graph_digest, certificate_digest, memo_digest = ordered
        graph = _require_problem_graph(
            problem_package, request.scope, inputs[graph_digest]
        )
        _dual_verify(graph, inputs[certificate_digest])
        memo = _require_memo(
            inputs[memo_digest],
            stage=STAGE_EXPLORATION,
            scope=request.scope,
            subject_claim_digest=request.subject_claim_digest,
        )
        _require_memo_certificate_handoff(memo, certificate_digest)
        return
    if request.stage == STAGE_LEAF_CHECK_PLACEHOLDER:
        _require_memo(
            inputs[ordered[0]],
            stage=STAGE_LEAF_FORMALIZATION,
            scope=request.scope,
            subject_claim_digest=request.subject_claim_digest,
        )
        return
    if request.stage == STAGE_ASSEMBLY:
        for house_of_graphs_id, digest_value in zip(
            problem_package.house_of_graphs_ids, ordered, strict=True
        ):
            _require_memo(
                inputs[digest_value],
                stage=STAGE_LEAF_CHECK_PLACEHOLDER,
                scope=scope_for_hog_id(house_of_graphs_id),
            )
        return
    if request.stage == STAGE_SKEPTIC:
        manifest_digest = ordered[0]
        exploration_digests = ordered[1:4]
        graph_digests = ordered[4:7]
        certificate_digests = ordered[7:10]
        base_project_digest = ordered[10]
        leaf_source_digests = ordered[11:14]
        leaf_goal_digests = ordered[14:17]
        leaf_observation_digests = ordered[17:20]
        leaf_receipt_digests = ordered[20:23]
        assembly_source_digest = ordered[23]
        assembly_goal_digest = ordered[24]
        assembly_observation_digest = ordered[25]

        _require_problem_manifest(problem_package, inputs[manifest_digest])
        for index, house_of_graphs_id in enumerate(
            problem_package.house_of_graphs_ids
        ):
            scope = scope_for_hog_id(house_of_graphs_id)
            graph = _require_problem_graph(
                problem_package, scope, inputs[graph_digests[index]]
            )
            memo = _require_memo(
                inputs[exploration_digests[index]],
                stage=STAGE_EXPLORATION,
                scope=scope,
            )
            if memo.ordered_input_digests[:2] != (
                manifest_digest,
                graph_digests[index],
            ):
                _fail("cubic 3DC skeptic memo names another base graph")
            _require_memo_certificate_handoff(
                memo, certificate_digests[index]
            )
            _dual_verify(graph, inputs[certificate_digests[index]])
            goal = Cubic3DCLeanGoal.from_bytes(inputs[leaf_goal_digests[index]])
            observation = Cubic3DCLeanObservation.from_bytes(
                inputs[leaf_observation_digests[index]]
            )
            receipt = Cubic3DCCheckedLeafReceipt.from_bytes(
                inputs[leaf_receipt_digests[index]]
            )
            receipt.require_for(goal, observation)
            if (
                goal.goal_kind != CUBIC3DC_LEAF_GOAL_KIND
                or goal.problem_package_identity_digest
                != problem_package.package_identity_digest
                or goal.house_of_graphs_id != house_of_graphs_id
                or goal.task_claim_digest != memo.subject_claim_digest
                or goal.certificate_payload_digest
                != certificate_digests[index]
                or goal.candidate_source_payload_digest
                != leaf_source_digests[index]
                or goal.base_project_payload_digest != base_project_digest
            ):
                _fail("cubic 3DC skeptic leaf proof inventory changed")
        assembly_goal = Cubic3DCLeanGoal.from_bytes(inputs[assembly_goal_digest])
        assembly = Cubic3DCLeanObservation.from_bytes(
            inputs[assembly_observation_digest]
        )
        assembly.require_for(assembly_goal)
        if (
            assembly_goal.goal_kind != CUBIC3DC_ASSEMBLY_GOAL_KIND
            or assembly_goal.problem_package_identity_digest
            != problem_package.package_identity_digest
            or assembly_goal.task_claim_digest != request.subject_claim_digest
            or assembly_goal.candidate_source_payload_digest
            != assembly_source_digest
            or assembly_goal.base_project_payload_digest != base_project_digest
            or assembly_goal.support_source_payload_digests
            != leaf_source_digests
            or assembly_goal.support_goal_payload_digests != leaf_goal_digests
            or assembly_goal.support_observation_payload_digests
            != leaf_observation_digests
            or assembly_goal.support_receipt_payload_digests
            != leaf_receipt_digests
            or assembly.result != "pass"
            or assembly.raw_exit_status != "succeeded"
            or assembly.raw_exit_code != 0
        ):
            _fail("cubic 3DC skeptic assembly observation did not pass")
        return
    _fail("cubic 3DC stage input validation missed a stage")


def validate_cubic3dc_stage_inputs(
    request: Cubic3DCStageRequest,
    inputs: Mapping[str, bytes],
    *,
    problem_package: Cubic3DCProblemPackage | None = None,
) -> None:
    """Replay the exact semantic input inventory for one stage request."""

    if type(request) is not Cubic3DCStageRequest:
        _fail("cubic 3DC stage validation request has wrong type")
    if not isinstance(inputs, Mapping):
        _fail("cubic 3DC stage validation inputs have wrong type")
    required = set(request.ordered_input_digests)
    if not required.issubset(inputs):
        _fail("cubic 3DC stage validation lacks semantic input bytes")
    for digest_value in required:
        payload = inputs[digest_value]
        if type(payload) is not bytes or sha256_digest(payload) != digest_value:
            _fail("cubic 3DC stage validation input bytes changed")
    _validate_stage_inputs(request, inputs, _problem_package(problem_package))


def _stage_request(
    envelope: ResearchNodeEnvelope,
    inputs: Mapping[str, bytes],
    *,
    action_kind: str,
    problem_package: Cubic3DCProblemPackage | None = None,
) -> Cubic3DCStageRequest:
    package = _problem_package(problem_package)
    request = Cubic3DCStageRequest.from_bytes(inputs[envelope.target_digest])
    if _stage_action_kind(request.stage) != action_kind:
        _fail("cubic 3DC action kind differs from its request stage")
    if envelope.context_digests != tuple(sorted(request.ordered_input_digests)):
        _fail("cubic 3DC action contexts differ from its request")
    _validate_stage_inputs(request, inputs, package)
    return request


def _audit_report(
    envelope: ResearchNodeEnvelope,
    inputs: Mapping[str, bytes],
    problem_package: Cubic3DCProblemPackage,
) -> Cubic3DCFinalAuditReport:
    request = Cubic3DCFinalAuditRequest.from_bytes(inputs[envelope.target_digest])
    if envelope.context_digests != request.context_digests:
        _fail("cubic 3DC audit contexts differ from its request")
    _require_problem_manifest(
        problem_package, inputs[request.manifest_payload_digest]
    )

    leaf_goals: list[Cubic3DCLeanGoal] = []
    for index, house_of_graphs_id in enumerate(
        problem_package.house_of_graphs_ids
    ):
        scope = scope_for_hog_id(house_of_graphs_id)
        graph = problem_package.graph_for_house_of_graphs_id(
            house_of_graphs_id
        )
        memo = _require_memo(
            inputs[request.exploration_memo_digests[index]],
            stage=STAGE_EXPLORATION,
            scope=scope,
        )
        if memo.ordered_input_digests[:2] != (
            request.manifest_payload_digest,
            graph.payload_digest,
        ):
            _fail("cubic 3DC audit memo names another base graph")
        _require_memo_certificate_handoff(
            memo, request.certificate_payload_digests[index]
        )
        _dual_verify(graph, inputs[request.certificate_payload_digests[index]])
        goal = Cubic3DCLeanGoal.from_bytes(
            inputs[request.leaf_goal_payload_digests[index]]
        )
        observation = Cubic3DCLeanObservation.from_bytes(
            inputs[request.leaf_observation_payload_digests[index]]
        )
        receipt = Cubic3DCCheckedLeafReceipt.from_bytes(
            inputs[request.leaf_receipt_payload_digests[index]]
        )
        receipt.require_for(goal, observation)
        if (
            goal.goal_kind != CUBIC3DC_LEAF_GOAL_KIND
            or goal.problem_package_identity_digest
            != problem_package.package_identity_digest
            or goal.house_of_graphs_id != house_of_graphs_id
            or goal.task_claim_digest != memo.subject_claim_digest
            or goal.certificate_payload_digest
            != request.certificate_payload_digests[index]
        ):
            _fail("cubic 3DC audit leaf goal order changed")
        leaf_goals.append(goal)

    assembly_goal = Cubic3DCLeanGoal.from_bytes(
        inputs[request.assembly_goal_payload_digest]
    )
    assembly_observation = Cubic3DCLeanObservation.from_bytes(
        inputs[request.assembly_observation_payload_digest]
    )
    assembly_observation.require_for(assembly_goal)
    if (
        assembly_goal.goal_kind != CUBIC3DC_ASSEMBLY_GOAL_KIND
        or assembly_goal.problem_package_identity_digest
        != problem_package.package_identity_digest
        or assembly_goal.task_claim_digest != request.subject_claim_digest
        or len({item.base_project_payload_digest for item in leaf_goals}) != 1
        or assembly_goal.base_project_payload_digest
        != leaf_goals[0].base_project_payload_digest
        or assembly_observation.result != "pass"
        or assembly_observation.raw_exit_status != "succeeded"
        or assembly_observation.raw_exit_code != 0
        or assembly_goal.support_goal_payload_digests
        != request.leaf_goal_payload_digests
        or assembly_goal.support_source_payload_digests
        != tuple(item.candidate_source_payload_digest for item in leaf_goals)
        or assembly_goal.support_observation_payload_digests
        != request.leaf_observation_payload_digests
        or assembly_goal.support_receipt_payload_digests
        != request.leaf_receipt_payload_digests
    ):
        _fail("cubic 3DC audit assembly chain changed or did not pass")
    skeptic_request = Cubic3DCStageRequest(
        stage=STAGE_SKEPTIC,
        scope=CAMPAIGN_SCOPE,
        subject_claim_digest=request.subject_claim_digest,
        ordered_input_digests=(
            request.manifest_payload_digest,
            *request.exploration_memo_digests,
            *(
                problem_package.graph_for_house_of_graphs_id(
                    house_of_graphs_id
                ).payload_digest
                for house_of_graphs_id in problem_package.house_of_graphs_ids
            ),
            *request.certificate_payload_digests,
            leaf_goals[0].base_project_payload_digest,
            *(item.candidate_source_payload_digest for item in leaf_goals),
            *request.leaf_goal_payload_digests,
            *request.leaf_observation_payload_digests,
            *request.leaf_receipt_payload_digests,
            assembly_goal.candidate_source_payload_digest,
            request.assembly_goal_payload_digest,
            request.assembly_observation_payload_digest,
        ),
    )
    skeptic_report = Cubic3DCSkepticReport.from_bytes(
        inputs[request.skeptic_report_payload_digest]
    )
    skeptic_report.require_for(skeptic_request)
    report = Cubic3DCFinalAuditReport(
        request_payload_digest=request.payload_digest,
        checked_input_digests=request.ordered_input_digests,
        skeptic_disposition=skeptic_report.disposition,
    )
    report.require_for(request, skeptic_report)
    return report


def _build_action(
    *,
    adapter_id: str,
    frontier_digest: str,
    action_kind: str,
    target_payload: bytes,
    target_media_type: str,
    scope: str,
    context_digests: tuple[str, ...],
    instruction: str,
    worker_identity_digest: str,
    checker_identity_digest: str,
    budget: ResearchResourceBudget | None = None,
    tool_policy: ResearchToolPolicy | None = None,
    network_policy: ResearchNetworkPolicy | None = None,
) -> ProposedResearchAction:
    selected = _action_kind(action_kind)
    _digest(frontier_digest, label="cubic 3DC action frontier")
    target_digest = sha256_digest(target_payload)
    if (
        type(context_digests) is not tuple
        or context_digests != tuple(sorted(set(context_digests)))
    ):
        _fail("cubic 3DC action contexts must be sorted and duplicate-free")
    for index, digest_value in enumerate(context_digests):
        _digest(digest_value, label=f"cubic 3DC action context[{index}]")
    selected_budget = _default_budget(selected) if budget is None else budget
    selected_tools = (
        ResearchToolPolicy(_sandbox_policy_digest(selected))
        if tool_policy is None
        else tool_policy
    )
    selected_network = (
        ResearchNetworkPolicy() if network_policy is None else network_policy
    )
    envelope = ResearchNodeEnvelope(
        node_id=f"cubic3dc-{selected}-{scope}-{target_digest[7:17]}",
        frontier_digest=frontier_digest,
        target_digest=target_digest,
        context_digests=context_digests,
        instruction=instruction,
        budget=selected_budget,
        tool_policy=selected_tools,
        network_policy=selected_network,
    )
    binding = ResearchActionBinding(
        node_envelope_digest=envelope.payload_digest,
        adapter_id=adapter_id,
        action_kind=selected,
        strategy_id=(
            f"{selected}-v{_STRATEGY_VERSION_BY_ACTION_KIND[selected]}"
        ),
        worker_identity_digest=worker_identity_digest,
        checker_capability=_CAPABILITY_BY_ACTION_KIND[selected],
        checker_identity_digest=checker_identity_digest,
    ).with_digest()
    blob = ResearchOutputBlob.capture(target_media_type, target_payload)
    return ProposedResearchAction(binding, envelope, (blob,))


def _validate_request_binding(
    request: Cubic3DCStageRequest,
    problem_package: Cubic3DCProblemPackage,
) -> None:
    """Reject a syntactically valid request bound to another package."""

    ordered = request.ordered_input_digests
    if request.scope != CAMPAIGN_SCOPE:
        house_of_graphs_id = hog_id_for_scope(request.scope)
        if house_of_graphs_id not in problem_package.house_of_graphs_ids:
            _fail("cubic 3DC request scope is outside its problem package")
        graph_digest = problem_package.graph_for_house_of_graphs_id(
            house_of_graphs_id
        ).payload_digest
        graph_index = 1 if request.stage in {
            STAGE_EXPLORATION,
            STAGE_CERTIFICATE_PROMOTION,
            STAGE_CERTIFICATE_FALLBACK,
        } else 0 if request.stage == STAGE_LEAF_FORMALIZATION else None
        if graph_index is not None and ordered[graph_index] != graph_digest:
            _fail("cubic 3DC request names another package graph")
    if request.stage in {
        STAGE_EXPLORATION,
        STAGE_CERTIFICATE_PROMOTION,
        STAGE_CERTIFICATE_FALLBACK,
    } and ordered[0] != problem_package.manifest_payload_digest:
        _fail("cubic 3DC request names another package manifest")
    if request.stage == STAGE_ASSEMBLY and len(ordered) != len(
        problem_package.house_of_graphs_ids
    ):
        _fail("cubic 3DC assembly request changed package arity")
    if request.stage == STAGE_SKEPTIC:
        if ordered[0] != problem_package.manifest_payload_digest:
            _fail("cubic 3DC skeptic request names another package manifest")
        expected_graphs = tuple(
            problem_package.graph_for_house_of_graphs_id(item).payload_digest
            for item in problem_package.house_of_graphs_ids
        )
        if ordered[4:7] != expected_graphs:
            _fail("cubic 3DC skeptic request changed package graph order")


def build_stage_action(
    *,
    adapter_id: str,
    frontier_digest: str,
    request: Cubic3DCStageRequest,
    implementation_identity_digest: str | None,
    instruction: str,
    budget: ResearchResourceBudget | None = None,
    tool_policy: ResearchToolPolicy | None = None,
    network_policy: ResearchNetworkPolicy | None = None,
    problem_package: Cubic3DCProblemPackage | None = None,
) -> ProposedResearchAction:
    if type(request) is not Cubic3DCStageRequest:
        _fail("cubic 3DC stage action request has wrong type")
    request.__post_init__()
    package = _problem_package(problem_package)
    _validate_request_binding(request, package)
    action_kind = _stage_action_kind(request.stage)
    worker = cubic3dc_worker_identity(
        action_kind,
        implementation_identity_digest,
        problem_package=package,
    )
    checker = cubic3dc_checker_identity(
        action_kind, worker, problem_package=package
    )
    return _build_action(
        adapter_id=adapter_id,
        frontier_digest=frontier_digest,
        action_kind=action_kind,
        target_payload=request.to_bytes(),
        target_media_type=STAGE_REQUEST_MEDIA_TYPE,
        scope=request.scope,
        context_digests=tuple(sorted(request.ordered_input_digests)),
        instruction=instruction,
        worker_identity_digest=worker,
        checker_identity_digest=checker,
        budget=budget,
        tool_policy=tool_policy,
        network_policy=network_policy,
    )


def build_exploration_actions(
    *,
    adapter_id: str,
    frontier_digest: str,
    subject_claim_digests: Mapping[int, str],
    implementation_identity_digest: str,
    budget: ResearchResourceBudget | None = None,
    tool_policy: ResearchToolPolicy | None = None,
    network_policy: ResearchNetworkPolicy | None = None,
    problem_package: Cubic3DCProblemPackage | None = None,
) -> tuple[ProposedResearchAction, ...]:
    package = _problem_package(problem_package)
    if not isinstance(subject_claim_digests, Mapping) or set(
        subject_claim_digests
    ) != set(package.house_of_graphs_ids):
        _fail("exploration actions require one subject claim per exact HoG id")
    actions: list[ProposedResearchAction] = []
    for house_of_graphs_id in package.house_of_graphs_ids:
        request = Cubic3DCStageRequest(
            stage=STAGE_EXPLORATION,
            scope=scope_for_hog_id(house_of_graphs_id),
            subject_claim_digest=subject_claim_digests[house_of_graphs_id],
            ordered_input_digests=(
                package.manifest_payload_digest,
                package.graph_for_house_of_graphs_id(
                    house_of_graphs_id
                ).payload_digest,
            ),
        )
        actions.append(
            build_stage_action(
                adapter_id=adapter_id,
                frontier_digest=frontier_digest,
                request=request,
                implementation_identity_digest=implementation_identity_digest,
                instruction=(
                    "Explore exact House of Graphs instance "
                    f"{house_of_graphs_id}; return a bound research memo."
                ),
                budget=budget,
                tool_policy=tool_policy,
                network_policy=network_policy,
                problem_package=package,
            )
        )
    return tuple(actions)


def build_certificate_promotion_action(
    *,
    adapter_id: str,
    frontier_digest: str,
    house_of_graphs_id: int,
    subject_claim_digest: str,
    exploration_memo_digest: str,
    candidate_certificate_payload_digest: str,
    problem_package: Cubic3DCProblemPackage | None = None,
) -> ProposedResearchAction:
    package = _problem_package(problem_package)
    scope = scope_for_hog_id(house_of_graphs_id)
    request = Cubic3DCStageRequest(
        stage=STAGE_CERTIFICATE_PROMOTION,
        scope=scope,
        subject_claim_digest=subject_claim_digest,
        ordered_input_digests=(
            package.manifest_payload_digest,
            package.graph_for_house_of_graphs_id(
                house_of_graphs_id
            ).payload_digest,
            _digest(exploration_memo_digest, label="exploration memo"),
            _digest(
                candidate_certificate_payload_digest,
                label="exploration candidate certificate",
            ),
        ),
    )
    return build_stage_action(
        adapter_id=adapter_id,
        frontier_digest=frontier_digest,
        request=request,
        implementation_identity_digest=None,
        instruction=(
            "Promote the exact G/R/B certificate bytes published by the "
            f"exploration of House of Graphs instance {house_of_graphs_id}."
        ),
        problem_package=package,
    )


def build_certificate_fallback_action(
    *,
    adapter_id: str,
    frontier_digest: str,
    house_of_graphs_id: int,
    subject_claim_digest: str,
    exploration_memo_digest: str,
    finder_identity_digest: str,
    problem_package: Cubic3DCProblemPackage | None = None,
) -> ProposedResearchAction:
    """Build the explicit deterministic finder route used after no promotion."""

    package = _problem_package(problem_package)
    scope = scope_for_hog_id(house_of_graphs_id)
    request = Cubic3DCStageRequest(
        stage=STAGE_CERTIFICATE_FALLBACK,
        scope=scope,
        subject_claim_digest=subject_claim_digest,
        ordered_input_digests=(
            package.manifest_payload_digest,
            package.graph_for_house_of_graphs_id(
                house_of_graphs_id
            ).payload_digest,
            _digest(exploration_memo_digest, label="fallback exploration memo"),
        ),
    )
    return build_stage_action(
        adapter_id=adapter_id,
        frontier_digest=frontier_digest,
        request=request,
        implementation_identity_digest=finder_identity_digest,
        instruction=(
            "Run the explicit deterministic G/R/B certificate fallback for "
            f"House of Graphs instance {house_of_graphs_id}."
        ),
        problem_package=package,
    )


def build_leaf_formalization_action(
    *,
    adapter_id: str,
    frontier_digest: str,
    house_of_graphs_id: int,
    subject_claim_digest: str,
    certificate_payload_digest: str,
    exploration_memo_digest: str,
    implementation_identity_digest: str,
    problem_package: Cubic3DCProblemPackage | None = None,
    **execution_options: object,
) -> ProposedResearchAction:
    package = _problem_package(problem_package)
    scope = scope_for_hog_id(house_of_graphs_id)
    request = Cubic3DCStageRequest(
        stage=STAGE_LEAF_FORMALIZATION,
        scope=scope,
        subject_claim_digest=subject_claim_digest,
        ordered_input_digests=(
            package.graph_for_house_of_graphs_id(
                house_of_graphs_id
            ).payload_digest,
            _digest(certificate_payload_digest, label="leaf certificate"),
            _digest(exploration_memo_digest, label="leaf exploration memo"),
        ),
    )
    return build_stage_action(
        adapter_id=adapter_id,
        frontier_digest=frontier_digest,
        request=request,
        implementation_identity_digest=implementation_identity_digest,
        instruction=f"Formalize exact cubic 3DC leaf {house_of_graphs_id}.",
        problem_package=package,
        **execution_options,
    )


def build_leaf_check_placeholder_action(
    *,
    adapter_id: str,
    frontier_digest: str,
    house_of_graphs_id: int,
    subject_claim_digest: str,
    formalization_memo_digest: str,
    implementation_identity_digest: str,
    problem_package: Cubic3DCProblemPackage | None = None,
) -> ProposedResearchAction:
    package = _problem_package(problem_package)
    request = Cubic3DCStageRequest(
        stage=STAGE_LEAF_CHECK_PLACEHOLDER,
        scope=scope_for_hog_id(house_of_graphs_id),
        subject_claim_digest=subject_claim_digest,
        ordered_input_digests=(
            _digest(formalization_memo_digest, label="formalization memo"),
        ),
    )
    return build_stage_action(
        adapter_id=adapter_id,
        frontier_digest=frontier_digest,
        request=request,
        implementation_identity_digest=implementation_identity_digest,
        instruction=(
            "Prepare the exact leaf candidate for a later independent Lean "
            "check; do not claim that a formal proof was checked."
        ),
        problem_package=package,
    )


def build_assembly_action(
    *,
    adapter_id: str,
    frontier_digest: str,
    subject_claim_digest: str,
    leaf_check_memo_digests: tuple[str, ...],
    implementation_identity_digest: str,
    problem_package: Cubic3DCProblemPackage | None = None,
) -> ProposedResearchAction:
    package = _problem_package(problem_package)
    request = Cubic3DCStageRequest(
        stage=STAGE_ASSEMBLY,
        scope=CAMPAIGN_SCOPE,
        subject_claim_digest=subject_claim_digest,
        ordered_input_digests=leaf_check_memo_digests,
    )
    return build_stage_action(
        adapter_id=adapter_id,
        frontier_digest=frontier_digest,
        request=request,
        implementation_identity_digest=implementation_identity_digest,
        instruction="Assemble the three ordered exact-instance leaf candidates.",
        problem_package=package,
    )


def build_skeptic_action(
    *,
    adapter_id: str,
    frontier_digest: str,
    subject_claim_digest: str,
    manifest_payload_digest: str,
    exploration_memo_digests: tuple[str, ...],
    graph_payload_digests: tuple[str, ...],
    certificate_payload_digests: tuple[str, ...],
    base_project_payload_digest: str,
    leaf_source_payload_digests: tuple[str, ...],
    leaf_goal_payload_digests: tuple[str, ...],
    leaf_observation_payload_digests: tuple[str, ...],
    leaf_receipt_payload_digests: tuple[str, ...],
    assembly_source_payload_digest: str,
    assembly_goal_payload_digest: str,
    assembly_observation_payload_digest: str,
    implementation_identity_digest: str,
    problem_package: Cubic3DCProblemPackage | None = None,
    **execution_options: object,
) -> ProposedResearchAction:
    package = _problem_package(problem_package)
    request = Cubic3DCStageRequest(
        stage=STAGE_SKEPTIC,
        scope=CAMPAIGN_SCOPE,
        subject_claim_digest=subject_claim_digest,
        ordered_input_digests=(
            _digest(manifest_payload_digest, label="skeptic manifest"),
            *exploration_memo_digests,
            *graph_payload_digests,
            *certificate_payload_digests,
            _digest(
                base_project_payload_digest,
                label="skeptic Lean base project",
            ),
            *leaf_source_payload_digests,
            *leaf_goal_payload_digests,
            *leaf_observation_payload_digests,
            *leaf_receipt_payload_digests,
            _digest(
                assembly_source_payload_digest,
                label="skeptic assembly source",
            ),
            _digest(
                assembly_goal_payload_digest,
                label="skeptic assembly goal",
            ),
            _digest(
                assembly_observation_payload_digest,
                label="assembly observation",
            ),
        ),
    )
    return build_stage_action(
        adapter_id=adapter_id,
        frontier_digest=frontier_digest,
        request=request,
        implementation_identity_digest=implementation_identity_digest,
        instruction="Skeptically review all three leaves and their assembly.",
        problem_package=package,
        **execution_options,
    )


def build_final_audit_action(
    *,
    adapter_id: str,
    frontier_digest: str,
    request: Cubic3DCFinalAuditRequest,
    problem_package: Cubic3DCProblemPackage | None = None,
) -> ProposedResearchAction:
    if type(request) is not Cubic3DCFinalAuditRequest:
        _fail("cubic 3DC final audit request has wrong type")
    request.__post_init__()
    package = _problem_package(problem_package)
    if request.manifest_payload_digest != package.manifest_payload_digest:
        _fail("cubic 3DC final audit request names another package")
    worker = cubic3dc_worker_identity(
        FINAL_AUDIT_ACTION_KIND, problem_package=package
    )
    checker = cubic3dc_checker_identity(
        FINAL_AUDIT_ACTION_KIND, worker, problem_package=package
    )
    return _build_action(
        adapter_id=adapter_id,
        frontier_digest=frontier_digest,
        action_kind=FINAL_AUDIT_ACTION_KIND,
        target_payload=request.to_bytes(),
        target_media_type=FINAL_AUDIT_REQUEST_MEDIA_TYPE,
        scope=CAMPAIGN_SCOPE,
        context_digests=request.context_digests,
        instruction="Recompute the authority-inert cubic 3DC POC aggregate audit.",
        worker_identity_digest=worker,
        checker_identity_digest=checker,
    )


class Cubic3DCStageWorker:
    """Run an injected memo/source producer behind a bound worker identity."""

    interface_version = "research.worker/1"

    def __init__(
        self,
        action_kind: str,
        store: ContentAddressedStore,
        producer: StageBodyProducer,
        implementation_identity_digest: str,
        problem_package: Cubic3DCProblemPackage | None = None,
    ) -> None:
        selected = _action_kind(action_kind)
        if selected not in MEMO_ACTION_KINDS:
            _fail("cubic 3DC memo worker requires a memo action kind")
        if not isinstance(store, ContentAddressedStore):
            _fail("cubic 3DC memo worker requires a content-addressed store")
        if not callable(producer):
            _fail("cubic 3DC memo producer must be callable")
        self.action_kind = selected
        self.problem_package = _problem_package(problem_package)
        self.store = store
        self.producer = producer
        self.worker_identity_digest = cubic3dc_worker_identity(
            selected,
            implementation_identity_digest,
            problem_package=self.problem_package,
        )

    def __call__(
        self, envelope: ResearchNodeEnvelope
    ) -> tuple[tuple[str, bytes], ...]:
        inputs = _exact_inputs(
            envelope,
            {
                digest_value: self.store.get(digest_value)
                for digest_value in {
                    envelope.target_digest,
                    *envelope.context_digests,
                }
            },
        )
        request = _stage_request(
            envelope,
            inputs,
            action_kind=self.action_kind,
            problem_package=self.problem_package,
        )
        body = self.producer(request, inputs)
        memo = Cubic3DCStageMemo.for_request(request, body=body)
        return ((STAGE_MEMO_MEDIA_TYPE, memo.to_bytes()),)


class Cubic3DCStageChecker:
    """Validate a bound opaque stage candidate without granting authority."""

    interface_version = "research.checker/1"

    def __init__(
        self,
        action_kind: str,
        implementation_identity_digest: str,
        problem_package: Cubic3DCProblemPackage | None = None,
    ) -> None:
        selected = _action_kind(action_kind)
        if selected not in MEMO_ACTION_KINDS:
            _fail("cubic 3DC memo checker requires a memo action kind")
        self.action_kind = selected
        self.problem_package = _problem_package(problem_package)
        self.expected_worker_identity_digest = cubic3dc_worker_identity(
            selected,
            implementation_identity_digest,
            problem_package=self.problem_package,
        )
        self.capability = _CAPABILITY_BY_ACTION_KIND[selected]
        self.checker_identity_digest = cubic3dc_checker_identity(
            selected,
            self.expected_worker_identity_digest,
            problem_package=self.problem_package,
        )

    def check(
        self,
        envelope: ResearchNodeEnvelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome:
        try:
            if type(submission) is not ResearchSubmission:
                _fail("cubic 3DC memo submission has wrong type")
            submission.require_for(envelope)
            inputs = _exact_inputs(envelope, resolved_inputs)
            request = _stage_request(
                envelope,
                inputs,
                action_kind=self.action_kind,
                problem_package=self.problem_package,
            )
            if (
                submission.worker_identity_digest
                != self.expected_worker_identity_digest
                or len(submission.outputs) != 1
                or submission.outputs[0].media_type != STAGE_MEMO_MEDIA_TYPE
            ):
                _fail("cubic 3DC memo submission routing changed")
            memo = Cubic3DCStageMemo.from_bytes(submission.outputs[0].payload)
            memo.require_for(request)
            if memo.candidate_certificate_payload_digest is not None:
                _fail(
                    "generic memo worker cannot publish a certificate binding"
                )
        except Exception:
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                ("cubic3dc-stage-candidate-invalid",),
            )
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.VALID_CANDIDATE,
            (submission.outputs[0].payload_digest,),
            ("cubic3dc-stage-candidate-bound",),
        )


class Cubic3DCSkepticFallbackWorker:
    """Record that no successful live adversarial review was available."""

    interface_version = "research.worker/1"

    def __init__(
        self,
        store: ContentAddressedStore,
        producer: StageBodyProducer,
        implementation_identity_digest: str,
        problem_package: Cubic3DCProblemPackage | None = None,
    ) -> None:
        if not isinstance(store, ContentAddressedStore):
            _fail("cubic 3DC skeptic fallback requires a content-addressed store")
        if not callable(producer):
            _fail("cubic 3DC skeptic fallback producer must be callable")
        self.store = store
        self.problem_package = _problem_package(problem_package)
        self.producer = producer
        self.worker_identity_digest = cubic3dc_worker_identity(
            SKEPTIC_ACTION_KIND,
            implementation_identity_digest,
            problem_package=self.problem_package,
        )

    def __call__(
        self, envelope: ResearchNodeEnvelope
    ) -> tuple[tuple[str, bytes], ...]:
        inputs = _exact_inputs(
            envelope,
            {
                digest_value: self.store.get(digest_value)
                for digest_value in {
                    envelope.target_digest,
                    *envelope.context_digests,
                }
            },
        )
        request = _stage_request(
            envelope,
            inputs,
            action_kind=SKEPTIC_ACTION_KIND,
            problem_package=self.problem_package,
        )
        body = self.producer(request, inputs)
        report = Cubic3DCSkepticReport.for_request(
            request,
            disposition=SKEPTIC_DISPOSITION_BLOCKED,
            blocking_issues=("live skeptic review unavailable",),
            body=body,
        )
        return ((SKEPTIC_REPORT_MEDIA_TYPE, report.to_bytes()),)


class Cubic3DCSkepticFallbackChecker:
    """Accept an exact fallback report only when it blocks certification."""

    interface_version = "research.checker/1"
    capability = _CAPABILITY_BY_ACTION_KIND[SKEPTIC_ACTION_KIND]

    def __init__(
        self,
        implementation_identity_digest: str,
        problem_package: Cubic3DCProblemPackage | None = None,
    ) -> None:
        self.problem_package = _problem_package(problem_package)
        self.expected_worker_identity_digest = cubic3dc_worker_identity(
            SKEPTIC_ACTION_KIND,
            implementation_identity_digest,
            problem_package=self.problem_package,
        )
        self.checker_identity_digest = cubic3dc_checker_identity(
            SKEPTIC_ACTION_KIND,
            self.expected_worker_identity_digest,
            problem_package=self.problem_package,
        )

    def check(
        self,
        envelope: ResearchNodeEnvelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome:
        try:
            if type(submission) is not ResearchSubmission:
                _fail("cubic 3DC skeptic fallback submission has wrong type")
            submission.require_for(envelope)
            inputs = _exact_inputs(envelope, resolved_inputs)
            request = _stage_request(
                envelope,
                inputs,
                action_kind=SKEPTIC_ACTION_KIND,
                problem_package=self.problem_package,
            )
            if (
                submission.worker_identity_digest
                != self.expected_worker_identity_digest
                or len(submission.outputs) != 1
                or submission.outputs[0].media_type
                != SKEPTIC_REPORT_MEDIA_TYPE
            ):
                _fail("cubic 3DC skeptic fallback submission routing changed")
            report = Cubic3DCSkepticReport.from_bytes(
                submission.outputs[0].payload
            )
            report.require_for(request)
            if report.disposition != SKEPTIC_DISPOSITION_BLOCKED:
                _fail("cubic 3DC skeptic fallback cannot clear certification")
        except Exception:
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                ("cubic3dc-skeptic-fallback-invalid",),
            )
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.VALID_CANDIDATE,
            (submission.outputs[0].payload_digest,),
            ("cubic3dc-skeptic-fallback-blocked",),
        )


class Cubic3DCCertificatePromotionWorker:
    """Promote the exact certificate bytes bound by a live exploration memo."""

    interface_version = "research.worker/1"
    # Compatibility surface for callers inspecting the default batch-2 class.
    worker_identity_digest = cubic3dc_worker_identity(PROMOTE_ACTION_KIND)
    def __init__(
        self,
        store: ContentAddressedStore,
        problem_package: Cubic3DCProblemPackage | None = None,
    ) -> None:
        if not isinstance(store, ContentAddressedStore):
            _fail("cubic 3DC promotion worker requires a content-addressed store")
        self.store = store
        self.problem_package = _problem_package(problem_package)
        self.worker_identity_digest = cubic3dc_worker_identity(
            PROMOTE_ACTION_KIND, problem_package=self.problem_package
        )

    def __call__(
        self, envelope: ResearchNodeEnvelope
    ) -> tuple[tuple[str, bytes], ...]:
        inputs = _exact_inputs(
            envelope,
            {
                digest_value: self.store.get(digest_value)
                for digest_value in {
                    envelope.target_digest,
                    *envelope.context_digests,
                }
            },
        )
        request = _stage_request(
            envelope,
            inputs,
            action_kind=PROMOTE_ACTION_KIND,
            problem_package=self.problem_package,
        )
        candidate_payload = inputs[request.ordered_input_digests[3]]
        return ((CERTIFICATE_MEDIA_TYPE, candidate_payload),)


class Cubic3DCCertificatePromotionChecker:
    """Require byte-identical promotion and replay both certificate semantics."""

    interface_version = "research.checker/1"
    capability = _CAPABILITY_BY_ACTION_KIND[PROMOTE_ACTION_KIND]
    expected_worker_identity_digest = cubic3dc_worker_identity(
        PROMOTE_ACTION_KIND
    )
    checker_identity_digest = cubic3dc_checker_identity(
        PROMOTE_ACTION_KIND, expected_worker_identity_digest
    )
    def __init__(
        self, problem_package: Cubic3DCProblemPackage | None = None
    ) -> None:
        self.problem_package = _problem_package(problem_package)
        self.expected_worker_identity_digest = cubic3dc_worker_identity(
            PROMOTE_ACTION_KIND, problem_package=self.problem_package
        )
        self.checker_identity_digest = cubic3dc_checker_identity(
            PROMOTE_ACTION_KIND,
            self.expected_worker_identity_digest,
            problem_package=self.problem_package,
        )

    def check(
        self,
        envelope: ResearchNodeEnvelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome:
        try:
            if type(submission) is not ResearchSubmission:
                _fail("cubic 3DC promotion submission has wrong type")
            submission.require_for(envelope)
            inputs = _exact_inputs(envelope, resolved_inputs)
            request = _stage_request(
                envelope,
                inputs,
                action_kind=PROMOTE_ACTION_KIND,
                problem_package=self.problem_package,
            )
            if (
                submission.worker_identity_digest
                != self.expected_worker_identity_digest
                or len(submission.outputs) != 1
                or submission.outputs[0].media_type != CERTIFICATE_MEDIA_TYPE
            ):
                _fail("cubic 3DC promotion submission routing changed")
            graph = _require_problem_graph(
                self.problem_package,
                request.scope,
                inputs[request.ordered_input_digests[1]],
            )
            candidate_payload = inputs[request.ordered_input_digests[3]]
            if submission.outputs[0].payload != candidate_payload:
                _fail("cubic 3DC promotion changed the candidate bytes")
            _dual_verify(graph, submission.outputs[0].payload)
        except Exception:
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                ("cubic3dc-certificate-promotion-invalid",),
            )
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.VALID_CANDIDATE,
            (submission.outputs[0].payload_digest,),
            ("cubic3dc-certificate-promoted-byte-identically",),
        )


class Cubic3DCCertificateFallbackWorker:
    """Run the explicitly labelled deterministic certificate finder fallback."""

    interface_version = "research.worker/1"

    def __init__(
        self,
        store: ContentAddressedStore,
        finder: CertificateFinder,
        finder_identity_digest: str,
        problem_package: Cubic3DCProblemPackage | None = None,
    ) -> None:
        if not isinstance(store, ContentAddressedStore):
            _fail("cubic 3DC fallback worker requires a content-addressed store")
        if not callable(finder):
            _fail("cubic 3DC fallback certificate finder must be callable")
        self.store = store
        self.problem_package = _problem_package(problem_package)
        self.finder = finder
        self.worker_identity_digest = cubic3dc_worker_identity(
            FIND_FALLBACK_ACTION_KIND,
            finder_identity_digest,
            problem_package=self.problem_package,
        )

    def __call__(
        self, envelope: ResearchNodeEnvelope
    ) -> tuple[tuple[str, bytes], ...]:
        inputs = _exact_inputs(
            envelope,
            {
                digest_value: self.store.get(digest_value)
                for digest_value in {
                    envelope.target_digest,
                    *envelope.context_digests,
                }
            },
        )
        request = _stage_request(
            envelope,
            inputs,
            action_kind=FIND_FALLBACK_ACTION_KIND,
            problem_package=self.problem_package,
        )
        graph = _require_problem_graph(
            self.problem_package,
            request.scope,
            inputs[request.ordered_input_digests[1]],
        )
        certificate = self.finder(graph)
        if type(certificate) is not ThreeDecompositionCertificate:
            _fail("cubic 3DC fallback finder returned no exact certificate")
        return ((CERTIFICATE_MEDIA_TYPE, certificate.to_bytes()),)


class Cubic3DCCertificateFallbackChecker:
    """Replay a fallback certificate through both independent semantics."""

    interface_version = "research.checker/1"
    capability = _CAPABILITY_BY_ACTION_KIND[FIND_FALLBACK_ACTION_KIND]

    def __init__(
        self,
        finder_identity_digest: str,
        problem_package: Cubic3DCProblemPackage | None = None,
    ) -> None:
        self.problem_package = _problem_package(problem_package)
        self.expected_worker_identity_digest = cubic3dc_worker_identity(
            FIND_FALLBACK_ACTION_KIND,
            finder_identity_digest,
            problem_package=self.problem_package,
        )
        self.checker_identity_digest = cubic3dc_checker_identity(
            FIND_FALLBACK_ACTION_KIND,
            self.expected_worker_identity_digest,
            problem_package=self.problem_package,
        )

    def check(
        self,
        envelope: ResearchNodeEnvelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome:
        try:
            if type(submission) is not ResearchSubmission:
                _fail("cubic 3DC fallback submission has wrong type")
            submission.require_for(envelope)
            inputs = _exact_inputs(envelope, resolved_inputs)
            request = _stage_request(
                envelope,
                inputs,
                action_kind=FIND_FALLBACK_ACTION_KIND,
                problem_package=self.problem_package,
            )
            if (
                submission.worker_identity_digest
                != self.expected_worker_identity_digest
                or len(submission.outputs) != 1
                or submission.outputs[0].media_type != CERTIFICATE_MEDIA_TYPE
            ):
                _fail("cubic 3DC fallback submission routing changed")
            graph = _require_problem_graph(
                self.problem_package,
                request.scope,
                inputs[request.ordered_input_digests[1]],
            )
            _dual_verify(graph, submission.outputs[0].payload)
        except Exception:
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                ("cubic3dc-certificate-fallback-invalid",),
            )
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.VALID_CANDIDATE,
            (submission.outputs[0].payload_digest,),
            ("cubic3dc-certificate-fallback-dual-checked",),
        )


class Cubic3DCFinalAuditWorker:
    """Deterministically recompute the checked POC proof inventory."""

    interface_version = "research.worker/1"
    worker_identity_digest = cubic3dc_worker_identity(FINAL_AUDIT_ACTION_KIND)
    def __init__(
        self,
        store: ContentAddressedStore,
        problem_package: Cubic3DCProblemPackage | None = None,
    ) -> None:
        if not isinstance(store, ContentAddressedStore):
            _fail("cubic 3DC final audit requires a content-addressed store")
        self.store = store
        self.problem_package = _problem_package(problem_package)
        self.worker_identity_digest = cubic3dc_worker_identity(
            FINAL_AUDIT_ACTION_KIND, problem_package=self.problem_package
        )

    def __call__(
        self, envelope: ResearchNodeEnvelope
    ) -> tuple[tuple[str, bytes], ...]:
        inputs = _exact_inputs(
            envelope,
            {
                digest_value: self.store.get(digest_value)
                for digest_value in {
                    envelope.target_digest,
                    *envelope.context_digests,
                }
            },
        )
        return (
            (
                FINAL_AUDIT_REPORT_MEDIA_TYPE,
                _audit_report(
                    envelope, inputs, self.problem_package
                ).to_bytes(),
            ),
        )


class Cubic3DCFinalAuditChecker:
    """Byte-recompute the exact certificate-and-Lean audit output."""

    interface_version = "research.checker/1"
    capability = _CAPABILITY_BY_ACTION_KIND[FINAL_AUDIT_ACTION_KIND]
    expected_worker_identity_digest = cubic3dc_worker_identity(
        FINAL_AUDIT_ACTION_KIND
    )
    checker_identity_digest = cubic3dc_checker_identity(
        FINAL_AUDIT_ACTION_KIND, expected_worker_identity_digest
    )
    def __init__(
        self, problem_package: Cubic3DCProblemPackage | None = None
    ) -> None:
        self.problem_package = _problem_package(problem_package)
        self.expected_worker_identity_digest = cubic3dc_worker_identity(
            FINAL_AUDIT_ACTION_KIND, problem_package=self.problem_package
        )
        self.checker_identity_digest = cubic3dc_checker_identity(
            FINAL_AUDIT_ACTION_KIND,
            self.expected_worker_identity_digest,
            problem_package=self.problem_package,
        )

    def check(
        self,
        envelope: ResearchNodeEnvelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome:
        try:
            if type(submission) is not ResearchSubmission:
                _fail("cubic 3DC audit submission has wrong type")
            submission.require_for(envelope)
            inputs = _exact_inputs(envelope, resolved_inputs)
            expected = _audit_report(
                envelope, inputs, self.problem_package
            ).to_bytes()
            if (
                submission.worker_identity_digest
                != self.expected_worker_identity_digest
                or len(submission.outputs) != 1
                or submission.outputs[0].media_type
                != FINAL_AUDIT_REPORT_MEDIA_TYPE
                or submission.outputs[0].payload != expected
            ):
                _fail("cubic 3DC final audit output differs")
        except Exception:
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                ("cubic3dc-final-audit-invalid",),
            )
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.VALID_CANDIDATE,
            (submission.outputs[0].payload_digest,),
            ("cubic3dc-final-audit-formal-chain",),
        )


__all__ = [
    "ACTION_KINDS",
    "ASSEMBLY_ACTION_KIND",
    "CERTIFICATE_MEDIA_TYPE",
    "EXPLORE_ACTION_KIND",
    "FIND_FALLBACK_ACTION_KIND",
    "FINAL_AUDIT_ACTION_KIND",
    "FINAL_AUDIT_REPORT_MEDIA_TYPE",
    "FINAL_AUDIT_REQUEST_MEDIA_TYPE",
    "FORMALIZE_ACTION_KIND",
    "LEAF_CHECK_PLACEHOLDER_ACTION_KIND",
    "MEMO_ACTION_KINDS",
    "PROMOTE_ACTION_KIND",
    "SKEPTIC_ACTION_KIND",
    "SKEPTIC_REPORT_MEDIA_TYPE",
    "STAGE_MEMO_MEDIA_TYPE",
    "STAGE_REQUEST_MEDIA_TYPE",
    "CertificateFinder",
    "Cubic3DCCertificateFallbackChecker",
    "Cubic3DCCertificateFallbackWorker",
    "Cubic3DCCertificatePromotionChecker",
    "Cubic3DCCertificatePromotionWorker",
    "Cubic3DCFinalAuditChecker",
    "Cubic3DCFinalAuditWorker",
    "Cubic3DCResearchComponentError",
    "Cubic3DCSkepticFallbackChecker",
    "Cubic3DCSkepticFallbackWorker",
    "Cubic3DCStageChecker",
    "Cubic3DCStageWorker",
    "StageBodyProducer",
    "build_assembly_action",
    "build_certificate_fallback_action",
    "build_certificate_promotion_action",
    "build_exploration_actions",
    "build_final_audit_action",
    "build_leaf_check_placeholder_action",
    "build_leaf_formalization_action",
    "build_skeptic_action",
    "build_stage_action",
    "cubic3dc_checker_identity",
    "cubic3dc_worker_identity",
    "validate_cubic3dc_stage_inputs",
]
