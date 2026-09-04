"""Generic two-stage research campaign for one Total Coloring instance.

The adapter is intentionally instance-scoped.  A checked coloring of one
finite graph is useful campaign evidence, not a proof of the universal
maximum-degree-six theorem.  The first action may be executed by a live Codex
worker.  Its exact certificate bytes are replayed twice, retained, and then
consumed by a deterministic evidence-rich local-extension handoff on a later
frontier.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.models import Artifact, Claim, EvidenceEdge, ScopeRef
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
from proofgraph_research.codex_executor import CODEX_RUN_OBSERVATION_MEDIA_TYPE
from proofgraph_research.codex_worker import (
    CODEX_COMMAND_TOOL,
    CODEX_FILE_CHANGE_TOOL,
    CODEX_WEB_SEARCH_TOOL,
    CodexOutputRoleSpec,
)
from proofgraph_research.components import (
    InProcessResearchExecutor,
    ResearchComponentRegistry,
)
from proofgraph_research.journal import (
    ResearchCampaignSpec,
    ResearchInitialGraph,
)
from proofgraph_research.models import (
    CheckedResearchAttempt,
    DerivedResearchDelta,
    ProposedResearchAction,
    RawResearchCheckOutcome,
    ResearchActionBinding,
    ResearchAssessment,
    ResearchAssessmentKind,
    ResearchCampaignLimits,
    ResearchCheckVerdict,
    ResearchGraphDelta,
    ResearchStateView,
)

from .models import TotalColoringCertificate
from .research import (
    CheckedTotalColoringCandidate,
    TotalColoringRecoloringHandoff,
    TotalColoringResearchError,
    TotalColoringResearchTask,
    build_total_coloring_task,
    check_total_coloring_candidate,
    derive_recoloring_handoff,
)
from .total_coloring import encode_total_coloring_cnf
from .theorem import (
    LEMMA_STAGE,
    SKEPTIC_STAGE,
    TOTAL_COLORING_LEMMA_ACTION_KIND,
    TOTAL_COLORING_LEMMA_MEDIA_TYPE,
    TOTAL_COLORING_SKEPTIC_ACTION_KIND,
    TOTAL_COLORING_SKEPTIC_MEDIA_TYPE,
    TotalColoringLemmaCandidate,
    TotalColoringLemmaTask,
    TotalColoringSkepticReport,
    TotalColoringSkepticTask,
    TotalColoringTheoremRouteTemplate,
    build_total_coloring_lemma_action,
    build_total_coloring_lemma_task,
    build_total_coloring_skeptic_action,
    build_total_coloring_skeptic_task,
    total_coloring_theorem_checker_identity,
)


TOTAL_COLORING_ADAPTER_ID: Final[str] = "total-coloring-delta6-instance"
TOTAL_COLORING_DOMAIN_PACK: Final[str] = "proofgraph.total-coloring-pilot@1"
TOTAL_COLORING_CANDIDATE_ACTION_KIND: Final[str] = "total-coloring-candidate"
TOTAL_COLORING_HANDOFF_ACTION_KIND: Final[str] = "total-coloring-handoff"
TOTAL_COLORING_CANDIDATE_CAPABILITY: Final[str] = "total-coloring-dual-replay"
TOTAL_COLORING_HANDOFF_CAPABILITY: Final[str] = "total-coloring-handoff-replay"

TOTAL_COLORING_TASK_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.total-coloring-task+json"
)
TOTAL_COLORING_TARGET_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.total-coloring-target+json"
)
TOTAL_COLORING_GRAPH_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.simple-graph+json"
)
TOTAL_COLORING_FORMULA_MEDIA_TYPE: Final[str] = "application/x-dimacs"
TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.total-coloring-certificate+json"
)
TOTAL_COLORING_CHECKED_CANDIDATE_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.checked-total-coloring-candidate+json"
)
TOTAL_COLORING_HANDOFF_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.total-coloring-recoloring-handoff+json"
)

TOTAL_COLORING_CODEX_OUTPUT_ROLE: Final[str] = "total_coloring_certificate"
TOTAL_COLORING_CODEX_OUTPUT_PATH: Final[str] = "total_coloring_certificate.json"

_TARGET_ARTIFACT_KIND = "proofgraph.research/TotalColoringTarget@1"
_GRAPH_ARTIFACT_KIND = "proofgraph.research/TotalColoringGraph@1"
_FORMULA_ARTIFACT_KIND = "proofgraph.research/TotalColoringFormula@1"
_STATEMENT_ARTIFACT_KIND = "proofgraph.research/TotalColoringStatement@1"
_CERTIFICATE_ARTIFACT_KIND = "proofgraph.research/TotalColoringCertificate@1"
_HANDOFF_ARTIFACT_KIND = "proofgraph.research/TotalColoringHandoff@1"
_LEMMA_ARTIFACT_KIND = "proofgraph.research/TotalColoringLemmaCandidate@1"
_SKEPTIC_ARTIFACT_KIND = "proofgraph.research/TotalColoringSkepticReport@1"

_ROLE = re.compile(r"\A[a-z][a-z0-9_.:/@+-]{0,127}\Z")
_LIVE_TOOLS = tuple(
    sorted((CODEX_COMMAND_TOOL, CODEX_FILE_CHANGE_TOOL, CODEX_WEB_SEARCH_TOOL))
)


class TotalColoringCampaignError(ValueError):
    """The exact instance campaign or one of its transitions is malformed."""


def _digest(value: object, *, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise TotalColoringCampaignError(f"{label} is not a canonical digest") from exc


def _source_identity(profile: str, *paths: Path) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "profile": profile,
                "sources": [sha256_digest(path.read_bytes()) for path in paths],
            }
        )
    )


def total_coloring_candidate_checker_identity() -> str:
    """Bind the candidate checker to both target semantic implementations."""

    directory = Path(__file__).parent
    return _source_identity(
        "proofgraph.total-coloring/candidate-checker-source-closure@1",
        Path(__file__),
        directory / "independent.py",
        directory / "models.py",
        directory / "predicates.py",
        directory / "research.py",
        directory / "total_coloring.py",
    )


def total_coloring_handoff_checker_identity() -> str:
    directory = Path(__file__).parent
    return _source_identity(
        "proofgraph.total-coloring/handoff-checker-source-closure@1",
        Path(__file__),
        directory / "independent.py",
        directory / "models.py",
        directory / "predicates.py",
        directory / "research.py",
    )


def total_coloring_handoff_worker_identity() -> str:
    directory = Path(__file__).parent
    return _source_identity(
        "proofgraph.total-coloring/handoff-worker-source-closure@1",
        Path(__file__),
        directory / "models.py",
        directory / "research.py",
    )


def total_coloring_codex_output_role_specs() -> tuple[CodexOutputRoleSpec, ...]:
    """The exact semantic output contract for a live Codex candidate worker."""

    return (
        CodexOutputRoleSpec(
            role=TOTAL_COLORING_CODEX_OUTPUT_ROLE,
            min_count=1,
            max_count=1,
            media_types=(TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE,),
        ),
    )


def _live_instruction(task: TotalColoringResearchTask) -> str:
    return (
        "Investigate the exact finite graph instance bound by the target. The "
        "target is a canonical TotalColoringResearchTask. Locate its graph, "
        "target snapshot, and DIMACS formula among the digest-named contexts. "
        "Internet research is enabled; use it when useful, while distinguishing "
        "external claims from deductions about these exact bytes. Produce an "
        "actual eight-color total-coloring certificate for this graph. You may "
        "use the supplied formula and local programs as discovery aids.\n\n"
        f"Create exactly outputs/{TOTAL_COLORING_CODEX_OUTPUT_PATH} with semantic "
        f"role {TOTAL_COLORING_CODEX_OUTPUT_ROLE!r} and media type "
        f"{TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE!r}. It must be one canonical "
        "JSON object with exactly color_count, edge_colors, "
        "graph_payload_digest, schema_version, and vertex_colors. Use "
        f"graph_payload_digest {task.graph_payload_digest!r}, color_count 8, "
        "schema_version 1, one integer color 0..7 per vertex in vertex order, "
        "and one integer color 0..7 per edge in the graph's lexicographic edge "
        "order. Serialize with sorted keys, separators ',' and ':', UTF-8, and "
        "no trailing newline. Re-read and validate the exact file before "
        "declaring it. Model prose and solver status are not proof authority; "
        "the exact certificate will be checked independently twice and only a "
        "positive direct certificate can advance this campaign."
    )


def _live_budget(
    *,
    max_wall_time_ms: int,
    max_tool_calls: int,
    max_network_requests: int,
) -> ResearchResourceBudget:
    if (
        type(max_wall_time_ms) is not int
        or not 1 <= max_wall_time_ms <= 2 * 60 * 60 * 1000
        or type(max_tool_calls) is not int
        or not 1 <= max_tool_calls <= 4096
        or type(max_network_requests) is not int
        or not 1 <= max_network_requests <= 4096
    ):
        raise TotalColoringCampaignError("live candidate budget is outside its cap")
    return ResearchResourceBudget(
        # One declared certificate plus the executor-owned Codex observation.
        max_output_blobs=2,
        max_output_blob_bytes=1024 * 1024,
        max_total_output_bytes=2 * 1024 * 1024,
        max_wall_time_ms=max_wall_time_ms,
        max_peak_memory_bytes=4 << 30,
        max_tool_calls=max_tool_calls,
        max_network_requests=max_network_requests,
    )


@dataclass(frozen=True, slots=True)
class TotalColoringCandidateRoute:
    """One exact live or fixture route for the candidate action."""

    strategy_id: str
    worker_identity_digest: str
    checker_identity_digest: str
    instruction: str
    budget: ResearchResourceBudget
    tool_policy: ResearchToolPolicy
    network_policy: ResearchNetworkPolicy

    def __post_init__(self) -> None:
        if type(self.strategy_id) is not str or _ROLE.fullmatch(self.strategy_id) is None:
            raise TotalColoringCampaignError("candidate strategy id is invalid")
        _digest(self.worker_identity_digest, label="candidate worker identity")
        _digest(self.checker_identity_digest, label="candidate checker identity")
        if type(self.instruction) is not str or not self.instruction:
            raise TotalColoringCampaignError("candidate instruction is empty")
        self.budget.__post_init__()
        self.tool_policy.__post_init__()
        self.network_policy.__post_init__()

    @classmethod
    def live_codex(
        cls,
        task: TotalColoringResearchTask,
        *,
        worker_identity_digest: str,
        strategy_id: str = "codex-total-coloring-v1",
        checker_identity_digest: str | None = None,
        instruction: str | None = None,
        boundary_manifest_digest: str,
        max_wall_time_ms: int = 60 * 60 * 1000,
        max_tool_calls: int = 256,
        max_network_requests: int = 256,
    ) -> "TotalColoringCandidateRoute":
        task.__post_init__()
        boundary = _digest(
            boundary_manifest_digest, label="Codex boundary manifest"
        )
        sandbox = sha256_digest(
            canonical_json_bytes(
                {
                    "allowed_tools": list(_LIVE_TOOLS),
                    "boundary_manifest_digest": boundary,
                    "profile": "proofgraph.total-coloring/live-codex-tools@1",
                }
            )
        )
        return cls(
            strategy_id=strategy_id,
            worker_identity_digest=_digest(
                worker_identity_digest, label="candidate worker identity"
            ),
            checker_identity_digest=(
                total_coloring_candidate_checker_identity()
                if checker_identity_digest is None
                else _digest(
                    checker_identity_digest, label="candidate checker identity"
                )
            ),
            instruction=_live_instruction(task) if instruction is None else instruction,
            budget=_live_budget(
                max_wall_time_ms=max_wall_time_ms,
                max_tool_calls=max_tool_calls,
                max_network_requests=max_network_requests,
            ),
            tool_policy=ResearchToolPolicy(
                sandbox_policy_digest=sandbox,
                allowed_tool_ids=_LIVE_TOOLS,
            ),
            network_policy=ResearchNetworkPolicy(mode="unrestricted"),
        )

    def identity_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "budget": self.budget.to_dict(),
            "checker_identity_digest": self.checker_identity_digest,
            "instruction_digest": sha256_digest(self.instruction.encode("utf-8")),
            "network_policy": self.network_policy.to_dict(),
            "strategy_id": self.strategy_id,
            "tool_policy": self.tool_policy.to_dict(),
            "worker_identity_digest": self.worker_identity_digest,
        }


def fixture_total_coloring_candidate_route(
    *, worker_identity_digest: str, strategy_id: str = "fixture-total-coloring-v1"
) -> TotalColoringCandidateRoute:
    """A zero-tool route used by bounded deterministic campaign tests."""

    return TotalColoringCandidateRoute(
        strategy_id=strategy_id,
        worker_identity_digest=_digest(
            worker_identity_digest, label="fixture candidate worker"
        ),
        checker_identity_digest=total_coloring_candidate_checker_identity(),
        instruction="Return one exact total-coloring certificate for the bound graph.",
        budget=ResearchResourceBudget(
            max_output_blobs=1,
            max_output_blob_bytes=1024 * 1024,
            max_total_output_bytes=1024 * 1024,
            max_wall_time_ms=10_000,
            max_peak_memory_bytes=256 * 1024 * 1024,
            max_tool_calls=0,
            max_network_requests=0,
        ),
        tool_policy=ResearchToolPolicy(
            sha256_digest(b"total-coloring-fixture-sandbox")
        ),
        network_policy=ResearchNetworkPolicy(),
    )


def _input_blobs(
    values: tuple[tuple[str, bytes], ...],
) -> tuple[ResearchOutputBlob, ...]:
    by_digest: dict[str, ResearchOutputBlob] = {}
    for media_type, payload in values:
        blob = ResearchOutputBlob.capture(media_type, payload)
        prior = by_digest.get(blob.payload_digest)
        if prior is not None and prior != blob:
            raise TotalColoringCampaignError("one input digest has conflicting metadata")
        by_digest[blob.payload_digest] = blob
    return tuple(by_digest[key] for key in sorted(by_digest))


def _candidate_payloads(
    *,
    task_payload: bytes,
    target_snapshot_payload: bytes,
    graph_payload: bytes,
    formula_payload: bytes,
) -> tuple[TotalColoringResearchTask, SimpleGraph]:
    try:
        task = TotalColoringResearchTask.from_bytes(task_payload)
        graph = SimpleGraph.from_bytes(graph_payload)
    except (TypeError, ValueError) as exc:
        raise TotalColoringCampaignError("candidate action inputs are malformed") from exc
    expected = build_total_coloring_task(target_snapshot_payload, graph)
    encoding = encode_total_coloring_cnf(graph)
    if (
        task != expected
        or task_payload != task.to_bytes()
        or graph_payload != graph.to_bytes()
        or formula_payload != encoding.formula.payload
    ):
        raise TotalColoringCampaignError("candidate action inputs changed exact bytes")
    return task, graph


def build_total_coloring_candidate_action(
    *,
    frontier_digest: str,
    task_payload: bytes,
    target_snapshot_payload: bytes,
    graph_payload: bytes,
    formula_payload: bytes,
    route: TotalColoringCandidateRoute,
    adapter_id: str = TOTAL_COLORING_ADAPTER_ID,
    bundle_input_bytes: bool = True,
) -> ProposedResearchAction:
    """Build a live-worker-compatible candidate action from exact input bytes.

    This is the stable construction surface for distributed Codex execution:
    ``task_payload`` is ``inputs/target.bin``; the other three payloads are the
    digest-named contexts; ``route`` owns the instruction, worker/checker
    identities, resource policy, tool policy, and network policy.  Configure a
    Codex worker with :func:`total_coloring_codex_output_role_specs`.
    """

    _digest(frontier_digest, label="candidate frontier")
    if type(adapter_id) is not str or _ROLE.fullmatch(adapter_id) is None:
        raise TotalColoringCampaignError("candidate adapter id is invalid")
    if type(route) is not TotalColoringCandidateRoute:
        raise TotalColoringCampaignError("candidate route has the wrong type")
    route.__post_init__()
    task, _graph = _candidate_payloads(
        task_payload=task_payload,
        target_snapshot_payload=target_snapshot_payload,
        graph_payload=graph_payload,
        formula_payload=formula_payload,
    )
    contexts = tuple(
        sorted(
            (
                sha256_digest(target_snapshot_payload),
                sha256_digest(graph_payload),
                sha256_digest(formula_payload),
            )
        )
    )
    if contexts != tuple(
        sorted(
            (
                task.target_snapshot_digest,
                task.graph_payload_digest,
                task.formula_payload_digest,
            )
        )
    ):
        raise TotalColoringCampaignError("candidate task differs from its contexts")
    envelope = ResearchNodeEnvelope(
        node_id=(
            f"total-coloring-candidate-{route.strategy_id}-"
            f"{task.task_digest[7:17]}"
        ),
        frontier_digest=frontier_digest,
        target_digest=task.task_digest,
        context_digests=contexts,
        instruction=route.instruction,
        budget=route.budget,
        tool_policy=route.tool_policy,
        network_policy=route.network_policy,
    )
    binding = ResearchActionBinding(
        node_envelope_digest=envelope.payload_digest,
        adapter_id=adapter_id,
        action_kind=TOTAL_COLORING_CANDIDATE_ACTION_KIND,
        strategy_id=route.strategy_id,
        worker_identity_digest=route.worker_identity_digest,
        checker_capability=TOTAL_COLORING_CANDIDATE_CAPABILITY,
        checker_identity_digest=route.checker_identity_digest,
    ).with_digest()
    blobs = (
        _input_blobs(
            (
                (TOTAL_COLORING_TASK_MEDIA_TYPE, task_payload),
                (TOTAL_COLORING_TARGET_MEDIA_TYPE, target_snapshot_payload),
                (TOTAL_COLORING_GRAPH_MEDIA_TYPE, graph_payload),
                (TOTAL_COLORING_FORMULA_MEDIA_TYPE, formula_payload),
            )
        )
        if bundle_input_bytes
        else ()
    )
    return ProposedResearchAction(binding, envelope, blobs)


def _handoff_budget() -> ResearchResourceBudget:
    return ResearchResourceBudget(
        max_output_blobs=1,
        max_output_blob_bytes=1024 * 1024,
        max_total_output_bytes=1024 * 1024,
        max_wall_time_ms=10_000,
        max_peak_memory_bytes=256 * 1024 * 1024,
        max_tool_calls=0,
        max_network_requests=0,
    )


def build_total_coloring_handoff_action(
    *,
    frontier_digest: str,
    checked_candidate_payload: bytes,
    graph_payload: bytes,
    certificate_payload: bytes,
    adapter_id: str = TOTAL_COLORING_ADAPTER_ID,
    bundle_input_bytes: bool = True,
) -> ProposedResearchAction:
    _digest(frontier_digest, label="handoff frontier")
    try:
        checked = CheckedTotalColoringCandidate.from_bytes(
            checked_candidate_payload
        )
        graph = SimpleGraph.from_bytes(graph_payload)
        expected = derive_recoloring_handoff(checked, graph, certificate_payload)
    except (TypeError, ValueError) as exc:
        raise TotalColoringCampaignError("handoff action inputs are malformed") from exc
    if (
        checked_candidate_payload != checked.to_bytes()
        or graph_payload != graph.to_bytes()
        or checked.graph_payload_digest != graph.payload_digest
        or expected.certificate_payload_digest != sha256_digest(certificate_payload)
    ):
        raise TotalColoringCampaignError("handoff action inputs changed exact bytes")
    contexts = tuple(
        sorted((graph.payload_digest, sha256_digest(certificate_payload)))
    )
    worker_identity = total_coloring_handoff_worker_identity()
    checker_identity = total_coloring_handoff_checker_identity()
    envelope = ResearchNodeEnvelope(
        node_id=f"total-coloring-handoff-{checked.check_digest[7:17]}",
        frontier_digest=frontier_digest,
        target_digest=checked.check_digest,
        context_digests=contexts,
        instruction=(
            "Consume the exact checked total-coloring certificate and derive "
            "the deterministic embedded graph/certificate evidence and one "
            "dual-replayable partial-extension obligation at every vertex."
        ),
        budget=_handoff_budget(),
        tool_policy=ResearchToolPolicy(
            sha256_digest(b"total-coloring-handoff-sandbox")
        ),
        network_policy=ResearchNetworkPolicy(),
    )
    binding = ResearchActionBinding(
        node_envelope_digest=envelope.payload_digest,
        adapter_id=adapter_id,
        action_kind=TOTAL_COLORING_HANDOFF_ACTION_KIND,
        strategy_id="deterministic-local-extension-handoff-v2",
        worker_identity_digest=worker_identity,
        checker_capability=TOTAL_COLORING_HANDOFF_CAPABILITY,
        checker_identity_digest=checker_identity,
    ).with_digest()
    blobs = (
        _input_blobs(
            (
                (
                    TOTAL_COLORING_CHECKED_CANDIDATE_MEDIA_TYPE,
                    checked_candidate_payload,
                ),
                (TOTAL_COLORING_GRAPH_MEDIA_TYPE, graph_payload),
                (TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE, certificate_payload),
            )
        )
        if bundle_input_bytes
        else ()
    )
    return ProposedResearchAction(binding, envelope, blobs)


def _exact_inputs(
    envelope: ResearchNodeEnvelope, resolved_inputs: Mapping[str, bytes]
) -> dict[str, bytes]:
    required = {envelope.target_digest, *envelope.context_digests}
    if not isinstance(resolved_inputs, Mapping) or set(resolved_inputs) != required:
        raise TotalColoringCampaignError("resolved inputs differ from the envelope")
    result = dict(resolved_inputs)
    for digest_value, payload in result.items():
        if type(payload) is not bytes or sha256_digest(payload) != digest_value:
            raise TotalColoringCampaignError("resolved input bytes changed")
    return result


def _candidate_inputs_from_envelope(
    envelope: ResearchNodeEnvelope, resolved_inputs: Mapping[str, bytes]
) -> tuple[TotalColoringResearchTask, bytes, SimpleGraph, bytes]:
    inputs = _exact_inputs(envelope, resolved_inputs)
    task = TotalColoringResearchTask.from_bytes(inputs[envelope.target_digest])
    try:
        target_payload = inputs[task.target_snapshot_digest]
        graph_payload = inputs[task.graph_payload_digest]
        formula_payload = inputs[task.formula_payload_digest]
    except KeyError as exc:
        raise TotalColoringCampaignError("candidate task context is absent") from exc
    graph = SimpleGraph.from_bytes(graph_payload)
    _candidate_payloads(
        task_payload=inputs[envelope.target_digest],
        target_snapshot_payload=target_payload,
        graph_payload=graph_payload,
        formula_payload=formula_payload,
    )
    return task, target_payload, graph, formula_payload


def _candidate_output(
    submission: ResearchSubmission,
) -> ResearchOutputBlob | None:
    candidates = tuple(
        item
        for item in submission.outputs
        if item.media_type == TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE
    )
    other = tuple(
        item
        for item in submission.outputs
        if item.media_type != TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE
    )
    if len(candidates) != 1 or any(
        item.media_type != CODEX_RUN_OBSERVATION_MEDIA_TYPE for item in other
    ):
        return None
    return candidates[0]


def _structured_output(
    submission: ResearchSubmission, media_type: str
) -> ResearchOutputBlob | None:
    outputs = tuple(item for item in submission.outputs if item.media_type == media_type)
    other = tuple(item for item in submission.outputs if item.media_type != media_type)
    if len(outputs) != 1 or any(
        item.media_type != CODEX_RUN_OBSERVATION_MEDIA_TYPE for item in other
    ):
        return None
    return outputs[0]


class TotalColoringCandidateChecker:
    """Replay a model-produced direct certificate through both target paths."""

    interface_version = "research.checker/1"
    capability = TOTAL_COLORING_CANDIDATE_CAPABILITY

    def check(
        self,
        envelope: ResearchNodeEnvelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome:
        try:
            task, target_payload, graph, _formula = (
                _candidate_inputs_from_envelope(envelope, resolved_inputs)
            )
            output = _candidate_output(submission)
            if output is None:
                raise TotalColoringCampaignError("candidate output inventory changed")
            check_total_coloring_candidate(
                task, target_payload, graph, output.payload
            )
        except (TypeError, ValueError, TotalColoringResearchError):
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                ("total-coloring-candidate-invalid",),
            )
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.VALID_CANDIDATE,
            (output.payload_digest,),
            ("total-coloring-dual-replay-valid",),
        )


def _handoff_inputs_from_envelope(
    envelope: ResearchNodeEnvelope, resolved_inputs: Mapping[str, bytes]
) -> tuple[CheckedTotalColoringCandidate, SimpleGraph, bytes]:
    inputs = _exact_inputs(envelope, resolved_inputs)
    checked = CheckedTotalColoringCandidate.from_bytes(
        inputs[envelope.target_digest]
    )
    graph = SimpleGraph.from_bytes(inputs[checked.graph_payload_digest])
    certificate_payload = inputs[checked.certificate_payload_digest]
    derive_recoloring_handoff(checked, graph, certificate_payload)
    return checked, graph, certificate_payload


class TotalColoringHandoffChecker:
    """Recompute the downstream result from the exact checked predecessor."""

    interface_version = "research.checker/1"
    capability = TOTAL_COLORING_HANDOFF_CAPABILITY

    def check(
        self,
        envelope: ResearchNodeEnvelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome:
        try:
            checked, graph, certificate_payload = _handoff_inputs_from_envelope(
                envelope, resolved_inputs
            )
            if (
                len(submission.outputs) != 1
                or submission.outputs[0].media_type
                != TOTAL_COLORING_HANDOFF_MEDIA_TYPE
            ):
                raise TotalColoringCampaignError("handoff output inventory changed")
            output = submission.outputs[0]
            observed = TotalColoringRecoloringHandoff.from_bytes(output.payload)
            expected = derive_recoloring_handoff(
                checked, graph, certificate_payload
            )
            if observed != expected or output.payload != expected.to_bytes():
                raise TotalColoringCampaignError("handoff output changed")
        except (KeyError, TypeError, ValueError, TotalColoringResearchError):
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                ("total-coloring-handoff-invalid",),
            )
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.VALID_CANDIDATE,
            (output.payload_digest,),
            ("total-coloring-handoff-valid",),
        )


class _BoundHandoffWorker:
    def __init__(
        self,
        envelope: ResearchNodeEnvelope,
        checked: CheckedTotalColoringCandidate,
        graph: SimpleGraph,
        certificate_payload: bytes,
    ) -> None:
        self.envelope_digest = envelope.payload_digest
        self.handoff = derive_recoloring_handoff(
            checked, graph, certificate_payload
        )

    def __call__(
        self, envelope: ResearchNodeEnvelope
    ) -> tuple[tuple[str, bytes], ...]:
        if envelope.payload_digest != self.envelope_digest:
            raise TotalColoringCampaignError("handoff worker received another envelope")
        return ((TOTAL_COLORING_HANDOFF_MEDIA_TYPE, self.handoff.to_bytes()),)


class TotalColoringHandoffExecutor:
    """Resolved-input executor suitable for a pinned distributed worker route."""

    interface_version = "proofgraph.total-coloring/handoff-executor@1"

    def execute(
        self,
        action: ProposedResearchAction,
        resolved_inputs: Mapping[str, bytes],
    ) -> CheckedResearchAttempt:
        if (
            action.binding.adapter_id != TOTAL_COLORING_ADAPTER_ID
            or action.binding.action_kind != TOTAL_COLORING_HANDOFF_ACTION_KIND
            or action.binding.worker_identity_digest
            != total_coloring_handoff_worker_identity()
            or action.binding.checker_identity_digest
            != total_coloring_handoff_checker_identity()
        ):
            raise TotalColoringCampaignError("handoff executor route changed")
        checked, graph, certificate_payload = _handoff_inputs_from_envelope(
            action.envelope, resolved_inputs
        )
        worker = _BoundHandoffWorker(
            action.envelope, checked, graph, certificate_payload
        )
        registry = ResearchComponentRegistry(
            workers={action.binding.worker_identity_digest: worker},
            checkers={
                action.binding.checker_identity_digest: (
                    TotalColoringHandoffChecker()
                )
            },
        )
        return InProcessResearchExecutor(registry).execute(action, resolved_inputs)


class TotalColoringCampaignExecutor:
    """Route candidate execution to an injected executor and handoff locally."""

    interface_version = "proofgraph.total-coloring/campaign-executor@1"

    def __init__(self, candidate_executor: object) -> None:
        execute = getattr(candidate_executor, "execute", None)
        if not callable(execute):
            raise TotalColoringCampaignError(
                "candidate executor must expose execute(action, resolved_inputs)"
            )
        self.candidate_executor = candidate_executor
        self.handoff_executor = TotalColoringHandoffExecutor()

    def execute(
        self,
        action: ProposedResearchAction,
        resolved_inputs: Mapping[str, bytes],
    ) -> CheckedResearchAttempt:
        if action.binding.action_kind in {
            TOTAL_COLORING_CANDIDATE_ACTION_KIND,
            TOTAL_COLORING_LEMMA_ACTION_KIND,
            TOTAL_COLORING_SKEPTIC_ACTION_KIND,
        }:
            result = self.candidate_executor.execute(action, dict(resolved_inputs))
        elif action.binding.action_kind == TOTAL_COLORING_HANDOFF_ACTION_KIND:
            result = self.handoff_executor.execute(action, resolved_inputs)
        else:
            raise TotalColoringCampaignError("campaign executor action is unsupported")
        if type(result) is not CheckedResearchAttempt:
            raise TotalColoringCampaignError(
                "campaign sub-executor returned another attempt type"
            )
        return result


@dataclass(frozen=True, slots=True)
class TotalColoringCampaignSeed:
    initial_graph: ResearchInitialGraph
    spec: ResearchCampaignSpec
    root_claim: Claim
    target_artifact: Artifact
    graph_artifact: Artifact
    formula_artifact: Artifact
    task: TotalColoringResearchTask
    target_snapshot_payload: bytes
    graph: SimpleGraph
    formula_payload: bytes

    def __post_init__(self) -> None:
        self.initial_graph.require_valid_digest()
        self.spec.require_valid_digest()
        self.root_claim.require_valid_digest()
        for artifact in (
            self.target_artifact,
            self.graph_artifact,
            self.formula_artifact,
        ):
            artifact.require_valid_digest()
        self.task.__post_init__()
        _candidate_payloads(
            task_payload=self.task.to_bytes(),
            target_snapshot_payload=self.target_snapshot_payload,
            graph_payload=self.graph.to_bytes(),
            formula_payload=self.formula_payload,
        )


def _seed_artifact(
    *,
    payload_digest: str,
    kind: str,
    problem_version: str,
    scope: ScopeRef,
    producer: str,
    parents: tuple[str, ...],
    media_type: str,
    role: str,
) -> Artifact:
    return Artifact(
        payload_digest=payload_digest,
        kind=kind,
        problem_version=problem_version,
        domain_pack_and_version=TOTAL_COLORING_DOMAIN_PACK,
        logical_scope=scope,
        producer_attempt=producer,
        parent_artifact_digests=tuple(sorted(parents)),
        declared_trust_requirements={
            "authority_effect": "none",
            "classification": "result-free-research-seed",
        },
        provenance={"role": role, "source": "frozen-total-coloring-instance"},
        media_type=media_type,
    ).with_digest()


def prepare_total_coloring_campaign_seed(
    *,
    target_snapshot_payload: bytes,
    graph: SimpleGraph,
    store: ContentAddressedStore,
    max_steps: int = 4,
    max_failures: int = 2,
    max_wall_time_ms: int = 2 * 60 * 60 * 1000,
    max_total_output_bytes: int = 16 * 1024 * 1024,
) -> TotalColoringCampaignSeed:
    """Persist a result-free instance seed for the generic campaign runner."""

    if type(target_snapshot_payload) is not bytes or type(graph) is not SimpleGraph:
        raise TotalColoringCampaignError("campaign seed inputs have the wrong type")
    if not isinstance(store, ContentAddressedStore):
        raise TotalColoringCampaignError("campaign seed requires a content store")
    degrees = [0] * graph.vertex_count
    for left, right in graph.edges:
        degrees[left] += 1
        degrees[right] += 1
    if any(item > 6 for item in degrees):
        raise TotalColoringCampaignError("campaign graph exceeds maximum degree six")
    task = build_total_coloring_task(target_snapshot_payload, graph)
    formula_payload = encode_total_coloring_cnf(graph).formula.payload
    scope_payload = {
        "graph_payload_digest": graph.payload_digest,
        "target_snapshot_digest": sha256_digest(target_snapshot_payload),
    }
    scope = ScopeRef(
        domain_pack_and_version=TOTAL_COLORING_DOMAIN_PACK,
        normalized_scope_digest=sha256_digest(canonical_json_bytes(scope_payload)),
        scope_payload=scope_payload,
    )
    problem_version = (
        "total-coloring-delta6-instance-poc/"
        f"{task.target_snapshot_digest[7:19]}/{graph.payload_digest[7:19]}"
    )
    producer = sha256_digest(
        b"total-coloring-result-free-seed/" + task.task_digest.encode("ascii")
    )
    statement_payload = (
        "The exact finite simple graph bound by graph_payload_digest admits a "
        "total coloring with colors 0 through 7.\n"
    ).encode("utf-8")
    payloads = (
        target_snapshot_payload,
        graph.to_bytes(),
        formula_payload,
        statement_payload,
    )
    for payload in payloads:
        observed = store.put(payload)
        if observed != sha256_digest(payload):
            raise TotalColoringCampaignError("content store changed seed bytes")
    target_artifact = _seed_artifact(
        payload_digest=task.target_snapshot_digest,
        kind=_TARGET_ARTIFACT_KIND,
        problem_version=problem_version,
        scope=scope,
        producer=producer,
        parents=(),
        media_type=TOTAL_COLORING_TARGET_MEDIA_TYPE,
        role="target",
    )
    graph_artifact = _seed_artifact(
        payload_digest=graph.payload_digest,
        kind=_GRAPH_ARTIFACT_KIND,
        problem_version=problem_version,
        scope=scope,
        producer=producer,
        parents=(target_artifact.artifact_digest,),
        media_type=TOTAL_COLORING_GRAPH_MEDIA_TYPE,
        role="graph",
    )
    formula_artifact = _seed_artifact(
        payload_digest=task.formula_payload_digest,
        kind=_FORMULA_ARTIFACT_KIND,
        problem_version=problem_version,
        scope=scope,
        producer=producer,
        parents=(graph_artifact.artifact_digest,),
        media_type=TOTAL_COLORING_FORMULA_MEDIA_TYPE,
        role="formula",
    )
    statement_artifact = _seed_artifact(
        payload_digest=sha256_digest(statement_payload),
        kind=_STATEMENT_ARTIFACT_KIND,
        problem_version=problem_version,
        scope=scope,
        producer=producer,
        parents=(graph_artifact.artifact_digest, target_artifact.artifact_digest),
        media_type="text/plain; charset=utf-8",
        role="instance-statement",
    )
    root_claim = Claim(
        problem_version=problem_version,
        kind="finite-existence",
        statement_artifact_digest=statement_artifact.artifact_digest,
        logical_scope=scope,
    ).with_digest()
    initial_graph = ResearchInitialGraph(
        root_question_digest=root_claim.claim_digest,
        artifacts=tuple(
            sorted(
                (
                    target_artifact,
                    graph_artifact,
                    formula_artifact,
                    statement_artifact,
                ),
                key=lambda item: item.artifact_digest,
            )
        ),
        claims=(root_claim,),
        edges=(),
        assessments=(),
        opaque_observation_digests=(),
    ).with_digest()
    spec = ResearchCampaignSpec(
        root_question_digest=root_claim.claim_digest,
        initial_state_digest=initial_graph.initial_state_digest,
        initial_frontier_digest=initial_graph.initial_state_digest,
        adapter_id=TOTAL_COLORING_ADAPTER_ID,
        limits=ResearchCampaignLimits(
            max_steps=max_steps,
            max_failures=max_failures,
            max_wall_time_ms=max_wall_time_ms,
            max_total_output_bytes=max_total_output_bytes,
        ),
    ).with_digest()
    return TotalColoringCampaignSeed(
        initial_graph=initial_graph,
        spec=spec,
        root_claim=root_claim,
        target_artifact=target_artifact,
        graph_artifact=graph_artifact,
        formula_artifact=formula_artifact,
        task=task,
        target_snapshot_payload=target_snapshot_payload,
        graph=graph,
        formula_payload=formula_payload,
    )


class TotalColoringResearchCampaignAdapter:
    """A generic ResearchCampaign adapter with a byte-causal second stage."""

    interface_version = "research.domain-adapter/1"
    adapter_id = TOTAL_COLORING_ADAPTER_ID

    def __init__(
        self,
        seed: TotalColoringCampaignSeed,
        candidate_routes: tuple[TotalColoringCandidateRoute, ...],
        *,
        lemma_route_templates: tuple[
            TotalColoringTheoremRouteTemplate, ...
        ] = (),
        skeptic_route_templates: tuple[
            TotalColoringTheoremRouteTemplate, ...
        ] = (),
        campaign_objective: str | None = None,
        configuration_kind_focus: str | None = None,
    ) -> None:
        if type(seed) is not TotalColoringCampaignSeed:
            raise TotalColoringCampaignError("adapter seed has the wrong type")
        seed.__post_init__()
        if (
            type(candidate_routes) is not tuple
            or not candidate_routes
            or any(type(item) is not TotalColoringCandidateRoute for item in candidate_routes)
        ):
            raise TotalColoringCampaignError("adapter routes are malformed")
        for item in candidate_routes:
            item.__post_init__()
            if item.checker_identity_digest != total_coloring_candidate_checker_identity():
                raise TotalColoringCampaignError("candidate checker route changed")
        if len({item.strategy_id for item in candidate_routes}) != len(candidate_routes):
            raise TotalColoringCampaignError("candidate route ids must be unique")
        for routes, stage, label in (
            (lemma_route_templates, LEMMA_STAGE, "lemma"),
            (skeptic_route_templates, SKEPTIC_STAGE, "skeptic"),
        ):
            if type(routes) is not tuple or any(
                type(item) is not TotalColoringTheoremRouteTemplate
                for item in routes
            ):
                raise TotalColoringCampaignError(f"adapter {label} routes are malformed")
            for item in routes:
                item.__post_init__()
                if (
                    item.stage != stage
                    or item.checker_identity_digest
                    != total_coloring_theorem_checker_identity(stage)
                ):
                    raise TotalColoringCampaignError(
                        f"adapter {label} checker route changed"
                    )
            if len({item.strategy_id for item in routes}) != len(routes):
                raise TotalColoringCampaignError(
                    f"adapter {label} route ids must be unique"
                )
        if skeptic_route_templates and not lemma_route_templates:
            raise TotalColoringCampaignError(
                "skeptic routes require a structured lemma route"
            )
        focused = campaign_objective is not None or configuration_kind_focus is not None
        if focused and (
            type(campaign_objective) is not str
            or not campaign_objective
            or campaign_objective.strip() != campaign_objective
            or "\x00" in campaign_objective
            or len(campaign_objective.encode("utf-8")) > 16 * 1024
            or type(configuration_kind_focus) is not str
            or _ROLE.fullmatch(configuration_kind_focus) is None
        ):
            raise TotalColoringCampaignError("adapter theorem focus is malformed")
        self.seed = seed
        self.candidate_routes = candidate_routes
        self.lemma_route_templates = lemma_route_templates
        self.skeptic_route_templates = skeptic_route_templates
        self.campaign_objective = campaign_objective
        self.configuration_kind_focus = configuration_kind_focus

    @property
    def coordinator_derivation_identity_digest(self) -> str:
        identity = {
            "adapter_id": self.adapter_id,
            "adapter_source_digest": sha256_digest(Path(__file__).read_bytes()),
            "candidate_routes": [item.identity_dict() for item in self.candidate_routes],
            "graph_payload_digest": self.seed.graph.payload_digest,
            "initial_state_digest": self.seed.initial_graph.initial_state_digest,
            "profile": "proofgraph.research.coordinator-derivation-source-closure/1",
            "lemma_route_templates": [
                item.identity_dict() for item in self.lemma_route_templates
            ],
            "skeptic_route_templates": [
                item.identity_dict() for item in self.skeptic_route_templates
            ],
            "task_digest": self.seed.task.task_digest,
        }
        if self.campaign_objective is not None:
            identity["theorem_focus"] = {
                "campaign_objective": self.campaign_objective,
                "configuration_kind": self.configuration_kind_focus,
            }
        return sha256_digest(
            canonical_json_bytes(identity)
        )

    def _require_theorem_focus(
        self, task: TotalColoringLemmaTask | TotalColoringSkepticTask
    ) -> None:
        if (
            task.campaign_objective != self.campaign_objective
            or task.configuration_kind_focus != self.configuration_kind_focus
        ):
            raise TotalColoringCampaignError("theorem task focus differs from campaign")

    def _require_state(self, state: ResearchStateView) -> None:
        if type(state) is not ResearchStateView:
            raise TotalColoringCampaignError("adapter state has the wrong type")
        state.__post_init__()
        if (
            state.campaign_digest != self.seed.spec.campaign_digest
            or state.root_question_digest != self.seed.root_claim.claim_digest
            or not {
                self.seed.target_artifact.artifact_digest,
                self.seed.graph_artifact.artifact_digest,
                self.seed.formula_artifact.artifact_digest,
            }.issubset(item.artifact_digest for item in state.artifacts)
        ):
            raise TotalColoringCampaignError("adapter received another campaign state")

    @staticmethod
    def _artifact(state: ResearchStateView, kind: str) -> Artifact | None:
        matches = tuple(item for item in state.artifacts if item.kind == kind)
        if len(matches) > 1:
            raise TotalColoringCampaignError("campaign contains duplicate stage artifacts")
        return None if not matches else matches[0]

    @staticmethod
    def _failure_count(state: ResearchStateView, stage: str) -> int:
        diagnostic = f"total-coloring-{stage}-did-not-pass"
        return sum(item.diagnostic == diagnostic for item in state.assessments)

    def propose_actions(
        self,
        state: ResearchStateView,
        resolved_observations: Mapping[str, bytes],
    ) -> tuple[ProposedResearchAction, ...]:
        self._require_state(state)
        if not isinstance(resolved_observations, Mapping) or set(
            resolved_observations
        ) != set(state.opaque_observation_digests):
            raise TotalColoringCampaignError("resolved observations differ from state")
        for digest_value, payload in resolved_observations.items():
            if type(payload) is not bytes or sha256_digest(payload) != digest_value:
                raise TotalColoringCampaignError("resolved observation bytes changed")

        certificate_artifact = self._artifact(state, _CERTIFICATE_ARTIFACT_KIND)
        if certificate_artifact is None:
            offset = min(
                self._failure_count(state, "candidate"),
                len(self.candidate_routes),
            )
            return tuple(
                build_total_coloring_candidate_action(
                    frontier_digest=state.frontier_digest,
                    task_payload=self.seed.task.to_bytes(),
                    target_snapshot_payload=self.seed.target_snapshot_payload,
                    graph_payload=self.seed.graph.to_bytes(),
                    formula_payload=self.seed.formula_payload,
                    route=route,
                )
                for route in self.candidate_routes[offset:]
            )
        handoff_artifact = self._artifact(state, _HANDOFF_ARTIFACT_KIND)
        if handoff_artifact is None:
            if self._failure_count(state, "handoff"):
                return ()
            checked_digest = certificate_artifact.provenance.get(
                "checked_candidate_payload_digest"
            )
            if type(checked_digest) is not str:
                raise TotalColoringCampaignError("certificate lost its checked handoff")
            try:
                checked_payload = resolved_observations[checked_digest]
                certificate_payload = resolved_observations[
                    certificate_artifact.payload_digest
                ]
            except KeyError as exc:
                raise TotalColoringCampaignError(
                    "candidate handoff bytes are unavailable"
                ) from exc
            return (
                build_total_coloring_handoff_action(
                    frontier_digest=state.frontier_digest,
                    checked_candidate_payload=checked_payload,
                    graph_payload=self.seed.graph.to_bytes(),
                    certificate_payload=certificate_payload,
                ),
            )

        try:
            handoff_payload = resolved_observations[handoff_artifact.payload_digest]
        except KeyError as exc:
            raise TotalColoringCampaignError("checked handoff bytes are unavailable") from exc
        handoff_payloads = (handoff_payload,)
        lemma_artifact = self._artifact(state, _LEMMA_ARTIFACT_KIND)
        if lemma_artifact is None:
            if not self.lemma_route_templates:
                return ()
            lemma_task = build_total_coloring_lemma_task(
                root_claim_digest=self.seed.root_claim.claim_digest,
                target_snapshot_payload=self.seed.target_snapshot_payload,
                handoff_payloads=handoff_payloads,
                campaign_objective=self.campaign_objective,
                configuration_kind_focus=self.configuration_kind_focus,
            )
            offset = min(
                self._failure_count(state, "lemma"),
                len(self.lemma_route_templates),
            )
            return tuple(
                build_total_coloring_lemma_action(
                    adapter_id=self.adapter_id,
                    frontier_digest=state.frontier_digest,
                    task_payload=lemma_task.to_bytes(),
                    target_snapshot_payload=self.seed.target_snapshot_payload,
                    handoff_payloads=handoff_payloads,
                    route=template.for_task(lemma_task),
                )
                for template in self.lemma_route_templates[offset:]
            )

        if self._artifact(state, _SKEPTIC_ARTIFACT_KIND) is not None:
            return ()
        if not self.skeptic_route_templates:
            return ()
        try:
            lemma_payload = resolved_observations[lemma_artifact.payload_digest]
        except KeyError as exc:
            raise TotalColoringCampaignError("structured lemma bytes are unavailable") from exc
        skeptic_task = build_total_coloring_skeptic_task(
            root_claim_digest=self.seed.root_claim.claim_digest,
            target_snapshot_payload=self.seed.target_snapshot_payload,
            lemma_candidate_payload=lemma_payload,
            handoff_payloads=handoff_payloads,
            campaign_objective=self.campaign_objective,
            configuration_kind_focus=self.configuration_kind_focus,
        )
        offset = min(
            self._failure_count(state, "skeptic"),
            len(self.skeptic_route_templates),
        )
        return tuple(
            build_total_coloring_skeptic_action(
                adapter_id=self.adapter_id,
                frontier_digest=state.frontier_digest,
                task_payload=skeptic_task.to_bytes(),
                target_snapshot_payload=self.seed.target_snapshot_payload,
                lemma_candidate_payload=lemma_payload,
                handoff_payloads=handoff_payloads,
                route=template.for_task(skeptic_task),
            )
            for template in self.skeptic_route_templates[offset:]
        )

    def _artifact_from_output(
        self,
        *,
        attempt: CheckedResearchAttempt,
        output: ResearchOutputBlob,
        kind: str,
        media_type: str,
        parents: tuple[str, ...],
        role: str,
        classification: str = "dual-replayed-research-poc",
        extra_provenance: Mapping[str, Any] | None = None,
    ) -> Artifact:
        return Artifact(
            payload_digest=output.payload_digest,
            kind=kind,
            problem_version=self.seed.root_claim.problem_version,
            domain_pack_and_version=TOTAL_COLORING_DOMAIN_PACK,
            logical_scope=self.seed.root_claim.logical_scope,
            producer_attempt=attempt.action.binding.action_digest,
            parent_artifact_digests=tuple(sorted(parents)),
            declared_trust_requirements={
                "authority_effect": "none",
                "classification": classification,
            },
            provenance={
                "action_digest": attempt.action.binding.action_digest,
                "role": role,
                **({} if extra_provenance is None else dict(extra_provenance)),
            },
            media_type=media_type,
        ).with_digest()

    @staticmethod
    def _delta(
        attempt: CheckedResearchAttempt,
        *,
        artifacts: tuple[Artifact, ...] = (),
        edges: tuple[EvidenceEdge, ...] = (),
        assessments: tuple[ResearchAssessment, ...] = (),
        observations: tuple[str, ...] = (),
        new_blobs: tuple[ResearchOutputBlob, ...] = (),
    ) -> DerivedResearchDelta:
        check_digest = (
            None
            if attempt.check_result is None
            else attempt.check_result.check_digest
        )
        delta = ResearchGraphDelta(
            action_digest=attempt.action.binding.action_digest,
            check_result_digest=check_digest,
            artifacts=tuple(sorted(artifacts, key=lambda item: item.artifact_digest)),
            claims=(),
            edges=tuple(sorted(edges, key=lambda item: item.edge_digest)),
            assessments=tuple(
                sorted(assessments, key=lambda item: item.assessment_digest)
            ),
            opaque_observation_digests=tuple(sorted(set(observations))),
        ).with_digest()
        return DerivedResearchDelta(
            delta,
            tuple(sorted(new_blobs, key=lambda item: item.payload_digest)),
        )

    def _failure_delta(
        self, attempt: CheckedResearchAttempt, *, stage: str
    ) -> DerivedResearchDelta:
        observations = (
            ()
            if attempt.submission is None
            else tuple(sorted(item.payload_digest for item in attempt.submission.outputs))
        )
        check_digest = (
            None
            if attempt.check_result is None
            else attempt.check_result.check_digest
        )
        kind = (
            ResearchAssessmentKind.REJECTED
            if attempt.check_result is not None
            and attempt.check_result.verdict is ResearchCheckVerdict.INVALID_CANDIDATE
            else ResearchAssessmentKind.INCONCLUSIVE
        )
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=self.seed.root_claim.claim_digest,
            check_result_digest=check_digest,
            kind=kind,
            evidence_artifact_digests=(),
            observation_payload_digests=observations,
            diagnostic=f"total-coloring-{stage}-did-not-pass",
        ).with_digest()
        return self._delta(
            attempt, assessments=(assessment,), observations=observations
        )

    def derive_delta(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        self._require_state(state)
        if type(attempt) is not CheckedResearchAttempt:
            raise TotalColoringCampaignError("checked attempt has the wrong type")
        attempt.__post_init__()
        if attempt.action.binding.adapter_id != self.adapter_id:
            raise TotalColoringCampaignError("attempt is routed to another adapter")
        _exact_inputs(attempt.action.envelope, resolved_inputs)
        if attempt.action.binding.action_kind == TOTAL_COLORING_CANDIDATE_ACTION_KIND:
            return self._derive_candidate(state, attempt, resolved_inputs)
        if attempt.action.binding.action_kind == TOTAL_COLORING_HANDOFF_ACTION_KIND:
            return self._derive_handoff(state, attempt, resolved_inputs)
        if attempt.action.binding.action_kind == TOTAL_COLORING_LEMMA_ACTION_KIND:
            return self._derive_theorem_stage(
                state, attempt, resolved_inputs, stage=LEMMA_STAGE
            )
        if attempt.action.binding.action_kind == TOTAL_COLORING_SKEPTIC_ACTION_KIND:
            return self._derive_theorem_stage(
                state, attempt, resolved_inputs, stage=SKEPTIC_STAGE
            )
        raise TotalColoringCampaignError("attempt action kind is unsupported")

    def _derive_candidate(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        route = next(
            (
                item
                for item in self.candidate_routes
                if item.strategy_id == attempt.action.binding.strategy_id
                and item.worker_identity_digest
                == attempt.action.binding.worker_identity_digest
            ),
            None,
        )
        if route is None:
            raise TotalColoringCampaignError("candidate attempt route changed")
        expected = build_total_coloring_candidate_action(
            frontier_digest=state.frontier_digest,
            task_payload=self.seed.task.to_bytes(),
            target_snapshot_payload=self.seed.target_snapshot_payload,
            graph_payload=self.seed.graph.to_bytes(),
            formula_payload=self.seed.formula_payload,
            route=route,
        )
        if (
            attempt.action.binding != expected.binding
            or attempt.action.envelope != expected.envelope
        ):
            raise TotalColoringCampaignError("candidate attempt differs from proposal")
        if (
            attempt.submission is None
            or attempt.check_result is None
            or attempt.check_result.verdict
            is not ResearchCheckVerdict.VALID_CANDIDATE
        ):
            return self._failure_delta(attempt, stage="candidate")
        output = _candidate_output(attempt.submission)
        if (
            output is None
            or output.payload_digest
            not in attempt.check_result.checked_output_digests
        ):
            raise TotalColoringCampaignError("candidate checker binding changed")
        checked = check_total_coloring_candidate(
            self.seed.task,
            self.seed.target_snapshot_payload,
            self.seed.graph,
            output.payload,
        )
        checked_blob = ResearchOutputBlob.capture(
            TOTAL_COLORING_CHECKED_CANDIDATE_MEDIA_TYPE,
            checked.to_bytes(),
        )
        artifact = self._artifact_from_output(
            attempt=attempt,
            output=output,
            kind=_CERTIFICATE_ARTIFACT_KIND,
            media_type=TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE,
            parents=(
                self.seed.graph_artifact.artifact_digest,
                self.seed.formula_artifact.artifact_digest,
            ),
            role="checked-certificate",
            extra_provenance={
                "checked_candidate_payload_digest": checked_blob.payload_digest,
                "replay_paths": "primary+independent",
            },
        )
        edge = EvidenceEdge(
            kind="tests",
            parent_claim_digest=self.seed.root_claim.claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=(artifact.artifact_digest,),
        ).with_digest()
        observations = tuple(
            sorted((output.payload_digest, checked_blob.payload_digest))
        )
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=self.seed.root_claim.claim_digest,
            check_result_digest=attempt.check_result.check_digest,
            kind=ResearchAssessmentKind.CHECKED_INSTANCE,
            evidence_artifact_digests=(artifact.artifact_digest,),
            observation_payload_digests=observations,
            diagnostic=(
                "model candidate passed two direct semantic replays; this is "
                "finite-instance evidence and creates no theorem authority"
            ),
        ).with_digest()
        return self._delta(
            attempt,
            artifacts=(artifact,),
            edges=(edge,),
            assessments=(assessment,),
            observations=observations,
            new_blobs=(checked_blob,),
        )

    def _derive_handoff(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        checked, graph, certificate_payload = _handoff_inputs_from_envelope(
            attempt.action.envelope, resolved_inputs
        )
        expected = build_total_coloring_handoff_action(
            frontier_digest=state.frontier_digest,
            checked_candidate_payload=checked.to_bytes(),
            graph_payload=graph.to_bytes(),
            certificate_payload=certificate_payload,
        )
        if (
            attempt.action.binding != expected.binding
            or attempt.action.envelope != expected.envelope
        ):
            raise TotalColoringCampaignError("handoff attempt differs from proposal")
        if (
            attempt.submission is None
            or attempt.check_result is None
            or attempt.check_result.verdict
            is not ResearchCheckVerdict.VALID_CANDIDATE
        ):
            return self._failure_delta(attempt, stage="handoff")
        if (
            len(attempt.submission.outputs) != 1
            or attempt.submission.outputs[0].media_type
            != TOTAL_COLORING_HANDOFF_MEDIA_TYPE
        ):
            raise TotalColoringCampaignError("handoff output inventory changed")
        output = attempt.submission.outputs[0]
        if output.payload_digest not in attempt.check_result.checked_output_digests:
            raise TotalColoringCampaignError("handoff checker binding changed")
        observed = TotalColoringRecoloringHandoff.from_bytes(output.payload)
        expected_handoff = derive_recoloring_handoff(
            checked, graph, certificate_payload
        )
        if observed != expected_handoff:
            raise TotalColoringCampaignError("handoff semantic output changed")
        certificate_artifact = self._artifact(state, _CERTIFICATE_ARTIFACT_KIND)
        if certificate_artifact is None:
            raise TotalColoringCampaignError("handoff lost its candidate artifact")
        artifact = self._artifact_from_output(
            attempt=attempt,
            output=output,
            kind=_HANDOFF_ARTIFACT_KIND,
            media_type=TOTAL_COLORING_HANDOFF_MEDIA_TYPE,
            parents=(certificate_artifact.artifact_digest,),
            role="recoloring-causal-handoff",
            extra_provenance={
                "certificate_payload_digest": checked.certificate_payload_digest,
                "checked_candidate_payload_digest": checked.check_digest,
                "local_extension_obligation_payload_digests": [
                    item.payload_digest
                    for item in observed.local_extension_obligations
                ],
                "recoloring_handoff_profile": observed.profile,
            },
        )
        edge = EvidenceEdge(
            kind="derived_from",
            parent_claim_digest=self.seed.root_claim.claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=(artifact.artifact_digest,),
        ).with_digest()
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=self.seed.root_claim.claim_digest,
            check_result_digest=attempt.check_result.check_digest,
            kind=ResearchAssessmentKind.EMPIRICALLY_SUPPORTED,
            evidence_artifact_digests=(artifact.artifact_digest,),
            observation_payload_digests=(output.payload_digest,),
            diagnostic=(
                "downstream local-extension handoff retained the exact graph, "
                "accepted certificate, partial-coloring identities, and local "
                "boundary/extension assignments under two semantic replays"
            ),
        ).with_digest()
        return self._delta(
            attempt,
            artifacts=(artifact,),
            edges=(edge,),
            assessments=(assessment,),
            observations=(output.payload_digest,),
        )

    def _derive_theorem_stage(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
        *,
        stage: str,
    ) -> DerivedResearchDelta:
        inputs = dict(resolved_inputs)
        if stage == LEMMA_STAGE:
            templates = self.lemma_route_templates
            task = TotalColoringLemmaTask.from_bytes(
                inputs[attempt.action.envelope.target_digest]
            )
            handoff_payloads = tuple(
                inputs[item] for item in task.source_handoff_payload_digests
            )
            lemma_payload = None
        elif stage == SKEPTIC_STAGE:
            templates = self.skeptic_route_templates
            task = TotalColoringSkepticTask.from_bytes(
                inputs[attempt.action.envelope.target_digest]
            )
            handoff_payloads = tuple(
                inputs[item] for item in task.source_handoff_payload_digests
            )
            lemma_payload = inputs[task.lemma_candidate_payload_digest]
        else:
            raise TotalColoringCampaignError("theorem derivation stage is unsupported")
        self._require_theorem_focus(task)
        template = next(
            (
                item
                for item in templates
                if item.strategy_id == attempt.action.binding.strategy_id
                and item.worker_identity_digest
                == attempt.action.binding.worker_identity_digest
            ),
            None,
        )
        if template is None:
            raise TotalColoringCampaignError("theorem attempt route changed")
        route = template.for_task(task)
        if stage == LEMMA_STAGE:
            expected = build_total_coloring_lemma_action(
                adapter_id=self.adapter_id,
                frontier_digest=state.frontier_digest,
                task_payload=task.to_bytes(),
                target_snapshot_payload=self.seed.target_snapshot_payload,
                handoff_payloads=handoff_payloads,
                route=route,
            )
        else:
            if lemma_payload is None:
                raise TotalColoringCampaignError("skeptic lemma payload is absent")
            expected = build_total_coloring_skeptic_action(
                adapter_id=self.adapter_id,
                frontier_digest=state.frontier_digest,
                task_payload=task.to_bytes(),
                target_snapshot_payload=self.seed.target_snapshot_payload,
                lemma_candidate_payload=lemma_payload,
                handoff_payloads=handoff_payloads,
                route=route,
            )
        if (
            attempt.action.binding != expected.binding
            or attempt.action.envelope != expected.envelope
        ):
            raise TotalColoringCampaignError("theorem attempt differs from proposal")
        if (
            attempt.submission is None
            or attempt.check_result is None
            or attempt.check_result.verdict
            is not ResearchCheckVerdict.VALID_CANDIDATE
        ):
            return self._failure_delta(attempt, stage=stage)

        media_type = (
            TOTAL_COLORING_LEMMA_MEDIA_TYPE
            if stage == LEMMA_STAGE
            else TOTAL_COLORING_SKEPTIC_MEDIA_TYPE
        )
        output = _structured_output(attempt.submission, media_type)
        if (
            output is None
            or output.payload_digest
            not in attempt.check_result.checked_output_digests
        ):
            raise TotalColoringCampaignError("theorem checker binding changed")
        handoff_artifact = self._artifact(state, _HANDOFF_ARTIFACT_KIND)
        if handoff_artifact is None:
            raise TotalColoringCampaignError("theorem stage lost its checked handoff")
        if stage == LEMMA_STAGE:
            candidate = TotalColoringLemmaCandidate.from_bytes(output.payload)
            if (
                candidate.task_payload_digest != task.payload_digest
                or candidate.source_handoff_payload_digests
                != task.source_handoff_payload_digests
            ):
                raise TotalColoringCampaignError("lemma causal binding changed")
            kind = _LEMMA_ARTIFACT_KIND
            role = "structured-recoloring-lemma-candidate"
            parents = (handoff_artifact.artifact_digest,)
            edge_kind = "derived_from"
            diagnostic = (
                "structured recoloring-lemma proposal is causally bound to "
                "checked finite handoffs; only schema and input identity were checked"
            )
            extra = {
                "candidate_id": candidate.candidate_id,
                "semantic_validation": "not-performed",
            }
        else:
            if lemma_payload is None:
                raise TotalColoringCampaignError("skeptic lemma payload is absent")
            report = TotalColoringSkepticReport.from_bytes(output.payload)
            if (
                report.task_payload_digest != task.payload_digest
                or report.lemma_candidate_payload_digest
                != task.lemma_candidate_payload_digest
            ):
                raise TotalColoringCampaignError("skeptic causal binding changed")
            lemma_artifact = self._artifact(state, _LEMMA_ARTIFACT_KIND)
            if (
                lemma_artifact is None
                or lemma_artifact.payload_digest
                != task.lemma_candidate_payload_digest
            ):
                raise TotalColoringCampaignError(
                    "skeptic did not consume the retained structured lemma"
                )
            kind = _SKEPTIC_ARTIFACT_KIND
            role = "structured-generalization-skeptic-report"
            parents = (
                handoff_artifact.artifact_digest,
                lemma_artifact.artifact_digest,
            )
            edge_kind = "tests"
            diagnostic = (
                "structured skeptic report consumed only the checked lemma record "
                "and exact handoffs; its mathematical judgments remain unverified"
            )
            extra = {
                "disposition": report.disposition,
                "semantic_validation": "not-performed",
            }
        artifact = self._artifact_from_output(
            attempt=attempt,
            output=output,
            kind=kind,
            media_type=media_type,
            parents=parents,
            role=role,
            classification="structured-causal-research-only",
            extra_provenance=extra,
        )
        edge = EvidenceEdge(
            kind=edge_kind,
            parent_claim_digest=self.seed.root_claim.claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=(artifact.artifact_digest,),
        ).with_digest()
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=self.seed.root_claim.claim_digest,
            check_result_digest=attempt.check_result.check_digest,
            kind=ResearchAssessmentKind.CHECKED_INSTANCE,
            evidence_artifact_digests=(artifact.artifact_digest,),
            observation_payload_digests=(output.payload_digest,),
            diagnostic=diagnostic,
        ).with_digest()
        return self._delta(
            attempt,
            artifacts=(artifact,),
            edges=(edge,),
            assessments=(assessment,),
            observations=(output.payload_digest,),
        )


__all__ = [
    "TOTAL_COLORING_ADAPTER_ID",
    "TOTAL_COLORING_CANDIDATE_ACTION_KIND",
    "TOTAL_COLORING_CANDIDATE_CAPABILITY",
    "TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE",
    "TOTAL_COLORING_CHECKED_CANDIDATE_MEDIA_TYPE",
    "TOTAL_COLORING_CODEX_OUTPUT_PATH",
    "TOTAL_COLORING_CODEX_OUTPUT_ROLE",
    "TOTAL_COLORING_DOMAIN_PACK",
    "TOTAL_COLORING_FORMULA_MEDIA_TYPE",
    "TOTAL_COLORING_GRAPH_MEDIA_TYPE",
    "TOTAL_COLORING_HANDOFF_ACTION_KIND",
    "TOTAL_COLORING_HANDOFF_CAPABILITY",
    "TOTAL_COLORING_HANDOFF_MEDIA_TYPE",
    "TOTAL_COLORING_TARGET_MEDIA_TYPE",
    "TOTAL_COLORING_TASK_MEDIA_TYPE",
    "TotalColoringCampaignError",
    "TotalColoringCampaignExecutor",
    "TotalColoringCampaignSeed",
    "TotalColoringCandidateChecker",
    "TotalColoringCandidateRoute",
    "TotalColoringHandoffChecker",
    "TotalColoringHandoffExecutor",
    "TotalColoringResearchCampaignAdapter",
    "build_total_coloring_candidate_action",
    "build_total_coloring_handoff_action",
    "fixture_total_coloring_candidate_route",
    "prepare_total_coloring_campaign_seed",
    "total_coloring_candidate_checker_identity",
    "total_coloring_codex_output_role_specs",
    "total_coloring_handoff_checker_identity",
    "total_coloring_handoff_worker_identity",
]
