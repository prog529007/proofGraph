"""Experiment-specific campaign adapter for the exact cubic 3DC POC.

The adapter is deliberately a small state machine over graph records.  It has
no private step counter or deployment state: the next stage is reconstructed
from checked, stage-tagged artifacts already present in ``ResearchStateView``.
The primary path has three exploration memos with three bound live candidate
certificates, three byte-identical promoted certificates, three exact Lean
leaves, one Lean assembly, one structured skeptic report, and one final
aggregate audit. A deterministic finder may replace promotion for an instance
only after its live exploration explicitly falls back without a candidate.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
import sys
from threading import local
from types import FunctionType, MappingProxyType
from typing import Any, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.models import Artifact, Claim, EvidenceEdge
from proofgraph.research import ResearchOutputBlob
from proofgraph.storage import ContentAddressedStore
import proofgraph_graphs.models as graph_models_module
from proofgraph_graphs.models import SimpleGraph
from proofgraph_research.codex_executor import CODEX_RUN_OBSERVATION_MEDIA_TYPE
from proofgraph_research.models import (
    CheckedResearchAttempt,
    DerivedResearchDelta,
    ProposedResearchAction,
    ResearchAssessment,
    ResearchAssessmentKind,
    ResearchCheckVerdict,
    ResearchGraphDelta,
    ResearchStateView,
)
from proofgraph_research.strategy import (
    RESEARCH_STRATEGY_CAPSULE_MEDIA_TYPE,
    RESEARCH_STRATEGY_SELECTION_MEDIA_TYPE,
    ResearchStrategyCapsule,
    ResearchStrategySelection,
)

import proofgraph_cubic3dc.independent as independent_module
import proofgraph_cubic3dc.models as cubic_models_module
from proofgraph_cubic3dc.models import ThreeDecompositionCertificate
import proofgraph_cubic3dc.predicates as predicates_module

from .codex import (
    build_cubic3dc_codex_stage_action,
    cubic3dc_codex_implementation_identity,
)
from .components import (
    CERTIFICATE_MEDIA_TYPE,
    EXPLORE_ACTION_KIND,
    FIND_FALLBACK_ACTION_KIND,
    FINAL_AUDIT_ACTION_KIND,
    FINAL_AUDIT_REPORT_MEDIA_TYPE,
    PROMOTE_ACTION_KIND,
    SKEPTIC_REPORT_MEDIA_TYPE,
    SKEPTIC_ACTION_KIND,
    STAGE_MEMO_MEDIA_TYPE,
    build_certificate_fallback_action,
    build_certificate_promotion_action,
    build_final_audit_action,
    build_stage_action,
)
from .experiment import (
    CUBIC3DC_ADAPTER_ID,
    Cubic3DCCampaignPlan,
    Cubic3DCSeed,
)
from .lean import (
    CUBIC3DC_ASSEMBLY_GOAL_KIND,
    CUBIC3DC_LEAF_GOAL_KIND,
    Cubic3DCCheckedLeafReceipt,
    Cubic3DCLeanGoal,
    Cubic3DCLeanObservation,
    cubic3dc_lean_executor_identity,
    prepare_assembly_lean_goal,
    prepare_leaf_lean_goal,
)
from .lean_components import (
    LEAN_ASSEMBLY_ACTION_KIND,
    LEAN_CHECKED_LEAF_RECEIPT_MEDIA_TYPE,
    LEAN_GOAL_MEDIA_TYPE,
    LEAN_LEAF_ACTION_KIND,
    LEAN_OBSERVATION_MEDIA_TYPE,
    build_cubic3dc_lean_action,
)
from .wire import (
    CAMPAIGN_SCOPE,
    STAGE_CERTIFICATE_FALLBACK,
    STAGE_CERTIFICATE_PROMOTION,
    STAGE_EXPLORATION,
    STAGE_SKEPTIC,
    Cubic3DCFinalAuditReport,
    Cubic3DCFinalAuditRequest,
    Cubic3DCSkepticReport,
    Cubic3DCStageMemo,
    Cubic3DCStageRequest,
    SKEPTIC_DISPOSITION_BLOCKED,
    SKEPTIC_DISPOSITION_CLEAR,
    hog_id_for_scope,
    scope_for_hog_id,
)


class Cubic3DCCampaignAdapterError(ValueError):
    """The retained cubic 3DC campaign graph cannot be continued exactly."""


CUBIC3DC_EXPLORATION_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/Cubic3DCExplorationMemo@2"
)
CUBIC3DC_EXPLORATION_CANDIDATE_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/Cubic3DCExplorationCandidate@1"
)
CUBIC3DC_REUSABLE_STRATEGY_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/ReusableStrategyRecipe@1"
)
CUBIC3DC_CERTIFICATE_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/Cubic3DCCertificate@1"
)
CUBIC3DC_LEAN_SOURCE_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/Cubic3DCLeanSource@1"
)
CUBIC3DC_LEAN_GOAL_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/Cubic3DCLeanGoal@1"
)
CUBIC3DC_LEAN_OBSERVATION_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/Cubic3DCLeanObservation@1"
)
CUBIC3DC_LEAN_RECEIPT_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/Cubic3DCCheckedLeafReceipt@1"
)
CUBIC3DC_SKEPTIC_REPORT_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/Cubic3DCSkepticReport@1"
)
CUBIC3DC_FINAL_AUDIT_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/Cubic3DCFinalAudit@2"
)

STAGE_LEAN_LEAF: Final[str] = "lean-leaf"
STAGE_LEAN_ASSEMBLY: Final[str] = "lean-assembly"
STAGE_FINAL_AUDIT: Final[str] = "final-audit"
STAGE_CHECKED_CERTIFICATE: Final[str] = "checked-certificate"

ROLE_MEMO: Final[str] = "memo"
ROLE_CANDIDATE: Final[str] = "candidate"
ROLE_CERTIFICATE: Final[str] = "certificate"
ROLE_SOURCE: Final[str] = "source"
ROLE_GOAL: Final[str] = "goal"
ROLE_OBSERVATION: Final[str] = "observation"
ROLE_RECEIPT: Final[str] = "receipt"
ROLE_REPORT: Final[str] = "report"
ROLE_STRATEGY: Final[str] = "strategy"

_LEAN_SOURCE_MEDIA_TYPE: Final[str] = "text/x-lean; charset=utf-8"
_FALLBACK_PROFILE: Final[str] = (
    "proofgraph.cubic3dc.research/deterministic-stage-fallback@2"
)
_FINDER_PROFILE: Final[str] = (
    "proofgraph.cubic3dc.research/scipy-milp-finder-source-closure@2"
)


def _fail(message: str) -> None:
    raise Cubic3DCCampaignAdapterError(message)


def _digest(value: object, *, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise Cubic3DCCampaignAdapterError(
            f"{label} must be a canonical digest"
        ) from exc


def _source_digest(module: object) -> str:
    source = getattr(module, "__file__", None)
    if type(source) is not str:
        _fail("cubic 3DC finder closure contains a non-file module")
    return sha256_digest(Path(source).read_bytes())


def _sibling_source_digest(module: object, filename: str) -> str:
    source = getattr(module, "__file__", None)
    if type(source) is not str:
        _fail("cubic 3DC finder closure contains a non-file module")
    sibling = Path(source).with_name(filename)
    if not sibling.is_file():
        _fail("cubic 3DC finder closure contains a missing source file")
    return sha256_digest(sibling.read_bytes())


_FINDER_SEARCH_MODULE: Final[str] = "proofgraph_cubic3dc.search"
_FINDER_SEARCH_SOURCE_PATH: Final[Path] = Path(
    cubic_models_module.__file__
).with_name("search.py").resolve(strict=True)
_FINDER_SEARCH_SOURCE_DIGEST: Final[str] = _sibling_source_digest(
    cubic_models_module, "search.py"
)
_FINDER_CLOSURE_MODULES: Final[tuple[tuple[str, object, str], ...]] = (
    (
        "proofgraph_cubic3dc.independent",
        independent_module,
        _source_digest(independent_module),
    ),
    (
        "proofgraph_cubic3dc.models",
        cubic_models_module,
        _source_digest(cubic_models_module),
    ),
    (
        "proofgraph_cubic3dc.predicates",
        predicates_module,
        _source_digest(predicates_module),
    ),
    (
        "proofgraph_graphs.models",
        graph_models_module,
        _source_digest(graph_models_module),
    ),
)
_FINDER_CLOSURE_SYMBOLS: Final[tuple[tuple[str, object, object], ...]] = (
    (
        "verify_three_decomposition_independent",
        independent_module,
        independent_module.verify_three_decomposition_independent,
    ),
    (
        "ThreeDecompositionCertificate",
        cubic_models_module,
        ThreeDecompositionCertificate,
    ),
    (
        "verify_three_decomposition",
        predicates_module,
        predicates_module.verify_three_decomposition,
    ),
    (
        "SimpleGraph",
        graph_models_module,
        SimpleGraph,
    ),
)
_FINDER_IMPLEMENTATION_IDENTITY: Final[str] = sha256_digest(
    canonical_json_bytes(
        {
            "adapter_loader_source": sha256_digest(Path(__file__).read_bytes()),
            "graph_models_source": _FINDER_CLOSURE_MODULES[3][2],
            "independent_checker_source": _FINDER_CLOSURE_MODULES[0][2],
            "models_source": _FINDER_CLOSURE_MODULES[1][2],
            "primary_checker_source": _FINDER_CLOSURE_MODULES[2][2],
            "profile": _FINDER_PROFILE,
            "search_source": _FINDER_SEARCH_SOURCE_DIGEST,
        }
    )
)


def cubic3dc_finder_implementation_identity(
    problem_package: object | None = None,
) -> str:
    """Return the exact runtime witness-finder source-closure identity."""

    if problem_package is None:
        from .problem import default_cubic3dc_problem_package

        problem_package = default_cubic3dc_problem_package()
    from .problem import Cubic3DCProblemPackage

    if type(problem_package) is not Cubic3DCProblemPackage:
        _fail("cubic 3DC finder identity requires an exact problem package")
    return sha256_digest(
        canonical_json_bytes(
            {
                "finder_source_closure_digest": _FINDER_IMPLEMENTATION_IDENTITY,
                "manifest_payload_digest": (
                    problem_package.manifest_payload_digest
                ),
                "problem_package_identity_digest": (
                    problem_package.package_identity_digest
                ),
                "profile": "proofgraph.cubic3dc.research/package-finder@1",
            }
        )
    )


class VerifiedLazyCubic3DCFinder:
    """Load the optional solver only when its exact fallback route executes."""

    def __init__(
        self,
        implementation_identity_digest: str,
        problem_package: object | None = None,
    ) -> None:
        if (
            _digest(
                implementation_identity_digest,
                label="cubic 3DC lazy finder implementation",
            )
            != cubic3dc_finder_implementation_identity(problem_package)
        ):
            _fail(
                "cubic 3DC lazy finder identity differs from its source closure "
                "or problem package"
            )

    def __call__(
        self,
        graph: SimpleGraph,
    ) -> ThreeDecompositionCertificate | None:
        # Never execute a same-named object supplied through sys.modules. Read,
        # hash, compile, and execute the exact search bytes bound into the plan.
        # Relative imports still resolve the four already-bound local closure
        # modules, so require those module objects and their source bytes too.
        for module_name, module, expected_digest in _FINDER_CLOSURE_MODULES:
            source = getattr(module, "__file__", None)
            if type(source) is not str or sys.modules.get(module_name) is not module:
                _fail("cubic 3DC lazy finder closure module was substituted")
            try:
                payload = Path(source).resolve(strict=True).read_bytes()
            except OSError as exc:
                raise Cubic3DCCampaignAdapterError(
                    "cubic 3DC lazy finder closure source is unavailable"
                ) from exc
            if sha256_digest(payload) != expected_digest:
                _fail("cubic 3DC lazy finder closure source changed")
        for symbol_name, module, expected in _FINDER_CLOSURE_SYMBOLS:
            if getattr(module, symbol_name, None) is not expected:
                _fail("cubic 3DC lazy finder closure symbol was substituted")
        try:
            search_payload = _FINDER_SEARCH_SOURCE_PATH.read_bytes()
        except OSError as exc:
            raise Cubic3DCCampaignAdapterError(
                "cubic 3DC lazy finder source is unavailable"
            ) from exc
        if sha256_digest(search_payload) != _FINDER_SEARCH_SOURCE_DIGEST:
            _fail("cubic 3DC lazy finder source differs from its bound identity")
        namespace: dict[str, Any] = {
            "__file__": str(_FINDER_SEARCH_SOURCE_PATH),
            "__name__": _FINDER_SEARCH_MODULE,
            "__package__": "proofgraph_cubic3dc",
        }
        exec(  # noqa: S102 - exact internal source is digest-bound above.
            compile(
                search_payload,
                str(_FINDER_SEARCH_SOURCE_PATH),
                "exec",
                dont_inherit=True,
            ),
            namespace,
        )
        for symbol_name, _module, expected in _FINDER_CLOSURE_SYMBOLS:
            if namespace.get(symbol_name) is not expected:
                _fail("cubic 3DC lazy finder imported a substituted symbol")

        finder = namespace.get("find_three_decomposition")
        code = getattr(finder, "__code__", None)
        if (
            type(finder) is not FunctionType
            or getattr(finder, "__module__", None) != _FINDER_SEARCH_MODULE
            or code is None
        ):
            _fail("cubic 3DC lazy finder callable differs from its bound module")
        try:
            callable_source = Path(code.co_filename).resolve(strict=True)
        except (AttributeError, OSError) as exc:
            raise Cubic3DCCampaignAdapterError(
                "cubic 3DC lazy finder callable source is unavailable"
            ) from exc
        if callable_source != _FINDER_SEARCH_SOURCE_PATH:
            _fail("cubic 3DC lazy finder callable comes from another source")
        return finder(graph)


def cubic3dc_fallback_implementation_identity(stage: str) -> str:
    """Return the distinct code-derived identity for one memo fallback."""

    if stage not in {STAGE_EXPLORATION, STAGE_SKEPTIC}:
        _fail("cubic 3DC fallback supports only exploration and skeptic")
    return sha256_digest(
        canonical_json_bytes(
            {
                "adapter_source_digest": sha256_digest(Path(__file__).read_bytes()),
                "profile": _FALLBACK_PROFILE,
                "stage": stage,
            }
        )
    )


def cubic3dc_fallback_stage_body(
    request: Cubic3DCStageRequest,
    resolved_inputs: Mapping[str, bytes],
) -> str:
    """Describe an explicit, authority-inert fallback after live failure."""

    if type(request) is not Cubic3DCStageRequest or request.stage not in {
        STAGE_EXPLORATION,
        STAGE_SKEPTIC,
    }:
        _fail("cubic 3DC fallback received another stage request")
    request.__post_init__()
    if not isinstance(resolved_inputs, Mapping) or not set(
        request.ordered_input_digests
    ).issubset(resolved_inputs):
        _fail("cubic 3DC fallback lacks its exact semantic inputs")
    if request.stage == STAGE_EXPLORATION:
        return (
            "The live research boundary did not return a usable memo. This "
            "deterministic fallback records that fact and permits the exact "
            "runtime certificate search to proceed; it contributes no "
            "mathematical evidence or proof authority."
        )
    return (
        "The live skeptic boundary did not return a usable report. This "
        "deterministic fallback records the transport failure only. The final "
        "audit must still replay the three ordered checked Lean receipts and "
        "the passing aggregate observation; this report grants no authority."
    )


def _sorted_records(records: tuple[Any, ...], identity: str) -> tuple[Any, ...]:
    return tuple(sorted(records, key=lambda item: getattr(item, identity)))


def _sorted_digests(values: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(sorted(set(values)))


def _same_route(
    actual: ProposedResearchAction, expected: ProposedResearchAction
) -> bool:
    return actual.binding == expected.binding and actual.envelope == expected.envelope


@dataclass(frozen=True, slots=True)
class _StateLookup:
    """Disposable indexes over one already-validated immutable state view."""

    state: ResearchStateView
    artifacts: Mapping[tuple[Any, Any, Any], tuple[Artifact, ...]]
    artifact_ids: frozenset[str]
    claim_ids: frozenset[str]
    failed_diagnostics: frozenset[str]


class Cubic3DCResearchCampaignAdapter:
    """Join live research, checked certificates, and exact Lean replay end to end."""

    interface_version = "research.domain-adapter/1"
    adapter_id = CUBIC3DC_ADAPTER_ID

    def __init__(
        self,
        seed: Cubic3DCSeed,
        store: ContentAddressedStore,
        *,
        base_project_payload_digest: str,
        boundary_profile: str,
        max_codex_wall_time_ms: int = 60 * 60 * 1000,
        max_codex_tool_calls: int = 256,
        max_codex_network_requests: int = 256,
    ) -> None:
        if type(seed) is not Cubic3DCSeed:
            _fail("cubic 3DC adapter requires an exact campaign seed")
        if not isinstance(store, ContentAddressedStore):
            _fail("cubic 3DC adapter requires a content-addressed store")
        seed.__post_init__()
        plan = Cubic3DCCampaignPlan.from_bytes(seed.plan_payload)
        problem_package = seed.problem_package
        if (
            plan.manifest_payload_digest
            != problem_package.manifest_payload_digest
            or plan.problem_package_identity_digest
            != problem_package.package_identity_digest
        ):
            _fail("cubic 3DC plan is bound to another problem package")
        if seed.spec.adapter_id != self.adapter_id:
            _fail("cubic 3DC seed is routed to another adapter")
        if store.get(plan.payload_digest) != seed.plan_payload:
            _fail("cubic 3DC plan bytes are absent or changed in CAS")
        base_digest = _digest(
            base_project_payload_digest, label="cubic 3DC Lean base project"
        )
        if sha256_digest(store.get(base_digest)) != base_digest:
            _fail("cubic 3DC Lean base project bytes changed")
        if type(boundary_profile) is not str or not boundary_profile:
            _fail("cubic 3DC boundary profile must be nonempty text")

        expected_exploration = cubic3dc_codex_implementation_identity(
            stage=STAGE_EXPLORATION,
            model=plan.model,
            boundary_manifest_digest=plan.codex_boundary_manifest_digest,
            boundary_profile=boundary_profile,
            problem_package=problem_package,
        )
        expected_skeptic = cubic3dc_codex_implementation_identity(
            stage=STAGE_SKEPTIC,
            model=plan.model,
            boundary_manifest_digest=plan.codex_boundary_manifest_digest,
            boundary_profile=boundary_profile,
            problem_package=problem_package,
        )
        if plan.exploration_implementation_digest != expected_exploration:
            _fail("cubic 3DC plan exploration implementation changed")
        if plan.skeptic_implementation_digest != expected_skeptic:
            _fail("cubic 3DC plan skeptic implementation changed")
        if (
            plan.finder_implementation_digest
            != cubic3dc_finder_implementation_identity(problem_package)
        ):
            _fail("cubic 3DC plan finder implementation changed")
        if plan.lean_implementation_digest != cubic3dc_lean_executor_identity(
            problem_package
        ):
            _fail("cubic 3DC plan Lean implementation changed")

        # The live action constructor owns the detailed upper-bound checks.
        for value, label in (
            (max_codex_wall_time_ms, "wall time"),
            (max_codex_tool_calls, "tool calls"),
            (max_codex_network_requests, "network requests"),
        ):
            if type(value) is not int or value <= 0:
                _fail(f"cubic 3DC Codex {label} must be positive")

        self.seed = seed
        self.problem_package = problem_package
        self.house_of_graphs_ids = problem_package.house_of_graphs_ids
        self.store = store
        self.plan = plan
        self.base_project_payload_digest = base_digest
        self.boundary_profile = boundary_profile
        self.max_codex_wall_time_ms = max_codex_wall_time_ms
        self.max_codex_tool_calls = max_codex_tool_calls
        self.max_codex_network_requests = max_codex_network_requests
        self._lookup_context = local()

    def _build_state_lookup(self, state: ResearchStateView) -> _StateLookup:
        artifacts: dict[tuple[Any, Any, Any], list[Artifact]] = {}
        for artifact in state.artifacts:
            provenance = artifact.provenance
            if provenance.get("plan_payload_digest") != self.plan.payload_digest:
                continue
            stage = provenance.get("stage")
            role = provenance.get("role")
            house_of_graphs_id = provenance.get("house_of_graphs_id")
            key = (stage, role, house_of_graphs_id)
            # Canonical scalar equality is deliberately retained here.  In
            # particular, JSON numbers such as 25159.0 compare equal to the
            # integer selector just as they did in the former linear scan.
            # Containers cannot equal any supported selector and are skipped.
            try:
                hash(key)
            except TypeError:
                continue
            artifacts.setdefault(key, []).append(artifact)
        return _StateLookup(
            state=state,
            artifacts=MappingProxyType(
                {key: tuple(value) for key, value in artifacts.items()}
            ),
            artifact_ids=frozenset(
                item.artifact_digest for item in state.artifacts
            ),
            claim_ids=frozenset(item.claim_digest for item in state.claims),
            failed_diagnostics=frozenset(
                item.diagnostic for item in state.assessments
            ),
        )

    def _state_lookup(self, state: ResearchStateView) -> _StateLookup:
        cached = getattr(self._lookup_context, "value", None)
        if type(cached) is _StateLookup and cached.state is state:
            return cached
        lookup = self._build_state_lookup(state)
        self._lookup_context.value = lookup
        return lookup

    @property
    def coordinator_derivation_identity_digest(self) -> str:
        """Bind coordinator-side interpretation to code and campaign semantics."""

        return sha256_digest(
            canonical_json_bytes(
                {
                    "adapter_id": self.adapter_id,
                    "adapter_source_digest": sha256_digest(
                        Path(__file__).read_bytes()
                    ),
                    "base_project_payload_digest": (
                        self.base_project_payload_digest
                    ),
                    "boundary_profile": self.boundary_profile,
                    "campaign_plan_digest": self.plan.payload_digest,
                    "manifest_payload_digest": (
                        self.problem_package.manifest_payload_digest
                    ),
                    "problem_package_identity_digest": (
                        self.problem_package.package_identity_digest
                    ),
                    "profile": (
                        "proofgraph.research.coordinator-derivation-source-closure/1"
                    ),
                }
            )
        )

    def _require_state(
        self,
        state: ResearchStateView,
        resolved_observations: Mapping[str, bytes] | None,
    ) -> None:
        if type(state) is not ResearchStateView:
            _fail("cubic 3DC adapter state has wrong type")
        state.__post_init__()
        if (
            state.campaign_digest != self.seed.spec.campaign_digest
            or state.root_question_digest != self.seed.root_claim.claim_digest
        ):
            _fail("cubic 3DC adapter received another campaign state")
        lookup = self._build_state_lookup(state)
        required_artifacts = {
            item.artifact_digest for item in self.seed.initial_graph.artifacts
        }
        required_claims = {
            item.claim_digest for item in self.seed.initial_graph.claims
        }
        if (
            not required_artifacts.issubset(lookup.artifact_ids)
            or not required_claims.issubset(lookup.claim_ids)
        ):
            _fail("cubic 3DC campaign lost its result-free seed graph")
        if resolved_observations is not None:
            if not isinstance(resolved_observations, Mapping) or set(
                resolved_observations
            ) != set(state.opaque_observation_digests):
                _fail("cubic 3DC resolved observations differ from state")
            for digest_value, payload in resolved_observations.items():
                if type(payload) is not bytes or sha256_digest(payload) != digest_value:
                    _fail("cubic 3DC resolved observation bytes changed")
        # Rebuild once per public adapter call.  The cache is thread-local and
        # disposable; it never becomes campaign evidence or survives a state
        # validation boundary.
        self._lookup_context.value = lookup

    def _artifact(
        self,
        state: ResearchStateView,
        *,
        stage: str,
        role: str,
        house_of_graphs_id: int | None = None,
    ) -> Artifact | None:
        matches = self._state_lookup(state).artifacts.get(
            (stage, role, house_of_graphs_id), ()
        )
        if len(matches) > 1:
            _fail("cubic 3DC state contains duplicate stage artifacts")
        return None if not matches else matches[0]

    @staticmethod
    def _failure_diagnostic(stage: str, scope: str, route: str) -> str:
        return f"cubic3dc-stage-failure:{stage}:{scope}:{route}"

    def _failed(
        self,
        state: ResearchStateView,
        *,
        stage: str,
        scope: str,
        route: str,
    ) -> bool:
        diagnostic = self._failure_diagnostic(stage, scope, route)
        return diagnostic in self._state_lookup(state).failed_diagnostics

    def _live_action(
        self,
        state: ResearchStateView,
        request: Cubic3DCStageRequest,
    ) -> ProposedResearchAction:
        return build_cubic3dc_codex_stage_action(
            adapter_id=self.adapter_id,
            frontier_digest=state.frontier_digest,
            request=request,
            model=self.plan.model,
            boundary_manifest_digest=self.plan.codex_boundary_manifest_digest,
            boundary_profile=self.boundary_profile,
            max_wall_time_ms=self.max_codex_wall_time_ms,
            max_tool_calls=self.max_codex_tool_calls,
            max_network_requests=self.max_codex_network_requests,
            problem_package=self.problem_package,
        )

    def _fallback_action(
        self,
        state: ResearchStateView,
        request: Cubic3DCStageRequest,
    ) -> ProposedResearchAction:
        result_label = (
            "structured blocked skeptic report"
            if request.stage == STAGE_SKEPTIC
            else "exploration memo"
        )
        return build_stage_action(
            adapter_id=self.adapter_id,
            frontier_digest=state.frontier_digest,
            request=request,
            implementation_identity_digest=(
                cubic3dc_fallback_implementation_identity(request.stage)
            ),
            instruction=(
                "Record the deterministic authority-inert fallback "
                f"{result_label} after the live research boundary failed."
            ),
            problem_package=self.problem_package,
        )

    def _strategy_artifacts(self, state: ResearchStateView) -> tuple[Artifact, ...]:
        """Return one artifact for each coordinator-owned reusable recipe."""

        found = tuple(
            artifact
            for artifact in state.artifacts
            if artifact.kind == CUBIC3DC_REUSABLE_STRATEGY_ARTIFACT_KIND
            and artifact.provenance.get("plan_payload_digest")
            == self.plan.payload_digest
            and artifact.provenance.get("stage") == STAGE_EXPLORATION
            and artifact.provenance.get("role") == ROLE_STRATEGY
        )
        unique_by_payload: dict[str, Artifact] = {}
        for artifact in sorted(
            found, key=lambda item: (item.payload_digest, item.artifact_digest)
        ):
            ResearchStrategyCapsule.from_bytes(
                self.store.get(artifact.payload_digest)
            )
            if (
                artifact.media_type != RESEARCH_STRATEGY_CAPSULE_MEDIA_TYPE
                or len(artifact.parent_artifact_digests) != 2
                or artifact.provenance.get("action_digest")
                != artifact.producer_attempt
                or artifact.provenance.get("source")
                != "coordinator-closed-recipe-capsule"
            ):
                _fail("cubic 3DC strategy artifact lost its causal provenance")
            unique_by_payload.setdefault(artifact.payload_digest, artifact)
        return tuple(unique_by_payload[item] for item in sorted(unique_by_payload))

    def _exploration_request(
        self,
        house_of_graphs_id: int,
        strategy_payload_digests: tuple[str, ...] = (),
    ) -> Cubic3DCStageRequest:
        return Cubic3DCStageRequest(
            stage=STAGE_EXPLORATION,
            scope=scope_for_hog_id(house_of_graphs_id),
            subject_claim_digest=(
                self.seed.instance_claims[house_of_graphs_id].claim_digest
            ),
            ordered_input_digests=(
                self.problem_package.manifest_payload_digest,
                self.seed.graph_artifacts[house_of_graphs_id].payload_digest,
                *strategy_payload_digests,
            ),
        )

    def _exploration_handoff(
        self,
        state: ResearchStateView,
        house_of_graphs_id: int,
    ) -> tuple[Artifact, Artifact | None]:
        """Reconstruct the exact memo/candidate handoff retained in the graph."""

        memo_artifact = self._required_artifact(
            state,
            stage=STAGE_EXPLORATION,
            role=ROLE_MEMO,
            house_of_graphs_id=house_of_graphs_id,
        )
        memo = Cubic3DCStageMemo.from_bytes(
            self.store.get(memo_artifact.payload_digest)
        )
        request = Cubic3DCStageRequest(
            stage=memo.stage,
            scope=memo.scope,
            subject_claim_digest=memo.subject_claim_digest,
            ordered_input_digests=memo.ordered_input_digests,
        )
        memo.require_for(request)
        expected = self._exploration_request(
            house_of_graphs_id,
            memo.ordered_input_digests[2:],
        )
        if request != expected:
            _fail("cubic 3DC exploration memo has another base graph or strategy order")
        available_strategies = {
            item.payload_digest for item in self._strategy_artifacts(state)
        }
        if not set(memo.ordered_input_digests[2:]).issubset(available_strategies):
            _fail("cubic 3DC exploration memo names an unavailable strategy capsule")
        candidate_artifact = self._artifact(
            state,
            stage=STAGE_EXPLORATION,
            role=ROLE_CANDIDATE,
            house_of_graphs_id=house_of_graphs_id,
        )
        candidate_digest = memo.candidate_certificate_payload_digest
        if candidate_digest is None:
            if candidate_artifact is not None:
                _fail("cubic 3DC fallback memo has an unbound candidate artifact")
            return memo_artifact, None
        if (
            candidate_artifact is None
            or candidate_artifact.payload_digest != candidate_digest
        ):
            _fail("cubic 3DC live memo lost its exact candidate artifact")
        ThreeDecompositionCertificate.from_bytes(
            self.store.get(candidate_artifact.payload_digest)
        )
        return memo_artifact, candidate_artifact

    def _skeptic_request(
        self,
        state: ResearchStateView,
    ) -> Cubic3DCStageRequest:
        exploration = tuple(
            self._required_artifact(
                state,
                stage=STAGE_EXPLORATION,
                role=ROLE_MEMO,
                house_of_graphs_id=item,
            ).payload_digest
            for item in self.house_of_graphs_ids
        )
        graphs = tuple(
            self.seed.graph_artifacts[item].payload_digest
            for item in self.house_of_graphs_ids
        )
        certificates = tuple(
            self._required_artifact(
                state,
                stage=STAGE_CHECKED_CERTIFICATE,
                role=ROLE_CERTIFICATE,
                house_of_graphs_id=item,
            ).payload_digest
            for item in self.house_of_graphs_ids
        )
        leaf_sources = tuple(
            self._required_artifact(
                state,
                stage=STAGE_LEAN_LEAF,
                role=ROLE_SOURCE,
                house_of_graphs_id=item,
            ).payload_digest
            for item in self.house_of_graphs_ids
        )
        leaf_goals = tuple(
            self._required_artifact(
                state,
                stage=STAGE_LEAN_LEAF,
                role=ROLE_GOAL,
                house_of_graphs_id=item,
            ).payload_digest
            for item in self.house_of_graphs_ids
        )
        leaf_observations = tuple(
            self._required_artifact(
                state,
                stage=STAGE_LEAN_LEAF,
                role=ROLE_OBSERVATION,
                house_of_graphs_id=item,
            ).payload_digest
            for item in self.house_of_graphs_ids
        )
        leaf_receipts = tuple(
            self._required_artifact(
                state,
                stage=STAGE_LEAN_LEAF,
                role=ROLE_RECEIPT,
                house_of_graphs_id=item,
            ).payload_digest
            for item in self.house_of_graphs_ids
        )
        assembly_source = self._required_artifact(
            state, stage=STAGE_LEAN_ASSEMBLY, role=ROLE_SOURCE
        ).payload_digest
        assembly_goal = self._required_artifact(
            state, stage=STAGE_LEAN_ASSEMBLY, role=ROLE_GOAL
        ).payload_digest
        assembly_observation = self._required_artifact(
            state, stage=STAGE_LEAN_ASSEMBLY, role=ROLE_OBSERVATION
        ).payload_digest
        return Cubic3DCStageRequest(
            stage=STAGE_SKEPTIC,
            scope=CAMPAIGN_SCOPE,
            subject_claim_digest=self.seed.root_claim.claim_digest,
            ordered_input_digests=(
                self.problem_package.manifest_payload_digest,
                *exploration,
                *graphs,
                *certificates,
                self.base_project_payload_digest,
                *leaf_sources,
                *leaf_goals,
                *leaf_observations,
                *leaf_receipts,
                assembly_source,
                assembly_goal,
                assembly_observation,
            ),
        )

    def propose_actions(
        self,
        state: ResearchStateView,
        resolved_observations: Mapping[str, bytes],
    ) -> tuple[ProposedResearchAction, ...]:
        self._lookup_context.value = None
        self._require_state(state, resolved_observations)
        try:
            return self._propose_actions(state)
        finally:
            # Indexes are call-scoped accelerators, never durable adapter state.
            self._lookup_context.value = None

    def _propose_actions(
        self,
        state: ResearchStateView,
    ) -> tuple[ProposedResearchAction, ...]:
        pending: list[ProposedResearchAction] = []
        strategy_digests = tuple(
            item.payload_digest for item in self._strategy_artifacts(state)
        )
        for house_of_graphs_id in self.house_of_graphs_ids:
            if self._artifact(
                state,
                stage=STAGE_EXPLORATION,
                role=ROLE_MEMO,
                house_of_graphs_id=house_of_graphs_id,
            ) is not None:
                continue
            request = self._exploration_request(
                house_of_graphs_id,
                strategy_digests,
            )
            if self._failed(
                state,
                stage=STAGE_EXPLORATION,
                scope=request.scope,
                route="fallback",
            ):
                continue
            if self._failed(
                state,
                stage=STAGE_EXPLORATION,
                scope=request.scope,
                route="live",
            ):
                pending.append(self._fallback_action(state, request))
            else:
                pending.append(self._live_action(state, request))
        if pending:
            return tuple(pending)
        if any(
            self._artifact(
                state,
                stage=STAGE_EXPLORATION,
                role=ROLE_MEMO,
                house_of_graphs_id=house_of_graphs_id,
            )
            is None
            for house_of_graphs_id in self.house_of_graphs_ids
        ):
            return ()

        pending = []
        for house_of_graphs_id in self.house_of_graphs_ids:
            if self._artifact(
                state,
                stage=STAGE_CHECKED_CERTIFICATE,
                role=ROLE_CERTIFICATE,
                house_of_graphs_id=house_of_graphs_id,
            ) is not None:
                continue
            scope = scope_for_hog_id(house_of_graphs_id)
            memo, candidate = self._exploration_handoff(
                state, house_of_graphs_id
            )
            if candidate is not None:
                # A promotion failure is terminal for this instance.  The
                # live memo binds this candidate, so silently replacing it
                # with a finder result would sever mathematical causality.
                if self._failed(
                    state,
                    stage=STAGE_CERTIFICATE_PROMOTION,
                    scope=scope,
                    route="promotion",
                ):
                    continue
                pending.append(
                    build_certificate_promotion_action(
                        adapter_id=self.adapter_id,
                        frontier_digest=state.frontier_digest,
                        house_of_graphs_id=house_of_graphs_id,
                        subject_claim_digest=(
                            self.seed.instance_claims[
                                house_of_graphs_id
                            ].claim_digest
                        ),
                        exploration_memo_digest=memo.payload_digest,
                        candidate_certificate_payload_digest=(
                            candidate.payload_digest
                        ),
                        problem_package=self.problem_package,
                    )
                )
                continue
            if self._failed(
                state,
                stage=STAGE_CERTIFICATE_FALLBACK,
                scope=scope,
                route="finder-fallback",
            ):
                continue
            pending.append(
                build_certificate_fallback_action(
                    adapter_id=self.adapter_id,
                    frontier_digest=state.frontier_digest,
                    house_of_graphs_id=house_of_graphs_id,
                    subject_claim_digest=(
                        self.seed.instance_claims[house_of_graphs_id].claim_digest
                    ),
                    exploration_memo_digest=memo.payload_digest,
                    finder_identity_digest=self.plan.finder_implementation_digest,
                    problem_package=self.problem_package,
                )
            )
        if pending:
            return tuple(pending)
        if any(
            self._artifact(
                state,
                stage=STAGE_CHECKED_CERTIFICATE,
                role=ROLE_CERTIFICATE,
                house_of_graphs_id=item,
            )
            is None
            for item in self.house_of_graphs_ids
        ):
            return ()

        pending = []
        for house_of_graphs_id in self.house_of_graphs_ids:
            if self._artifact(
                state,
                stage=STAGE_LEAN_LEAF,
                role=ROLE_RECEIPT,
                house_of_graphs_id=house_of_graphs_id,
            ) is not None:
                continue
            scope = scope_for_hog_id(house_of_graphs_id)
            if self._failed(
                state,
                stage=STAGE_LEAN_LEAF,
                scope=scope,
                route="primary",
            ):
                continue
            certificate_artifact = self._required_artifact(
                state,
                stage=STAGE_CHECKED_CERTIFICATE,
                role=ROLE_CERTIFICATE,
                house_of_graphs_id=house_of_graphs_id,
            )
            certificate = ThreeDecompositionCertificate.from_bytes(
                self.store.get(certificate_artifact.payload_digest)
            )
            goal = prepare_leaf_lean_goal(
                self.store,
                base_project_payload_digest=self.base_project_payload_digest,
                task_claim_digest=(
                    self.seed.instance_claims[house_of_graphs_id].claim_digest
                ),
                house_of_graphs_id=house_of_graphs_id,
                certificate=certificate,
                problem_package=self.problem_package,
            )
            pending.append(
                build_cubic3dc_lean_action(
                    adapter_id=self.adapter_id,
                    frontier_digest=state.frontier_digest,
                    goal=goal,
                    problem_package=self.problem_package,
                )
            )
        if pending:
            return tuple(pending)
        if any(
            self._artifact(
                state,
                stage=STAGE_LEAN_LEAF,
                role=ROLE_RECEIPT,
                house_of_graphs_id=item,
            )
            is None
            for item in self.house_of_graphs_ids
        ):
            return ()

        assembly_observation = self._artifact(
            state, stage=STAGE_LEAN_ASSEMBLY, role=ROLE_OBSERVATION
        )
        if assembly_observation is None:
            if self._failed(
                state,
                stage=STAGE_LEAN_ASSEMBLY,
                scope=CAMPAIGN_SCOPE,
                route="primary",
            ):
                return ()
            receipts = tuple(
                self._required_artifact(
                    state,
                    stage=STAGE_LEAN_LEAF,
                    role=ROLE_RECEIPT,
                    house_of_graphs_id=item,
                ).payload_digest
                for item in self.house_of_graphs_ids
            )
            goal = prepare_assembly_lean_goal(
                self.store,
                task_claim_digest=self.seed.root_claim.claim_digest,
                checked_leaf_receipt_payload_digests=receipts,
                problem_package=self.problem_package,
            )
            return (
                build_cubic3dc_lean_action(
                    adapter_id=self.adapter_id,
                    frontier_digest=state.frontier_digest,
                    goal=goal,
                    problem_package=self.problem_package,
                ),
            )

        skeptic = self._artifact(
            state, stage=STAGE_SKEPTIC, role=ROLE_REPORT
        )
        if skeptic is None:
            request = self._skeptic_request(state)
            if self._failed(
                state,
                stage=STAGE_SKEPTIC,
                scope=CAMPAIGN_SCOPE,
                route="fallback",
            ):
                return ()
            if self._failed(
                state,
                stage=STAGE_SKEPTIC,
                scope=CAMPAIGN_SCOPE,
                route="live",
            ):
                return (self._fallback_action(state, request),)
            return (self._live_action(state, request),)

        if self._artifact(
            state, stage=STAGE_FINAL_AUDIT, role=ROLE_REPORT
        ) is not None:
            return ()
        if self._failed(
            state,
            stage=STAGE_FINAL_AUDIT,
            scope=CAMPAIGN_SCOPE,
            route="primary",
        ):
            return ()
        request = self._final_audit_request(state, skeptic.payload_digest)
        return (
            build_final_audit_action(
                adapter_id=self.adapter_id,
                frontier_digest=state.frontier_digest,
                request=request,
                problem_package=self.problem_package,
            ),
        )

    def _required_artifact(
        self,
        state: ResearchStateView,
        *,
        stage: str,
        role: str,
        house_of_graphs_id: int | None = None,
    ) -> Artifact:
        result = self._artifact(
            state,
            stage=stage,
            role=role,
            house_of_graphs_id=house_of_graphs_id,
        )
        if result is None:
            _fail(f"cubic 3DC stage {stage}/{role} is not ready")
        return result

    def _final_audit_request(
        self, state: ResearchStateView, skeptic_report_payload_digest: str
    ) -> Cubic3DCFinalAuditRequest:
        return Cubic3DCFinalAuditRequest(
            subject_claim_digest=self.seed.root_claim.claim_digest,
            manifest_payload_digest=self.problem_package.manifest_payload_digest,
            exploration_memo_digests=tuple(
                self._required_artifact(
                    state,
                    stage=STAGE_EXPLORATION,
                    role=ROLE_MEMO,
                    house_of_graphs_id=item,
                ).payload_digest
                for item in self.house_of_graphs_ids
            ),
            certificate_payload_digests=tuple(
                self._required_artifact(
                    state,
                    stage=STAGE_CHECKED_CERTIFICATE,
                    role=ROLE_CERTIFICATE,
                    house_of_graphs_id=item,
                ).payload_digest
                for item in self.house_of_graphs_ids
            ),
            leaf_goal_payload_digests=tuple(
                self._required_artifact(
                    state,
                    stage=STAGE_LEAN_LEAF,
                    role=ROLE_GOAL,
                    house_of_graphs_id=item,
                ).payload_digest
                for item in self.house_of_graphs_ids
            ),
            leaf_observation_payload_digests=tuple(
                self._required_artifact(
                    state,
                    stage=STAGE_LEAN_LEAF,
                    role=ROLE_OBSERVATION,
                    house_of_graphs_id=item,
                ).payload_digest
                for item in self.house_of_graphs_ids
            ),
            leaf_receipt_payload_digests=tuple(
                self._required_artifact(
                    state,
                    stage=STAGE_LEAN_LEAF,
                    role=ROLE_RECEIPT,
                    house_of_graphs_id=item,
                ).payload_digest
                for item in self.house_of_graphs_ids
            ),
            assembly_goal_payload_digest=self._required_artifact(
                state, stage=STAGE_LEAN_ASSEMBLY, role=ROLE_GOAL
            ).payload_digest,
            assembly_observation_payload_digest=self._required_artifact(
                state, stage=STAGE_LEAN_ASSEMBLY, role=ROLE_OBSERVATION
            ).payload_digest,
            skeptic_report_payload_digest=_digest(
                skeptic_report_payload_digest,
                label="cubic 3DC skeptic report",
            ),
        )

    def derive_delta(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        self._lookup_context.value = None
        self._require_state(state, None)
        try:
            return self._derive_delta(state, attempt, resolved_inputs)
        finally:
            # Release artifact references even on malformed attempt failures.
            self._lookup_context.value = None

    def _derive_delta(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        if type(attempt) is not CheckedResearchAttempt:
            _fail("cubic 3DC checked attempt has wrong type")
        attempt.__post_init__()
        if attempt.action.binding.adapter_id != self.adapter_id:
            _fail("cubic 3DC attempt is routed to another adapter")
        required = {
            attempt.action.envelope.target_digest,
            *attempt.action.envelope.context_digests,
        }
        if not isinstance(resolved_inputs, Mapping) or set(resolved_inputs) != required:
            _fail("cubic 3DC attempt inputs differ from its exact action")
        for digest_value, payload in resolved_inputs.items():
            if type(payload) is not bytes or sha256_digest(payload) != digest_value:
                _fail("cubic 3DC attempt input bytes changed")

        kind = attempt.action.binding.action_kind
        if kind in {EXPLORE_ACTION_KIND, SKEPTIC_ACTION_KIND}:
            return self._derive_memo(state, attempt, resolved_inputs)
        if kind in {PROMOTE_ACTION_KIND, FIND_FALLBACK_ACTION_KIND}:
            return self._derive_certificate(state, attempt, resolved_inputs)
        if kind in {LEAN_LEAF_ACTION_KIND, LEAN_ASSEMBLY_ACTION_KIND}:
            return self._derive_lean(state, attempt, resolved_inputs)
        if kind == FINAL_AUDIT_ACTION_KIND:
            return self._derive_final_audit(state, attempt, resolved_inputs)
        _fail(f"cubic 3DC action kind {kind!r} is unsupported")

    @staticmethod
    def _valid(attempt: CheckedResearchAttempt) -> bool:
        return (
            attempt.submission is not None
            and attempt.check_result is not None
            and attempt.check_result.verdict
            is ResearchCheckVerdict.VALID_CANDIDATE
        )

    def _failure_delta(
        self,
        attempt: CheckedResearchAttempt,
        *,
        subject_claim_digest: str,
        stage: str,
        scope: str,
        route: str,
    ) -> DerivedResearchDelta:
        outputs = (
            ()
            if attempt.submission is None
            else tuple(item.payload_digest for item in attempt.submission.outputs)
        )
        observations = _sorted_digests(outputs)
        check_digest = (
            None
            if attempt.check_result is None
            else attempt.check_result.check_digest
        )
        kind = (
            ResearchAssessmentKind.REJECTED
            if attempt.check_result is not None
            and attempt.check_result.verdict
            is ResearchCheckVerdict.INVALID_CANDIDATE
            else ResearchAssessmentKind.INCONCLUSIVE
        )
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=subject_claim_digest,
            check_result_digest=check_digest,
            kind=kind,
            evidence_artifact_digests=(),
            observation_payload_digests=observations,
            diagnostic=self._failure_diagnostic(stage, scope, route),
        ).with_digest()
        return self._delta(
            attempt,
            assessments=(assessment,),
            observations=observations,
        )

    def _memo_expected(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        request: Cubic3DCStageRequest,
    ) -> tuple[ProposedResearchAction, str]:
        live_identity = cubic3dc_codex_implementation_identity(
            stage=request.stage,
            model=self.plan.model,
            boundary_manifest_digest=self.plan.codex_boundary_manifest_digest,
            boundary_profile=self.boundary_profile,
            problem_package=self.problem_package,
        )
        # ``build_stage_action`` folds the implementation into its worker
        # identity; comparing the two canonical routes avoids inspecting an
        # implementation digest out of a hashed binding.
        live = self._live_action(state, request)
        if attempt.action.binding.worker_identity_digest == live.binding.worker_identity_digest:
            return live, "live"
        fallback = self._fallback_action(state, request)
        if (
            attempt.action.binding.worker_identity_digest
            == fallback.binding.worker_identity_digest
        ):
            return fallback, "fallback"
        # Retain the explicit computation as a guard against an accidentally
        # disconnected campaign-plan identity.
        if live_identity not in {
            self.plan.exploration_implementation_digest,
            self.plan.skeptic_implementation_digest,
        }:
            _fail("cubic 3DC memo implementation is outside its plan")
        _fail("cubic 3DC memo worker identity is unsupported")

    def _derive_memo(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        request = Cubic3DCStageRequest.from_bytes(
            resolved_inputs[attempt.action.envelope.target_digest]
        )
        if request.stage == STAGE_EXPLORATION:
            strategy_digests = tuple(
                item.payload_digest for item in self._strategy_artifacts(state)
            )
            canonical_request = self._exploration_request(
                hog_id_for_scope(request.scope),
                strategy_digests,
            )
        elif request.stage == STAGE_SKEPTIC:
            canonical_request = self._skeptic_request(state)
        else:
            _fail("cubic 3DC memo attempt names another stage")
        if request != canonical_request:
            _fail("cubic 3DC memo request differs from campaign state")
        retained_role = (
            ROLE_MEMO
            if request.stage == STAGE_EXPLORATION
            else ROLE_REPORT
        )
        retained_hog_id = (
            hog_id_for_scope(request.scope)
            if request.stage == STAGE_EXPLORATION
            else None
        )
        if self._artifact(
            state,
            stage=request.stage,
            role=retained_role,
            house_of_graphs_id=retained_hog_id,
        ) is not None:
            _fail("cubic 3DC live/fallback result was already retained")
        expected, route = self._memo_expected(state, attempt, request)
        if not _same_route(attempt.action, expected):
            _fail("cubic 3DC memo attempt differs from its proposal")
        live_failed = self._failed(
            state,
            stage=request.stage,
            scope=request.scope,
            route="live",
        )
        if route == "fallback" and not live_failed:
            _fail("cubic 3DC memo fallback precedes a live-route failure")
        if route == "live" and live_failed:
            _fail("cubic 3DC live memo route was already exhausted")
        if self._failed(
            state,
            stage=request.stage,
            scope=request.scope,
            route=route,
        ):
            _fail("cubic 3DC memo route was already attempted and failed")
        if not self._valid(attempt):
            return self._failure_delta(
                attempt,
                subject_claim_digest=request.subject_claim_digest,
                stage=request.stage,
                scope=request.scope,
                route=route,
            )
        if request.stage == STAGE_SKEPTIC:
            return self._derive_skeptic_report(
                state,
                attempt,
                request=request,
                route=route,
            )
        assert attempt.submission is not None
        memo_outputs = tuple(
            item
            for item in attempt.submission.outputs
            if item.media_type == STAGE_MEMO_MEDIA_TYPE
        )
        candidate_outputs = tuple(
            item
            for item in attempt.submission.outputs
            if item.media_type == CERTIFICATE_MEDIA_TYPE
        )
        strategy_outputs = tuple(
            item
            for item in attempt.submission.outputs
            if item.media_type == RESEARCH_STRATEGY_SELECTION_MEDIA_TYPE
        )
        live_exploration = route == "live"
        expected_count = 4 if live_exploration else 1
        if len(attempt.submission.outputs) != expected_count or len(memo_outputs) != 1:
            _fail("cubic 3DC checked memo output inventory changed")
        if route == "live" and attempt.submission.outputs[-1].media_type != (
            CODEX_RUN_OBSERVATION_MEDIA_TYPE
        ):
            _fail("cubic 3DC live memo lacks its Codex observation")
        memo_output = memo_outputs[0]
        memo = Cubic3DCStageMemo.from_bytes(memo_output.payload)
        memo.require_for(request)
        if memo_output.payload_digest not in attempt.check_result.checked_output_digests:  # type: ignore[union-attr]
            _fail("cubic 3DC memo was not among checker-approved outputs")

        candidate_output = None
        strategy_selection = None
        if live_exploration:
            if len(candidate_outputs) != 1 or len(strategy_outputs) != 1:
                _fail(
                    "cubic 3DC live exploration lacks its candidate or recipe selection"
                )
            candidate_output = candidate_outputs[0]
            strategy_output = strategy_outputs[0]
            ThreeDecompositionCertificate.from_bytes(candidate_output.payload)
            strategy_selection = ResearchStrategySelection.from_bytes(
                strategy_output.payload
            )
            if (
                memo.candidate_certificate_payload_digest
                != candidate_output.payload_digest
                or candidate_output.payload_digest
                not in attempt.check_result.checked_output_digests  # type: ignore[union-attr]
                or strategy_output.payload_digest
                not in attempt.check_result.checked_output_digests  # type: ignore[union-attr]
            ):
                _fail("cubic 3DC exploration handoff outputs were not all checked")
        elif (
            candidate_outputs
            or strategy_outputs
            or memo.candidate_certificate_payload_digest is not None
        ):
            _fail("cubic 3DC fallback exploration names a candidate or strategy")

        house_of_graphs_id = hog_id_for_scope(request.scope)
        claim = self._claim(request.subject_claim_digest)
        parent = self.seed.graph_artifacts[house_of_graphs_id]
        parents = (parent.artifact_digest,)
        artifact = self._make_artifact(
            payload_digest=memo_output.payload_digest,
            media_type=STAGE_MEMO_MEDIA_TYPE,
            kind=CUBIC3DC_EXPLORATION_ARTIFACT_KIND,
            claim=claim,
            attempt=attempt,
            parents=parents,
            stage=request.stage,
            role=ROLE_MEMO,
            house_of_graphs_id=house_of_graphs_id,
            source=f"{route}-stage-memo",
        )
        candidate_artifact = None
        strategy_artifact = None
        strategy_blob = None
        if candidate_output is not None:
            # This parent edge records attestation/retention lineage, not
            # filesystem write order: the memo digest-binds the already-final
            # candidate bytes emitted by the same checked attempt.
            candidate_artifact = self._make_artifact(
                payload_digest=candidate_output.payload_digest,
                media_type=CERTIFICATE_MEDIA_TYPE,
                kind=CUBIC3DC_EXPLORATION_CANDIDATE_ARTIFACT_KIND,
                claim=claim,
                attempt=attempt,
                parents=(artifact.artifact_digest,),
                stage=STAGE_EXPLORATION,
                role=ROLE_CANDIDATE,
                house_of_graphs_id=house_of_graphs_id,
                source="live-exploration-dual-checked-candidate",
            )
            assert strategy_selection is not None
            strategy_capsule = ResearchStrategyCapsule.from_selection(
                strategy_selection
            )
            strategy_blob = ResearchOutputBlob.capture(
                RESEARCH_STRATEGY_CAPSULE_MEDIA_TYPE,
                strategy_capsule.to_bytes(),
            )
            strategy_artifact = self._make_artifact(
                payload_digest=strategy_blob.payload_digest,
                media_type=RESEARCH_STRATEGY_CAPSULE_MEDIA_TYPE,
                kind=CUBIC3DC_REUSABLE_STRATEGY_ARTIFACT_KIND,
                claim=claim,
                attempt=attempt,
                parents=(artifact.artifact_digest, candidate_artifact.artifact_digest),
                stage=STAGE_EXPLORATION,
                role=ROLE_STRATEGY,
                house_of_graphs_id=house_of_graphs_id,
                source="coordinator-closed-recipe-capsule",
            )
        observations = _sorted_digests(
            tuple(item.payload_digest for item in attempt.submission.outputs)
        )
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=claim.claim_digest,
            check_result_digest=attempt.check_result.check_digest,  # type: ignore[union-attr]
            kind=ResearchAssessmentKind.INCONCLUSIVE,
            evidence_artifact_digests=(),
            observation_payload_digests=observations,
            diagnostic=(
                f"authority-inert {request.stage} memo retained via {route} route"
            ),
        ).with_digest()
        return self._delta(
            attempt,
            artifacts=(
                (artifact,)
                if candidate_artifact is None
                else (artifact, candidate_artifact, strategy_artifact)
            ),
            assessments=(assessment,),
            observations=observations,
            new_blobs=(() if strategy_blob is None else (strategy_blob,)),
        )

    def _derive_skeptic_report(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        *,
        request: Cubic3DCStageRequest,
        route: str,
    ) -> DerivedResearchDelta:
        """Retain a checked clear/blocked disposition without adding authority."""

        assert attempt.submission is not None and attempt.check_result is not None
        reports = tuple(
            item
            for item in attempt.submission.outputs
            if item.media_type == SKEPTIC_REPORT_MEDIA_TYPE
        )
        expected_count = 2 if route == "live" else 1
        if len(attempt.submission.outputs) != expected_count or len(reports) != 1:
            _fail("cubic 3DC checked skeptic output inventory changed")
        if route == "live" and attempt.submission.outputs[-1].media_type != (
            CODEX_RUN_OBSERVATION_MEDIA_TYPE
        ):
            _fail("cubic 3DC live skeptic lacks its Codex observation")
        output = reports[0]
        report = Cubic3DCSkepticReport.from_bytes(output.payload)
        report.require_for(request)
        if route == "fallback" and report.disposition != (
            SKEPTIC_DISPOSITION_BLOCKED
        ):
            _fail("cubic 3DC skeptic fallback cannot clear certification")
        if output.payload_digest not in attempt.check_result.checked_output_digests:
            _fail("cubic 3DC skeptic report was not checker-approved")

        claim = self._claim(request.subject_claim_digest)
        assembly = self._required_artifact(
            state, stage=STAGE_LEAN_ASSEMBLY, role=ROLE_OBSERVATION
        )
        parents = (
            assembly.artifact_digest,
            *(
                self._required_artifact(
                    state,
                    stage=STAGE_LEAN_LEAF,
                    role=ROLE_RECEIPT,
                    house_of_graphs_id=item,
                ).artifact_digest
                for item in self.house_of_graphs_ids
            ),
        )
        artifact = self._make_artifact(
            payload_digest=output.payload_digest,
            media_type=SKEPTIC_REPORT_MEDIA_TYPE,
            kind=CUBIC3DC_SKEPTIC_REPORT_ARTIFACT_KIND,
            claim=claim,
            attempt=attempt,
            parents=parents,
            stage=STAGE_SKEPTIC,
            role=ROLE_REPORT,
            house_of_graphs_id=None,
            source=f"{route}-structured-skeptic-report",
        )
        observations = _sorted_digests(
            tuple(item.payload_digest for item in attempt.submission.outputs)
        )
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=claim.claim_digest,
            check_result_digest=attempt.check_result.check_digest,
            kind=ResearchAssessmentKind.INCONCLUSIVE,
            evidence_artifact_digests=(),
            observation_payload_digests=observations,
            diagnostic=(
                "authority-inert structured skeptic report retained via "
                f"{route} route with {report.disposition} disposition"
            ),
        ).with_digest()
        return self._delta(
            attempt,
            artifacts=(artifact,),
            assessments=(assessment,),
            observations=observations,
        )

    def _derive_certificate(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        request = Cubic3DCStageRequest.from_bytes(
            resolved_inputs[attempt.action.envelope.target_digest]
        )
        house_of_graphs_id = hog_id_for_scope(request.scope)
        if self._artifact(
            state,
            stage=STAGE_CHECKED_CERTIFICATE,
            role=ROLE_CERTIFICATE,
            house_of_graphs_id=house_of_graphs_id,
        ) is not None:
            _fail("cubic 3DC checked certificate was already retained")
        memo, candidate = self._exploration_handoff(state, house_of_graphs_id)
        kind = attempt.action.binding.action_kind
        if kind == PROMOTE_ACTION_KIND:
            if request.stage != STAGE_CERTIFICATE_PROMOTION or candidate is None:
                _fail("cubic 3DC promotion lacks its bound live candidate")
            expected = build_certificate_promotion_action(
                adapter_id=self.adapter_id,
                frontier_digest=state.frontier_digest,
                house_of_graphs_id=house_of_graphs_id,
                subject_claim_digest=(
                    self.seed.instance_claims[house_of_graphs_id].claim_digest
                ),
                exploration_memo_digest=memo.payload_digest,
                candidate_certificate_payload_digest=candidate.payload_digest,
                problem_package=self.problem_package,
            )
            failure_stage = STAGE_CERTIFICATE_PROMOTION
            route = "promotion"
        elif kind == FIND_FALLBACK_ACTION_KIND:
            if request.stage != STAGE_CERTIFICATE_FALLBACK or candidate is not None:
                _fail("cubic 3DC finder fallback received a live candidate")
            expected = build_certificate_fallback_action(
                adapter_id=self.adapter_id,
                frontier_digest=state.frontier_digest,
                house_of_graphs_id=house_of_graphs_id,
                subject_claim_digest=(
                    self.seed.instance_claims[house_of_graphs_id].claim_digest
                ),
                exploration_memo_digest=memo.payload_digest,
                finder_identity_digest=self.plan.finder_implementation_digest,
                problem_package=self.problem_package,
            )
            failure_stage = STAGE_CERTIFICATE_FALLBACK
            route = "finder-fallback"
        else:
            _fail("cubic 3DC certificate derivation received another action kind")
        if not _same_route(attempt.action, expected):
            _fail("cubic 3DC certificate attempt differs from its proposal")
        if self._failed(
            state,
            stage=failure_stage,
            scope=request.scope,
            route=route,
        ):
            _fail("cubic 3DC certificate route was already attempted and failed")
        if not self._valid(attempt):
            return self._failure_delta(
                attempt,
                subject_claim_digest=request.subject_claim_digest,
                stage=failure_stage,
                scope=request.scope,
                route=route,
            )
        assert attempt.submission is not None and attempt.check_result is not None
        if (
            len(attempt.submission.outputs) != 1
            or attempt.submission.outputs[0].media_type != CERTIFICATE_MEDIA_TYPE
        ):
            _fail("cubic 3DC certificate output inventory changed")
        output = attempt.submission.outputs[0]
        ThreeDecompositionCertificate.from_bytes(output.payload)
        if output.payload_digest not in attempt.check_result.checked_output_digests:
            _fail("cubic 3DC certificate was not checker-approved")
        if candidate is not None and (
            output.payload_digest != candidate.payload_digest
            or output.payload
            != self.store.get(candidate.payload_digest)
        ):
            _fail("cubic 3DC promotion changed its live candidate bytes")
        claim = self._claim(request.subject_claim_digest)
        parents = (
            (memo.artifact_digest,)
            if candidate is None
            else (candidate.artifact_digest,)
        )
        artifact = self._make_artifact(
            payload_digest=output.payload_digest,
            media_type=CERTIFICATE_MEDIA_TYPE,
            kind=CUBIC3DC_CERTIFICATE_ARTIFACT_KIND,
            claim=claim,
            attempt=attempt,
            parents=parents,
            stage=STAGE_CHECKED_CERTIFICATE,
            role=ROLE_CERTIFICATE,
            house_of_graphs_id=house_of_graphs_id,
            source=(
                "live-exploration-candidate-byte-promotion"
                if candidate is not None
                else "explicit-runtime-milp-finder-fallback-dual-replay"
            ),
        )
        edge = EvidenceEdge(
            kind="tests",
            parent_claim_digest=claim.claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=(artifact.artifact_digest,),
        ).with_digest()
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=claim.claim_digest,
            check_result_digest=attempt.check_result.check_digest,
            kind=ResearchAssessmentKind.CHECKED_INSTANCE,
            evidence_artifact_digests=(artifact.artifact_digest,),
            observation_payload_digests=(output.payload_digest,),
            diagnostic=(
                "live exploration certificate was promoted byte-identically "
                "after dual semantic replay"
                if candidate is not None
                else "explicit finder fallback certificate passed both Python semantics"
            ),
        ).with_digest()
        return self._delta(
            attempt,
            artifacts=(artifact,),
            edges=(edge,),
            assessments=(assessment,),
            observations=(output.payload_digest,),
        )

    def _derive_lean(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        goal = Cubic3DCLeanGoal.from_bytes(
            resolved_inputs[attempt.action.envelope.target_digest]
        )
        if goal.goal_kind == CUBIC3DC_LEAF_GOAL_KIND:
            if goal.house_of_graphs_id is None:
                _fail("cubic 3DC leaf goal lost its exact graph id")
            certificate_artifact = self._required_artifact(
                state,
                stage=STAGE_CHECKED_CERTIFICATE,
                role=ROLE_CERTIFICATE,
                house_of_graphs_id=goal.house_of_graphs_id,
            )
            canonical_goal = prepare_leaf_lean_goal(
                self.store,
                base_project_payload_digest=self.base_project_payload_digest,
                task_claim_digest=(
                    self.seed.instance_claims[
                        goal.house_of_graphs_id
                    ].claim_digest
                ),
                house_of_graphs_id=goal.house_of_graphs_id,
                certificate=ThreeDecompositionCertificate.from_bytes(
                    self.store.get(certificate_artifact.payload_digest)
                ),
                problem_package=self.problem_package,
            )
        elif goal.goal_kind == CUBIC3DC_ASSEMBLY_GOAL_KIND:
            canonical_goal = prepare_assembly_lean_goal(
                self.store,
                task_claim_digest=self.seed.root_claim.claim_digest,
                checked_leaf_receipt_payload_digests=tuple(
                    self._required_artifact(
                        state,
                        stage=STAGE_LEAN_LEAF,
                        role=ROLE_RECEIPT,
                        house_of_graphs_id=item,
                    ).payload_digest
                    for item in self.house_of_graphs_ids
                ),
                problem_package=self.problem_package,
            )
        else:
            _fail("cubic 3DC Lean goal kind is unsupported")
        if goal != canonical_goal:
            _fail("cubic 3DC Lean goal differs from campaign state")
        expected = build_cubic3dc_lean_action(
            adapter_id=self.adapter_id,
            frontier_digest=state.frontier_digest,
            goal=goal,
            problem_package=self.problem_package,
        )
        if not _same_route(attempt.action, expected):
            _fail("cubic 3DC Lean attempt differs from its proposal")
        stage = (
            STAGE_LEAN_LEAF
            if goal.goal_kind == CUBIC3DC_LEAF_GOAL_KIND
            else STAGE_LEAN_ASSEMBLY
        )
        scope = (
            scope_for_hog_id(goal.house_of_graphs_id)
            if goal.house_of_graphs_id is not None
            else CAMPAIGN_SCOPE
        )
        if not self._valid(attempt):
            return self._failure_delta(
                attempt,
                subject_claim_digest=goal.task_claim_digest,
                stage=stage,
                scope=scope,
                route="primary",
            )
        assert attempt.submission is not None and attempt.check_result is not None
        expected_count = 2 if goal.goal_kind == CUBIC3DC_LEAF_GOAL_KIND else 1
        if len(attempt.submission.outputs) != expected_count:
            _fail("cubic 3DC Lean output inventory changed")
        observation_output = attempt.submission.outputs[0]
        if observation_output.media_type != LEAN_OBSERVATION_MEDIA_TYPE:
            _fail("cubic 3DC Lean observation media type changed")
        observation = Cubic3DCLeanObservation.from_bytes(observation_output.payload)
        observation.require_for(goal)
        if (
            observation.result != "pass"
            or observation.raw_exit_status != "succeeded"
            or observation.raw_exit_code != 0
            or observation_output.payload_digest
            not in attempt.check_result.checked_output_digests
        ):
            _fail("cubic 3DC checked Lean observation did not pass")

        claim = self._claim(goal.task_claim_digest)
        if goal.goal_kind == CUBIC3DC_LEAF_GOAL_KIND:
            assert goal.house_of_graphs_id is not None
            certificate_artifact = self._required_artifact(
                state,
                stage=STAGE_CHECKED_CERTIFICATE,
                role=ROLE_CERTIFICATE,
                house_of_graphs_id=goal.house_of_graphs_id,
            )
            initial_parents = (certificate_artifact.artifact_digest,)
        else:
            initial_parents = tuple(
                self._required_artifact(
                    state,
                    stage=STAGE_LEAN_LEAF,
                    role=ROLE_RECEIPT,
                    house_of_graphs_id=item,
                ).artifact_digest
                for item in self.house_of_graphs_ids
            )
        source_artifact = self._make_artifact(
            payload_digest=goal.candidate_source_payload_digest,
            media_type=_LEAN_SOURCE_MEDIA_TYPE,
            kind=CUBIC3DC_LEAN_SOURCE_ARTIFACT_KIND,
            claim=claim,
            attempt=attempt,
            parents=initial_parents,
            stage=stage,
            role=ROLE_SOURCE,
            house_of_graphs_id=goal.house_of_graphs_id,
            source="deterministic-certificate-rendering",
        )
        goal_artifact = self._make_artifact(
            payload_digest=goal.payload_digest,
            media_type=LEAN_GOAL_MEDIA_TYPE,
            kind=CUBIC3DC_LEAN_GOAL_ARTIFACT_KIND,
            claim=claim,
            attempt=attempt,
            parents=(source_artifact.artifact_digest,),
            stage=stage,
            role=ROLE_GOAL,
            house_of_graphs_id=goal.house_of_graphs_id,
            source="sealed-lean-goal",
        )
        observation_artifact = self._make_artifact(
            payload_digest=observation_output.payload_digest,
            media_type=LEAN_OBSERVATION_MEDIA_TYPE,
            kind=CUBIC3DC_LEAN_OBSERVATION_ARTIFACT_KIND,
            claim=claim,
            attempt=attempt,
            parents=(goal_artifact.artifact_digest,),
            stage=stage,
            role=ROLE_OBSERVATION,
            house_of_graphs_id=goal.house_of_graphs_id,
            source="independent-lean-replay",
        )
        artifacts = [source_artifact, goal_artifact, observation_artifact]
        evidence = [observation_artifact.artifact_digest]
        if goal.goal_kind == CUBIC3DC_LEAF_GOAL_KIND:
            receipt_output = attempt.submission.outputs[1]
            if (
                receipt_output.media_type
                != LEAN_CHECKED_LEAF_RECEIPT_MEDIA_TYPE
            ):
                _fail("cubic 3DC checked leaf receipt media type changed")
            receipt = Cubic3DCCheckedLeafReceipt.from_bytes(receipt_output.payload)
            receipt.require_for(goal, observation)
            if receipt_output.payload_digest not in (
                attempt.check_result.checked_output_digests
            ):
                _fail("cubic 3DC leaf receipt was not checker-approved")
            receipt_artifact = self._make_artifact(
                payload_digest=receipt_output.payload_digest,
                media_type=LEAN_CHECKED_LEAF_RECEIPT_MEDIA_TYPE,
                kind=CUBIC3DC_LEAN_RECEIPT_ARTIFACT_KIND,
                claim=claim,
                attempt=attempt,
                parents=(observation_artifact.artifact_digest,),
                stage=stage,
                role=ROLE_RECEIPT,
                house_of_graphs_id=goal.house_of_graphs_id,
                source="checked-leaf-receipt",
            )
            artifacts.append(receipt_artifact)
            evidence.append(receipt_artifact.artifact_digest)

        edge = EvidenceEdge(
            kind="tests",
            parent_claim_digest=claim.claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=tuple(sorted(evidence)),
        ).with_digest()
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=claim.claim_digest,
            check_result_digest=attempt.check_result.check_digest,
            kind=(
                ResearchAssessmentKind.READY_FOR_CERTIFICATION
                if goal.goal_kind == CUBIC3DC_LEAF_GOAL_KIND
                else ResearchAssessmentKind.EMPIRICALLY_SUPPORTED
            ),
            evidence_artifact_digests=tuple(sorted(evidence)),
            observation_payload_digests=_sorted_digests(
                tuple(item.payload_digest for item in attempt.submission.outputs)
            ),
            diagnostic=(
                "exact Lean leaf passed independent replay"
                if goal.goal_kind == CUBIC3DC_LEAF_GOAL_KIND
                else "three checked Lean leaves assembled and passed independent replay"
            ),
        ).with_digest()
        return self._delta(
            attempt,
            artifacts=tuple(artifacts),
            edges=(edge,),
            assessments=(assessment,),
            observations=_sorted_digests(
                tuple(item.payload_digest for item in attempt.submission.outputs)
            ),
        )

    def _derive_final_audit(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        request = Cubic3DCFinalAuditRequest.from_bytes(
            resolved_inputs[attempt.action.envelope.target_digest]
        )
        skeptic = self._required_artifact(
            state, stage=STAGE_SKEPTIC, role=ROLE_REPORT
        )
        if request != self._final_audit_request(state, skeptic.payload_digest):
            _fail("cubic 3DC final audit request differs from campaign state")
        expected = build_final_audit_action(
            adapter_id=self.adapter_id,
            frontier_digest=state.frontier_digest,
            request=request,
            problem_package=self.problem_package,
        )
        if not _same_route(attempt.action, expected):
            _fail("cubic 3DC final audit attempt differs from its proposal")
        if not self._valid(attempt):
            return self._failure_delta(
                attempt,
                subject_claim_digest=request.subject_claim_digest,
                stage=STAGE_FINAL_AUDIT,
                scope=CAMPAIGN_SCOPE,
                route="primary",
            )
        assert attempt.submission is not None and attempt.check_result is not None
        if (
            len(attempt.submission.outputs) != 1
            or attempt.submission.outputs[0].media_type
            != FINAL_AUDIT_REPORT_MEDIA_TYPE
        ):
            _fail("cubic 3DC final audit output inventory changed")
        output = attempt.submission.outputs[0]
        report = Cubic3DCFinalAuditReport.from_bytes(output.payload)
        skeptic_report = Cubic3DCSkepticReport.from_bytes(
            self.store.get(skeptic.payload_digest)
        )
        skeptic_report.require_for(self._skeptic_request(state))
        report.require_for(request, skeptic_report)
        if output.payload_digest not in attempt.check_result.checked_output_digests:
            _fail("cubic 3DC final audit report was not checker-approved")
        claim = self._claim(request.subject_claim_digest)
        assembly = self._required_artifact(
            state, stage=STAGE_LEAN_ASSEMBLY, role=ROLE_OBSERVATION
        )
        artifact = self._make_artifact(
            payload_digest=output.payload_digest,
            media_type=FINAL_AUDIT_REPORT_MEDIA_TYPE,
            kind=CUBIC3DC_FINAL_AUDIT_ARTIFACT_KIND,
            claim=claim,
            attempt=attempt,
            parents=(skeptic.artifact_digest, assembly.artifact_digest),
            stage=STAGE_FINAL_AUDIT,
            role=ROLE_REPORT,
            house_of_graphs_id=None,
            source="formal-chain-audit-replay",
        )
        ready = skeptic_report.disposition == SKEPTIC_DISPOSITION_CLEAR
        edges = ()
        evidence = ()
        if ready:
            evidence = (artifact.artifact_digest,)
            edges = (
                EvidenceEdge(
                    kind="tests",
                    parent_claim_digest=claim.claim_digest,
                    child_claim_digests=(),
                    evidence_artifact_digests=evidence,
                ).with_digest(),
            )
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=claim.claim_digest,
            check_result_digest=attempt.check_result.check_digest,
            kind=(
                ResearchAssessmentKind.READY_FOR_CERTIFICATION
                if ready
                else ResearchAssessmentKind.INCONCLUSIVE
            ),
            evidence_artifact_digests=evidence,
            observation_payload_digests=(output.payload_digest,),
            diagnostic=(
                (
                    "all three exact certificates, Lean leaves, assembly, and "
                    "clear skeptic report passed the final authority-inert audit"
                )
                if ready
                else (
                    "formal chain passed the final authority-inert audit, but "
                    "the skeptic report blocked certification readiness"
                )
            ),
        ).with_digest()
        return self._delta(
            attempt,
            artifacts=(artifact,),
            edges=edges,
            assessments=(assessment,),
            observations=(output.payload_digest,),
        )

    def _claim(self, claim_digest: str) -> Claim:
        if claim_digest == self.seed.root_claim.claim_digest:
            return self.seed.root_claim
        matches = tuple(
            item
            for item in self.seed.instance_claims.values()
            if item.claim_digest == claim_digest
        )
        if len(matches) != 1:
            _fail("cubic 3DC stage names another subject claim")
        return matches[0]

    def _make_artifact(
        self,
        *,
        payload_digest: str,
        media_type: str,
        kind: str,
        claim: Claim,
        attempt: CheckedResearchAttempt,
        parents: tuple[str, ...],
        stage: str,
        role: str,
        house_of_graphs_id: int | None,
        source: str,
    ) -> Artifact:
        provenance: dict[str, Any] = {
            "action_digest": attempt.action.binding.action_digest,
            "plan_payload_digest": self.plan.payload_digest,
            "role": role,
            "source": source,
            "stage": stage,
        }
        if house_of_graphs_id is not None:
            provenance["house_of_graphs_id"] = house_of_graphs_id
        else:
            # A concrete null keeps root-scoped and instance-scoped selectors
            # disjoint when reconstructed from frozen JSON provenance.
            provenance["house_of_graphs_id"] = None
        return Artifact(
            payload_digest=payload_digest,
            kind=kind,
            problem_version=claim.problem_version,
            domain_pack_and_version=claim.logical_scope.domain_pack_and_version,
            logical_scope=claim.logical_scope,
            producer_attempt=attempt.action.binding.action_digest,
            parent_artifact_digests=_sorted_digests(parents),
            declared_trust_requirements={
                "authority_effect": "none",
                "classification": "research-poc",
            },
            provenance=provenance,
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
            artifacts=_sorted_records(artifacts, "artifact_digest"),
            claims=(),
            edges=_sorted_records(edges, "edge_digest"),
            assessments=_sorted_records(assessments, "assessment_digest"),
            opaque_observation_digests=_sorted_digests(observations),
        ).with_digest()
        return DerivedResearchDelta(
            delta,
            tuple(sorted(new_blobs, key=lambda item: item.payload_digest)),
        )


__all__ = [
    "CUBIC3DC_CERTIFICATE_ARTIFACT_KIND",
    "CUBIC3DC_EXPLORATION_CANDIDATE_ARTIFACT_KIND",
    "CUBIC3DC_EXPLORATION_ARTIFACT_KIND",
    "CUBIC3DC_REUSABLE_STRATEGY_ARTIFACT_KIND",
    "CUBIC3DC_FINAL_AUDIT_ARTIFACT_KIND",
    "CUBIC3DC_LEAN_GOAL_ARTIFACT_KIND",
    "CUBIC3DC_LEAN_OBSERVATION_ARTIFACT_KIND",
    "CUBIC3DC_LEAN_RECEIPT_ARTIFACT_KIND",
    "CUBIC3DC_LEAN_SOURCE_ARTIFACT_KIND",
    "CUBIC3DC_SKEPTIC_REPORT_ARTIFACT_KIND",
    "ROLE_CANDIDATE",
    "ROLE_STRATEGY",
    "STAGE_CHECKED_CERTIFICATE",
    "STAGE_FINAL_AUDIT",
    "STAGE_LEAN_ASSEMBLY",
    "STAGE_LEAN_LEAF",
    "Cubic3DCCampaignAdapterError",
    "Cubic3DCResearchCampaignAdapter",
    "VerifiedLazyCubic3DCFinder",
    "cubic3dc_fallback_implementation_identity",
    "cubic3dc_fallback_stage_body",
    "cubic3dc_finder_implementation_identity",
]
