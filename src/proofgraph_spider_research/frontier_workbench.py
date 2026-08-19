"""Reusable, authority-inert workbench for explicit spider frontiers.

The workbench composes the retained single-instance experiment primitives.  It
does not define another search, checker, or lifecycle: every selected target is
run by :class:`InProcessSingleSpiderWorker`, checked by
:class:`SingleSpiderChecker`, and interpreted as research-only graph material.

Plans list exact targets in canonical lexicographic order.  At each campaign
frontier the adapter proposes every unattempted target in the deterministic
``largest-edge-then-imbalance-then-lexicographic-v1`` order.  ``found`` may add
one checked singleton ``tests`` edge.  ``node_limit`` and ``exhausted`` add
only an inconclusive assessment and their typed observation; neither is
negative evidence.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import inspect
from pathlib import Path
import re
from typing import Any, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.models import Artifact, Claim, EvidenceEdge, ScopeRef
from proofgraph.research import ResearchOutputBlob
from proofgraph.storage import ContentAddressedStore, FilesystemContentAddressedStore
from proofgraph_graphs.wire import decode_canonical_object, require_exact_keys
from proofgraph_research.campaign import ResearchCampaignResult, ResearchCampaignRunner
from proofgraph_research.components import InProcessResearchExecutor, ResearchComponentRegistry
from proofgraph_research.journal import (
    MAX_CANDIDATE_ACTIONS,
    ResearchCampaignSpec,
    ResearchInitialGraph,
    ResearchJournal,
    ResearchStepOutcome,
    ResearchStopReason,
)
from proofgraph_research.models import (
    CheckedResearchAttempt,
    DerivedResearchDelta,
    ProposedResearchAction,
    ResearchActionBinding,
    ResearchAssessment,
    ResearchAssessmentKind,
    ResearchCampaignLimits,
    ResearchCheckVerdict,
    ResearchGraphDelta,
    ResearchStateView,
)
from proofgraph_spiders.discovery_domain import (
    DOMAIN_PACK_AND_VERSION,
    GRACEFUL_LABELING_ARTIFACT_KIND,
)
from proofgraph_spiders.models import GracefulLabelingCertificate, SixArmSpiderInstance

from .adaptive_wire import (
    SPIDER_SEARCH_EXHAUSTED,
    SPIDER_SEARCH_FOUND,
    SPIDER_SEARCH_NODE_LIMIT,
)
from .experiment import (
    CERTIFICATE_MEDIA_TYPE,
    CHECKER_CAPABILITY,
    RUNTIME_LEDGER_NAME,
    RUNTIME_STORE_NAME,
    STATEMENT_ARTIFACT_KIND,
    STATEMENT_MEDIA_TYPE,
)
from .single_experiment import (
    SINGLE_EXPERIMENT_ACTION_KIND,
    InProcessSingleSpiderWorker,
    SingleSpiderChecker,
    SingleSpiderExperimentConfig,
    SingleSpiderExperimentError,
    _certificate_is_valid,
    _empty_delta,
    _proposal,
    _require_bound_sources,
    _require_observation,
    _seed_question,
    _submission_observation,
)


class SpiderFrontierWorkbenchError(ValueError):
    """An explicit spider frontier cannot be interpreted safely."""


SPIDER_FRONTIER_PLAN_TYPE: Final[str] = (
    "proofgraph.spiders.research/SpiderFrontierPlan@1"
)
SPIDER_FRONTIER_ADAPTER_ID: Final[str] = (
    "proofgraph.spiders.research.frontier-workbench.v1"
)
SPIDER_FRONTIER_REPORT_TYPE: Final[str] = (
    "proofgraph.spider-research.frontier-workbench-report/1"
)
SPIDER_FRONTIER_SELECTION_PROFILE: Final[str] = (
    "largest-edge-then-imbalance-then-lexicographic-v1"
)
SINGLE_EXPERIMENT_HELPER_PROFILE: Final[str] = (
    "proofgraph.spiders.research.single-experiment-private-composition/1"
)
SINGLE_EXPERIMENT_SOURCE_DIGEST: Final[str] = (
    "sha256:e008072914d281136a87c9d05d87a87f70f4d3852a9ac86bb38e4aa5bd188654"
)

_PLAN_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "ambient_runtime_content_frozen",
        "authority_effect",
        "authoritative_status_created",
        "classification",
        "closure_created",
        "experiment_id",
        "mathematical_novelty_claimed",
        "node_limit",
        "originality_claimed",
        "repository_contents_withheld",
        "schema_version",
        "selection_profile",
        "single_experiment_helper_profile",
        "single_experiment_source_digest",
        "targets",
        "type",
        "universal_claim_created",
    }
)
_TOKEN = re.compile(r"\A[a-z][a-z0-9_.:/@+-]{0,127}\Z")
_ROOT_SEED_PREFIX: Final[bytes] = (
    b"proofgraph.spiders.research.frontier-workbench-root-seed/1;"
)
_ROOT_SCOPE_PROFILE: Final[str] = (
    "explicit-six-arm-spider-frontier-research-question-v1"
)


@dataclass(frozen=True, slots=True)
class SpiderFrontierPlan:
    """Canonical result-free plan for a finite explicit target frontier.

    ``targets`` is always the unique lexicographic tuple of exact instances.
    That storage order is separate from :attr:`ordered_targets`, which is the
    deterministic scheduler order.
    """

    experiment_id: str
    classification: str
    targets: tuple[SixArmSpiderInstance, ...]
    node_limit: int
    schema_version: int = 1

    def __post_init__(self) -> None:
        for value, label in (
            (self.experiment_id, "experiment_id"),
            (self.classification, "classification"),
        ):
            if type(value) is not str or _TOKEN.fullmatch(value) is None:
                raise SpiderFrontierWorkbenchError(
                    f"spider frontier {label} must be a lowercase research token"
                )
        if type(self.targets) is not tuple or not self.targets:
            raise SpiderFrontierWorkbenchError(
                "spider frontier targets must be a nonempty exact tuple"
            )
        if len(self.targets) > MAX_CANDIDATE_ACTIONS:
            raise SpiderFrontierWorkbenchError(
                "spider frontier target count exceeds the campaign proposal cap"
            )
        if any(type(target) is not SixArmSpiderInstance for target in self.targets):
            raise SpiderFrontierWorkbenchError(
                "spider frontier targets must be exact six-arm instances"
            )
        for target in self.targets:
            target.__post_init__()
        profiles = tuple(target.arm_lengths for target in self.targets)
        if profiles != tuple(sorted(set(profiles))):
            raise SpiderFrontierWorkbenchError(
                "spider frontier targets must be lexicographically sorted and unique"
            )
        if type(self.schema_version) is not int or self.schema_version != 1:
            raise SpiderFrontierWorkbenchError(
                "spider frontier plan schema version is unsupported"
            )
        # Delegate the search-bound and retained wire checks to the exact
        # single-instance configuration that each target will actually use.
        for target in self.targets:
            self.config_for(target)

    def config_for(
        self,
        target: SixArmSpiderInstance,
    ) -> SingleSpiderExperimentConfig:
        if type(target) is not SixArmSpiderInstance or target not in self.targets:
            raise SpiderFrontierWorkbenchError(
                "spider frontier configuration target is not in the plan"
            )
        try:
            return SingleSpiderExperimentConfig(
                experiment_id=self.experiment_id,
                classification=self.classification,
                instance=target,
                node_limit=self.node_limit,
            )
        except SingleSpiderExperimentError as exc:
            raise SpiderFrontierWorkbenchError(str(exc)) from exc

    @property
    def ordered_targets(self) -> tuple[SixArmSpiderInstance, ...]:
        """Return the fixed structural-proxy order.

        Total edge count and arm imbalance are deterministic shape metrics,
        not measurements of solver hardness.
        """

        self.__post_init__()
        return tuple(sorted(self.targets, key=_selection_key))

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "ambient_runtime_content_frozen": False,
            "authority_effect": "none",
            "authoritative_status_created": False,
            "classification": self.classification,
            "closure_created": False,
            "experiment_id": self.experiment_id,
            "mathematical_novelty_claimed": False,
            "node_limit": self.node_limit,
            "originality_claimed": False,
            "repository_contents_withheld": False,
            "schema_version": self.schema_version,
            "selection_profile": SPIDER_FRONTIER_SELECTION_PROFILE,
            "single_experiment_helper_profile": SINGLE_EXPERIMENT_HELPER_PROFILE,
            "single_experiment_source_digest": SINGLE_EXPERIMENT_SOURCE_DIGEST,
            "targets": [target.to_dict() for target in self.targets],
            "type": SPIDER_FRONTIER_PLAN_TYPE,
            "universal_claim_created": False,
        }

    @classmethod
    def from_dict(cls, value: object) -> "SpiderFrontierPlan":
        if type(value) is not dict:
            raise SpiderFrontierWorkbenchError(
                "spider frontier plan must be exactly an object"
            )
        try:
            require_exact_keys(value, _PLAN_FIELDS, label="spider frontier plan")
        except ValueError as exc:
            raise SpiderFrontierWorkbenchError(str(exc)) from exc
        fixed: dict[str, object] = {
            "ambient_runtime_content_frozen": False,
            "authority_effect": "none",
            "authoritative_status_created": False,
            "closure_created": False,
            "mathematical_novelty_claimed": False,
            "originality_claimed": False,
            "repository_contents_withheld": False,
            "selection_profile": SPIDER_FRONTIER_SELECTION_PROFILE,
            "single_experiment_helper_profile": SINGLE_EXPERIMENT_HELPER_PROFILE,
            "single_experiment_source_digest": SINGLE_EXPERIMENT_SOURCE_DIGEST,
            "type": SPIDER_FRONTIER_PLAN_TYPE,
            "universal_claim_created": False,
        }
        if any(
            type(value.get(key)) is not type(expected)
            or value.get(key) != expected
            for key, expected in fixed.items()
        ):
            raise SpiderFrontierWorkbenchError(
                "spider frontier plan constants changed"
            )
        raw_targets = value.get("targets")
        if type(raw_targets) is not list:
            raise SpiderFrontierWorkbenchError(
                "spider frontier plan targets must be an array"
            )
        try:
            return cls(
                experiment_id=value["experiment_id"],
                classification=value["classification"],
                targets=tuple(
                    SixArmSpiderInstance.from_dict(target)
                    for target in raw_targets
                ),
                node_limit=value["node_limit"],
                schema_version=value["schema_version"],
            )
        except (KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, SpiderFrontierWorkbenchError):
                raise
            raise SpiderFrontierWorkbenchError(
                "spider frontier plan has invalid fields"
            ) from exc

    @classmethod
    def from_bytes(cls, payload: bytes) -> "SpiderFrontierPlan":
        if type(payload) is not bytes or not payload or len(payload) > 4 << 20:
            raise SpiderFrontierWorkbenchError(
                "spider frontier plan bytes are outside their bound"
            )
        try:
            value = decode_canonical_object(payload, label="spider frontier plan")
        except ValueError as exc:
            raise SpiderFrontierWorkbenchError(str(exc)) from exc
        result = cls.from_dict(value)
        if result.to_bytes() != payload:
            raise SpiderFrontierWorkbenchError(
                "spider frontier plan is not canonical"
            )
        return result

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class SpiderFrontierWorkbenchRun:
    """One materialized frontier campaign and this invocation's call counts."""

    plan: SpiderFrontierPlan
    campaign: ResearchCampaignResult
    worker_call_counts: tuple[tuple[str, int], ...]

    def __post_init__(self) -> None:
        if type(self.plan) is not SpiderFrontierPlan:
            raise SpiderFrontierWorkbenchError("spider frontier run plan has wrong type")
        if type(self.campaign) is not ResearchCampaignResult:
            raise SpiderFrontierWorkbenchError(
                "spider frontier run campaign has wrong type"
            )
        expected_digests = tuple(sorted(target.payload_digest for target in self.plan.targets))
        if (
            type(self.worker_call_counts) is not tuple
            or tuple(item[0] for item in self.worker_call_counts) != expected_digests
            or any(
                type(item) is not tuple
                or len(item) != 2
                or type(item[0]) is not str
                or type(item[1]) is not int
                or item[1] < 0
                for item in self.worker_call_counts
            )
        ):
            raise SpiderFrontierWorkbenchError(
                "spider frontier run worker call counts are invalid"
            )

    @property
    def worker_call_count(self) -> int:
        return sum(count for _, count in self.worker_call_counts)


class SpiderFrontierAdapter:
    """Propose and interpret retained single-instance searches over a frontier."""

    interface_version = "research.domain-adapter/1"
    adapter_id = SPIDER_FRONTIER_ADAPTER_ID

    __slots__ = (
        "plan",
        "plan_payload",
        "plan_payload_digest",
        "root_statement",
        "root_claim",
        "statements_by_target",
        "claims_by_target",
        "configs_by_target",
        "targets_by_worker",
        "seed_artifacts",
        "seed_claims",
    )

    def __init__(
        self,
        plan: SpiderFrontierPlan,
        *,
        root_statement: Artifact,
        root_claim: Claim,
        statements_by_target: Mapping[str, Artifact],
        claims_by_target: Mapping[str, Claim],
    ) -> None:
        if type(plan) is not SpiderFrontierPlan:
            raise SpiderFrontierWorkbenchError(
                "spider frontier adapter plan has wrong type"
            )
        if type(root_statement) is not Artifact or type(root_claim) is not Claim:
            raise SpiderFrontierWorkbenchError(
                "spider frontier adapter requires exact root seed records"
            )
        target_digests = {target.payload_digest for target in plan.targets}
        if (
            not isinstance(statements_by_target, Mapping)
            or not isinstance(claims_by_target, Mapping)
            or set(statements_by_target) != target_digests
            or set(claims_by_target) != target_digests
            or any(type(item) is not Artifact for item in statements_by_target.values())
            or any(type(item) is not Claim for item in claims_by_target.values())
        ):
            raise SpiderFrontierWorkbenchError(
                "spider frontier adapter target seed maps differ from the plan"
            )
        self.plan = plan
        self.plan_payload = plan.to_bytes()
        self.plan_payload_digest = plan.payload_digest
        self.root_statement = root_statement
        self.root_claim = root_claim
        self.statements_by_target = dict(statements_by_target)
        self.claims_by_target = dict(claims_by_target)
        self.configs_by_target = {
            target.payload_digest: plan.config_for(target) for target in plan.targets
        }
        self.targets_by_worker = {
            config.worker_identity_digest(self.plan_payload_digest): target_digest
            for target_digest, config in self.configs_by_target.items()
        }
        if len(self.targets_by_worker) != len(plan.targets):
            raise SpiderFrontierWorkbenchError(
                "spider frontier worker identities are not target-unique"
            )
        self.seed_artifacts = tuple(
            sorted(
                (root_statement, *self.statements_by_target.values()),
                key=lambda item: item.artifact_digest,
            )
        )
        self.seed_claims = tuple(
            sorted(
                (root_claim, *self.claims_by_target.values()),
                key=lambda item: item.claim_digest,
            )
        )

    def propose_actions(
        self,
        state: ResearchStateView,
        resolved_observations: Mapping[str, bytes],
    ) -> tuple[ProposedResearchAction, ...]:
        completed = self._require_state(state, resolved_observations)
        return tuple(
            _frontier_proposal(
                self.configs_by_target[target.payload_digest],
                state.frontier_digest,
                self.plan_payload_digest,
            )
            for target in self.plan.ordered_targets
            if target.payload_digest not in completed
        )

    def derive_delta(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        completed = self._require_state(state, None)
        if type(attempt) is not CheckedResearchAttempt:
            raise SpiderFrontierWorkbenchError(
                "spider frontier attempt has wrong type"
            )
        target_digest = self.targets_by_worker.get(
            attempt.action.binding.worker_identity_digest
        )
        if target_digest is None or target_digest in completed:
            raise SpiderFrontierWorkbenchError(
                "spider frontier attempt has an unknown or completed target"
            )
        config = self.configs_by_target[target_digest]
        expected = _frontier_proposal(
            config,
            state.frontier_digest,
            self.plan_payload_digest,
        )
        if (
            attempt.action.binding != expected.binding
            or attempt.action.envelope != expected.envelope
        ):
            raise SpiderFrontierWorkbenchError(
                "spider frontier attempt differs from its configured action"
            )
        if not isinstance(resolved_inputs, Mapping) or dict(resolved_inputs) != {
            target_digest: config.instance.to_bytes(),
            self.plan_payload_digest: self.plan_payload,
        }:
            raise SpiderFrontierWorkbenchError(
                "spider frontier delta inputs differ from its exact target"
            )
        check = attempt.check_result
        if check is None or attempt.submission is None:
            return _empty_delta(attempt)
        try:
            observation = _submission_observation(attempt.submission)
            _require_observation(config, observation)
        except (TypeError, ValueError) as exc:
            raise SpiderFrontierWorkbenchError(
                "spider frontier checked attempt lacks its exact observation"
            ) from exc
        observation_output = attempt.submission.outputs[0]
        claim = self.claims_by_target[target_digest]

        if check.verdict is ResearchCheckVerdict.INCONCLUSIVE:
            if (
                len(attempt.submission.outputs) != 1
                or check.checked_output_digests != (observation_output.payload_digest,)
                or observation.status
                not in {SPIDER_SEARCH_NODE_LIMIT, SPIDER_SEARCH_EXHAUSTED}
            ):
                raise SpiderFrontierWorkbenchError(
                    "spider frontier inconclusive check differs from its observation"
                )
            assessment = ResearchAssessment(
                action_digest=attempt.action.binding.action_digest,
                subject_claim_digest=claim.claim_digest,
                check_result_digest=check.check_digest,
                kind=ResearchAssessmentKind.INCONCLUSIVE,
                evidence_artifact_digests=(),
                observation_payload_digests=(observation_output.payload_digest,),
                diagnostic=(
                    "Bounded DFS ended without checked positive evidence; this is "
                    "not a negative mathematical result."
                ),
            ).with_digest()
            return DerivedResearchDelta(
                ResearchGraphDelta(
                    action_digest=attempt.action.binding.action_digest,
                    check_result_digest=check.check_digest,
                    artifacts=(),
                    claims=(),
                    edges=(),
                    assessments=(assessment,),
                    opaque_observation_digests=(observation_output.payload_digest,),
                ).with_digest()
            )

        if check.verdict is not ResearchCheckVerdict.VALID_CANDIDATE:
            return _empty_delta(attempt)
        if len(attempt.submission.outputs) != 2:
            raise SpiderFrontierWorkbenchError(
                "spider frontier valid check lacks observation and certificate"
            )
        certificate_output = attempt.submission.outputs[1]
        if (
            observation.status != SPIDER_SEARCH_FOUND
            or certificate_output.media_type != CERTIFICATE_MEDIA_TYPE
            or observation.certificate_payload_digest
            != certificate_output.payload_digest
            or check.checked_output_digests
            != tuple(
                sorted(
                    (
                        observation_output.payload_digest,
                        certificate_output.payload_digest,
                    )
                )
            )
        ):
            raise SpiderFrontierWorkbenchError(
                "spider frontier valid check differs from its bound outputs"
            )
        try:
            certificate = GracefulLabelingCertificate.from_bytes(
                certificate_output.payload
            )
        except (TypeError, ValueError) as exc:
            raise SpiderFrontierWorkbenchError(
                "spider frontier certificate has invalid canonical bytes"
            ) from exc
        if not _certificate_is_valid(config.instance, certificate):
            raise SpiderFrontierWorkbenchError(
                "spider frontier adapter refused invalid certificate bytes"
            )

        statement = self.statements_by_target[target_digest]
        evidence = Artifact(
            payload_digest=certificate_output.payload_digest,
            kind=GRACEFUL_LABELING_ARTIFACT_KIND,
            problem_version=self.plan.experiment_id,
            domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
            logical_scope=claim.logical_scope,
            producer_attempt=attempt.action.binding.action_digest,
            parent_artifact_digests=(statement.artifact_digest,),
            declared_trust_requirements={
                "checker_capability": CHECKER_CAPABILITY,
                "independent_checker_required": True,
            },
            provenance={
                "action_digest": attempt.action.binding.action_digest,
                "config_payload_digest": config.payload_digest,
                "plan_payload_digest": self.plan_payload_digest,
                "source": "frontier-workbench-in-process-dfs-output-double-checked",
            },
            media_type=CERTIFICATE_MEDIA_TYPE,
        ).with_digest()
        edge = EvidenceEdge(
            kind="tests",
            parent_claim_digest=claim.claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=(evidence.artifact_digest,),
        ).with_digest()
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=claim.claim_digest,
            check_result_digest=check.check_digest,
            kind=ResearchAssessmentKind.CHECKED_INSTANCE,
            evidence_artifact_digests=(evidence.artifact_digest,),
            observation_payload_digests=(observation_output.payload_digest,),
            diagnostic=(
                "One exact-instance witness passed both retained graceful-labeling "
                "verifiers; no family or universal result is inferred."
            ),
        ).with_digest()
        return DerivedResearchDelta(
            ResearchGraphDelta(
                action_digest=attempt.action.binding.action_digest,
                check_result_digest=check.check_digest,
                artifacts=(evidence,),
                claims=(),
                edges=(edge,),
                assessments=(assessment,),
                opaque_observation_digests=(observation_output.payload_digest,),
            ).with_digest()
        )

    def _require_state(
        self,
        state: ResearchStateView,
        resolved_observations: Mapping[str, bytes] | None,
    ) -> set[str]:
        if type(state) is not ResearchStateView:
            raise SpiderFrontierWorkbenchError("spider frontier state has wrong type")
        state.__post_init__()
        if (
            state.root_question_digest != self.root_claim.claim_digest
            or state.claims != self.seed_claims
            or self.plan_payload_digest not in state.opaque_observation_digests
            or not 0 <= state.completed_steps <= len(self.plan.targets)
            or len(state.completed_actions) != state.completed_steps
        ):
            raise SpiderFrontierWorkbenchError(
                "spider frontier state differs from its seed or step count"
            )
        artifact_map = {item.artifact_digest: item for item in state.artifacts}
        if any(artifact_map.get(item.artifact_digest) != item for item in self.seed_artifacts):
            raise SpiderFrontierWorkbenchError(
                "spider frontier state lacks an exact seed statement"
            )

        completed: set[str] = set()
        for binding in state.completed_actions:
            target_digest = self.targets_by_worker.get(binding.worker_identity_digest)
            if target_digest is None or target_digest in completed:
                raise SpiderFrontierWorkbenchError(
                    "spider frontier state has an unknown or repeated action"
                )
            config = self.configs_by_target[target_digest]
            if (
                binding.adapter_id != self.adapter_id
                or binding.action_kind != SINGLE_EXPERIMENT_ACTION_KIND
                or binding.strategy_id
                != f"deterministic-dfs-node-limit-{self.plan.node_limit}-v1"
                or binding.checker_capability != CHECKER_CAPABILITY
                or binding.checker_identity_digest
                != config.checker_identity_digest(self.plan_payload_digest)
            ):
                raise SpiderFrontierWorkbenchError(
                    "spider frontier state contains another action profile"
                )
            completed.add(target_digest)

        target_claim_digests = {
            claim.claim_digest: target_digest
            for target_digest, claim in self.claims_by_target.items()
        }
        evidence = tuple(
            item
            for item in state.artifacts
            if item.artifact_digest
            not in {seed.artifact_digest for seed in self.seed_artifacts}
        )
        if any(item.kind != GRACEFUL_LABELING_ARTIFACT_KIND for item in evidence):
            raise SpiderFrontierWorkbenchError(
                "spider frontier state contains an unexpected artifact kind"
            )
        edge_subjects: set[str] = set()
        for edge in state.edges:
            target_digest = target_claim_digests.get(edge.parent_claim_digest)
            if (
                edge.kind != "tests"
                or target_digest is None
                or target_digest in edge_subjects
                or edge.child_claim_digests
                or len(edge.evidence_artifact_digests) != 1
            ):
                raise SpiderFrontierWorkbenchError(
                    "spider frontier state contains a non-singleton tests edge"
                )
            edge_subjects.add(target_digest)
        assessment_subjects: set[str] = set()
        for assessment in state.assessments:
            target_digest = target_claim_digests.get(assessment.subject_claim_digest)
            if (
                target_digest is None
                or target_digest in assessment_subjects
                or assessment.kind
                not in {
                    ResearchAssessmentKind.CHECKED_INSTANCE,
                    ResearchAssessmentKind.INCONCLUSIVE,
                }
            ):
                raise SpiderFrontierWorkbenchError(
                    "spider frontier state contains an unexpected assessment"
                )
            assessment_subjects.add(target_digest)
        if not edge_subjects.issubset(completed) or not assessment_subjects.issubset(completed):
            raise SpiderFrontierWorkbenchError(
                "spider frontier result names an unattempted target"
            )

        if resolved_observations is not None:
            if not isinstance(resolved_observations, Mapping) or set(
                resolved_observations
            ) != set(state.opaque_observation_digests):
                raise SpiderFrontierWorkbenchError(
                    "spider frontier resolved observations differ from state"
                )
            if resolved_observations.get(self.plan_payload_digest) != self.plan_payload:
                raise SpiderFrontierWorkbenchError(
                    "spider frontier state plan bytes changed"
                )
            observed_targets: set[str] = set()
            for digest_value, payload in resolved_observations.items():
                if digest_value == self.plan_payload_digest:
                    continue
                try:
                    observation = _observation_from_bytes(payload)
                except (TypeError, ValueError) as exc:
                    raise SpiderFrontierWorkbenchError(
                        "spider frontier state contains a malformed observation"
                    ) from exc
                config = self.configs_by_target.get(
                    observation.instance_payload_digest
                )
                if config is None:
                    raise SpiderFrontierWorkbenchError(
                        "spider frontier observation names another target"
                    )
                _require_observation(config, observation)
                if observation.payload_digest != digest_value:
                    raise SpiderFrontierWorkbenchError(
                        "spider frontier observation bytes differ from their digest"
                    )
                if observation.instance_payload_digest in observed_targets:
                    raise SpiderFrontierWorkbenchError(
                        "spider frontier state repeats a target observation"
                    )
                observed_targets.add(observation.instance_payload_digest)
            if not observed_targets.issubset(completed):
                raise SpiderFrontierWorkbenchError(
                    "spider frontier observation names an unattempted target"
                )
        return completed


def prepare_spider_frontier_workbench(
    plan: SpiderFrontierPlan,
    store: ContentAddressedStore,
) -> tuple[ResearchCampaignSpec, ResearchInitialGraph, SpiderFrontierAdapter]:
    """Persist a result-free seed and build an explicit frontier campaign."""

    if type(plan) is not SpiderFrontierPlan:
        raise SpiderFrontierWorkbenchError(
            "spider frontier preparation plan has wrong type"
        )
    if not isinstance(store, ContentAddressedStore):
        raise SpiderFrontierWorkbenchError(
            "spider frontier preparation requires a content-addressed store"
    )
    plan.__post_init__()
    try:
        _require_bound_sources()
    except SingleSpiderExperimentError as exc:
        raise SpiderFrontierWorkbenchError(str(exc)) from exc
    _require_composed_single_experiment_source()
    plan_payload = plan.to_bytes()
    plan_digest = plan.payload_digest
    root_blob, root_statement, root_claim = _root_question(plan)
    statements_by_target: dict[str, Artifact] = {}
    claims_by_target: dict[str, Claim] = {}
    target_statement_blobs: list[ResearchOutputBlob] = []
    for target in plan.targets:
        config = plan.config_for(target)
        statement_blob, statement, claim = _seed_question(config)
        target_digest = target.payload_digest
        statements_by_target[target_digest] = statement
        claims_by_target[target_digest] = claim
        target_statement_blobs.append(statement_blob)
        store.put(target.to_bytes(), expected_id=target_digest)
    for blob in (root_blob, *target_statement_blobs):
        store.put(blob.payload, expected_id=blob.payload_digest)
    store.put(plan_payload, expected_id=plan_digest)

    adapter = SpiderFrontierAdapter(
        plan,
        root_statement=root_statement,
        root_claim=root_claim,
        statements_by_target=statements_by_target,
        claims_by_target=claims_by_target,
    )
    initial_graph = ResearchInitialGraph(
        root_question_digest=root_claim.claim_digest,
        artifacts=adapter.seed_artifacts,
        claims=adapter.seed_claims,
        edges=(),
        assessments=(),
        opaque_observation_digests=(plan_digest,),
    ).with_digest()
    action_allowance = len(plan.targets) + 1
    spec = ResearchCampaignSpec(
        root_question_digest=root_claim.claim_digest,
        initial_state_digest=initial_graph.initial_state_digest,
        initial_frontier_digest=initial_graph.initial_state_digest,
        adapter_id=SPIDER_FRONTIER_ADAPTER_ID,
        limits=ResearchCampaignLimits(
            max_steps=action_allowance,
            max_failures=action_allowance,
            max_wall_time_ms=10_000 * action_allowance,
            max_total_output_bytes=16_384 * action_allowance,
        ),
    ).with_digest()
    return spec, initial_graph, adapter


def run_spider_frontier_workbench(
    runtime_root: str | Path,
    plan: SpiderFrontierPlan,
) -> SpiderFrontierWorkbenchRun:
    """Run or resume an explicit frontier through the generic campaign runner."""

    if type(plan) is not SpiderFrontierPlan:
        raise SpiderFrontierWorkbenchError("spider frontier run plan has wrong type")
    root = Path(runtime_root)
    root.mkdir(parents=True, exist_ok=True)
    store = FilesystemContentAddressedStore(root / RUNTIME_STORE_NAME)
    spec, initial_graph, adapter = prepare_spider_frontier_workbench(plan, store)
    workers: dict[str, InProcessSingleSpiderWorker] = {}
    checkers: dict[str, SingleSpiderChecker] = {}
    workers_by_target: dict[str, InProcessSingleSpiderWorker] = {}
    for target in plan.targets:
        config = plan.config_for(target)
        worker = InProcessSingleSpiderWorker(
            config,
            store,
            plan_payload_digest=plan.payload_digest,
        )
        checker = SingleSpiderChecker(
            config,
            plan_payload_digest=plan.payload_digest,
        )
        workers[config.worker_identity_digest(plan.payload_digest)] = worker
        checkers[config.checker_identity_digest(plan.payload_digest)] = checker
        workers_by_target[target.payload_digest] = worker
    registry = ResearchComponentRegistry(workers=workers, checkers=checkers)
    with SQLiteLedger(root / RUNTIME_LEDGER_NAME) as ledger:
        campaign = ResearchCampaignRunner(
            ResearchJournal(ledger, store),
            InProcessResearchExecutor(registry),
        ).run(spec, initial_graph, adapter)
    counts = tuple(
        sorted(
            (target_digest, worker.call_count)
            for target_digest, worker in workers_by_target.items()
        )
    )
    return SpiderFrontierWorkbenchRun(plan, campaign, counts)


def build_spider_frontier_workbench_report(
    run: SpiderFrontierWorkbenchRun,
    runtime_root: str | Path,
) -> dict[str, Any]:
    """Build a deterministic, descriptive report and replay all found witnesses."""

    if type(run) is not SpiderFrontierWorkbenchRun:
        raise SpiderFrontierWorkbenchError(
            "spider frontier report input has wrong type"
        )
    plan = run.plan
    store = FilesystemContentAddressedStore(Path(runtime_root) / RUNTIME_STORE_NAME)
    _, expected_initial, adapter = prepare_spider_frontier_workbench(plan, store)
    expected_spec = ResearchCampaignSpec(
        root_question_digest=adapter.root_claim.claim_digest,
        initial_state_digest=expected_initial.initial_state_digest,
        initial_frontier_digest=expected_initial.initial_state_digest,
        adapter_id=SPIDER_FRONTIER_ADAPTER_ID,
        limits=ResearchCampaignLimits(
            max_steps=len(plan.targets) + 1,
            max_failures=len(plan.targets) + 1,
            max_wall_time_ms=10_000 * (len(plan.targets) + 1),
            max_total_output_bytes=16_384 * (len(plan.targets) + 1),
        ),
    ).with_digest()
    if run.campaign.spec != expected_spec:
        raise SpiderFrontierWorkbenchError(
            "spider frontier report plan and campaign differ"
        )
    state = run.campaign.state
    adapter._require_state(
        state,
        {
            digest_value: store.get(digest_value)
            for digest_value in state.opaque_observation_digests
        },
    )

    observations: dict[str, Any] = {}
    for digest_value in state.opaque_observation_digests:
        if digest_value == plan.payload_digest:
            continue
        observation = _observation_from_bytes(store.get(digest_value))
        observations[observation.instance_payload_digest] = observation
    claims_by_digest = {
        claim.claim_digest: target_digest
        for target_digest, claim in adapter.claims_by_target.items()
    }
    assessments = {
        claims_by_digest[item.subject_claim_digest]: item for item in state.assessments
    }
    edges = {
        claims_by_digest[item.parent_claim_digest]: item for item in state.edges
    }
    artifact_map = {item.artifact_digest: item for item in state.artifacts}
    completed_targets = {
        adapter.targets_by_worker[item.worker_identity_digest]
        for item in state.completed_actions
    }
    terminals_by_action = {
        terminal.action_digest: terminal
        for terminal in run.campaign.journal_state.step_terminals
    }
    if set(terminals_by_action) != {
        binding.action_digest for binding in state.completed_actions
    }:
        raise SpiderFrontierWorkbenchError(
            "spider frontier report terminals differ from completed actions"
        )
    bindings_by_target = {
        adapter.targets_by_worker[binding.worker_identity_digest]: binding
        for binding in state.completed_actions
    }
    terminals_by_target = {
        target_digest: terminals_by_action[binding.action_digest]
        for target_digest, binding in bindings_by_target.items()
    }

    profiles: list[dict[str, Any]] = []
    checked_count = 0
    inconclusive_count = 0
    used_evidence_artifacts: set[str] = set()
    for ordinal, target in enumerate(plan.ordered_targets):
        target_digest = target.payload_digest
        observation = observations.get(target_digest)
        assessment = assessments.get(target_digest)
        edge = edges.get(target_digest)
        binding = bindings_by_target.get(target_digest)
        terminal = terminals_by_target.get(target_digest)
        evidence_summary: dict[str, Any] | None = None
        step_outcome = None if terminal is None else terminal.outcome
        outcome = "not_attempted" if step_outcome is None else step_outcome.value
        nodes_visited: int | None = None
        if observation is not None:
            expected_step_outcome = (
                ResearchStepOutcome.COMPLETED
                if observation.status == SPIDER_SEARCH_FOUND
                else ResearchStepOutcome.INCONCLUSIVE
            )
            if step_outcome is not expected_step_outcome:
                raise SpiderFrontierWorkbenchError(
                    "spider frontier observation differs from its step outcome"
                )
            outcome = observation.status
            nodes_visited = observation.nodes_visited
        if observation is None:
            if assessment is not None or edge is not None:
                raise SpiderFrontierWorkbenchError(
                    "spider frontier graph material lacks its typed observation"
                )
        elif binding is None or terminal is None or terminal.check_result_digest is None:
            raise SpiderFrontierWorkbenchError(
                "spider frontier observation lacks its completed checked action"
            )
        elif observation.status == SPIDER_SEARCH_FOUND:
            if (
                assessment is None
                or assessment.kind is not ResearchAssessmentKind.CHECKED_INSTANCE
                or edge is None
                or assessment.action_digest != binding.action_digest
                or assessment.check_result_digest != terminal.check_result_digest
                or assessment.observation_payload_digests
                != (observation.payload_digest,)
                or len(assessment.evidence_artifact_digests) != 1
                or edge.parent_claim_digest
                != adapter.claims_by_target[target_digest].claim_digest
                or edge.evidence_artifact_digests
                != assessment.evidence_artifact_digests
            ):
                raise SpiderFrontierWorkbenchError(
                    "spider frontier found result lacks its exact checked route"
                )
            evidence = artifact_map.get(edge.evidence_artifact_digests[0])
            if evidence is None:
                raise SpiderFrontierWorkbenchError(
                    "spider frontier found route lacks its evidence artifact"
                )
            payload = store.get(evidence.payload_digest)
            certificate = GracefulLabelingCertificate.from_bytes(payload)
            if (
                observation.certificate_payload_digest != evidence.payload_digest
                or evidence.producer_attempt != binding.action_digest
                or evidence.parent_artifact_digests
                != (
                    adapter.statements_by_target[target_digest].artifact_digest,
                )
                or evidence.logical_scope
                != adapter.claims_by_target[target_digest].logical_scope
                or not _certificate_is_valid(target, certificate)
            ):
                raise SpiderFrontierWorkbenchError(
                    "spider frontier report rejected a stored certificate"
                )
            used_evidence_artifacts.add(evidence.artifact_digest)
            checked_count += 1
            evidence_summary = {
                "artifact_digest": evidence.artifact_digest,
                "certificate_payload_digest": evidence.payload_digest,
                "edge_digest": edge.edge_digest,
                "verification_paths": ["independent", "primary"],
            }
        else:
            if (
                assessment is None
                or assessment.kind is not ResearchAssessmentKind.INCONCLUSIVE
                or assessment.action_digest != binding.action_digest
                or assessment.check_result_digest != terminal.check_result_digest
                or assessment.evidence_artifact_digests
                or assessment.observation_payload_digests
                != (observation.payload_digest,)
                or edge is not None
            ):
                raise SpiderFrontierWorkbenchError(
                    "spider frontier inconclusive result has the wrong graph shape"
                )
            inconclusive_count += 1
        profiles.append(
            {
                "arm_lengths": list(target.arm_lengths),
                "claim_digest": adapter.claims_by_target[target_digest].claim_digest,
                "edge_count": target.edge_count,
                "evidence": evidence_summary,
                "imbalance": target.arm_lengths[-1] - target.arm_lengths[0],
                "instance_payload_digest": target_digest,
                "nodes_visited": nodes_visited,
                "outcome": outcome,
                "selection_ordinal": ordinal,
                "was_attempted": target_digest in completed_targets,
            }
        )

    stored_evidence = {
        artifact.artifact_digest
        for artifact in state.artifacts
        if artifact.kind == GRACEFUL_LABELING_ARTIFACT_KIND
    }
    if used_evidence_artifacts != stored_evidence:
        raise SpiderFrontierWorkbenchError(
            "spider frontier state contains unused or missing certificate evidence"
        )

    protocol_completed = (
        len(completed_targets) == len(plan.targets)
        and set(observations) == completed_targets
        and set(assessments) == completed_targets
        and run.campaign.terminal.stop_reason is ResearchStopReason.NO_ACTIONS
    )
    return {
        "authoritative_status_created": False,
        "authority_effect": "none",
        "checked_instance_count": checked_count,
        "classification": plan.classification,
        "closure_created": False,
        "completed_steps": state.completed_steps,
        "experiment_id": plan.experiment_id,
        "failed_steps": state.failed_steps,
        "inconclusive_count": inconclusive_count,
        "mathematical_novelty_claimed": False,
        "measured_solver_hardness_used": False,
        "negative_evidence_created": False,
        "node_limit": plan.node_limit,
        "originality_claimed": False,
        "plan_payload_digest": plan.payload_digest,
        "profiles": profiles,
        "protocol_completed": protocol_completed,
        "repository_contents_withheld": False,
        "root_claim_kind": adapter.root_claim.kind,
        "root_question_digest": adapter.root_claim.claim_digest,
        "schema_version": 1,
        "selection_profile": SPIDER_FRONTIER_SELECTION_PROFILE,
        "selection_role": "deterministic-structural-proxy-not-measured-hardness",
        "single_experiment_helper_profile": SINGLE_EXPERIMENT_HELPER_PROFILE,
        "single_experiment_source_digest": SINGLE_EXPERIMENT_SOURCE_DIGEST,
        "stop_reason": run.campaign.terminal.stop_reason.value,
        "target_count": len(plan.targets),
        "type": SPIDER_FRONTIER_REPORT_TYPE,
        "universal_claim_created": False,
    }


def render_spider_frontier_workbench_report(
    run: SpiderFrontierWorkbenchRun,
    runtime_root: str | Path,
) -> bytes:
    """Render the descriptive report as canonical JSON plus one LF."""

    return canonical_json_bytes(
        build_spider_frontier_workbench_report(run, runtime_root)
    ) + b"\n"


def _selection_key(instance: SixArmSpiderInstance) -> tuple[int, int, tuple[int, ...]]:
    imbalance = instance.arm_lengths[-1] - instance.arm_lengths[0]
    return (-instance.edge_count, -imbalance, instance.arm_lengths)


def _frontier_proposal(
    config: SingleSpiderExperimentConfig,
    frontier_digest: str,
    plan_payload_digest: str,
) -> ProposedResearchAction:
    """Reuse the source-bound proposal and change only its adapter route."""

    base = _proposal(config, frontier_digest, plan_payload_digest)
    binding = ResearchActionBinding(
        node_envelope_digest=base.binding.node_envelope_digest,
        adapter_id=SPIDER_FRONTIER_ADAPTER_ID,
        action_kind=base.binding.action_kind,
        strategy_id=base.binding.strategy_id,
        worker_identity_digest=base.binding.worker_identity_digest,
        checker_capability=base.binding.checker_capability,
        checker_identity_digest=base.binding.checker_identity_digest,
    ).with_digest()
    return ProposedResearchAction(binding, base.envelope, base.new_input_blobs)


def _root_question(
    plan: SpiderFrontierPlan,
) -> tuple[ResearchOutputBlob, Artifact, Claim]:
    scope_payload = {
        "authority": False,
        "schema_version": 1,
        "scope_kind": "explicit-frontier",
        "scope_profile": _ROOT_SCOPE_PROFILE,
        "selection_profile": SPIDER_FRONTIER_SELECTION_PROFILE,
        "target_instance_payload_digests": sorted(
            target.payload_digest for target in plan.targets
        ),
    }
    scope = ScopeRef(
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        normalized_scope_digest=sha256_digest(canonical_json_bytes(scope_payload)),
        scope_payload=scope_payload,
    )
    statement_blob = ResearchOutputBlob.capture(
        STATEMENT_MEDIA_TYPE,
        (
            "Research question: which explicitly listed six-arm spider profiles "
            "yield a doubly checked graceful-labeling witness under the fixed "
            f"node limit {plan.node_limit}?\n"
        ).encode("ascii"),
    )
    statement = Artifact(
        payload_digest=statement_blob.payload_digest,
        kind=STATEMENT_ARTIFACT_KIND,
        problem_version=plan.experiment_id,
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        logical_scope=scope,
        producer_attempt=sha256_digest(
            _ROOT_SEED_PREFIX + plan.payload_digest.encode("ascii")
        ),
        parent_artifact_digests=(),
        declared_trust_requirements={
            "authority_effect": "none",
            "classification": "result-free-research-question",
        },
        provenance={
            "plan_payload_digest": plan.payload_digest,
            "source": "spider-frontier-workbench-root-seed-v1",
        },
        media_type=STATEMENT_MEDIA_TYPE,
    ).with_digest()
    claim = Claim(
        problem_version=plan.experiment_id,
        kind="research_question",
        statement_artifact_digest=statement.artifact_digest,
        logical_scope=scope,
    ).with_digest()
    return statement_blob, statement, claim


def _observation_from_bytes(payload: bytes):
    # Parsing through the retained submission helper would require fabricating
    # a submission.  The typed wire class is already the exact parser used by
    # that helper, so load it directly for state replay/reporting only.
    from .single_wire import InProcessSpiderSearchObservation

    return InProcessSpiderSearchObservation.from_bytes(payload)


def _require_composed_single_experiment_source() -> None:
    source = inspect.getsourcefile(_proposal)
    if (
        source is None
        or sha256_digest(Path(source).read_bytes())
        != SINGLE_EXPERIMENT_SOURCE_DIGEST
    ):
        raise SpiderFrontierWorkbenchError(
            "source-bound single experiment composition digest changed"
        )


__all__ = [
    "SINGLE_EXPERIMENT_HELPER_PROFILE",
    "SINGLE_EXPERIMENT_SOURCE_DIGEST",
    "SPIDER_FRONTIER_ADAPTER_ID",
    "SPIDER_FRONTIER_PLAN_TYPE",
    "SPIDER_FRONTIER_REPORT_TYPE",
    "SPIDER_FRONTIER_SELECTION_PROFILE",
    "SpiderFrontierAdapter",
    "SpiderFrontierPlan",
    "SpiderFrontierWorkbenchError",
    "SpiderFrontierWorkbenchRun",
    "build_spider_frontier_workbench_report",
    "prepare_spider_frontier_workbench",
    "render_spider_frontier_workbench_report",
    "run_spider_frontier_workbench",
]
