"""One-action, in-process graceful-spider research experiments.

This module is deliberately a thin adapter around facilities ProofGraph already
has: the retained bounded DFS, both graceful-labeling verifiers, the generic
research campaign loop, its CAS, and its SQLite journal.  It adds no scheduler,
search algorithm, validator lifecycle, closure record, or authority path.

The worker reports every normal DFS termination as a typed observation.  A
``found`` result becomes one research-only ``tests`` edge only after both
retained verifiers accept the exact certificate bytes.  ``node_limit`` and
``exhausted`` remain inconclusive observations and never become negative
evidence.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import inspect
from pathlib import Path
import platform
import re
import sys
from typing import Any, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.models import Artifact, Claim, EvidenceEdge, ScopeRef
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchOutputBlob,
    ResearchResourceBudget,
    ResearchSubmission,
    ResearchToolPolicy,
    ResearchWorker,
)
from proofgraph.storage import ContentAddressedStore, FilesystemContentAddressedStore
from proofgraph_graphs.wire import decode_canonical_object, require_exact_keys
from proofgraph_research.campaign import ResearchCampaignResult, ResearchCampaignRunner
from proofgraph_research.components import (
    InProcessResearchExecutor,
    ResearchComponentRegistry,
)
from proofgraph_research.journal import (
    ResearchCampaignSpec,
    ResearchInitialGraph,
    ResearchJournal,
    ResearchStopReason,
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
from proofgraph_research.protocols import ResearchChecker
from proofgraph_spiders.discovery_domain import (
    DOMAIN_PACK_AND_VERSION,
    GRACEFUL_LABELING_ARTIFACT_KIND,
    canonical_instance_scope,
)
from proofgraph_spiders.graceful import verify_graceful_labeling
from proofgraph_spiders.independent import verify_graceful_labeling_independent
from proofgraph_spiders.models import GracefulLabelingCertificate, SixArmSpiderInstance
from proofgraph_spiders.search import (
    MAX_SEARCHED_SPIDER_EDGE_COUNT,
    SpiderSearchStatus,
    search_graceful_spider,
)

from .adaptive_wire import (
    SPIDER_SEARCH_EXHAUSTED,
    SPIDER_SEARCH_FOUND,
    SPIDER_SEARCH_MAX_NODE_LIMIT,
    SPIDER_SEARCH_NODE_LIMIT,
)
from .experiment import (
    CERTIFICATE_MEDIA_TYPE,
    CHECKER_CAPABILITY,
    IN_PROCESS_BOUNDARY_DIGEST,
    INSTANCE_MEDIA_TYPE,
    RUNTIME_LEDGER_NAME,
    RUNTIME_STORE_NAME,
    STATEMENT_ARTIFACT_KIND,
    STATEMENT_MEDIA_TYPE,
)
from .single_wire import (
    IN_PROCESS_SPIDER_SEARCH_OBSERVATION_MEDIA_TYPE,
    InProcessSpiderSearchObservation,
    InProcessSpiderSearchObservationError,
)


class SingleSpiderExperimentError(ValueError):
    """A one-action spider experiment cannot be interpreted safely."""


SINGLE_EXPERIMENT_TYPE: Final[str] = (
    "proofgraph.spiders.research/SingleSpiderExperimentConfig@1"
)
SINGLE_EXPERIMENT_ADAPTER_ID: Final[str] = (
    "proofgraph.spiders.research.single-instance.v1"
)
SINGLE_EXPERIMENT_ACTION_KIND: Final[str] = "bounded-graceful-labeling-search"
SINGLE_EXPERIMENT_WORKER_PROFILE: Final[str] = (
    "proofgraph.spiders.research.in-process-dfs-worker/1"
)
SINGLE_EXPERIMENT_CHECKER_PROFILE: Final[str] = (
    "proofgraph.spiders.research.dual-graceful-checker/1"
)
SINGLE_EXPERIMENT_REPORT_TYPE: Final[str] = (
    "proofgraph.spider-research.single-experiment-report/1"
)

SEARCH_SOURCE_DIGEST: Final[str] = (
    "sha256:c39de8b0a9175f028b985cfda351b216b19f51748e7ff4c09db76a71c603c957"
)
PRIMARY_CHECKER_SOURCE_DIGEST: Final[str] = (
    "sha256:3643de6dea56466b9bfd18aefab0d5e8df1a66e2f94fd30dc19bd5f2ec7d538d"
)
INDEPENDENT_CHECKER_SOURCE_DIGEST: Final[str] = (
    "sha256:5b228ae15a31f983dfbb8422fc61b0c34c3665a1230c26d5d9dbcaed663cf63d"
)

_CONFIG_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "ambient_runtime_content_frozen",
        "authority_effect",
        "classification",
        "experiment_id",
        "independent_checker_source_digest",
        "instance",
        "mathematical_novelty_claimed",
        "node_limit",
        "originality_claimed",
        "primary_checker_source_digest",
        "repository_contents_withheld",
        "schema_version",
        "search_algorithm",
        "search_source_digest",
        "type",
        "universal_claim_created",
    }
)
_TOKEN = re.compile(r"\A[a-z][a-z0-9_.:/@+-]{0,127}\Z")
_SEED_PRODUCER_PREFIX: Final[bytes] = (
    b"proofgraph.spiders.research.single-instance-seed/1;"
)


@dataclass(frozen=True, slots=True)
class SingleSpiderExperimentConfig:
    """Result-free configuration for one bounded exact-instance search."""

    experiment_id: str
    classification: str
    instance: SixArmSpiderInstance
    node_limit: int
    schema_version: int = 1

    def __post_init__(self) -> None:
        for value, label in (
            (self.experiment_id, "experiment_id"),
            (self.classification, "classification"),
        ):
            if type(value) is not str or _TOKEN.fullmatch(value) is None:
                raise SingleSpiderExperimentError(
                    f"single spider {label} must be a lowercase research token"
                )
        if type(self.instance) is not SixArmSpiderInstance:
            raise SingleSpiderExperimentError(
                "single spider configuration requires an exact instance"
            )
        self.instance.__post_init__()
        if self.instance.edge_count > MAX_SEARCHED_SPIDER_EDGE_COUNT:
            raise SingleSpiderExperimentError(
                "single spider instance exceeds the retained DFS edge limit"
            )
        if (
            type(self.node_limit) is not int
            or not 0 <= self.node_limit <= SPIDER_SEARCH_MAX_NODE_LIMIT
        ):
            raise SingleSpiderExperimentError(
                "single spider node limit is outside the retained wire bound"
            )
        if type(self.schema_version) is not int or self.schema_version != 1:
            raise SingleSpiderExperimentError(
                "single spider configuration schema version is unsupported"
            )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "ambient_runtime_content_frozen": False,
            "authority_effect": "none",
            "classification": self.classification,
            "experiment_id": self.experiment_id,
            "independent_checker_source_digest": INDEPENDENT_CHECKER_SOURCE_DIGEST,
            "instance": self.instance.to_dict(),
            "mathematical_novelty_claimed": False,
            "node_limit": self.node_limit,
            "originality_claimed": False,
            "primary_checker_source_digest": PRIMARY_CHECKER_SOURCE_DIGEST,
            "repository_contents_withheld": False,
            "schema_version": self.schema_version,
            "search_algorithm": "proofgraph_spiders.search.search_graceful_spider",
            "search_source_digest": SEARCH_SOURCE_DIGEST,
            "type": SINGLE_EXPERIMENT_TYPE,
            "universal_claim_created": False,
        }

    @classmethod
    def from_dict(cls, value: object) -> "SingleSpiderExperimentConfig":
        if type(value) is not dict:
            raise SingleSpiderExperimentError(
                "single spider configuration must be exactly an object"
            )
        try:
            require_exact_keys(value, _CONFIG_FIELDS, label="single spider config")
        except ValueError as exc:
            raise SingleSpiderExperimentError(str(exc)) from exc
        fixed = {
            "ambient_runtime_content_frozen": False,
            "authority_effect": "none",
            "independent_checker_source_digest": INDEPENDENT_CHECKER_SOURCE_DIGEST,
            "mathematical_novelty_claimed": False,
            "originality_claimed": False,
            "primary_checker_source_digest": PRIMARY_CHECKER_SOURCE_DIGEST,
            "repository_contents_withheld": False,
            "search_algorithm": "proofgraph_spiders.search.search_graceful_spider",
            "search_source_digest": SEARCH_SOURCE_DIGEST,
            "type": SINGLE_EXPERIMENT_TYPE,
            "universal_claim_created": False,
        }
        if any(
            type(value.get(key)) is not type(expected)
            or value.get(key) != expected
            for key, expected in fixed.items()
        ):
            raise SingleSpiderExperimentError(
                "single spider configuration constants changed"
            )
        try:
            instance = SixArmSpiderInstance.from_dict(value["instance"])
            return cls(
                experiment_id=value["experiment_id"],
                classification=value["classification"],
                instance=instance,
                node_limit=value["node_limit"],
                schema_version=value["schema_version"],
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise SingleSpiderExperimentError(
                "single spider configuration has invalid fields"
            ) from exc

    @classmethod
    def from_bytes(cls, payload: bytes) -> "SingleSpiderExperimentConfig":
        if type(payload) is not bytes or len(payload) > 8_192:
            raise SingleSpiderExperimentError(
                "single spider configuration bytes exceed their bound"
            )
        try:
            value = decode_canonical_object(payload, label="single spider config")
        except ValueError as exc:
            raise SingleSpiderExperimentError(str(exc)) from exc
        result = cls.from_dict(value)
        if result.to_bytes() != payload:
            raise SingleSpiderExperimentError(
                "single spider configuration is not canonical"
            )
        return result

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    def worker_identity_digest(self, plan_payload_digest: str) -> str:
        try:
            validate_digest(plan_payload_digest)
        except (TypeError, ValueError) as exc:
            raise SingleSpiderExperimentError(
                "single worker plan identity is not a canonical digest"
            ) from exc
        return sha256_digest(
            canonical_json_bytes(
                {
                    "config_payload_digest": self.payload_digest,
                    "node_limit": self.node_limit,
                    "plan_payload_digest": plan_payload_digest,
                    "profile": SINGLE_EXPERIMENT_WORKER_PROFILE,
                    "search_source_digest": SEARCH_SOURCE_DIGEST,
                    "target_instance_payload_digest": self.instance.payload_digest,
                }
            )
        )

    def checker_identity_digest(self, plan_payload_digest: str) -> str:
        try:
            validate_digest(plan_payload_digest)
        except (TypeError, ValueError) as exc:
            raise SingleSpiderExperimentError(
                "single checker plan identity is not a canonical digest"
            ) from exc
        return sha256_digest(
            canonical_json_bytes(
                {
                    "capability": CHECKER_CAPABILITY,
                    "config_payload_digest": self.payload_digest,
                    "independent_checker_source_digest": (
                        INDEPENDENT_CHECKER_SOURCE_DIGEST
                    ),
                    "primary_checker_source_digest": PRIMARY_CHECKER_SOURCE_DIGEST,
                    "profile": SINGLE_EXPERIMENT_CHECKER_PROFILE,
                    "plan_payload_digest": plan_payload_digest,
                    "target_instance_payload_digest": self.instance.payload_digest,
                }
            )
        )


@dataclass(frozen=True, slots=True)
class SingleSpiderExperimentRun:
    """One materialized campaign result and this invocation's worker count."""

    config: SingleSpiderExperimentConfig
    plan_payload_digest: str
    campaign: ResearchCampaignResult
    worker_call_count: int

    def __post_init__(self) -> None:
        if type(self.config) is not SingleSpiderExperimentConfig:
            raise SingleSpiderExperimentError("single run config has wrong type")
        try:
            validate_digest(self.plan_payload_digest)
        except (TypeError, ValueError) as exc:
            raise SingleSpiderExperimentError(
                "single run plan digest is invalid"
            ) from exc
        if type(self.campaign) is not ResearchCampaignResult:
            raise SingleSpiderExperimentError("single run campaign has wrong type")
        if type(self.worker_call_count) is not int or self.worker_call_count < 0:
            raise SingleSpiderExperimentError("single run call count is invalid")


class InProcessSingleSpiderWorker:
    """Call the retained deterministic DFS exactly once for one action."""

    __slots__ = ("config", "store", "plan_payload_digest", "_call_count")

    def __init__(
        self,
        config: SingleSpiderExperimentConfig,
        store: ContentAddressedStore,
        *,
        plan_payload_digest: str,
    ) -> None:
        if type(config) is not SingleSpiderExperimentConfig:
            raise SingleSpiderExperimentError("single worker config has wrong type")
        if not isinstance(store, ContentAddressedStore):
            raise SingleSpiderExperimentError(
                "single worker requires a content-addressed store"
            )
        self.config = config
        self.store = store
        self.plan_payload_digest = plan_payload_digest
        self._call_count = 0

    @property
    def call_count(self) -> int:
        return self._call_count

    def __call__(self, envelope: ResearchNodeEnvelope) -> tuple[tuple[str, bytes], ...]:
        _require_envelope(self.config, envelope, self.plan_payload_digest)
        self.store.get(self.plan_payload_digest)
        target = self.store.get(envelope.target_digest)
        if target != self.config.instance.to_bytes():
            raise SingleSpiderExperimentError(
                "single worker target differs from its configured instance"
            )
        self._call_count += 1
        result = search_graceful_spider(
            SixArmSpiderInstance.from_bytes(target),
            node_limit=self.config.node_limit,
        )
        status = result.status.value
        certificate_payload: bytes | None = None
        certificate_digest: str | None = None
        if result.status is SpiderSearchStatus.FOUND:
            if result.certificate is None:
                raise SingleSpiderExperimentError(
                    "retained DFS returned found without a certificate"
                )
            certificate_payload = result.certificate.to_bytes()
            certificate_digest = sha256_digest(certificate_payload)
        elif result.certificate is not None:
            raise SingleSpiderExperimentError(
                "retained DFS attached a certificate to an unsuccessful result"
            )
        observation = InProcessSpiderSearchObservation(
            instance_payload_digest=self.config.instance.payload_digest,
            node_limit=self.config.node_limit,
            nodes_visited=result.nodes_visited,
            status=status,
            certificate_payload_digest=certificate_digest,
        )
        outputs: list[tuple[str, bytes]] = [
            (
                IN_PROCESS_SPIDER_SEARCH_OBSERVATION_MEDIA_TYPE,
                observation.to_bytes(),
            )
        ]
        if certificate_payload is not None:
            outputs.append((CERTIFICATE_MEDIA_TYPE, certificate_payload))
        return tuple(outputs)


class SingleSpiderChecker:
    """Bind a typed DFS observation and delegate positive certificate checks."""

    interface_version = "research.checker/1"
    capability = CHECKER_CAPABILITY

    __slots__ = ("config", "plan_payload_digest")

    def __init__(
        self,
        config: SingleSpiderExperimentConfig,
        *,
        plan_payload_digest: str,
    ) -> None:
        if type(config) is not SingleSpiderExperimentConfig:
            raise SingleSpiderExperimentError("single checker config has wrong type")
        self.config = config
        self.plan_payload_digest = plan_payload_digest

    def check(
        self,
        envelope: ResearchNodeEnvelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome:
        try:
            _require_envelope(self.config, envelope, self.plan_payload_digest)
            submission.require_for(envelope)
            if not isinstance(resolved_inputs, Mapping) or set(resolved_inputs) != {
                self.config.instance.payload_digest,
                self.plan_payload_digest,
            }:
                raise SingleSpiderExperimentError(
                    "single checker inputs differ from the configured target"
                )
            target = resolved_inputs[self.config.instance.payload_digest]
            if target != self.config.instance.to_bytes():
                raise SingleSpiderExperimentError(
                    "single checker target bytes differ from the configured instance"
                )
            if (
                sha256_digest(resolved_inputs[self.plan_payload_digest])
                != self.plan_payload_digest
            ):
                raise SingleSpiderExperimentError(
                    "single checker plan bytes differ from their context digest"
                )
            if submission.worker_identity_digest != self.config.worker_identity_digest(
                self.plan_payload_digest
            ):
                raise SingleSpiderExperimentError(
                    "single checker submission came from another worker identity"
                )
            observation = _submission_observation(submission)
            _require_observation(self.config, observation)
        except (TypeError, ValueError) as exc:
            return _invalid("single-spider-observation-binding")

        observation_output = submission.outputs[0]
        if observation.status in {
            SPIDER_SEARCH_NODE_LIMIT,
            SPIDER_SEARCH_EXHAUSTED,
        }:
            if len(submission.outputs) != 1:
                return _invalid("single-spider-inconclusive-output-count")
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.INCONCLUSIVE,
                (observation_output.payload_digest,),
                (f"single-spider-{observation.status}",),
            )

        if observation.status != SPIDER_SEARCH_FOUND or len(submission.outputs) != 2:
            return _invalid("single-spider-found-output-count")
        certificate_output = submission.outputs[1]
        if (
            certificate_output.media_type != CERTIFICATE_MEDIA_TYPE
            or observation.certificate_payload_digest
            != certificate_output.payload_digest
        ):
            return _invalid("single-spider-certificate-binding")
        try:
            certificate = GracefulLabelingCertificate.from_bytes(
                certificate_output.payload
            )
        except (TypeError, ValueError):
            return _invalid("single-spider-certificate-schema")
        if not _certificate_is_valid(self.config.instance, certificate):
            return _invalid("single-spider-certificate-double-check")
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.VALID_CANDIDATE,
            tuple(
                sorted(
                    (
                        observation_output.payload_digest,
                        certificate_output.payload_digest,
                    )
                )
            ),
            ("single-spider-observation-and-certificate-valid",),
        )


class SingleSpiderAdapter:
    """Expose exactly one configured action and interpret its checked outcome."""

    interface_version = "research.domain-adapter/1"
    adapter_id = SINGLE_EXPERIMENT_ADAPTER_ID

    __slots__ = (
        "config",
        "statement",
        "claim",
        "plan_payload",
        "plan_payload_digest",
    )

    def __init__(
        self,
        config: SingleSpiderExperimentConfig,
        *,
        statement: Artifact,
        claim: Claim,
        plan_payload: bytes,
    ) -> None:
        if type(config) is not SingleSpiderExperimentConfig:
            raise SingleSpiderExperimentError("single adapter config has wrong type")
        if type(statement) is not Artifact or type(claim) is not Claim:
            raise SingleSpiderExperimentError(
                "single adapter requires exact seed graph records"
            )
        self.config = config
        self.statement = statement
        self.claim = claim
        if type(plan_payload) is not bytes or not plan_payload or len(plan_payload) > 1 << 20:
            raise SingleSpiderExperimentError(
                "single adapter plan payload is outside its byte bound"
            )
        self.plan_payload = plan_payload
        self.plan_payload_digest = sha256_digest(plan_payload)

    def propose_actions(
        self,
        state: ResearchStateView,
        resolved_observations: Mapping[str, bytes],
    ) -> tuple[ProposedResearchAction, ...]:
        self._require_state(state, resolved_observations)
        if state.completed_steps == 1:
            return ()
        return (
            _proposal(
                self.config,
                state.frontier_digest,
                self.plan_payload_digest,
            ),
        )

    def derive_delta(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        self._require_state(
            state,
            {self.plan_payload_digest: self.plan_payload},
        )
        if type(attempt) is not CheckedResearchAttempt:
            raise SingleSpiderExperimentError("single attempt has wrong type")
        expected = _proposal(
            self.config,
            state.frontier_digest,
            self.plan_payload_digest,
        )
        if (
            attempt.action.binding != expected.binding
            or attempt.action.envelope != expected.envelope
        ):
            raise SingleSpiderExperimentError(
                "single attempt differs from its configured action"
            )
        if not isinstance(resolved_inputs, Mapping) or dict(resolved_inputs) != {
            self.config.instance.payload_digest: self.config.instance.to_bytes(),
            self.plan_payload_digest: self.plan_payload,
        }:
            raise SingleSpiderExperimentError(
                "single delta inputs differ from the configured instance"
            )
        check = attempt.check_result
        if check is None or attempt.submission is None:
            return _empty_delta(attempt)
        try:
            observation = _submission_observation(attempt.submission)
            _require_observation(self.config, observation)
        except (TypeError, ValueError) as exc:
            raise SingleSpiderExperimentError(
                "single checked attempt lacks its exact observation"
            ) from exc
        observation_output = attempt.submission.outputs[0]

        if check.verdict is ResearchCheckVerdict.INCONCLUSIVE:
            if (
                len(attempt.submission.outputs) != 1
                or check.checked_output_digests
                != (observation_output.payload_digest,)
                or observation.status
                not in {SPIDER_SEARCH_NODE_LIMIT, SPIDER_SEARCH_EXHAUSTED}
            ):
                raise SingleSpiderExperimentError(
                    "single inconclusive check differs from its search observation"
                )
            assessment = ResearchAssessment(
                action_digest=attempt.action.binding.action_digest,
                subject_claim_digest=self.claim.claim_digest,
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
            raise SingleSpiderExperimentError(
                "single valid check lacks observation and certificate outputs"
            )
        certificate_output = attempt.submission.outputs[1]
        if (
            observation.status != SPIDER_SEARCH_FOUND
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
            raise SingleSpiderExperimentError(
                "single valid check differs from its bound outputs"
            )
        certificate = GracefulLabelingCertificate.from_bytes(certificate_output.payload)
        if not _certificate_is_valid(self.config.instance, certificate):
            raise SingleSpiderExperimentError(
                "single adapter refused invalid certificate bytes"
            )
        evidence = Artifact(
            payload_digest=certificate_output.payload_digest,
            kind=GRACEFUL_LABELING_ARTIFACT_KIND,
            problem_version=self.config.experiment_id,
            domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
            logical_scope=self.claim.logical_scope,
            producer_attempt=attempt.action.binding.action_digest,
            parent_artifact_digests=(self.statement.artifact_digest,),
            declared_trust_requirements={
                "checker_capability": CHECKER_CAPABILITY,
                "independent_checker_required": True,
            },
            provenance={
                "action_digest": attempt.action.binding.action_digest,
                "config_payload_digest": self.config.payload_digest,
                "source": "in-process-dfs-output-double-checked",
            },
            media_type=CERTIFICATE_MEDIA_TYPE,
        ).with_digest()
        edge = EvidenceEdge(
            kind="tests",
            parent_claim_digest=self.claim.claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=(evidence.artifact_digest,),
        ).with_digest()
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=self.claim.claim_digest,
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
        resolved_observations: Mapping[str, bytes],
    ) -> None:
        if type(state) is not ResearchStateView:
            raise SingleSpiderExperimentError("single state has wrong type")
        state.__post_init__()
        if not isinstance(resolved_observations, Mapping):
            raise SingleSpiderExperimentError(
                "single state observations must be a mapping"
            )
        if (
            state.root_question_digest != self.claim.claim_digest
            or self.claim not in state.claims
            or self.statement not in state.artifacts
            or self.plan_payload_digest not in state.opaque_observation_digests
            or resolved_observations.get(self.plan_payload_digest)
            != self.plan_payload
            or not 0 <= state.completed_steps <= 1
            or len(state.completed_actions) != state.completed_steps
        ):
            raise SingleSpiderExperimentError(
                "single state differs from its exact seed or step count"
            )
        if set(resolved_observations) != set(state.opaque_observation_digests):
            raise SingleSpiderExperimentError(
                "single resolved observations differ from state"
            )
        if state.completed_steps == 0:
            if (
                state.artifacts != (self.statement,)
                or state.claims != (self.claim,)
                or state.edges
                or state.assessments
                or state.opaque_observation_digests
                != (self.plan_payload_digest,)
            ):
                raise SingleSpiderExperimentError(
                    "single initial state contains experimental results"
                )
            return

        # The predecessor frontier is not part of the folded state.  Validate
        # every remaining immutable routing field directly.
        binding = state.completed_actions[0]
        if (
            binding.adapter_id != self.adapter_id
            or binding.action_kind != SINGLE_EXPERIMENT_ACTION_KIND
            or binding.strategy_id != _strategy_id(self.config)
            or binding.worker_identity_digest
            != self.config.worker_identity_digest(self.plan_payload_digest)
            or binding.checker_capability != CHECKER_CAPABILITY
            or binding.checker_identity_digest
            != self.config.checker_identity_digest(self.plan_payload_digest)
        ):
            raise SingleSpiderExperimentError(
                "single state contains another completed action"
            )
        observation_payloads = {
            digest_value: payload
            for digest_value, payload in resolved_observations.items()
            if digest_value != self.plan_payload_digest
        }
        if len(observation_payloads) > 1:
            raise SingleSpiderExperimentError(
                "single state contains multiple search observations"
            )
        if observation_payloads:
            digest_value, payload = next(iter(observation_payloads.items()))
            observation = InProcessSpiderSearchObservation.from_bytes(payload)
            _require_observation(self.config, observation)
            if observation.payload_digest != digest_value:
                raise SingleSpiderExperimentError(
                    "single state observation bytes differ from their digest"
                )
        if state.claims != (self.claim,) or len(state.artifacts) not in {1, 2}:
            raise SingleSpiderExperimentError(
                "single state changed its exact singleton question shape"
            )
        if len(state.edges) > 1 or len(state.assessments) > 1:
            raise SingleSpiderExperimentError(
                "single state exceeds its one-action result shape"
            )


def _seed_question(
    config: SingleSpiderExperimentConfig,
) -> tuple[ResearchOutputBlob, Artifact, Claim]:
    scope = ScopeRef(
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        normalized_scope_digest=config.instance.payload_digest,
        scope_payload=canonical_instance_scope(config.instance),
    )
    statement_blob = ResearchOutputBlob.capture(
        STATEMENT_MEDIA_TYPE,
        _exact_existence_statement(config.instance),
    )
    seed_producer = sha256_digest(
        _SEED_PRODUCER_PREFIX + config.payload_digest.encode("ascii")
    )
    statement = Artifact(
        payload_digest=statement_blob.payload_digest,
        kind=STATEMENT_ARTIFACT_KIND,
        problem_version=config.experiment_id,
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        logical_scope=scope,
        producer_attempt=seed_producer,
        parent_artifact_digests=(),
        declared_trust_requirements={
            "authority_effect": "none",
            "classification": "result-free-research-question",
        },
        provenance={
            "config_payload_digest": config.payload_digest,
            "instance_payload_digest": config.instance.payload_digest,
            "source": "single-spider-experiment-seed-v1",
        },
        media_type=STATEMENT_MEDIA_TYPE,
    ).with_digest()
    claim = Claim(
        problem_version=config.experiment_id,
        kind="existence",
        statement_artifact_digest=statement.artifact_digest,
        logical_scope=scope,
    ).with_digest()
    return statement_blob, statement, claim


def _initial_graph_and_spec(
    statement: Artifact,
    claim: Claim,
    plan_payload_digest: str,
) -> tuple[ResearchInitialGraph, ResearchCampaignSpec]:
    initial_graph = ResearchInitialGraph(
        root_question_digest=claim.claim_digest,
        artifacts=(statement,),
        claims=(claim,),
        edges=(),
        assessments=(),
        opaque_observation_digests=(plan_payload_digest,),
    ).with_digest()
    spec = ResearchCampaignSpec(
        root_question_digest=claim.claim_digest,
        initial_state_digest=initial_graph.initial_state_digest,
        initial_frontier_digest=initial_graph.initial_state_digest,
        adapter_id=SINGLE_EXPERIMENT_ADAPTER_ID,
        limits=ResearchCampaignLimits(
            max_steps=2,
            max_failures=2,
            max_wall_time_ms=10_000,
            max_total_output_bytes=32_768,
        ),
    ).with_digest()
    return initial_graph, spec


def prepare_single_spider_experiment(
    config: SingleSpiderExperimentConfig,
    store: ContentAddressedStore,
    *,
    plan_payload: bytes | None = None,
) -> tuple[ResearchCampaignSpec, ResearchInitialGraph, SingleSpiderAdapter]:
    """Persist a result-free seed and build the one-action campaign."""

    if type(config) is not SingleSpiderExperimentConfig:
        raise SingleSpiderExperimentError("single preparation config has wrong type")
    if not isinstance(store, ContentAddressedStore):
        raise SingleSpiderExperimentError(
            "single preparation requires a content-addressed store"
        )
    selected_plan = config.to_bytes() if plan_payload is None else plan_payload
    if type(selected_plan) is not bytes or not selected_plan or len(selected_plan) > 1 << 20:
        raise SingleSpiderExperimentError(
            "single preparation plan payload is outside its byte bound"
        )
    plan_payload_digest = sha256_digest(selected_plan)
    _require_bound_sources()
    statement_blob, statement, claim = _seed_question(config)
    adapter = SingleSpiderAdapter(
        config,
        statement=statement,
        claim=claim,
        plan_payload=selected_plan,
    )
    for payload, digest_value in (
        (config.instance.to_bytes(), config.instance.payload_digest),
        (statement_blob.payload, statement_blob.payload_digest),
        (selected_plan, plan_payload_digest),
    ):
        store.put(payload, expected_id=digest_value)
    initial_graph, spec = _initial_graph_and_spec(
        statement,
        claim,
        plan_payload_digest,
    )
    return spec, initial_graph, adapter


def run_single_spider_experiment(
    runtime_root: str | Path,
    config: SingleSpiderExperimentConfig,
    *,
    plan_payload: bytes | None = None,
) -> SingleSpiderExperimentRun:
    """Run or resume one configured in-process research experiment."""

    if type(config) is not SingleSpiderExperimentConfig:
        raise SingleSpiderExperimentError("single run config has wrong type")
    root = Path(runtime_root)
    root.mkdir(parents=True, exist_ok=True)
    store = FilesystemContentAddressedStore(root / RUNTIME_STORE_NAME)
    selected_plan = config.to_bytes() if plan_payload is None else plan_payload
    spec, initial_graph, adapter = prepare_single_spider_experiment(
        config,
        store,
        plan_payload=selected_plan,
    )
    plan_payload_digest = sha256_digest(selected_plan)
    worker = InProcessSingleSpiderWorker(
        config,
        store,
        plan_payload_digest=plan_payload_digest,
    )
    checker = SingleSpiderChecker(
        config,
        plan_payload_digest=plan_payload_digest,
    )
    registry = ResearchComponentRegistry(
        workers={config.worker_identity_digest(plan_payload_digest): worker},
        checkers={config.checker_identity_digest(plan_payload_digest): checker},
    )
    with SQLiteLedger(root / RUNTIME_LEDGER_NAME) as ledger:
        campaign = ResearchCampaignRunner(
            ResearchJournal(ledger, store),
            InProcessResearchExecutor(registry),
        ).run(spec, initial_graph, adapter)
    return SingleSpiderExperimentRun(
        config,
        plan_payload_digest,
        campaign,
        worker.call_count,
    )


def build_single_spider_experiment_report(
    run: SingleSpiderExperimentRun,
    runtime_root: str | Path,
) -> dict[str, Any]:
    """Build a deterministic descriptive report from a just-run campaign."""

    if type(run) is not SingleSpiderExperimentRun:
        raise SingleSpiderExperimentError("single report input has wrong type")
    config = run.config
    state = run.campaign.state
    store = FilesystemContentAddressedStore(Path(runtime_root) / RUNTIME_STORE_NAME)
    _, expected_statement, expected_claim = _seed_question(config)
    expected_initial, expected_spec = _initial_graph_and_spec(
        expected_statement,
        expected_claim,
        run.plan_payload_digest,
    )
    expected_action = _proposal(
        config,
        expected_initial.initial_state_digest,
        run.plan_payload_digest,
    )
    if (
        run.campaign.spec != expected_spec
        or state.claims != (expected_claim,)
        or state.root_question_digest != expected_claim.claim_digest
        or state.completed_actions != (expected_action.binding,)
    ):
        raise SingleSpiderExperimentError(
            "single report config, campaign, seed, or action binding differs"
        )
    statements = tuple(
        item for item in state.artifacts if item.kind == STATEMENT_ARTIFACT_KIND
    )
    if (
        statements != (expected_statement,)
        or state.claims[0].statement_artifact_digest
        != statements[0].artifact_digest
        or store.get(statements[0].payload_digest)
        != _exact_existence_statement(config.instance)
    ):
        raise SingleSpiderExperimentError(
            "single report statement or root Claim changed"
        )
    observations: list[InProcessSpiderSearchObservation] = []
    for digest_value in state.opaque_observation_digests:
        if digest_value == run.plan_payload_digest:
            store.get(digest_value)
            continue
        observation = InProcessSpiderSearchObservation.from_bytes(store.get(digest_value))
        _require_observation(config, observation)
        observations.append(observation)
    if len(observations) > 1:
        raise SingleSpiderExperimentError(
            "single report contains multiple search observations"
        )

    observation = observations[0] if observations else None
    evidence = tuple(
        item
        for item in state.artifacts
        if item.kind == GRACEFUL_LABELING_ARTIFACT_KIND
    )
    evidence_summary: dict[str, Any] | None = None
    if observation is not None and observation.status == SPIDER_SEARCH_FOUND:
        if (
            len(evidence) != 1
            or len(state.edges) != 1
            or len(state.assessments) != 1
            or state.assessments[0].kind
            is not ResearchAssessmentKind.CHECKED_INSTANCE
            or state.assessments[0].subject_claim_digest
            != state.root_question_digest
            or state.assessments[0].evidence_artifact_digests
            != (evidence[0].artifact_digest,)
            or state.assessments[0].observation_payload_digests
            != (observation.payload_digest,)
        ):
            raise SingleSpiderExperimentError(
                "single found report lacks its exact research evidence"
            )
        certificate_payload = store.get(evidence[0].payload_digest)
        certificate = GracefulLabelingCertificate.from_bytes(certificate_payload)
        if (
            observation.certificate_payload_digest != evidence[0].payload_digest
            or not _certificate_is_valid(config.instance, certificate)
        ):
            raise SingleSpiderExperimentError(
                "single report certificate failed replay verification"
            )
        edge = state.edges[0]
        if (
            edge.kind != "tests"
            or edge.parent_claim_digest != state.root_question_digest
            or edge.evidence_artifact_digests != (evidence[0].artifact_digest,)
        ):
            raise SingleSpiderExperimentError(
                "single report evidence edge changed"
            )
        evidence_summary = {
            "certificate_artifact_digest": evidence[0].artifact_digest,
            "certificate_payload_digest": evidence[0].payload_digest,
            "edge_digest": edge.edge_digest,
        }
    elif observation is not None:
        if (
            evidence
            or state.edges
            or len(state.assessments) != 1
            or state.assessments[0].kind is not ResearchAssessmentKind.INCONCLUSIVE
            or state.assessments[0].subject_claim_digest
            != state.root_question_digest
            or state.assessments[0].evidence_artifact_digests
            or state.assessments[0].observation_payload_digests
            != (observation.payload_digest,)
        ):
            raise SingleSpiderExperimentError(
                "single inconclusive report changed its non-evidence shape"
            )
    elif evidence or state.edges or state.assessments:
        raise SingleSpiderExperimentError(
            "single non-found report contains positive graph evidence"
        )

    executable = Path(sys.executable).resolve(strict=True)
    outcome = "failed_without_checked_observation"
    if observation is not None:
        outcome = observation.status
    expected_failed_steps = (
        0 if observation is not None and observation.status == SPIDER_SEARCH_FOUND else 1
    )
    protocol_completed = (
        run.campaign.terminal.stop_reason is ResearchStopReason.NO_ACTIONS
        and run.campaign.terminal.completed_steps == 1
        and run.campaign.terminal.failed_steps == expected_failed_steps
        and state.completed_steps == 1
        and observation is not None
    )
    return {
        "ambient_runtime_content_frozen": False,
        "authority_effect": "none",
        "authoritative_status_created": False,
        "campaign_digest": run.campaign.spec.campaign_digest,
        "checker_identity_digest": config.checker_identity_digest(
            run.plan_payload_digest
        ),
        "classification": config.classification,
        "closure_created": False,
        "completed_steps": run.campaign.terminal.completed_steps,
        "configured_certificate_verification_paths": ["independent", "primary"],
        "config_payload_digest": config.payload_digest,
        "evidence": evidence_summary,
        "execution_boundary": "in_process_poc",
        "experiment_id": config.experiment_id,
        "failed_steps": run.campaign.terminal.failed_steps,
        "instance_payload_digest": config.instance.payload_digest,
        "mathematical_novelty_claimed": False,
        "negative_evidence_created": False,
        "node_limit": config.node_limit,
        "nodes_visited": None if observation is None else observation.nodes_visited,
        "observation_payload_digest": (
            None if observation is None else observation.payload_digest
        ),
        "originality_claimed": False,
        "outcome": outcome,
        "primary_checker_source_digest": PRIMARY_CHECKER_SOURCE_DIGEST,
        "independent_checker_source_digest": INDEPENDENT_CHECKER_SOURCE_DIGEST,
        "protocol_completed": protocol_completed,
        "plan_payload_digest": run.plan_payload_digest,
        "python_executable_digest": sha256_digest(executable.read_bytes()),
        "python_implementation": sys.implementation.name,
        "python_version": platform.python_version(),
        "repository_contents_withheld": False,
        "root_claim_digest": state.root_question_digest,
        "schema_version": 1,
        "search_source_digest": SEARCH_SOURCE_DIGEST,
        "statement_artifact_digest": next(
            item.artifact_digest
            for item in state.artifacts
            if item.kind == STATEMENT_ARTIFACT_KIND
        ),
        "statement_payload_digest": statements[0].payload_digest,
        "stop_reason": run.campaign.terminal.stop_reason.value,
        "type": SINGLE_EXPERIMENT_REPORT_TYPE,
        "universal_claim_created": False,
        "verification_paths": (
            ["independent", "primary"] if evidence_summary is not None else []
        ),
        "worker_identity_digest": config.worker_identity_digest(
            run.plan_payload_digest
        ),
    }


def render_single_spider_experiment_report(
    run: SingleSpiderExperimentRun,
    runtime_root: str | Path,
) -> bytes:
    """Render the descriptive report as canonical JSON plus one LF."""

    return canonical_json_bytes(
        build_single_spider_experiment_report(run, runtime_root)
    ) + b"\n"


def _proposal(
    config: SingleSpiderExperimentConfig,
    frontier_digest: str,
    plan_payload_digest: str,
) -> ProposedResearchAction:
    target = ResearchOutputBlob.capture(INSTANCE_MEDIA_TYPE, config.instance.to_bytes())
    envelope = ResearchNodeEnvelope(
        node_id=f"spider-single-{config.payload_digest[7:19]}",
        frontier_digest=frontier_digest,
        target_digest=config.instance.payload_digest,
        context_digests=(plan_payload_digest,),
        instruction=(
            "Run the retained deterministic DFS once for this exact six-arm "
            f"spider with node_limit={config.node_limit}. Return one canonical "
            "search observation and a certificate only if found. Node-limit or "
            "exhaustion is inconclusive, not negative evidence."
        ),
        budget=ResearchResourceBudget(
            max_output_blobs=2,
            max_output_blob_bytes=4_096,
            max_total_output_bytes=8_192,
            max_wall_time_ms=10_000,
            max_peak_memory_bytes=1 << 30,
            max_tool_calls=0,
            max_network_requests=0,
        ),
        tool_policy=ResearchToolPolicy(
            sandbox_policy_digest=IN_PROCESS_BOUNDARY_DIGEST,
            allowed_tool_ids=(),
        ),
        network_policy=ResearchNetworkPolicy(),
    )
    binding = ResearchActionBinding(
        node_envelope_digest=envelope.payload_digest,
        adapter_id=SINGLE_EXPERIMENT_ADAPTER_ID,
        action_kind=SINGLE_EXPERIMENT_ACTION_KIND,
        strategy_id=_strategy_id(config),
        worker_identity_digest=config.worker_identity_digest(plan_payload_digest),
        checker_capability=CHECKER_CAPABILITY,
        checker_identity_digest=config.checker_identity_digest(plan_payload_digest),
    ).with_digest()
    return ProposedResearchAction(binding, envelope, (target,))


def _strategy_id(config: SingleSpiderExperimentConfig) -> str:
    return f"deterministic-dfs-node-limit-{config.node_limit}-v1"


def _require_envelope(
    config: SingleSpiderExperimentConfig,
    envelope: ResearchNodeEnvelope,
    plan_payload_digest: str,
) -> None:
    if type(envelope) is not ResearchNodeEnvelope:
        raise SingleSpiderExperimentError("single envelope has wrong type")
    envelope.__post_init__()
    expected = _proposal(
        config,
        envelope.frontier_digest,
        plan_payload_digest,
    ).envelope
    if envelope != expected:
        raise SingleSpiderExperimentError(
            "single envelope differs from its configured action"
        )


def _submission_observation(
    submission: ResearchSubmission,
) -> InProcessSpiderSearchObservation:
    if type(submission) is not ResearchSubmission or not submission.outputs:
        raise SingleSpiderExperimentError(
            "single submission lacks a search observation"
        )
    output = submission.outputs[0]
    if output.media_type != IN_PROCESS_SPIDER_SEARCH_OBSERVATION_MEDIA_TYPE:
        raise SingleSpiderExperimentError(
            "single submission first output is not a search observation"
        )
    try:
        return InProcessSpiderSearchObservation.from_bytes(output.payload)
    except InProcessSpiderSearchObservationError as exc:
        raise SingleSpiderExperimentError(str(exc)) from exc


def _require_observation(
    config: SingleSpiderExperimentConfig,
    observation: InProcessSpiderSearchObservation,
) -> None:
    if type(observation) is not InProcessSpiderSearchObservation:
        raise SingleSpiderExperimentError("single observation has wrong type")
    observation.__post_init__()
    if (
        observation.instance_payload_digest != config.instance.payload_digest
        or observation.node_limit != config.node_limit
    ):
        raise SingleSpiderExperimentError(
            "single observation differs from its configured target or budget"
        )


def _empty_delta(attempt: CheckedResearchAttempt) -> DerivedResearchDelta:
    check_digest = (
        None if attempt.check_result is None else attempt.check_result.check_digest
    )
    return DerivedResearchDelta(
        ResearchGraphDelta(
            action_digest=attempt.action.binding.action_digest,
            check_result_digest=check_digest,
            artifacts=(),
            claims=(),
            edges=(),
            assessments=(),
            opaque_observation_digests=(),
        ).with_digest()
    )


def _invalid(reason: str) -> RawResearchCheckOutcome:
    return RawResearchCheckOutcome(
        ResearchCheckVerdict.INVALID_CANDIDATE,
        (),
        (reason,),
    )


def _certificate_is_valid(
    instance: SixArmSpiderInstance,
    certificate: GracefulLabelingCertificate,
) -> bool:
    return verify_graceful_labeling(
        instance,
        certificate,
    ) and verify_graceful_labeling_independent(instance, certificate)


def _exact_existence_statement(instance: SixArmSpiderInstance) -> bytes:
    profile = ",".join(str(length) for length in instance.arm_lengths)
    return f"The six-arm spider S({profile}) has a graceful labeling.\n".encode(
        "ascii"
    )


def _require_bound_sources() -> None:
    for implementation, expected, label in (
        (search_graceful_spider, SEARCH_SOURCE_DIGEST, "search"),
        (verify_graceful_labeling, PRIMARY_CHECKER_SOURCE_DIGEST, "primary checker"),
        (
            verify_graceful_labeling_independent,
            INDEPENDENT_CHECKER_SOURCE_DIGEST,
            "independent checker",
        ),
    ):
        source = inspect.getsourcefile(implementation)
        if source is None or sha256_digest(Path(source).read_bytes()) != expected:
            raise SingleSpiderExperimentError(
                f"retained single spider {label} source digest changed"
            )


__all__ = [
    "INDEPENDENT_CHECKER_SOURCE_DIGEST",
    "PRIMARY_CHECKER_SOURCE_DIGEST",
    "SEARCH_SOURCE_DIGEST",
    "SINGLE_EXPERIMENT_ADAPTER_ID",
    "SINGLE_EXPERIMENT_CHECKER_PROFILE",
    "SINGLE_EXPERIMENT_REPORT_TYPE",
    "SINGLE_EXPERIMENT_TYPE",
    "SINGLE_EXPERIMENT_WORKER_PROFILE",
    "InProcessSingleSpiderWorker",
    "SingleSpiderAdapter",
    "SingleSpiderChecker",
    "SingleSpiderExperimentConfig",
    "SingleSpiderExperimentError",
    "SingleSpiderExperimentRun",
    "build_single_spider_experiment_report",
    "prepare_single_spider_experiment",
    "render_single_spider_experiment_report",
    "run_single_spider_experiment",
]
