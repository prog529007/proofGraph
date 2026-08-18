"""First executable ProofGraph graph-discovery experiment.

The experiment extends the locally checked six-arm-spider frontier from at
most 15 edges to the complete, exact 16-edge layer.  It is intentionally a
small in-process proof of concept: the DFS producer sees only one canonical
instance through the CAS, while a separate checker decodes its output and
reruns both existing graceful-labeling verifiers.

The resulting Claims and ``tests`` edges are research-only.  This module never
creates closure, ClaimStatus, approval, activation, or publication authority,
and it makes no claim of mathematical novelty or repository withholding.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest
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
from proofgraph.storage import (
    ContentAddressedStore,
    FilesystemContentAddressedStore,
)
from proofgraph_research.campaign import (
    ResearchCampaignResult,
    ResearchCampaignRunner,
)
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
from proofgraph_spiders.models import (
    GracefulLabelingCertificate,
    SixArmSpiderInstance,
)
from proofgraph_spiders.search import (
    SpiderSearchStatus,
    enumerate_six_arm_profiles,
    search_graceful_spider,
)
from proofgraph_spiders.universal_frontier import default_universal_campaign_seed


class SpiderResearchExperimentError(ValueError):
    """The exact-16 research experiment cannot be interpreted safely."""


EXPERIMENT_ID: Final[str] = "proofgraph.spiders.research.exact16/1"
ADAPTER_ID: Final[str] = "proofgraph.spiders.research.exact16.v1"
ACTION_KIND: Final[str] = "bounded-graceful-labeling-search"
STRATEGY_ID: Final[str] = "deterministic-dfs-node-limit-2000-v1"
CHECKER_CAPABILITY: Final[str] = "spider-graceful-labeling-double-check"

EXACT_16_EDGE_COUNT: Final[int] = 16
EXACT_16_NODE_LIMIT: Final[int] = 2_000
EXACT_16_PROFILES: Final[tuple[tuple[int, ...], ...]] = (
    (2, 2, 2, 2, 2, 6),
    (2, 2, 2, 2, 3, 5),
    (2, 2, 2, 2, 4, 4),
    (2, 2, 2, 3, 3, 4),
    (2, 2, 3, 3, 3, 3),
)

INSTANCE_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.six-arm-spider-instance+json"
)
CERTIFICATE_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.graceful-labeling+json"
)
STATEMENT_ARTIFACT_KIND: Final[str] = "core/FormalStatement@1"
STATEMENT_MEDIA_TYPE: Final[str] = "text/plain; charset=utf-8"

SPIDER_DFS_WORKER_IDENTITY: Final[str] = sha256_digest(
    b"proofgraph.spiders.research.deterministic-dfs-worker/1;node-limit=2000"
)
SPIDER_CERTIFICATE_CHECKER_IDENTITY: Final[str] = sha256_digest(
    b"proofgraph.spiders.research.primary-independent-certificate-checker/1"
)
IN_PROCESS_BOUNDARY_DIGEST: Final[str] = sha256_digest(
    b"proofgraph.research.in-process-zero-tool-network-disabled/1"
)

RUNTIME_LEDGER_NAME: Final[str] = "research.sqlite3"
RUNTIME_STORE_NAME: Final[str] = "objects"


def exact16_instances() -> tuple[SixArmSpiderInstance, ...]:
    """Return the complete lexicographically ordered exact 16-edge layer."""

    instances = tuple(
        instance
        for instance in enumerate_six_arm_profiles(EXACT_16_EDGE_COUNT)
        if instance.edge_count == EXACT_16_EDGE_COUNT
    )
    profiles = tuple(instance.arm_lengths for instance in instances)
    if profiles != EXACT_16_PROFILES:
        raise SpiderResearchExperimentError(
            "the existing spider enumerator no longer yields the preregistered "
            "exact-16 frontier"
        )
    return instances


class SpiderDFSWorker:
    """Thin untrusted producer over the existing bounded spider DFS."""

    __slots__ = ("_store", "_call_count")

    def __init__(self, store: ContentAddressedStore) -> None:
        if not isinstance(store, ContentAddressedStore):
            raise SpiderResearchExperimentError(
                "the spider worker requires a content-addressed store"
            )
        self._store = store
        self._call_count = 0

    @property
    def call_count(self) -> int:
        return self._call_count

    def __call__(
        self,
        envelope: ResearchNodeEnvelope,
    ) -> tuple[tuple[str, bytes], ...]:
        if type(envelope) is not ResearchNodeEnvelope:
            raise SpiderResearchExperimentError("spider worker envelope has wrong type")
        envelope.__post_init__()
        if envelope.context_digests:
            raise SpiderResearchExperimentError(
                "the exact-16 DFS worker accepts no hidden context"
            )
        self._call_count += 1
        instance = SixArmSpiderInstance.from_bytes(
            self._store.get(envelope.target_digest)
        )
        result = search_graceful_spider(instance, node_limit=EXACT_16_NODE_LIMIT)
        if (
            result.status is not SpiderSearchStatus.FOUND
            or result.certificate is None
        ):
            # Exhaustion and node limits are deliberately not negative evidence.
            # The generic executor records this as a failed research step.
            raise SpiderResearchExperimentError(
                f"bounded spider search ended without a witness: {result.status.value}"
            )
        return ((CERTIFICATE_MEDIA_TYPE, result.certificate.to_bytes()),)


class SpiderCertificateChecker:
    """Decode exact bytes and run both retained graceful-labeling verifiers."""

    interface_version = "research.checker/1"
    capability = CHECKER_CAPABILITY

    def check(
        self,
        envelope: ResearchNodeEnvelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome:
        if type(envelope) is not ResearchNodeEnvelope:
            raise SpiderResearchExperimentError("checker envelope has wrong type")
        if type(submission) is not ResearchSubmission:
            raise SpiderResearchExperimentError("checker submission has wrong type")
        if not isinstance(resolved_inputs, Mapping):
            raise SpiderResearchExperimentError("checker inputs must be a mapping")
        envelope.__post_init__()
        submission.require_for(envelope)
        required = {envelope.target_digest, *envelope.context_digests}
        if set(resolved_inputs) != required or envelope.context_digests:
            raise SpiderResearchExperimentError(
                "checker inputs differ from the context-free spider action"
            )
        target = resolved_inputs[envelope.target_digest]
        if type(target) is not bytes or sha256_digest(target) != envelope.target_digest:
            raise SpiderResearchExperimentError(
                "checker target bytes differ from the envelope digest"
            )
        try:
            instance = SixArmSpiderInstance.from_bytes(target)
        except (TypeError, ValueError) as exc:
            raise SpiderResearchExperimentError(
                "checker target is not a canonical spider instance"
            ) from exc

        if len(submission.outputs) != 1:
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                ("spider-certificate-output-count",),
            )
        output = submission.outputs[0]
        if output.media_type != CERTIFICATE_MEDIA_TYPE:
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                ("spider-certificate-media-type",),
            )
        try:
            certificate = GracefulLabelingCertificate.from_bytes(output.payload)
        except (TypeError, ValueError):
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                ("spider-certificate-schema",),
            )
        if not _certificate_is_valid(instance, certificate):
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                ("spider-certificate-semantic-check",),
            )
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.VALID_CANDIDATE,
            (output.payload_digest,),
            ("spider-certificate-primary-independent-valid",),
        )


class SpiderResearchAdapter:
    """Map the fixed frontier into research actions and singleton graph facts."""

    interface_version = "research.domain-adapter/1"
    adapter_id = ADAPTER_ID

    __slots__ = ("_seed_payload", "_seed_digest", "_instances")

    def __init__(self) -> None:
        seed_payload = default_universal_campaign_seed().to_bytes()
        self._seed_payload = seed_payload
        self._seed_digest = sha256_digest(seed_payload)
        self._instances = exact16_instances()

    @property
    def seed_payload(self) -> bytes:
        return self._seed_payload

    @property
    def seed_digest(self) -> str:
        return self._seed_digest

    def propose_actions(
        self,
        state: ResearchStateView,
        resolved_observations: Mapping[str, bytes],
    ) -> tuple[ProposedResearchAction, ...]:
        self._require_state(state)
        if not isinstance(resolved_observations, Mapping) or dict(
            resolved_observations
        ) != {self._seed_digest: self._seed_payload}:
            raise SpiderResearchExperimentError(
                "spider adapter did not receive its exact universal-frontier seed"
            )
        return tuple(
            self._proposal(state, ordinal, instance)
            for ordinal, instance in enumerate(
                self._instances[state.completed_steps :],
                start=state.completed_steps,
            )
        )

    def derive_delta(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        self._require_state(state)
        if type(attempt) is not CheckedResearchAttempt:
            raise SpiderResearchExperimentError("spider attempt has wrong type")
        if state.completed_steps >= len(self._instances):
            raise SpiderResearchExperimentError(
                "spider adapter received an attempt after its fixed frontier"
            )
        expected_instance = self._instances[state.completed_steps]
        expected_action = self._proposal(
            state,
            state.completed_steps,
            expected_instance,
        )
        # Journal replay intentionally reconstructs only the durable binding
        # and envelope; proposal-time input blobs live in CAS, not in the
        # action record.  Compare the two identity-bearing components here.
        if (
            attempt.action.binding != expected_action.binding
            or attempt.action.envelope != expected_action.envelope
        ):
            raise SpiderResearchExperimentError(
                "spider attempt differs from the selected exact-16 action"
            )
        if not isinstance(resolved_inputs, Mapping) or set(resolved_inputs) != {
            expected_instance.payload_digest
        }:
            raise SpiderResearchExperimentError(
                "spider delta inputs differ from the selected instance"
            )
        target_payload = resolved_inputs[expected_instance.payload_digest]
        if (
            type(target_payload) is not bytes
            or target_payload != expected_instance.to_bytes()
        ):
            raise SpiderResearchExperimentError(
                "spider delta input bytes differ from the selected instance"
            )

        check = attempt.check_result
        if check is None or check.verdict is not ResearchCheckVerdict.VALID_CANDIDATE:
            return DerivedResearchDelta(
                ResearchGraphDelta(
                    action_digest=attempt.action.binding.action_digest,
                    check_result_digest=None if check is None else check.check_digest,
                    artifacts=(),
                    claims=(),
                    edges=(),
                    assessments=(),
                    opaque_observation_digests=(),
                ).with_digest()
            )
        if attempt.submission is None or len(attempt.submission.outputs) != 1:
            raise SpiderResearchExperimentError(
                "valid spider check lacks its exact worker output"
            )
        output = attempt.submission.outputs[0]
        if (
            output.media_type != CERTIFICATE_MEDIA_TYPE
            or check.checked_output_digests != (output.payload_digest,)
        ):
            raise SpiderResearchExperimentError(
                "valid spider check differs from its certificate bytes"
            )
        certificate = GracefulLabelingCertificate.from_bytes(output.payload)
        if not _certificate_is_valid(expected_instance, certificate):
            raise SpiderResearchExperimentError(
                "spider adapter refused a checker result over invalid certificate bytes"
            )

        scope = ScopeRef(
            domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
            normalized_scope_digest=expected_instance.payload_digest,
            scope_payload=canonical_instance_scope(expected_instance),
        )
        action_digest = attempt.action.binding.action_digest
        statement_blob = ResearchOutputBlob.capture(
            STATEMENT_MEDIA_TYPE,
            _exact_existence_statement(expected_instance),
        )
        statement = Artifact(
            payload_digest=statement_blob.payload_digest,
            kind=STATEMENT_ARTIFACT_KIND,
            problem_version=EXPERIMENT_ID,
            domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
            logical_scope=scope,
            producer_attempt=action_digest,
            parent_artifact_digests=(),
            declared_trust_requirements={
                "classification": "research-formal-statement",
                "authority_effect": "none",
            },
            provenance={
                "action_digest": action_digest,
                "instance_payload_digest": expected_instance.payload_digest,
                "source": "adapter-derived-exact-existence-statement-v1",
            },
            media_type=STATEMENT_MEDIA_TYPE,
        ).with_digest()
        evidence = Artifact(
            payload_digest=output.payload_digest,
            kind=GRACEFUL_LABELING_ARTIFACT_KIND,
            problem_version=EXPERIMENT_ID,
            domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
            logical_scope=scope,
            producer_attempt=action_digest,
            parent_artifact_digests=(statement.artifact_digest,),
            declared_trust_requirements={
                "checker_capability": CHECKER_CAPABILITY,
                "independent_checker_required": True,
            },
            provenance={
                "action_digest": action_digest,
                "source": "untrusted-dfs-output-double-checked",
            },
            media_type=CERTIFICATE_MEDIA_TYPE,
        ).with_digest()
        claim = Claim(
            problem_version=EXPERIMENT_ID,
            kind="existence",
            statement_artifact_digest=statement.artifact_digest,
            logical_scope=scope,
        ).with_digest()
        edge = EvidenceEdge(
            kind="tests",
            parent_claim_digest=claim.claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=(evidence.artifact_digest,),
        ).with_digest()
        assessment = ResearchAssessment(
            action_digest=action_digest,
            subject_claim_digest=claim.claim_digest,
            check_result_digest=check.check_digest,
            kind=ResearchAssessmentKind.CHECKED_INSTANCE,
            evidence_artifact_digests=(evidence.artifact_digest,),
            observation_payload_digests=(),
            diagnostic=(
                "Exact singleton witness accepted by the primary and independent "
                "graceful-labeling checkers; no universal claim inferred."
            ),
        ).with_digest()
        artifacts = tuple(
            sorted((statement, evidence), key=lambda item: item.artifact_digest)
        )
        delta = ResearchGraphDelta(
            action_digest=action_digest,
            check_result_digest=check.check_digest,
            artifacts=artifacts,
            claims=(claim,),
            edges=(edge,),
            assessments=(assessment,),
            opaque_observation_digests=(),
        ).with_digest()
        return DerivedResearchDelta(delta, (statement_blob,))

    def _proposal(
        self,
        state: ResearchStateView,
        ordinal: int,
        instance: SixArmSpiderInstance,
    ) -> ProposedResearchAction:
        target = ResearchOutputBlob.capture(INSTANCE_MEDIA_TYPE, instance.to_bytes())
        envelope = ResearchNodeEnvelope(
            node_id=f"spider-exact16-{ordinal:03d}",
            frontier_digest=state.frontier_digest,
            target_digest=target.payload_digest,
            context_digests=(),
            instruction=(
                "Search this exact six-arm spider instance for one graceful-labeling "
                "certificate using the fixed deterministic DFS. Return only the "
                "canonical certificate bytes; exhaustion is not negative evidence."
            ),
            budget=ResearchResourceBudget(
                max_output_blobs=1,
                max_output_blob_bytes=4_096,
                max_total_output_bytes=4_096,
                max_wall_time_ms=5_000,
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
            adapter_id=self.adapter_id,
            action_kind=ACTION_KIND,
            strategy_id=STRATEGY_ID,
            worker_identity_digest=SPIDER_DFS_WORKER_IDENTITY,
            checker_capability=CHECKER_CAPABILITY,
            checker_identity_digest=SPIDER_CERTIFICATE_CHECKER_IDENTITY,
        ).with_digest()
        return ProposedResearchAction(binding, envelope, (target,))

    def _require_state(self, state: ResearchStateView) -> None:
        if type(state) is not ResearchStateView:
            raise SpiderResearchExperimentError("spider state has wrong type")
        state.__post_init__()
        if state.root_question_digest != self._seed_digest:
            raise SpiderResearchExperimentError(
                "spider campaign is bound to another root question"
            )
        if not 0 <= state.completed_steps <= len(self._instances):
            raise SpiderResearchExperimentError(
                "spider state lies outside the fixed exact-16 frontier"
            )
        if len(state.completed_actions) != state.completed_steps:
            raise SpiderResearchExperimentError(
                "spider completed actions differ from the step count"
            )
        if any(
            action.adapter_id != self.adapter_id
            or action.strategy_id != STRATEGY_ID
            or action.worker_identity_digest != SPIDER_DFS_WORKER_IDENTITY
            or action.checker_identity_digest
            != SPIDER_CERTIFICATE_CHECKER_IDENTITY
            for action in state.completed_actions
        ):
            raise SpiderResearchExperimentError(
                "spider state contains a foreign completed action"
            )
        allowed_profiles = {
            instance.arm_lengths
            for instance in self._instances[: state.completed_steps]
        }
        claimed_profile_sequence = tuple(
            _scope_profile(claim.logical_scope.scope_payload)
            for claim in state.claims
        )
        claimed_profiles = set(claimed_profile_sequence)
        if len(claimed_profiles) != len(claimed_profile_sequence):
            raise SpiderResearchExperimentError(
                "spider state contains duplicate claims for one instance"
            )
        if not claimed_profiles.issubset(allowed_profiles):
            raise SpiderResearchExperimentError(
                "spider state contains a claim outside its completed prefix"
            )
        if not (
            len(state.artifacts) == 2 * len(state.claims)
            and len(state.edges) == len(state.claims)
            and len(state.assessments) == len(state.claims)
        ):
            raise SpiderResearchExperimentError(
                "spider state differs from its singleton checked-instance shape"
            )


def prepare_exact16_experiment(
    store: ContentAddressedStore,
) -> tuple[ResearchCampaignSpec, ResearchInitialGraph, SpiderResearchAdapter]:
    """Store the retained planning seed and build one deterministic campaign."""

    if not isinstance(store, ContentAddressedStore):
        raise SpiderResearchExperimentError(
            "experiment preparation requires a content-addressed store"
        )
    adapter = SpiderResearchAdapter()
    store.put(adapter.seed_payload, expected_id=adapter.seed_digest)
    initial_graph = ResearchInitialGraph(
        root_question_digest=adapter.seed_digest,
        artifacts=(),
        claims=(),
        edges=(),
        assessments=(),
        opaque_observation_digests=(adapter.seed_digest,),
    ).with_digest()
    spec = ResearchCampaignSpec(
        root_question_digest=adapter.seed_digest,
        initial_state_digest=initial_graph.initial_state_digest,
        initial_frontier_digest=initial_graph.initial_state_digest,
        adapter_id=adapter.adapter_id,
        limits=ResearchCampaignLimits(
            max_steps=6,
            max_failures=6,
            max_wall_time_ms=30_000,
            max_total_output_bytes=32_768,
        ),
    ).with_digest()
    return spec, initial_graph, adapter


def run_exact16_experiment(
    runtime_root: str | Path,
    *,
    worker: ResearchWorker | None = None,
    checker: ResearchChecker | None = None,
) -> ResearchCampaignResult:
    """Run or resume the exact-16 POC in the supplied runtime directory."""

    root = Path(runtime_root)
    root.mkdir(parents=True, exist_ok=True)
    store = FilesystemContentAddressedStore(root / RUNTIME_STORE_NAME)
    selected_worker = SpiderDFSWorker(store) if worker is None else worker
    selected_checker = SpiderCertificateChecker() if checker is None else checker
    registry = ResearchComponentRegistry(
        workers={SPIDER_DFS_WORKER_IDENTITY: selected_worker},
        checkers={SPIDER_CERTIFICATE_CHECKER_IDENTITY: selected_checker},
    )
    executor = InProcessResearchExecutor(registry)
    with SQLiteLedger(root / RUNTIME_LEDGER_NAME) as ledger:
        journal = ResearchJournal(ledger, store)
        spec, initial_graph, adapter = prepare_exact16_experiment(store)
        return ResearchCampaignRunner(journal, executor).run(
            spec,
            initial_graph,
            adapter,
        )


def build_exact16_experiment_report(
    result: ResearchCampaignResult,
) -> dict[str, Any]:
    """Return a deterministic descriptive summary of one experiment run."""

    if type(result) is not ResearchCampaignResult:
        raise SpiderResearchExperimentError("experiment result has wrong type")
    state = result.state
    artifacts = {item.artifact_digest: item for item in state.artifacts}
    if len({item.parent_claim_digest for item in state.edges}) != len(state.edges):
        raise SpiderResearchExperimentError(
            "experiment result has duplicate edges for one claim"
        )
    edges_by_claim = {item.parent_claim_digest: item for item in state.edges}
    if (
        len({item.subject_claim_digest for item in state.assessments})
        != len(state.assessments)
    ):
        raise SpiderResearchExperimentError(
            "experiment result has duplicate assessments for one claim"
        )
    assessments_by_claim = {
        item.subject_claim_digest: item for item in state.assessments
    }
    claims_by_profile: dict[tuple[int, ...], Claim] = {}
    for claim in state.claims:
        profile = _scope_profile(claim.logical_scope.scope_payload)
        if profile in claims_by_profile:
            raise SpiderResearchExperimentError(
                "experiment result has duplicate claims for one profile"
            )
        claims_by_profile[profile] = claim

    profiles: list[dict[str, Any]] = []
    for instance in exact16_instances():
        claim = claims_by_profile.get(instance.arm_lengths)
        if claim is None:
            profiles.append(
                {
                    "arm_lengths": list(instance.arm_lengths),
                    "instance_payload_digest": instance.payload_digest,
                    "status": "not_checked",
                }
            )
            continue
        edge = edges_by_claim.get(claim.claim_digest)
        assessment = assessments_by_claim.get(claim.claim_digest)
        if (
            edge is None
            or assessment is None
            or len(edge.evidence_artifact_digests) != 1
        ):
            raise SpiderResearchExperimentError(
                "experiment result lacks its exact edge or assessment"
            )
        evidence = artifacts[edge.evidence_artifact_digests[0]]
        profiles.append(
            {
                "arm_lengths": list(instance.arm_lengths),
                "assessment_digest": assessment.assessment_digest,
                "certificate_artifact_digest": evidence.artifact_digest,
                "certificate_payload_digest": evidence.payload_digest,
                "claim_digest": claim.claim_digest,
                "edge_digest": edge.edge_digest,
                "instance_payload_digest": instance.payload_digest,
                "status": "checked_instance",
            }
        )

    all_checked = (
        all(item["status"] == "checked_instance" for item in profiles)
        and result.terminal.stop_reason is ResearchStopReason.NO_ACTIONS
        and result.terminal.failed_steps == 0
        and len(state.artifacts) == 10
        and len(state.claims) == 5
        and len(state.edges) == 5
        and len(state.assessments) == 5
    )
    return {
        "all_instances_checked": all_checked,
        "authority_effect": "none",
        "campaign_digest": result.spec.campaign_digest,
        "classification": "in_process_poc_local_frontier_extension",
        "closure_created": False,
        "completed_steps": result.terminal.completed_steps,
        "edge_count": EXACT_16_EDGE_COUNT,
        "execution_boundary": "in_process_poc",
        "experiment_id": EXPERIMENT_ID,
        "failed_steps": result.terminal.failed_steps,
        "incomplete_profiles": [
            item["arm_lengths"]
            for item in profiles
            if item["status"] != "checked_instance"
        ],
        "local_checked_frontier_before": 15,
        "mathematical_novelty_claimed": False,
        "node_limit_per_instance": EXACT_16_NODE_LIMIT,
        "originality_claimed": False,
        "profiles": profiles,
        "repository_withheld": False,
        "schema_version": 1,
        "stop_reason": result.terminal.stop_reason.value,
        "type": "proofgraph.spider-research.experiment-report/1",
        "authoritative_status_created": False,
        "universal_claim_created": False,
        "verification_paths": ["independent", "primary"],
    }


def render_exact16_experiment_report(result: ResearchCampaignResult) -> bytes:
    """Render the descriptive report as canonical JSON plus one LF."""

    return canonical_json_bytes(build_exact16_experiment_report(result)) + b"\n"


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
    return (
        f"The six-arm spider S({profile}) has a graceful labeling.\n"
    ).encode("ascii")


def _scope_profile(scope_payload: Mapping[str, Any]) -> tuple[int, ...]:
    raw = scope_payload.get("arm_lengths")
    if not isinstance(raw, (tuple, list)) or any(type(item) is not int for item in raw):
        raise SpiderResearchExperimentError(
            "spider research scope has no exact arm-length profile"
        )
    return tuple(raw)


__all__ = [
    "ADAPTER_ID",
    "CERTIFICATE_MEDIA_TYPE",
    "CHECKER_CAPABILITY",
    "EXACT_16_EDGE_COUNT",
    "EXACT_16_NODE_LIMIT",
    "EXACT_16_PROFILES",
    "EXPERIMENT_ID",
    "INSTANCE_MEDIA_TYPE",
    "RUNTIME_LEDGER_NAME",
    "RUNTIME_STORE_NAME",
    "SPIDER_CERTIFICATE_CHECKER_IDENTITY",
    "SPIDER_DFS_WORKER_IDENTITY",
    "STATEMENT_ARTIFACT_KIND",
    "STATEMENT_MEDIA_TYPE",
    "SpiderCertificateChecker",
    "SpiderDFSWorker",
    "SpiderResearchAdapter",
    "SpiderResearchExperimentError",
    "build_exact16_experiment_report",
    "exact16_instances",
    "prepare_exact16_experiment",
    "render_exact16_experiment_report",
    "run_exact16_experiment",
]
