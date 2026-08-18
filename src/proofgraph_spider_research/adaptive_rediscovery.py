"""Repository-withheld adaptive rediscovery for the exact ``S(2^6)`` spider.

This is the second executable ProofGraph discovery experiment.  It connects
the authority-inert research loop to the already reviewed, witness-free
``S(2^6)`` discovery producer.  The producer runs in the existing bounded
Landlock/seccomp subprocess boundary with no repository paths, tools, or
network access.

The experiment is deliberately adaptive: a 16-node search must first produce
one canonical, checked ``node_limit`` observation.  Only that observation can
unlock the 256-node retry.  A final certificate is independently checked by
both retained graceful-labeling verifiers before the research graph gains a
singleton ``tests`` edge.  Neither outcome creates closure, authoritative
claim status, negative evidence, or a novelty claim.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
import sys
from typing import Any, Final

from proofgraph.campaign import BoundedLocalCampaignExecutor
from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.interfaces import ExecutionRequest
from proofgraph.ledger import SQLiteLedger
from proofgraph.models import Artifact, Claim, EvidenceEdge, ScopeRef
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchOutputBlob,
    ResearchResourceBudget,
    ResearchSubmission,
    ResearchToolPolicy,
)
from proofgraph.storage import (
    ContentAddressedStore,
    FilesystemContentAddressedStore,
)
from proofgraph_graphs.wire import (
    decode_canonical_object,
    require_canonical_digest,
    require_exact_keys,
    require_int,
    require_schema_version,
    require_string,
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
from proofgraph_spiders.discovery_domain import (
    DOMAIN_PACK_AND_VERSION,
    GRACEFUL_LABELING_ARTIFACT_KIND,
    canonical_instance_scope,
)
from proofgraph_spiders.models import (
    GracefulLabelingCertificate,
    SixArmSpiderInstance,
)

from .adaptive_wire import (
    SPIDER_SEARCH_EXHAUSTED,
    SPIDER_SEARCH_FOUND,
    SPIDER_SEARCH_NODE_LIMIT,
    SPIDER_SEARCH_OBSERVATION_MEDIA_TYPE,
    SpiderSearchObservation,
)
from .experiment import (
    CERTIFICATE_MEDIA_TYPE,
    RUNTIME_LEDGER_NAME,
    RUNTIME_STORE_NAME,
    STATEMENT_ARTIFACT_KIND,
    STATEMENT_MEDIA_TYPE,
    SpiderResearchExperimentError,
    _certificate_is_valid,
    _exact_existence_statement,
)


class AdaptiveSpiderExperimentError(SpiderResearchExperimentError):
    """The adaptive rediscovery experiment cannot be interpreted safely."""


EXPERIMENT_ID: Final[str] = "proofgraph.spiders.research.s2x6-adaptive/1"
ADAPTER_ID: Final[str] = "proofgraph.spiders.research.s2x6-adaptive.v1"
ACTION_KIND: Final[str] = "repository-withheld-bounded-search"
CHECKER_CAPABILITY: Final[str] = "spider-search-observation-double-check"

LOW_NODE_LIMIT: Final[int] = 16
HIGH_NODE_LIMIT: Final[int] = 256
NODE_LIMITS: Final[tuple[int, int]] = (LOW_NODE_LIMIT, HIGH_NODE_LIMIT)
EXPECTED_FOUND_NODES: Final[int] = 57
TARGET_PROFILE: Final[tuple[int, ...]] = (2, 2, 2, 2, 2, 2)
TARGET_INSTANCE: Final[SixArmSpiderInstance] = SixArmSpiderInstance(TARGET_PROFILE)

PRODUCER_RELATIVE_PATH: Final[Path] = Path(
    "problems/spider_s2x6_discovery_calibration/discover.py"
)
EXPECTED_PRODUCER_SOURCE_DIGEST: Final[str] = (
    "sha256:218777abf754cef702f26509a38925c272f6c4f9f79de2a14ddb98feb3b60edb"
)
ISOLATION_BACKEND: Final[str] = "linux-landlock-seccomp/1"
SEALED_PYTHON_ALIAS: Final[str] = "sealed-python"
SEALED_EXTERNAL_SOURCE: Final[str] = "sealed_external"
OUTPUT_FILENAME: Final[str] = "candidate.json"
SANDBOX_RUNS_NAME: Final[str] = "sandbox-runs"

_STAGE_WALL_TIME_MS: Final[dict[int, int]] = {
    LOW_NODE_LIMIT: 5_000,
    HIGH_NODE_LIMIT: 10_000,
}
_NODE_MEMORY_BYTES: Final[int] = 1 << 30
_NODE_OUTPUT_BYTES: Final[int] = 8_192
_REPORT_TYPE: Final[str] = (
    "proofgraph.spider-research.adaptive-rediscovery-report/1"
)
_DESCRIPTOR_TYPE: Final[str] = (
    "proofgraph.spider-research.adaptive-rediscovery-plan/1"
)
_SEED_PRODUCER_ATTEMPT: Final[str] = sha256_digest(
    b"proofgraph.spiders.research.s2x6-adaptive.seed/1"
)


@dataclass(frozen=True, slots=True)
class AdaptiveRediscoveryRun:
    """One run/resume result plus non-durable invocation counters."""

    campaign: ResearchCampaignResult
    worker_call_counts: tuple[tuple[int, int], ...]

    def __post_init__(self) -> None:
        if type(self.campaign) is not ResearchCampaignResult:
            raise AdaptiveSpiderExperimentError("adaptive campaign has wrong type")
        if self.worker_call_counts != tuple(sorted(self.worker_call_counts)):
            raise AdaptiveSpiderExperimentError(
                "adaptive worker call counts must be node-limit sorted"
            )
        if tuple(item[0] for item in self.worker_call_counts) != NODE_LIMITS:
            raise AdaptiveSpiderExperimentError(
                "adaptive worker call counts differ from the two fixed stages"
            )
        if any(type(count) is not int or count < 0 for _, count in self.worker_call_counts):
            raise AdaptiveSpiderExperimentError(
                "adaptive worker call counts must be nonnegative integers"
            )


@dataclass(frozen=True, slots=True)
class _RuntimeConfiguration:
    repository_root: Path
    producer_path: Path
    producer_source: bytes
    producer_source_digest: str
    python_executable: Path
    python_executable_digest: str
    executor: BoundedLocalCampaignExecutor
    executor_authority_digest: str
    execution_policy_digest: str
    sandbox_runs_root: Path
    worker_identities: tuple[tuple[int, str], ...]
    checker_identity_digest: str
    adapter_implementation_digest: str
    descriptor_payload: bytes
    descriptor_digest: str

    def worker_identity(self, node_limit: int) -> str:
        for candidate_limit, identity in self.worker_identities:
            if candidate_limit == node_limit:
                return identity
        raise AdaptiveSpiderExperimentError("unknown adaptive node-limit stage")


def _repository_root() -> Path:
    return Path(__file__).resolve(strict=True).parents[2]


def _path_overlaps(first: Path, second: Path) -> bool:
    return first == second or first in second.parents or second in first.parents


def _require_runtime_outside_repository(runtime_root: Path) -> Path:
    if type(runtime_root) is not type(Path()):
        raise AdaptiveSpiderExperimentError("runtime root must be an exact Path")
    repository = _repository_root()
    lexical = runtime_root.absolute()
    resolved = runtime_root.resolve(strict=False)
    if _path_overlaps(lexical, repository) or _path_overlaps(resolved, repository):
        raise AdaptiveSpiderExperimentError(
            "adaptive repository-withheld runtime must lie outside the repository"
        )
    return resolved


def _build_runtime_configuration(runtime_root: Path) -> _RuntimeConfiguration:
    resolved_runtime = _require_runtime_outside_repository(runtime_root)
    resolved_runtime.mkdir(parents=True, exist_ok=True)
    resolved_runtime = resolved_runtime.resolve(strict=True)
    repository = _repository_root()
    raw_producer_path = repository / PRODUCER_RELATIVE_PATH
    if raw_producer_path.is_symlink():
        raise AdaptiveSpiderExperimentError(
            "reviewed adaptive producer must not be a symbolic link"
        )
    producer_path = raw_producer_path.resolve(strict=True)
    if not producer_path.is_file():
        raise AdaptiveSpiderExperimentError(
            "reviewed adaptive producer is not one canonical regular file"
        )
    producer_source = producer_path.read_bytes()
    producer_digest = sha256_digest(producer_source)
    if producer_digest != EXPECTED_PRODUCER_SOURCE_DIGEST:
        raise AdaptiveSpiderExperimentError(
            "reviewed adaptive producer bytes changed"
        )

    python_executable = Path(sys.executable).resolve(strict=True)
    if not python_executable.is_file() or python_executable.is_symlink():
        raise AdaptiveSpiderExperimentError(
            "adaptive Python executable is not one canonical regular file"
        )
    python_digest = sha256_digest(python_executable.read_bytes())
    executor = BoundedLocalCampaignExecutor(
        max_stdout_bytes=4_096,
        max_stderr_bytes=4_096,
        max_output_file_bytes=4_096,
        max_aggregate_output_bytes=4_096,
        max_output_entries=1,
        external_executables={SEALED_PYTHON_ALIAS: python_executable},
    )
    executor.require_external_executable_bindings(
        sealed_bindings={SEALED_PYTHON_ALIAS: python_digest},
        ambient_aliases=(),
    )
    separated = executor.require_repository_withheld_path_separation(
        campaign_package_root=producer_path.parent,
        problem_package_root=producer_path.parent,
        executable=SEALED_PYTHON_ALIAS,
        executable_digest=python_digest,
        executable_source=SEALED_EXTERNAL_SOURCE,
    )
    if separated != python_executable:
        raise AdaptiveSpiderExperimentError(
            "adaptive sandbox resolved another Python executable"
        )
    authority_digest = executor.authority_digest()
    policy_digest = executor.execution_policy.digest
    module_digest = sha256_digest(Path(__file__).read_bytes())
    checker_identity = sha256_digest(
        canonical_json_bytes(
            {
                "capability": CHECKER_CAPABILITY,
                "implementation_module_digest": module_digest,
                "observation_media_type": SPIDER_SEARCH_OBSERVATION_MEDIA_TYPE,
                "profile": "proofgraph.spiders.research.adaptive-checker-identity/1",
                "schema_version": 1,
                "verification_paths": ["independent", "primary"],
            }
        )
    )
    worker_identities = tuple(
        (
            node_limit,
            sha256_digest(
                canonical_json_bytes(
                    {
                        "execution_policy_digest": policy_digest,
                        "executor_authority_digest": authority_digest,
                        "isolation_backend": ISOLATION_BACKEND,
                        "node_limit": node_limit,
                        "producer_source_digest": producer_digest,
                        "profile": (
                            "proofgraph.spiders.research."
                            "repository-withheld-worker-identity/1"
                        ),
                        "python_executable_digest": python_digest,
                        "schema_version": 1,
                        "wrapper_module_digest": module_digest,
                    }
                )
            ),
        )
        for node_limit in NODE_LIMITS
    )
    descriptor = {
        "adapter_id": ADAPTER_ID,
        "adapter_implementation_digest": module_digest,
        "ambient_runtime_content_frozen": False,
        "authority_effect": "none",
        "calibration_target_known": True,
        "checker_capability": CHECKER_CAPABILITY,
        "checker_identity_digest": checker_identity,
        "closure_created": False,
        "execution_policy_digest": policy_digest,
        "executor_authority_digest": authority_digest,
        "experiment_id": EXPERIMENT_ID,
        "isolation_backend": ISOLATION_BACKEND,
        "mathematical_novelty_claimed": False,
        "negative_evidence_created": False,
        "node_limits": list(NODE_LIMITS),
        "originality_claimed": False,
        "producer_source_digest": producer_digest,
        "production_isolation_receipt_created": False,
        "python_executable_digest": python_digest,
        "repository_contents_withheld": True,
        "schema_version": 1,
        "target_instance_payload_digest": TARGET_INSTANCE.payload_digest,
        "target_profile": list(TARGET_PROFILE),
        "type": _DESCRIPTOR_TYPE,
        "worker_identities": {
            str(node_limit): identity
            for node_limit, identity in worker_identities
        },
    }
    descriptor_payload = canonical_json_bytes(descriptor)
    sandbox_runs_root = resolved_runtime / SANDBOX_RUNS_NAME
    sandbox_runs_root.mkdir(parents=True, exist_ok=True)
    sandbox_runs_root = sandbox_runs_root.resolve(strict=True)
    if _path_overlaps(sandbox_runs_root, repository):
        raise AdaptiveSpiderExperimentError(
            "adaptive sandbox run directory overlaps the repository"
        )
    return _RuntimeConfiguration(
        repository_root=repository,
        producer_path=producer_path,
        producer_source=producer_source,
        producer_source_digest=producer_digest,
        python_executable=python_executable,
        python_executable_digest=python_digest,
        executor=executor,
        executor_authority_digest=authority_digest,
        execution_policy_digest=policy_digest,
        sandbox_runs_root=sandbox_runs_root,
        worker_identities=worker_identities,
        checker_identity_digest=checker_identity,
        adapter_implementation_digest=module_digest,
        descriptor_payload=descriptor_payload,
        descriptor_digest=sha256_digest(descriptor_payload),
    )


class RepositoryWithheldSpiderWorker:
    """Run the retained witness-free producer in the bounded subprocess."""

    __slots__ = ("_configuration", "_store", "_node_limit", "_call_count")

    def __init__(
        self,
        configuration: _RuntimeConfiguration,
        store: ContentAddressedStore,
        *,
        node_limit: int,
    ) -> None:
        if type(configuration) is not _RuntimeConfiguration:
            raise AdaptiveSpiderExperimentError("adaptive worker configuration changed")
        if node_limit not in NODE_LIMITS:
            raise AdaptiveSpiderExperimentError("adaptive worker node limit changed")
        if not isinstance(store, ContentAddressedStore):
            raise AdaptiveSpiderExperimentError(
                "adaptive worker requires a content-addressed store"
            )
        self._configuration = configuration
        self._store = store
        self._node_limit = node_limit
        self._call_count = 0

    @property
    def call_count(self) -> int:
        return self._call_count

    @property
    def worker_identity_digest(self) -> str:
        return self._configuration.worker_identity(self._node_limit)

    def __call__(
        self,
        envelope: ResearchNodeEnvelope,
    ) -> tuple[tuple[str, bytes], ...]:
        self._require_envelope(envelope)
        self._call_count += 1
        instance_payload = self._store.get(envelope.target_digest)
        if instance_payload != TARGET_INSTANCE.to_bytes():
            raise AdaptiveSpiderExperimentError(
                "adaptive worker target bytes changed in the content store"
            )
        attempt_root = self._exclusive_attempt_root(envelope)
        working = attempt_root / "work"
        output = attempt_root / "output"
        working.mkdir()
        output.mkdir()
        try:
            producer_text = self._configuration.producer_source.decode(
                "utf-8",
                errors="strict",
            )
        except UnicodeDecodeError as exc:
            raise AdaptiveSpiderExperimentError(
                "reviewed adaptive producer source is not UTF-8"
            ) from exc
        request = ExecutionRequest(
            attempt_id=(
                f"spider-s2x6-{self._node_limit:06d}-"
                f"{envelope.payload_digest[7:19]}-{self._call_count:04d}"
            ),
            node_spec_digest=envelope.payload_digest,
            command=(
                SEALED_PYTHON_ALIAS,
                "-I",
                "-S",
                "-c",
                producer_text,
                "--instance-json",
                instance_payload.decode("ascii"),
                "--node-limit",
                str(self._node_limit),
                "--output",
                OUTPUT_FILENAME,
            ),
            input_paths=(),
            output_directory=output,
            working_directory=working,
            environment={},
            timeout_seconds=envelope.budget.max_wall_time_ms / 1_000,
            memory_bytes=envelope.budget.max_peak_memory_bytes,
            process_limit=1,
            network_policy="disabled",
        )
        result = self._configuration.executor.execute(request)
        if result.isolation_backend != ISOLATION_BACKEND:
            raise AdaptiveSpiderExperimentError(
                "adaptive subprocess did not install the reviewed isolation backend"
            )
        if result.peak_memory_bytes is not None:
            raise AdaptiveSpiderExperimentError(
                "adaptive subprocess unexpectedly claimed measured child peak memory"
            )
        if result.timed_out:
            raise AdaptiveSpiderExperimentError("adaptive subprocess timed out")

        if result.exit_status == "succeeded" and result.exit_code == 0:
            return self._found_outputs(result, output)
        if result.exit_status == "failed" and result.exit_code == 2:
            return self._inconclusive_outputs(result)
        raise AdaptiveSpiderExperimentError(
            f"adaptive subprocess failed closed with {result.exit_status!r}"
        )

    def _require_envelope(self, envelope: ResearchNodeEnvelope) -> None:
        if type(envelope) is not ResearchNodeEnvelope:
            raise AdaptiveSpiderExperimentError("adaptive worker envelope has wrong type")
        envelope.__post_init__()
        if (
            envelope.node_id != _stage_node_id(self._node_limit)
            or envelope.target_digest != TARGET_INSTANCE.payload_digest
            or envelope.context_digests
            or envelope.instruction != _stage_instruction(self._node_limit)
            or envelope.tool_policy.sandbox_policy_digest
            != self._configuration.execution_policy_digest
            or envelope.budget != _stage_budget(self._node_limit)
        ):
            raise AdaptiveSpiderExperimentError(
                "adaptive worker envelope differs from its fixed stage"
            )

    def _exclusive_attempt_root(self, envelope: ResearchNodeEnvelope) -> Path:
        prefix = (
            f"{self._node_limit:06d}-{envelope.payload_digest[7:19]}-"
        )
        for ordinal in range(1, 1_000_001):
            candidate = self._configuration.sandbox_runs_root / f"{prefix}{ordinal:06d}"
            try:
                candidate.mkdir()
            except FileExistsError:
                continue
            resolved = candidate.resolve(strict=True)
            if _path_overlaps(resolved, self._configuration.repository_root):
                raise AdaptiveSpiderExperimentError(
                    "adaptive attempt directory overlaps the repository"
                )
            return resolved
        raise AdaptiveSpiderExperimentError("adaptive attempt directory space exhausted")

    def _found_outputs(
        self,
        result: Any,
        output_root: Path,
    ) -> tuple[tuple[str, bytes], ...]:
        if result.stderr != b"" or len(result.output_paths) != 1:
            raise AdaptiveSpiderExperimentError(
                "successful adaptive subprocess has unexpected streams or outputs"
            )
        expected_path = (output_root / OUTPUT_FILENAME).resolve(strict=True)
        if result.output_paths != (expected_path,):
            raise AdaptiveSpiderExperimentError(
                "successful adaptive subprocess produced another output path"
            )
        facts = _decode_producer_line(result.stdout, label="adaptive found stdout")
        require_exact_keys(
            facts,
            frozenset(
                {
                    "nodes_visited",
                    "output_payload_digest",
                    "schema_version",
                    "status",
                }
            ),
            label="adaptive found stdout",
        )
        require_schema_version(facts["schema_version"], label="adaptive found stdout")
        if require_string(facts["status"], label="adaptive found status") != "found":
            raise AdaptiveSpiderExperimentError("adaptive success did not report found")
        nodes = require_int(
            facts["nodes_visited"],
            label="adaptive found nodes",
            minimum=1,
        )
        if nodes > self._node_limit:
            raise AdaptiveSpiderExperimentError("adaptive found nodes exceed node limit")
        declared_digest = require_canonical_digest(
            facts["output_payload_digest"],
            label="adaptive found output digest",
        )
        certificate_payload = expected_path.read_bytes()
        if declared_digest != sha256_digest(certificate_payload):
            raise AdaptiveSpiderExperimentError(
                "adaptive found stdout differs from certificate bytes"
            )
        observation = self._observation(
            status=SPIDER_SEARCH_FOUND,
            nodes_visited=nodes,
            certificate_payload_digest=declared_digest,
            raw_exit_status=result.exit_status,
            raw_exit_code=result.exit_code,
        )
        return (
            (SPIDER_SEARCH_OBSERVATION_MEDIA_TYPE, observation.to_bytes()),
            (CERTIFICATE_MEDIA_TYPE, certificate_payload),
        )

    def _inconclusive_outputs(self, result: Any) -> tuple[tuple[str, bytes], ...]:
        if result.stdout != b"" or result.output_paths:
            raise AdaptiveSpiderExperimentError(
                "inconclusive adaptive subprocess produced output bytes"
            )
        facts = _decode_producer_line(
            result.stderr,
            label="adaptive inconclusive stderr",
        )
        require_exact_keys(
            facts,
            frozenset({"nodes_visited", "schema_version", "status"}),
            label="adaptive inconclusive stderr",
        )
        require_schema_version(
            facts["schema_version"],
            label="adaptive inconclusive stderr",
        )
        raw_status = require_string(
            facts["status"],
            label="adaptive inconclusive status",
        )
        status = raw_status
        if status not in {SPIDER_SEARCH_NODE_LIMIT, SPIDER_SEARCH_EXHAUSTED}:
            raise AdaptiveSpiderExperimentError(
                "adaptive exit 2 cannot report a found result"
            )
        nodes = require_int(
            facts["nodes_visited"],
            label="adaptive inconclusive nodes",
            minimum=0,
        )
        observation = self._observation(
            status=status,
            nodes_visited=nodes,
            certificate_payload_digest=None,
            raw_exit_status=result.exit_status,
            raw_exit_code=result.exit_code,
        )
        return ((SPIDER_SEARCH_OBSERVATION_MEDIA_TYPE, observation.to_bytes()),)

    def _observation(
        self,
        *,
        status: str,
        nodes_visited: int,
        certificate_payload_digest: str | None,
        raw_exit_status: str,
        raw_exit_code: int,
    ) -> SpiderSearchObservation:
        return SpiderSearchObservation(
            instance_payload_digest=TARGET_INSTANCE.payload_digest,
            node_limit=self._node_limit,
            nodes_visited=nodes_visited,
            status=status,
            certificate_payload_digest=certificate_payload_digest,
            producer_source_digest=self._configuration.producer_source_digest,
            python_executable_digest=self._configuration.python_executable_digest,
            executor_authority_digest=self._configuration.executor_authority_digest,
            execution_policy_digest=self._configuration.execution_policy_digest,
            worker_identity_digest=self.worker_identity_digest,
            raw_exit_status=raw_exit_status,
            raw_exit_code=raw_exit_code,
            isolation_backend=ISOLATION_BACKEND,
        )


class AdaptiveSpiderChecker:
    """Check search observations and rerun both certificate verifiers."""

    interface_version = "research.checker/1"
    capability = CHECKER_CAPABILITY

    __slots__ = ("_configuration",)

    def __init__(self, configuration: _RuntimeConfiguration) -> None:
        if type(configuration) is not _RuntimeConfiguration:
            raise AdaptiveSpiderExperimentError("adaptive checker configuration changed")
        self._configuration = configuration

    def check(
        self,
        envelope: ResearchNodeEnvelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome:
        if type(envelope) is not ResearchNodeEnvelope:
            raise AdaptiveSpiderExperimentError("adaptive checker envelope has wrong type")
        if type(submission) is not ResearchSubmission:
            raise AdaptiveSpiderExperimentError("adaptive checker submission has wrong type")
        envelope.__post_init__()
        submission.require_for(envelope)
        if not isinstance(resolved_inputs, Mapping) or set(resolved_inputs) != {
            TARGET_INSTANCE.payload_digest
        }:
            raise AdaptiveSpiderExperimentError("adaptive checker inputs changed")
        if resolved_inputs[TARGET_INSTANCE.payload_digest] != TARGET_INSTANCE.to_bytes():
            raise AdaptiveSpiderExperimentError("adaptive checker target bytes changed")
        node_limit = _node_limit_for_worker(
            self._configuration,
            submission.worker_identity_digest,
        )
        if (
            envelope.node_id != _stage_node_id(node_limit)
            or envelope.instruction != _stage_instruction(node_limit)
            or envelope.budget != _stage_budget(node_limit)
            or envelope.tool_policy.sandbox_policy_digest
            != self._configuration.execution_policy_digest
        ):
            raise AdaptiveSpiderExperimentError(
                "adaptive checker envelope differs from its worker stage"
            )
        outputs_by_media: dict[str, ResearchOutputBlob] = {}
        for output in submission.outputs:
            if output.media_type in outputs_by_media:
                return _invalid("adaptive-output-media-duplicate")
            outputs_by_media[output.media_type] = output
        observation_output = outputs_by_media.get(
            SPIDER_SEARCH_OBSERVATION_MEDIA_TYPE
        )
        if observation_output is None:
            return _invalid("adaptive-observation-missing")
        try:
            observation = SpiderSearchObservation.from_bytes(
                observation_output.payload
            )
            self._require_observation(
                observation,
                node_limit=node_limit,
                worker_identity_digest=submission.worker_identity_digest,
            )
        except (TypeError, ValueError):
            return _invalid("adaptive-observation-invalid")

        if observation.status in {
            SPIDER_SEARCH_NODE_LIMIT,
            SPIDER_SEARCH_EXHAUSTED,
        }:
            if len(submission.outputs) != 1:
                return _invalid("adaptive-inconclusive-output-shape")
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.INCONCLUSIVE,
                (observation_output.payload_digest,),
                (
                    "adaptive-node-limit"
                    if observation.status == SPIDER_SEARCH_NODE_LIMIT
                    else "adaptive-exhausted-no-negative-evidence",
                ),
            )

        certificate_output = outputs_by_media.get(CERTIFICATE_MEDIA_TYPE)
        if len(submission.outputs) != 2 or certificate_output is None:
            return _invalid("adaptive-found-output-shape")
        if observation.certificate_payload_digest != certificate_output.payload_digest:
            return _invalid("adaptive-found-certificate-digest")
        try:
            certificate = GracefulLabelingCertificate.from_bytes(
                certificate_output.payload
            )
        except (TypeError, ValueError):
            return _invalid("adaptive-certificate-schema")
        if not _certificate_is_valid(TARGET_INSTANCE, certificate):
            return _invalid("adaptive-certificate-semantic-check")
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
            ("adaptive-observation-and-certificate-double-checked",),
        )

    def _require_observation(
        self,
        observation: SpiderSearchObservation,
        *,
        node_limit: int,
        worker_identity_digest: str,
    ) -> None:
        _require_observation_configuration(
            self._configuration,
            observation,
            node_limit=node_limit,
            worker_identity_digest=worker_identity_digest,
        )


class AdaptiveSpiderResearchAdapter:
    """Drive the 16 -> 256 retry from durable checked observations."""

    interface_version = "research.domain-adapter/1"
    adapter_id = ADAPTER_ID

    __slots__ = ("_configuration", "_statement", "_claim")

    def __init__(
        self,
        configuration: _RuntimeConfiguration,
        *,
        statement: Artifact,
        claim: Claim,
    ) -> None:
        self._configuration = configuration
        self._statement = statement
        self._claim = claim

    @property
    def descriptor_payload(self) -> bytes:
        return self._configuration.descriptor_payload

    @property
    def descriptor_digest(self) -> str:
        return self._configuration.descriptor_digest

    @property
    def root_claim(self) -> Claim:
        return self._claim

    def propose_actions(
        self,
        state: ResearchStateView,
        resolved_observations: Mapping[str, bytes],
    ) -> tuple[ProposedResearchAction, ...]:
        observations = self._require_state_and_observations(
            state,
            resolved_observations,
        )
        completed_strategies = {
            item.strategy_id for item in state.completed_actions
        }
        low_strategy = _stage_strategy_id(LOW_NODE_LIMIT)
        high_strategy = _stage_strategy_id(HIGH_NODE_LIMIT)
        if not completed_strategies:
            return (self._proposal(state, LOW_NODE_LIMIT),)
        if completed_strategies == {low_strategy}:
            low_observation = next(
                (
                    item
                    for item in observations
                    if item.node_limit == LOW_NODE_LIMIT
                ),
                None,
            )
            if (
                low_observation is not None
                and low_observation.status == SPIDER_SEARCH_NODE_LIMIT
                and self._observation_has_checked_assessment(
                    state,
                    low_observation,
                )
            ):
                return (self._proposal(state, HIGH_NODE_LIMIT),)
            return ()
        if completed_strategies == {low_strategy, high_strategy}:
            return ()
        raise AdaptiveSpiderExperimentError(
            "adaptive state has a foreign or out-of-order completed strategy"
        )

    def _observation_has_checked_assessment(
        self,
        state: ResearchStateView,
        observation: SpiderSearchObservation,
    ) -> bool:
        strategy = _stage_strategy_id(observation.node_limit)
        action = next(
            (
                item
                for item in state.completed_actions
                if item.strategy_id == strategy
            ),
            None,
        )
        if action is None:
            return False
        matches = [
            item
            for item in state.assessments
            if item.action_digest == action.action_digest
        ]
        return (
            len(matches) == 1
            and matches[0].kind is ResearchAssessmentKind.INCONCLUSIVE
            and matches[0].subject_claim_digest == self._claim.claim_digest
            and matches[0].check_result_digest is not None
            and matches[0].evidence_artifact_digests == ()
            and matches[0].observation_payload_digests
            == (observation.payload_digest,)
        )

    def derive_delta(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        self._require_state(state)
        if type(attempt) is not CheckedResearchAttempt:
            raise AdaptiveSpiderExperimentError("adaptive attempt has wrong type")
        node_limit = _node_limit_for_worker(
            self._configuration,
            attempt.action.binding.worker_identity_digest,
        )
        expected = self._proposal(state, node_limit)
        if (
            attempt.action.binding != expected.binding
            or attempt.action.envelope != expected.envelope
        ):
            raise AdaptiveSpiderExperimentError(
                "adaptive attempt differs from its selected stage"
            )
        if not isinstance(resolved_inputs, Mapping) or dict(resolved_inputs) != {
            TARGET_INSTANCE.payload_digest: TARGET_INSTANCE.to_bytes()
        }:
            raise AdaptiveSpiderExperimentError("adaptive delta input bytes changed")
        check = attempt.check_result
        if check is None or attempt.submission is None:
            return _empty_delta(attempt)
        outputs = {item.media_type: item for item in attempt.submission.outputs}
        observation_output = outputs.get(SPIDER_SEARCH_OBSERVATION_MEDIA_TYPE)
        if observation_output is None:
            return _empty_delta(attempt)
        try:
            observation = SpiderSearchObservation.from_bytes(
                observation_output.payload
            )
        except (TypeError, ValueError):
            return _empty_delta(attempt)
        _require_observation_configuration(
            self._configuration,
            observation,
            node_limit=node_limit,
            worker_identity_digest=attempt.action.binding.worker_identity_digest,
        )

        if check.verdict is ResearchCheckVerdict.INCONCLUSIVE:
            if (
                check.checked_output_digests != (observation_output.payload_digest,)
                or observation.status
                not in {
                    SPIDER_SEARCH_NODE_LIMIT,
                    SPIDER_SEARCH_EXHAUSTED,
                }
            ):
                raise AdaptiveSpiderExperimentError(
                    "adaptive inconclusive check differs from its observation"
                )
            assessment = ResearchAssessment(
                action_digest=attempt.action.binding.action_digest,
                subject_claim_digest=self._claim.claim_digest,
                check_result_digest=check.check_digest,
                kind=ResearchAssessmentKind.INCONCLUSIVE,
                evidence_artifact_digests=(),
                observation_payload_digests=(observation_output.payload_digest,),
                diagnostic=(
                    "Bounded DFS reached its preregistered node limit; this is "
                    "an adaptive scheduling observation and not negative evidence."
                    if observation.status == SPIDER_SEARCH_NODE_LIMIT
                    else "Bounded DFS exhausted its search order; no negative evidence inferred."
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
        certificate_output = outputs.get(CERTIFICATE_MEDIA_TYPE)
        if certificate_output is None or check.checked_output_digests != tuple(
            sorted(
                (
                    observation_output.payload_digest,
                    certificate_output.payload_digest,
                )
            )
        ):
            raise AdaptiveSpiderExperimentError(
                "adaptive valid check differs from its exact outputs"
            )
        if observation.status != SPIDER_SEARCH_FOUND:
            raise AdaptiveSpiderExperimentError(
                "adaptive valid check lacks a found observation"
            )
        certificate = GracefulLabelingCertificate.from_bytes(
            certificate_output.payload
        )
        if not _certificate_is_valid(TARGET_INSTANCE, certificate):
            raise AdaptiveSpiderExperimentError(
                "adaptive adapter rejected invalid certificate bytes"
            )
        evidence = Artifact(
            payload_digest=certificate_output.payload_digest,
            kind=GRACEFUL_LABELING_ARTIFACT_KIND,
            problem_version=EXPERIMENT_ID,
            domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
            logical_scope=self._claim.logical_scope,
            producer_attempt=attempt.action.binding.action_digest,
            parent_artifact_digests=(self._statement.artifact_digest,),
            declared_trust_requirements={
                "checker_capability": CHECKER_CAPABILITY,
                "independent_checker_required": True,
                "repository_contents_withheld_from_producer": True,
            },
            provenance={
                "action_digest": attempt.action.binding.action_digest,
                "execution_policy_digest": observation.execution_policy_digest,
                "isolation_backend": observation.isolation_backend,
                "producer_source_digest": observation.producer_source_digest,
                "source": "repository-withheld-dfs-output-double-checked",
            },
            media_type=CERTIFICATE_MEDIA_TYPE,
        ).with_digest()
        edge = EvidenceEdge(
            kind="tests",
            parent_claim_digest=self._claim.claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=(evidence.artifact_digest,),
        ).with_digest()
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=self._claim.claim_digest,
            check_result_digest=check.check_digest,
            kind=ResearchAssessmentKind.CHECKED_INSTANCE,
            evidence_artifact_digests=(evidence.artifact_digest,),
            observation_payload_digests=(observation_output.payload_digest,),
            diagnostic=(
                "Repository-withheld producer output accepted by both retained "
                "graceful-labeling verifiers; no universal claim inferred."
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

    def _proposal(
        self,
        state: ResearchStateView,
        node_limit: int,
    ) -> ProposedResearchAction:
        envelope = ResearchNodeEnvelope(
            node_id=_stage_node_id(node_limit),
            frontier_digest=state.frontier_digest,
            target_digest=TARGET_INSTANCE.payload_digest,
            context_digests=(),
            instruction=_stage_instruction(node_limit),
            budget=_stage_budget(node_limit),
            tool_policy=ResearchToolPolicy(
                sandbox_policy_digest=self._configuration.execution_policy_digest,
                allowed_tool_ids=(),
            ),
            network_policy=ResearchNetworkPolicy(),
        )
        binding = ResearchActionBinding(
            node_envelope_digest=envelope.payload_digest,
            adapter_id=self.adapter_id,
            action_kind=ACTION_KIND,
            strategy_id=_stage_strategy_id(node_limit),
            worker_identity_digest=self._configuration.worker_identity(node_limit),
            checker_capability=CHECKER_CAPABILITY,
            checker_identity_digest=self._configuration.checker_identity_digest,
        ).with_digest()
        return ProposedResearchAction(binding, envelope)

    def _require_state_and_observations(
        self,
        state: ResearchStateView,
        resolved_observations: Mapping[str, bytes],
    ) -> tuple[SpiderSearchObservation, ...]:
        self._require_state(state)
        if not isinstance(resolved_observations, Mapping) or set(
            resolved_observations
        ) != set(state.opaque_observation_digests):
            raise AdaptiveSpiderExperimentError(
                "adaptive observation map differs from durable state"
            )
        if (
            resolved_observations.get(self.descriptor_digest)
            != self.descriptor_payload
        ):
            raise AdaptiveSpiderExperimentError(
                "adaptive plan descriptor bytes changed"
            )
        parsed: list[SpiderSearchObservation] = []
        for digest_value, payload in resolved_observations.items():
            if digest_value == self.descriptor_digest:
                continue
            if sha256_digest(payload) != digest_value:
                raise AdaptiveSpiderExperimentError(
                    "adaptive observation bytes differ from their digest"
                )
            observation = SpiderSearchObservation.from_bytes(payload)
            try:
                expected_worker = self._configuration.worker_identity(
                    observation.node_limit
                )
            except AdaptiveSpiderExperimentError as exc:
                raise AdaptiveSpiderExperimentError(
                    "adaptive state contains an observation for an unknown stage"
                ) from exc
            if (
                observation.instance_payload_digest
                != TARGET_INSTANCE.payload_digest
                or observation.producer_source_digest
                != self._configuration.producer_source_digest
                or observation.python_executable_digest
                != self._configuration.python_executable_digest
                or observation.executor_authority_digest
                != self._configuration.executor_authority_digest
                or observation.execution_policy_digest
                != self._configuration.execution_policy_digest
                or observation.worker_identity_digest != expected_worker
                or observation.isolation_backend != ISOLATION_BACKEND
            ):
                raise AdaptiveSpiderExperimentError(
                    "adaptive state contains an observation from another boundary"
                )
            parsed.append(observation)
        if len(parsed) != len({item.node_limit for item in parsed}):
            raise AdaptiveSpiderExperimentError(
                "adaptive state repeats one stage observation"
            )
        completed_limits = {
            node_limit
            for node_limit in NODE_LIMITS
            if _stage_strategy_id(node_limit)
            in {item.strategy_id for item in state.completed_actions}
        }
        if not {item.node_limit for item in parsed}.issubset(completed_limits):
            raise AdaptiveSpiderExperimentError(
                "adaptive observation precedes its completed search action"
            )
        return tuple(sorted(parsed, key=lambda item: item.node_limit))

    def _require_state(self, state: ResearchStateView) -> None:
        if type(state) is not ResearchStateView:
            raise AdaptiveSpiderExperimentError("adaptive state has wrong type")
        state.__post_init__()
        if (
            state.root_question_digest != self._claim.claim_digest
            or self._claim not in state.claims
            or self._statement not in state.artifacts
            or self.descriptor_digest not in state.opaque_observation_digests
            or not 0 <= state.completed_steps <= 2
            or len(state.completed_actions) != state.completed_steps
        ):
            raise AdaptiveSpiderExperimentError(
                "adaptive state differs from its exact seed or step count"
            )
        strategies: dict[str, ResearchActionBinding] = {}
        for action in state.completed_actions:
            prior = strategies.get(action.strategy_id)
            if prior is not None:
                raise AdaptiveSpiderExperimentError(
                    "adaptive state repeats a completed strategy"
                )
            strategies[action.strategy_id] = action
            matching_limits = tuple(
                node_limit
                for node_limit in NODE_LIMITS
                if action.strategy_id == _stage_strategy_id(node_limit)
            )
            if (
                len(matching_limits) != 1
                or action.adapter_id != self.adapter_id
                or action.action_kind != ACTION_KIND
                or action.checker_capability != CHECKER_CAPABILITY
                or action.checker_identity_digest
                != self._configuration.checker_identity_digest
                or action.worker_identity_digest
                != self._configuration.worker_identity(matching_limits[0])
            ):
                raise AdaptiveSpiderExperimentError(
                    "adaptive state contains a foreign completed action"
                )
        expected_strategy_sets = {
            0: set(),
            1: {_stage_strategy_id(LOW_NODE_LIMIT)},
            2: {
                _stage_strategy_id(LOW_NODE_LIMIT),
                _stage_strategy_id(HIGH_NODE_LIMIT),
            },
        }
        if set(strategies) != expected_strategy_sets[state.completed_steps]:
            raise AdaptiveSpiderExperimentError(
                "adaptive completed strategies are not the exact ordered prefix"
            )
        if state.claims != (self._claim,):
            raise AdaptiveSpiderExperimentError(
                "adaptive state contains another research Claim"
            )
        allowed_artifact_digests = {self._statement.artifact_digest}
        if any(
            item.kind != GRACEFUL_LABELING_ARTIFACT_KIND
            for item in state.artifacts
            if item.artifact_digest not in allowed_artifact_digests
        ):
            raise AdaptiveSpiderExperimentError(
                "adaptive state contains another Artifact kind"
            )
        if len(state.artifacts) > 2 or len(state.edges) > 1:
            raise AdaptiveSpiderExperimentError(
                "adaptive state exceeds its singleton evidence shape"
            )
        assessment_actions = [item.action_digest for item in state.assessments]
        if (
            len(assessment_actions) != len(set(assessment_actions))
            or not set(assessment_actions).issubset(
                {item.action_digest for item in state.completed_actions}
            )
            or any(
                item.subject_claim_digest != self._claim.claim_digest
                for item in state.assessments
            )
        ):
            raise AdaptiveSpiderExperimentError(
                "adaptive assessments differ from completed singleton actions"
            )


def prepare_adaptive_rediscovery(
    runtime_root: str | Path,
    store: ContentAddressedStore,
) -> tuple[
    ResearchCampaignSpec,
    ResearchInitialGraph,
    AdaptiveSpiderResearchAdapter,
    _RuntimeConfiguration,
]:
    """Build and persist the exact known-target adaptive campaign seed."""

    if not isinstance(store, ContentAddressedStore):
        raise AdaptiveSpiderExperimentError(
            "adaptive preparation requires a content-addressed store"
        )
    configuration = _build_runtime_configuration(Path(runtime_root))
    scope = ScopeRef(
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        normalized_scope_digest=TARGET_INSTANCE.payload_digest,
        scope_payload=canonical_instance_scope(TARGET_INSTANCE),
    )
    statement_blob = ResearchOutputBlob.capture(
        STATEMENT_MEDIA_TYPE,
        _exact_existence_statement(TARGET_INSTANCE),
    )
    statement = Artifact(
        payload_digest=statement_blob.payload_digest,
        kind=STATEMENT_ARTIFACT_KIND,
        problem_version=EXPERIMENT_ID,
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        logical_scope=scope,
        producer_attempt=_SEED_PRODUCER_ATTEMPT,
        parent_artifact_digests=(),
        declared_trust_requirements={
            "authority_effect": "none",
            "classification": "preregistered-research-question",
        },
        provenance={
            "instance_payload_digest": TARGET_INSTANCE.payload_digest,
            "source": "adaptive-rediscovery-preregistered-seed-v1",
        },
        media_type=STATEMENT_MEDIA_TYPE,
    ).with_digest()
    claim = Claim(
        problem_version=EXPERIMENT_ID,
        kind="existence",
        statement_artifact_digest=statement.artifact_digest,
        logical_scope=scope,
    ).with_digest()
    adapter = AdaptiveSpiderResearchAdapter(
        configuration,
        statement=statement,
        claim=claim,
    )
    for payload, digest_value in (
        (TARGET_INSTANCE.to_bytes(), TARGET_INSTANCE.payload_digest),
        (statement_blob.payload, statement_blob.payload_digest),
        (adapter.descriptor_payload, adapter.descriptor_digest),
    ):
        store.put(payload, expected_id=digest_value)
    initial_graph = ResearchInitialGraph(
        root_question_digest=claim.claim_digest,
        artifacts=(statement,),
        claims=(claim,),
        edges=(),
        assessments=(),
        opaque_observation_digests=(adapter.descriptor_digest,),
    ).with_digest()
    spec = ResearchCampaignSpec(
        root_question_digest=claim.claim_digest,
        initial_state_digest=initial_graph.initial_state_digest,
        initial_frontier_digest=initial_graph.initial_state_digest,
        adapter_id=adapter.adapter_id,
        limits=ResearchCampaignLimits(
            max_steps=3,
            max_failures=3,
            max_wall_time_ms=20_000,
            max_total_output_bytes=32_768,
        ),
    ).with_digest()
    return spec, initial_graph, adapter, configuration


def run_adaptive_rediscovery(
    runtime_root: str | Path,
) -> AdaptiveRediscoveryRun:
    """Run or resume the two-stage repository-withheld calibration."""

    root = _require_runtime_outside_repository(Path(runtime_root))
    root.mkdir(parents=True, exist_ok=True)
    store = FilesystemContentAddressedStore(root / RUNTIME_STORE_NAME)
    spec, initial_graph, adapter, configuration = prepare_adaptive_rediscovery(
        root,
        store,
    )
    workers = {
        node_limit: RepositoryWithheldSpiderWorker(
            configuration,
            store,
            node_limit=node_limit,
        )
        for node_limit in NODE_LIMITS
    }
    checker = AdaptiveSpiderChecker(configuration)
    registry = ResearchComponentRegistry(
        workers={
            configuration.worker_identity(node_limit): worker
            for node_limit, worker in workers.items()
        },
        checkers={configuration.checker_identity_digest: checker},
    )
    with SQLiteLedger(root / RUNTIME_LEDGER_NAME) as ledger:
        result = ResearchCampaignRunner(
            ResearchJournal(ledger, store),
            InProcessResearchExecutor(registry),
        ).run(spec, initial_graph, adapter)
    return AdaptiveRediscoveryRun(
        result,
        tuple((node_limit, workers[node_limit].call_count) for node_limit in NODE_LIMITS),
    )


def build_adaptive_rediscovery_report(
    run: AdaptiveRediscoveryRun,
    runtime_root: str | Path,
) -> dict[str, Any]:
    """Build a deterministic, descriptive report from the just-run state."""

    if type(run) is not AdaptiveRediscoveryRun:
        raise AdaptiveSpiderExperimentError("adaptive report input has wrong type")
    root = _require_runtime_outside_repository(Path(runtime_root))
    store = FilesystemContentAddressedStore(root / RUNTIME_STORE_NAME)
    result = run.campaign
    state = result.state
    descriptor_payloads: list[tuple[str, bytes]] = []
    observations: list[SpiderSearchObservation] = []
    for digest_value in state.opaque_observation_digests:
        payload = store.get(digest_value)
        try:
            observation = SpiderSearchObservation.from_bytes(payload)
        except (TypeError, ValueError):
            descriptor_payloads.append((digest_value, payload))
            continue
        observations.append(observation)
    if len(descriptor_payloads) != 1:
        raise AdaptiveSpiderExperimentError(
            "adaptive report requires exactly one plan descriptor"
        )
    descriptor_digest, descriptor_payload = descriptor_payloads[0]
    descriptor = decode_canonical_object(
        descriptor_payload,
        label="adaptive report plan descriptor",
    )
    if (
        descriptor.get("type") != _DESCRIPTOR_TYPE
        or descriptor.get("schema_version") != 1
        or descriptor.get("experiment_id") != EXPERIMENT_ID
        or descriptor.get("adapter_id") != ADAPTER_ID
        or descriptor.get("target_instance_payload_digest")
        != TARGET_INSTANCE.payload_digest
        or descriptor.get("target_profile") != list(TARGET_PROFILE)
        or descriptor.get("node_limits") != list(NODE_LIMITS)
        or descriptor.get("authority_effect") != "none"
        or descriptor.get("repository_contents_withheld") is not True
        or descriptor.get("production_isolation_receipt_created") is not False
    ):
        raise AdaptiveSpiderExperimentError(
            "adaptive report plan descriptor differs from the experiment"
        )
    observations.sort(key=lambda item: item.node_limit)
    observation_rows = [
        {
            **item.to_dict(),
            "observation_payload_digest": item.payload_digest,
        }
        for item in observations
    ]
    for observation in observations:
        worker_identities = descriptor.get("worker_identities")
        if (
            type(worker_identities) is not dict
            or worker_identities.get(str(observation.node_limit))
            != observation.worker_identity_digest
            or descriptor.get("producer_source_digest")
            != observation.producer_source_digest
            or descriptor.get("python_executable_digest")
            != observation.python_executable_digest
            or descriptor.get("executor_authority_digest")
            != observation.executor_authority_digest
            or descriptor.get("execution_policy_digest")
            != observation.execution_policy_digest
            or descriptor.get("isolation_backend")
            != observation.isolation_backend
        ):
            raise AdaptiveSpiderExperimentError(
                "adaptive report observation differs from the plan descriptor"
            )
    checked_assessments = [
        item
        for item in state.assessments
        if item.kind is ResearchAssessmentKind.CHECKED_INSTANCE
    ]
    inconclusive_assessments = [
        item
        for item in state.assessments
        if item.kind is ResearchAssessmentKind.INCONCLUSIVE
    ]
    certificate_artifacts = [
        item
        for item in state.artifacts
        if item.kind == GRACEFUL_LABELING_ARTIFACT_KIND
    ]
    statement_artifacts = [
        item for item in state.artifacts if item.kind == STATEMENT_ARTIFACT_KIND
    ]
    if len(state.claims) != 1 or len(statement_artifacts) != 1:
        raise AdaptiveSpiderExperimentError(
            "adaptive report lacks its exact root Claim or statement Artifact"
        )
    root_claim = state.claims[0]
    statement = statement_artifacts[0]
    if (
        result.spec.root_question_digest != root_claim.claim_digest
        or root_claim.statement_artifact_digest != statement.artifact_digest
        or store.get(statement.payload_digest)
        != _exact_existence_statement(TARGET_INSTANCE)
    ):
        raise AdaptiveSpiderExperimentError(
            "adaptive report root question differs from the exact statement"
        )
    if len(state.edges) > 1 or len(certificate_artifacts) > 1:
        raise AdaptiveSpiderExperimentError(
            "adaptive report exceeds its singleton evidence shape"
        )
    edge = None if not state.edges else state.edges[0]
    if edge is not None:
        if (
            edge.kind != "tests"
            or edge.parent_claim_digest != root_claim.claim_digest
            or len(edge.evidence_artifact_digests) != 1
            or not certificate_artifacts
            or edge.evidence_artifact_digests
            != (certificate_artifacts[0].artifact_digest,)
        ):
            raise AdaptiveSpiderExperimentError(
                "adaptive report edge does not bind the exact certificate"
            )
    found_observations = [
        item for item in observations if item.status == SPIDER_SEARCH_FOUND
    ]
    if certificate_artifacts:
        evidence_payload = store.get(certificate_artifacts[0].payload_digest)
        certificate = GracefulLabelingCertificate.from_bytes(evidence_payload)
        if (
            len(found_observations) != 1
            or found_observations[0].certificate_payload_digest
            != certificate_artifacts[0].payload_digest
            or not _certificate_is_valid(TARGET_INSTANCE, certificate)
        ):
            raise AdaptiveSpiderExperimentError(
                "adaptive report certificate differs from the found observation"
            )
    action_rows = [
        {
            "action_digest": item.action_digest,
            "checker_identity_digest": item.checker_identity_digest,
            "strategy_id": item.strategy_id,
            "worker_identity_digest": item.worker_identity_digest,
        }
        for item in sorted(
            state.completed_actions,
            key=lambda action: action.strategy_id,
        )
    ]
    exact_observation_shape = (
        len(observations) == 2
        and observations[0].node_limit == LOW_NODE_LIMIT
        and observations[0].status == SPIDER_SEARCH_NODE_LIMIT
        and observations[0].nodes_visited == LOW_NODE_LIMIT
        and observations[1].node_limit == HIGH_NODE_LIMIT
        and observations[1].status == SPIDER_SEARCH_FOUND
        and observations[1].nodes_visited == EXPECTED_FOUND_NODES
    )
    complete = (
        result.terminal.stop_reason is ResearchStopReason.NO_ACTIONS
        and result.terminal.completed_steps == 2
        and result.terminal.failed_steps == 1
        and exact_observation_shape
        and len(state.artifacts) == 2
        and len(state.claims) == 1
        and edge is not None
        and len(checked_assessments) == 1
        and len(inconclusive_assessments) == 1
        and len(certificate_artifacts) == 1
    )
    certificate = None
    if certificate_artifacts:
        evidence = certificate_artifacts[0]
        certificate = {
            "artifact_digest": evidence.artifact_digest,
            "payload_digest": evidence.payload_digest,
        }
    return {
        "adaptive_sequence_completed": complete,
        "ambient_runtime_content_frozen": False,
        "authoritative_status_created": False,
        "authority_effect": "none",
        "actions": action_rows,
        "calibration_target_known": True,
        "campaign_digest": result.spec.campaign_digest,
        "certificate": certificate,
        "checked_singleton_claim_digest": (
            root_claim.claim_digest if checked_assessments else None
        ),
        "checker_identity_digest": descriptor["checker_identity_digest"],
        "closure_created": False,
        "completed_steps": result.terminal.completed_steps,
        "execution_boundary": "linux_landlock_seccomp_subprocess",
        "execution_policy_digest": descriptor["execution_policy_digest"],
        "executor_authority_digest": descriptor["executor_authority_digest"],
        "experiment_id": EXPERIMENT_ID,
        "failed_steps": result.terminal.failed_steps,
        "mathematical_novelty_claimed": False,
        "negative_evidence_created": False,
        "node_limits": list(NODE_LIMITS),
        "observations": observation_rows,
        "originality_claimed": False,
        "production_isolation_receipt_created": False,
        "producer_source_digest": descriptor["producer_source_digest"],
        "python_executable_digest": descriptor["python_executable_digest"],
        "repository_contents_withheld_from_worker": bool(observations)
        and all(item.repository_contents_withheld for item in observations),
        "root_claim_digest": root_claim.claim_digest,
        "schema_version": 1,
        "statement_artifact_digest": statement.artifact_digest,
        "statement_payload_digest": statement.payload_digest,
        "stop_reason": result.terminal.stop_reason.value,
        "target_instance_payload_digest": TARGET_INSTANCE.payload_digest,
        "target_profile": list(TARGET_PROFILE),
        "plan_descriptor_digest": descriptor_digest,
        "tests_edge_digest": None if edge is None else edge.edge_digest,
        "type": _REPORT_TYPE,
        "universal_claim_created": False,
        "verification_paths": ["independent", "primary"],
    }


def render_adaptive_rediscovery_report(
    run: AdaptiveRediscoveryRun,
    runtime_root: str | Path,
) -> bytes:
    return canonical_json_bytes(
        build_adaptive_rediscovery_report(run, runtime_root)
    ) + b"\n"


def _stage_node_id(node_limit: int) -> str:
    if node_limit not in NODE_LIMITS:
        raise AdaptiveSpiderExperimentError("unknown adaptive node-limit stage")
    return f"spider-s2x6-adaptive-{node_limit:06d}"


def _stage_strategy_id(node_limit: int) -> str:
    if node_limit not in NODE_LIMITS:
        raise AdaptiveSpiderExperimentError("unknown adaptive node-limit stage")
    return f"repository-withheld-dfs-node-limit-{node_limit}-v1"


def _stage_instruction(node_limit: int) -> str:
    return (
        "Run the exact repository-withheld deterministic DFS for S(2^6) with "
        f"the preregistered {node_limit}-node limit. Return one canonical search "
        "observation and, only if found, the canonical certificate. A node limit "
        "or exhaustion is not negative evidence."
    )


def _stage_budget(node_limit: int) -> ResearchResourceBudget:
    try:
        wall_time = _STAGE_WALL_TIME_MS[node_limit]
    except KeyError as exc:
        raise AdaptiveSpiderExperimentError(
            "unknown adaptive node-limit stage"
        ) from exc
    return ResearchResourceBudget(
        max_output_blobs=2,
        max_output_blob_bytes=4_096,
        max_total_output_bytes=_NODE_OUTPUT_BYTES,
        max_wall_time_ms=wall_time,
        max_peak_memory_bytes=_NODE_MEMORY_BYTES,
        max_tool_calls=0,
        max_network_requests=0,
    )


def _node_limit_for_worker(
    configuration: _RuntimeConfiguration,
    worker_identity_digest: str,
) -> int:
    for node_limit, identity in configuration.worker_identities:
        if identity == worker_identity_digest:
            return node_limit
    raise AdaptiveSpiderExperimentError(
        "adaptive worker identity is not one preregistered stage"
    )


def _require_observation_configuration(
    configuration: _RuntimeConfiguration,
    observation: SpiderSearchObservation,
    *,
    node_limit: int,
    worker_identity_digest: str,
) -> None:
    if (
        observation.instance_payload_digest != TARGET_INSTANCE.payload_digest
        or observation.node_limit != node_limit
        or observation.producer_source_digest
        != configuration.producer_source_digest
        or observation.python_executable_digest
        != configuration.python_executable_digest
        or observation.executor_authority_digest
        != configuration.executor_authority_digest
        or observation.execution_policy_digest
        != configuration.execution_policy_digest
        or observation.worker_identity_digest != worker_identity_digest
        or observation.isolation_backend != ISOLATION_BACKEND
    ):
        raise AdaptiveSpiderExperimentError(
            "adaptive observation differs from the selected execution boundary"
        )


def _decode_producer_line(payload: bytes, *, label: str) -> dict[str, Any]:
    if type(payload) is not bytes or not payload.endswith(b"\n"):
        raise AdaptiveSpiderExperimentError(f"{label} must end in exactly one LF")
    body = payload[:-1]
    if not body or b"\n" in body or b"\r" in payload:
        raise AdaptiveSpiderExperimentError(f"{label} must contain one record")
    return decode_canonical_object(body, label=label)


def _invalid(reason: str) -> RawResearchCheckOutcome:
    return RawResearchCheckOutcome(
        ResearchCheckVerdict.INVALID_CANDIDATE,
        (),
        (reason,),
    )


def _empty_delta(attempt: CheckedResearchAttempt) -> DerivedResearchDelta:
    check = attempt.check_result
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


__all__ = [
    "ADAPTER_ID",
    "AdaptiveRediscoveryRun",
    "AdaptiveSpiderChecker",
    "AdaptiveSpiderExperimentError",
    "AdaptiveSpiderResearchAdapter",
    "CHECKER_CAPABILITY",
    "EXPECTED_FOUND_NODES",
    "EXPECTED_PRODUCER_SOURCE_DIGEST",
    "HIGH_NODE_LIMIT",
    "LOW_NODE_LIMIT",
    "NODE_LIMITS",
    "RepositoryWithheldSpiderWorker",
    "TARGET_INSTANCE",
    "TARGET_PROFILE",
    "build_adaptive_rediscovery_report",
    "prepare_adaptive_rediscovery",
    "render_adaptive_rediscovery_report",
    "run_adaptive_rediscovery",
]
