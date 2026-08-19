#!/usr/bin/env python3
"""Start or replay the first structured universal-spider research workspace.

This runner is intentionally a PREAPPROVAL research harness, not a ProofGraph
campaign activation.  It retains open-ended worker outputs, creates immutable
claim/route records, and proves that every displayed route remains unresolved.
Only a later validated, policy-eligible closure may change claim status.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import stat
import tempfile
from typing import Any, Iterable

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.graph import ClaimGraph, EvidenceEdgeKind
from proofgraph.ledger import SQLiteLedger
from proofgraph.models import (
    Artifact,
    Claim,
    ClaimStatus,
    CoverageObligation,
    EvidenceEdge,
    ScopeRef,
)
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchNodeTelemetry,
    ResearchResourceBudget,
    ResearchSubmission,
    ResearchToolPolicy,
    ResearchTranscript,
    wrap_worker_outputs,
)
from proofgraph.storage import FilesystemStorage
from proofgraph_spider_universal import (
    DISCOVERY_SUBMISSION_ARTIFACT_KIND,
    DOMAIN_PACK_AND_VERSION,
    RESEARCH_STATEMENT_ARTIFACT_KIND,
    DiscoverySubmission,
    ResearchStatement,
    UniversalRootScope,
    default_universal_discovery_blueprint,
    hub_zero_conditional_reduction_statement,
    hub_zero_five_arm_statement,
    safe_zone_assembly_statement,
    universal_root_statement,
)
from proofgraph_spider_universal.scopes import DiscoveryScope, HubZeroFiveArmScope


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
SOURCE_SEED_PATH = (
    REPOSITORY_ROOT / "problems" / "spider_six_arm_universal" / "frontier.seed.json"
)
HUB_ZERO_NOTE_PATH = REPOSITORY_ROOT / "spider_universal_lean_pack" / "RESEARCH_NODE.md"
HUB_ZERO_ATTACHMENT_PATHS = (
    REPOSITORY_ROOT
    / "spider_universal_lean_pack"
    / "lean"
    / "ProofGraphSpiderUniversal"
    / "HubZeroReduction.lean",
    REPOSITORY_ROOT
    / "spider_universal_lean_pack"
    / "lean"
    / "ProofGraphSpiderUniversal"
    / "UniformTwoRoute.lean",
    REPOSITORY_ROOT
    / "spider_universal_lean_pack"
    / "lean"
    / "ProofGraphSpiderUniversal"
    / "Audit.lean",
)

CAMPAIGN_ID = "spider-six-arm-universal-first-structured-discovery"
PROBLEM_VERSION = "spider-six-arm-universal-research-preapproval-v1"
SNAPSHOT_PROFILE = "proofgraph.spiders.universal.research-campaign-snapshot/1"
TRANSCRIPT_PRODUCER_PREFIX = "research-transcript:"


@dataclass(frozen=True, slots=True)
class UniversalResearchCampaignResult:
    """Stable identifiers returned by one idempotent research replay."""

    workspace_root: Path
    snapshot_digest: str
    snapshot: dict[str, Any]


def _scope_ref(scope: DiscoveryScope) -> ScopeRef:
    scope.__post_init__()
    return ScopeRef(
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        normalized_scope_digest=scope.payload_digest,
        scope_payload=scope.to_dict(),
    )


def _append_model(
    ledger: SQLiteLedger,
    kind: str,
    model: object,
    *,
    identity_field: str | None = None,
    expected_id: str | None = None,
) -> str:
    to_dict = getattr(model, "to_dict", None)
    if not callable(to_dict):
        raise TypeError(f"{kind} model does not expose to_dict()")
    payload = canonical_json_bytes(to_dict())
    record = ledger.append_record(
        kind,
        payload,
        identity_field=identity_field,
        expected_id=expected_id,
    )
    return record.content_id


def _statement_artifact(
    *,
    statement: ResearchStatement,
    scope: DiscoveryScope,
    storage: FilesystemStorage,
    producer: str,
) -> Artifact:
    payload = statement.to_bytes()
    payload_digest = storage.put(payload)
    if payload_digest != statement.payload_digest:
        raise RuntimeError("research statement payload identity drifted")
    return Artifact(
        payload_digest=payload_digest,
        kind=RESEARCH_STATEMENT_ARTIFACT_KIND,
        problem_version=PROBLEM_VERSION,
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        logical_scope=_scope_ref(scope),
        producer_attempt=producer,
        parent_artifact_digests=(),
        declared_trust_requirements={
            "authority": False,
            "classification": "source-statement-only",
            "validation_required_before_use": True,
        },
        provenance={
            "campaign_id": CAMPAIGN_ID,
            "source_statement_digest": statement.payload_digest,
            "source_state": "preapproval-unresolved",
        },
        media_type="application/vnd.proofgraph.spider-research-statement+json",
    ).with_digest()


def _submission_artifact(
    *,
    submission: DiscoverySubmission,
    scope: DiscoveryScope,
    storage: FilesystemStorage,
    transcript_entry_digest: str,
    output_blob_digests: tuple[str, ...],
) -> Artifact:
    payload = submission.to_bytes()
    payload_digest = storage.put(payload)
    if payload_digest != submission.payload_digest:
        raise RuntimeError("discovery submission payload identity drifted")
    return Artifact(
        payload_digest=payload_digest,
        kind=DISCOVERY_SUBMISSION_ARTIFACT_KIND,
        problem_version=PROBLEM_VERSION,
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        logical_scope=_scope_ref(scope),
        producer_attempt=f"{TRANSCRIPT_PRODUCER_PREFIX}{transcript_entry_digest}",
        parent_artifact_digests=(),
        declared_trust_requirements={
            "authority": False,
            "classification": "untrusted-open-ended-research-output",
            "promotion_requires_separate_validation": True,
        },
        provenance={
            "campaign_id": CAMPAIGN_ID,
            "output_blob_digests": list(output_blob_digests),
            "research_transcript_entry_digest": transcript_entry_digest,
            "submission_payload_digest": submission.payload_digest,
        },
        media_type="application/vnd.proofgraph.spider-discovery-submission+json",
    ).with_digest()


def _append_artifact(ledger: SQLiteLedger, artifact: Artifact) -> None:
    artifact.require_valid_digest()
    _append_model(
        ledger,
        "Artifact",
        artifact,
        identity_field="artifact_digest",
        expected_id=artifact.artifact_digest,
    )


def _append_claim(ledger: SQLiteLedger, claim: Claim) -> None:
    claim.require_valid_digest()
    _append_model(
        ledger,
        "Claim",
        claim,
        identity_field="claim_digest",
        expected_id=claim.claim_digest,
    )


def _append_edge(ledger: SQLiteLedger, edge: EvidenceEdge) -> None:
    edge.require_valid_digest()
    _append_model(
        ledger,
        "EvidenceEdge",
        edge,
        identity_field="edge_digest",
        expected_id=edge.edge_digest,
    )


def _bounded_regular_bytes(
    path: Path,
    *,
    maximum: int,
    require_canonical_json: bool = False,
) -> bytes:
    if type(path) is not type(Path()):
        raise TypeError("research source paths must be exact platform Path values")
    metadata = path.lstat()
    if path.is_symlink() or not path.is_file() or metadata.st_size > maximum:
        raise ValueError(f"research source is not a bounded regular file: {path}")
    payload = path.read_bytes()
    if not 0 < len(payload) <= maximum:
        raise ValueError(f"research source is outside its byte boundary: {path}")
    if require_canonical_json:
        try:
            decoded = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"research source is not JSON: {path}") from exc
        if canonical_json_bytes(decoded) != payload:
            raise ValueError(f"research JSON source is not canonical: {path}")
    return payload


def _require_managed_workspace_paths(workspace_root: Path) -> None:
    """Reject redirects and special files at every campaign-owned child path."""

    resolved_root = workspace_root.resolve(strict=True)
    managed = (
        (workspace_root / "content", "directory"),
        (workspace_root / "research.sqlite3", "file"),
        (workspace_root / "research.sqlite3-wal", "file"),
        (workspace_root / "research.sqlite3-shm", "file"),
        (workspace_root / "research.sqlite3-journal", "file"),
        (workspace_root / "campaign.snapshot.json", "file"),
    )
    for path, expected_type in managed:
        if path.parent.resolve(strict=True) != resolved_root:
            raise ValueError("managed research path escapes its workspace")
        if path.is_symlink():
            raise ValueError(f"managed research path must not be a symlink: {path}")
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            continue
        if expected_type == "directory":
            if not stat.S_ISDIR(mode):
                raise ValueError(f"managed research path must be a directory: {path}")
        elif not stat.S_ISREG(mode):
            raise ValueError(f"managed research path must be a regular file: {path}")


def _preflight_existing_ledger(
    ledger_path: Path,
    *,
    replay_input_bytes: bytes,
    replay_input_digest: str,
) -> None:
    """Bind crash recovery to the first replay configuration before writes."""

    if not ledger_path.exists():
        return
    with SQLiteLedger(ledger_path) as ledger:
        ledger.validate_integrity()
        records = ledger.records()
        if not records:
            return
        bindings = ledger.records(kind="UniversalResearchCampaignInput")
        if (
            len(bindings) != 1
            or bindings[0].content_id != replay_input_digest
            or bindings[0].canonical_bytes != replay_input_bytes
        ):
            raise RuntimeError(
                "existing research ledger differs from the exact replay inputs"
            )


def _publish_snapshot_atomically(snapshot_path: Path, payload: bytes) -> None:
    """Publish a complete derived snapshot or leave the destination absent."""

    descriptor, temporary_name = tempfile.mkstemp(
        prefix=".campaign.snapshot.",
        suffix=".tmp",
        dir=snapshot_path.parent,
    )
    temporary_path = Path(temporary_name)
    try:
        view = memoryview(payload)
        written = 0
        while written < len(view):
            count = os.write(descriptor, view[written:])
            if count <= 0:
                raise OSError("snapshot staging write made no progress")
            written += count
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = -1
        try:
            os.link(temporary_path, snapshot_path, follow_symlinks=False)
        except FileExistsError:
            if snapshot_path.is_symlink() or snapshot_path.read_bytes() != payload:
                raise RuntimeError("concurrent research snapshot differs from exact replay")
        directory_fd = os.open(
            snapshot_path.parent,
            os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC,
        )
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            temporary_path.unlink()
        except FileNotFoundError:
            pass


def _sorted_digests(values: Iterable[str]) -> tuple[str, ...]:
    result = tuple(sorted(values))
    if len(result) != len(set(result)):
        raise ValueError("research output digests must be unique")
    return result


@dataclass(frozen=True, slots=True)
class _ResearchNodeSource:
    node_id: str
    target_digest: str
    target_scope: DiscoveryScope
    instruction: str
    output_paths: tuple[Path, ...]
    output_media_types: tuple[str, ...]
    intended_relation: str
    dependency_digests: tuple[str, ...]
    focus: str

    def __post_init__(self) -> None:
        if not self.node_id or len(self.output_paths) != len(self.output_media_types):
            raise ValueError("research node source is incomplete")
        if not self.output_paths:
            raise ValueError("research node source requires at least one opaque output")
        self.target_scope.__post_init__()


def _worker_identity_bytes(node_id: str) -> bytes:
    return canonical_json_bytes(
        {
            "authority": False,
            "identity_profile": "proofgraph.research.orchestrated-subagent-import/1",
            "node_id": node_id,
            "provider_identity_disclosed": False,
            "schema_version": 1,
            "worker_class": "open-ended-llm-research-worker",
        }
    )


def _append_payload(
    ledger: SQLiteLedger,
    kind: str,
    payload: bytes,
    *,
    expected_id: str | None = None,
) -> str:
    return ledger.append_record(kind, payload, expected_id=expected_id).content_id


def _require_exact_campaign_records(
    ledger: SQLiteLedger,
    expected_records: Iterable[tuple[str, str]],
) -> None:
    """Reject ledger contamination while still permitting idempotent recovery.

    The campaign is deterministic, so after materialization its complete ledger
    topology is known exactly.  Comparing kind/identity pairs prevents an old
    snapshot from hiding injected claims, activations, validations, or other
    records.  A crash-recovery replay may begin with any honest subset; the
    idempotent append operations fill that subset before this final check.
    """

    expected = tuple(sorted(expected_records))
    if len(expected) != len(set(expected)):
        raise RuntimeError("campaign construction produced duplicate record identities")
    actual = tuple(sorted((record.kind, record.content_id) for record in ledger.records()))
    if actual != expected:
        expected_set = set(expected)
        actual_set = set(actual)
        unexpected = sorted(actual_set - expected_set)
        missing = sorted(expected_set - actual_set)
        raise RuntimeError(
            "research ledger differs from the exact campaign record set "
            f"(unexpected={unexpected!r}, missing={missing!r})"
        )


def _research_node_sources(
    *,
    safe_zone_followup_path: Path | None,
    hub_zero_followup_path: Path | None,
) -> tuple[_ResearchNodeSource, ...]:
    root_scope = UniversalRootScope()
    hub_scope = HubZeroFiveArmScope()
    safe_statement = safe_zone_assembly_statement()
    conditional_statement = hub_zero_conditional_reduction_statement()
    hub_statement = hub_zero_five_arm_statement()
    nodes: list[_ResearchNodeSource] = [
        _ResearchNodeSource(
            node_id="hub-zero-reduction-formalization",
            target_digest=conditional_statement.payload_digest,
            target_scope=root_scope,
            instruction=(
                "Research the Dumitru--Nacu hub-zero five-arm reduction for the exact "
                "six-arm >=2 scope. Formalize what is justified, expose every missing "
                "obligation, and retain source notes and proof artifacts without claiming "
                "authority. Reason and use tools freely within the declared node budget."
            ),
            output_paths=(HUB_ZERO_NOTE_PATH, *HUB_ZERO_ATTACHMENT_PATHS),
            output_media_types=(
                "text/markdown; charset=utf-8",
                "text/x-lean; charset=utf-8",
                "text/x-lean; charset=utf-8",
                "text/x-lean; charset=utf-8",
            ),
            intended_relation="candidate formalization of the conditional reduction route",
            dependency_digests=_sorted_digests(
                (
                    hub_statement.payload_digest,
                    safe_statement.payload_digest,
                    conditional_statement.payload_digest,
                )
            ),
            focus="safe-zone",
        )
    ]
    if safe_zone_followup_path is not None:
        nodes.append(
            _ResearchNodeSource(
                node_id="safe-zone-obligation-followup",
                target_digest=safe_statement.payload_digest,
                target_scope=root_scope,
                instruction=(
                    "Attack the exact SafeZoneAssemblyObligation independently. Seek a proof, "
                    "missing hypothesis, counterexample, or a sharper reusable lemma boundary. "
                    "Return any useful files as opaque research output; do not claim proof status."
                ),
                output_paths=(safe_zone_followup_path,),
                output_media_types=("text/markdown; charset=utf-8",),
                intended_relation="tests and refines the safe-zone assembly obligation",
                dependency_digests=(safe_statement.payload_digest,),
                focus="safe-zone",
            )
        )
    if hub_zero_followup_path is not None:
        nodes.append(
            _ResearchNodeSource(
                node_id="five-arm-hub-zero-premise-followup",
                target_digest=hub_statement.payload_digest,
                target_scope=hub_scope,
                instruction=(
                    "Explore the exact five-arm hub-zero premise freely. Seek constructions, "
                    "reductions, obstructions, bounded counterexamples, or a sharper frontier. "
                    "Retain honest bounds and next subclaims; do not infer universal authority."
                ),
                output_paths=(hub_zero_followup_path,),
                output_media_types=("text/markdown; charset=utf-8",),
                intended_relation="tests and refines the five-arm hub-zero premise",
                dependency_digests=(hub_statement.payload_digest,),
                focus="hub-zero",
            )
        )
    return tuple(nodes)


def _unresolved_graph(
    *,
    ledger: SQLiteLedger,
    root_artifact: Artifact,
    hub_artifact: Artifact,
    safe_zone_artifact: Artifact,
    conditional_artifact: Artifact,
    formalization_artifact: Artifact,
    safe_zone_research_artifacts: tuple[Artifact, ...],
    hub_research_artifacts: tuple[Artifact, ...],
) -> tuple[Claim, Claim, Claim, EvidenceEdge, tuple[EvidenceEdge, ...], str]:
    root_scope = _scope_ref(UniversalRootScope())
    hub_scope = _scope_ref(HubZeroFiveArmScope())
    root = Claim(
        problem_version=PROBLEM_VERSION,
        kind="universal-six-arm-gracefulness",
        statement_artifact_digest=root_artifact.artifact_digest,
        logical_scope=root_scope,
    ).with_digest()
    hub = Claim(
        problem_version=PROBLEM_VERSION,
        kind="hub-zero-five-arm-premise",
        statement_artifact_digest=hub_artifact.artifact_digest,
        logical_scope=hub_scope,
    ).with_digest()
    safe_zone = Claim(
        problem_version=PROBLEM_VERSION,
        kind="safe-zone-assembly-obligation",
        statement_artifact_digest=safe_zone_artifact.artifact_digest,
        logical_scope=root_scope,
    ).with_digest()
    for claim in (root, hub, safe_zone):
        _append_claim(ledger, claim)

    coverage = CoverageObligation(
        parent_scope=root_scope,
        child_scopes=(hub_scope, root_scope),
        relation="hub-zero-five-arm-plus-safe-zone-assembly-implies-universal-root",
    )
    coverage_digest = _append_model(ledger, "CoverageObligation", coverage)
    formalizes = EvidenceEdge(
        kind=EvidenceEdgeKind.FORMALIZES.value,
        parent_claim_digest=root.claim_digest,
        child_claim_digests=(hub.claim_digest, safe_zone.claim_digest),
        evidence_artifact_digests=(formalization_artifact.artifact_digest,),
        assembly_artifact_digest=conditional_artifact.artifact_digest,
        coverage_obligation_digest=coverage_digest,
    ).with_digest()
    tests_edges: list[EvidenceEdge] = []
    if safe_zone_research_artifacts:
        tests_edges.append(
            EvidenceEdge(
                kind=EvidenceEdgeKind.TESTS.value,
                parent_claim_digest=safe_zone.claim_digest,
                child_claim_digests=(),
                evidence_artifact_digests=tuple(
                    sorted(item.artifact_digest for item in safe_zone_research_artifacts)
                ),
            ).with_digest()
        )
    if hub_research_artifacts:
        tests_edges.append(
            EvidenceEdge(
                kind=EvidenceEdgeKind.TESTS.value,
                parent_claim_digest=hub.claim_digest,
                child_claim_digests=(),
                evidence_artifact_digests=tuple(
                    sorted(item.artifact_digest for item in hub_research_artifacts)
                ),
            ).with_digest()
        )
    for edge in (formalizes, *tests_edges):
        _append_edge(ledger, edge)

    graph = ClaimGraph((root, hub, safe_zone), (formalizes, *tests_edges))
    root_result = graph.structural_closure(
        claim_digest=root.claim_digest,
        supporting_edge_digest=formalizes.edge_digest,
        requested_status=ClaimStatus.PROVED,
        child_statuses={},
        evidence_valid=False,
        assembly_valid=False,
        coverage_valid=False,
    )
    tests_results = tuple(
        graph.structural_closure(
            claim_digest=edge.parent_claim_digest,
            supporting_edge_digest=edge.edge_digest,
            requested_status=ClaimStatus.PROVED,
            child_statuses={},
            evidence_valid=False,
            assembly_valid=False,
            coverage_valid=False,
        )
        for edge in tests_edges
    )
    if root_result.eligible or any(item.eligible for item in tests_results):
        raise RuntimeError("research-only graph unexpectedly became closable")
    return root, hub, safe_zone, formalizes, tuple(tests_edges), coverage_digest


def start_universal_spider_research_campaign(
    workspace_root: Path,
    *,
    safe_zone_followup_path: Path | None = None,
    hub_zero_followup_path: Path | None = None,
) -> UniversalResearchCampaignResult:
    """Retain exact research outputs and materialize an unresolved claim graph.

    The supplied follow-up files are treated as opaque, untrusted worker
    outputs.  This function does not execute those workers and therefore marks
    resource telemetry as an unmeasured external import.  Repeating the exact
    invocation is idempotent; changing inputs in an existing workspace fails
    rather than rewriting its snapshot.
    """

    if type(workspace_root) is not type(Path()):
        raise TypeError("workspace_root must be an exact platform Path")
    for followup in (safe_zone_followup_path, hub_zero_followup_path):
        if followup is not None and type(followup) is not type(Path()):
            raise TypeError("follow-up paths must be exact platform Path values")
    if workspace_root.exists() and workspace_root.is_symlink():
        raise ValueError("research workspace must not be a symlink")
    workspace_root.mkdir(parents=True, exist_ok=True)
    if not workspace_root.is_dir():
        raise ValueError("research workspace is not a directory")
    _require_managed_workspace_paths(workspace_root)
    storage_path = workspace_root / "content"
    ledger_path = workspace_root / "research.sqlite3"
    snapshot_path = workspace_root / "campaign.snapshot.json"

    seed_bytes = _bounded_regular_bytes(
        SOURCE_SEED_PATH,
        maximum=1024 * 1024,
        require_canonical_json=True,
    )
    seed_digest = sha256_digest(seed_bytes)
    blueprint = default_universal_discovery_blueprint()
    if seed_digest != blueprint.frontier_seed_digest:
        raise RuntimeError("universal frontier seed and discovery blueprint differ")

    nodes = _research_node_sources(
        safe_zone_followup_path=safe_zone_followup_path,
        hub_zero_followup_path=hub_zero_followup_path,
    )
    captured_outputs_by_node = tuple(
        tuple(
            (
                media_type,
                _bounded_regular_bytes(path, maximum=1024 * 1024),
            )
            for path, media_type in zip(
                source.output_paths,
                source.output_media_types,
                strict=True,
            )
        )
        for source in nodes
    )
    sandbox_policy_bytes = canonical_json_bytes(
        {
            "authority": False,
            "declared_limits_enforced": False,
            "enforcement_receipt_present": False,
            "policy_profile": "proofgraph.research.declared-orchestrated-boundary/1",
            "worker_capabilities_reconstructed_completely": False,
            "schema_version": 1,
            "status": "historical-subagent-output-import-not-production-execution",
        }
    )
    sandbox_policy_digest = sha256_digest(sandbox_policy_bytes)
    tool_policy = ResearchToolPolicy(
        sandbox_policy_digest=sandbox_policy_digest,
        allowed_tool_ids=(
            "compiler",
            "filesystem-read",
            "lean",
            "python",
            "shell",
            "web",
        ),
    )
    network_policy = ResearchNetworkPolicy(
        mode="allowlist",
        allowed_hosts=(
            "arxiv.org",
            "github.com",
            "msp.org",
            "onlinelibrary.wiley.com",
            "www.researchgate.net",
        ),
    )
    budget = ResearchResourceBudget(
        max_output_blobs=8,
        max_output_blob_bytes=1024 * 1024,
        max_total_output_bytes=4 * 1024 * 1024,
        max_wall_time_ms=6 * 60 * 60 * 1000,
        max_peak_memory_bytes=64 * 1024 * 1024 * 1024,
        max_tool_calls=10_000,
        max_network_requests=1_000,
    )
    root_statement = universal_root_statement()
    hub_statement = hub_zero_five_arm_statement()
    safe_statement = safe_zone_assembly_statement()
    conditional_statement = hub_zero_conditional_reduction_statement()
    base_context = _sorted_digests(
        (
            blueprint.payload_digest,
            seed_digest,
            root_statement.payload_digest,
            hub_statement.payload_digest,
            safe_statement.payload_digest,
            conditional_statement.payload_digest,
        )
    )
    replay_input_bytes = canonical_json_bytes(
        {
            "blueprint_digest": blueprint.payload_digest,
            "campaign_id": CAMPAIGN_ID,
            "campaign_seed_digest": seed_digest,
            "dependency_policy": "explicit-node-dependencies-only/1",
            "domain_projection_profile": "primary-markdown-trimmed-utf8/1",
            "materialization_profile": "proofgraph.spiders.universal.research-materialization/1",
            "network_policy": network_policy.to_dict(),
            "nodes": [
                {
                    "context_digests": list(base_context),
                    "dependency_digests": list(source.dependency_digests),
                    "focus": source.focus,
                    "instruction": source.instruction,
                    "intended_relation": source.intended_relation,
                    "node_id": source.node_id,
                    "output_media_types": list(source.output_media_types),
                    "output_payload_digests": [
                        sha256_digest(payload) for _, payload in outputs
                    ],
                    "target_scope": source.target_scope.to_dict(),
                    "target_digest": source.target_digest,
                    "worker_identity_digest": sha256_digest(
                        _worker_identity_bytes(source.node_id)
                    ),
                }
                for source, outputs in zip(
                    nodes, captured_outputs_by_node, strict=True
                )
            ],
            "problem_version": PROBLEM_VERSION,
            "research_budget": budget.to_dict(),
            "replay_input_profile": "proofgraph.spiders.universal.research-inputs/1",
            "runner_implementation_digest": sha256_digest(
                _bounded_regular_bytes(Path(__file__).resolve(), maximum=1024 * 1024)
            ),
            "sandbox_policy_digest": sandbox_policy_digest,
            "schema_version": 1,
            "snapshot_profile": SNAPSHOT_PROFILE,
            "tool_policy": tool_policy.to_dict(),
            "transcript_producer_prefix": TRANSCRIPT_PRODUCER_PREFIX,
        }
    )
    replay_input_digest = sha256_digest(replay_input_bytes)
    if snapshot_path.is_symlink():
        raise RuntimeError("existing research snapshot is a symlink")
    if snapshot_path.exists():
        if not snapshot_path.is_file():
            raise RuntimeError("existing research snapshot is not a regular file")
        existing_snapshot_bytes = snapshot_path.read_bytes()
        try:
            existing_snapshot = json.loads(existing_snapshot_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RuntimeError("existing research snapshot is not JSON") from exc
        if canonical_json_bytes(existing_snapshot) != existing_snapshot_bytes:
            raise RuntimeError("existing research snapshot is not canonical")
        if existing_snapshot.get("replay_input_digest") != replay_input_digest:
            raise RuntimeError("existing research snapshot differs from exact replay inputs")

    # Validate the complete external-output-to-domain projection before
    # creating a ledger or CAS.  Opaque bytes are retained exactly in the
    # generic ResearchSubmission, but this domain's routing summary must be
    # trimmed UTF-8 Markdown within its stricter body cap.  A malformed worker
    # output must leave no partial durable history.
    preflight_domain_submissions: list[DiscoverySubmission] = []
    for source, raw_outputs in zip(nodes, captured_outputs_by_node, strict=True):
        body = raw_outputs[0][1].decode("utf-8", errors="strict").strip()
        if not body:
            raise ValueError("primary Markdown research output is empty after trimming")
        output_digests = tuple(sha256_digest(payload) for _, payload in raw_outputs)
        preflight_domain_submissions.append(
            DiscoverySubmission(
                campaign_seed_digest=seed_digest,
                frontier_snapshot_digest=blueprint.payload_digest,
                submission_body=body,
                attachment_payload_digests=_sorted_digests(output_digests),
                target_scope_hint=source.target_scope,
            )
        )
    _preflight_existing_ledger(
        ledger_path,
        replay_input_bytes=replay_input_bytes,
        replay_input_digest=replay_input_digest,
    )
    storage = FilesystemStorage(storage_path)

    with SQLiteLedger(ledger_path) as ledger:
        _append_payload(
            ledger,
            "UniversalResearchCampaignInput",
            replay_input_bytes,
            expected_id=replay_input_digest,
        )
        _append_payload(
            ledger,
            "UniversalCampaignSeed",
            seed_bytes,
            expected_id=seed_digest,
        )
        _append_payload(
            ledger,
            "UniversalDiscoveryBlueprint",
            blueprint.to_bytes(),
            expected_id=blueprint.payload_digest,
        )
        _append_payload(
            ledger,
            "ResearchSandboxPolicy",
            sandbox_policy_bytes,
            expected_id=sha256_digest(sandbox_policy_bytes),
        )

        transcript = ResearchTranscript(CAMPAIGN_ID)
        submissions: list[ResearchSubmission] = []
        node_rows: list[dict[str, Any]] = []
        output_digests_by_node: list[tuple[str, ...]] = []
        for source, raw_outputs in zip(
            nodes, captured_outputs_by_node, strict=True
        ):
            worker_identity = _worker_identity_bytes(source.node_id)
            worker_identity_digest = _append_payload(
                ledger,
                "ResearchWorkerIdentity",
                worker_identity,
                expected_id=sha256_digest(worker_identity),
            )
            envelope = ResearchNodeEnvelope(
                node_id=source.node_id,
                frontier_digest=blueprint.payload_digest,
                target_digest=source.target_digest,
                # These historical worker runs were independent.  Transcript
                # order records import order; it must not fabricate context
                # that was never supplied to a worker.
                context_digests=base_context,
                instruction=source.instruction,
                budget=budget,
                tool_policy=tool_policy,
                network_policy=network_policy,
            )
            if any(len(payload) > budget.max_output_blob_bytes for _, payload in raw_outputs):
                raise ValueError("captured research output exceeds the node byte budget")
            dependencies = source.dependency_digests
            submission = wrap_worker_outputs(
                envelope,
                worker_identity_digest,
                raw_outputs,
                claimed_scope_digest=source.target_scope.payload_digest,
                intended_relation=source.intended_relation,
                dependency_digests=dependencies,
            )
            telemetry = ResearchNodeTelemetry(
                node_envelope_digest=envelope.payload_digest,
                worker_identity_digest=worker_identity_digest,
                outcome="submitted",
                submission_digest=submission.payload_digest,
                diagnostic=(
                    "Imported from an orchestrated open research node; exact output bytes are "
                    "retained, but executor-issued resource counters were unavailable."
                ),
                measurement_state="unmeasured_external_import",
                wall_time_ms=None,
                peak_memory_bytes=None,
                tool_calls=None,
                network_requests=None,
            )
            transcript = transcript.append(envelope, submission, telemetry)
            _append_payload(
                ledger,
                "ResearchNodeEnvelope",
                envelope.to_bytes(),
                expected_id=envelope.payload_digest,
            )
            _append_payload(
                ledger,
                "ResearchSubmission",
                submission.to_bytes(),
                expected_id=submission.payload_digest,
            )
            _append_payload(
                ledger,
                "ResearchNodeTelemetry",
                telemetry.to_bytes(),
                expected_id=telemetry.payload_digest,
            )
            output_digests = tuple(item.payload_digest for item in submission.outputs)
            for output in submission.outputs:
                storage.put(output.payload, expected_id=output.payload_digest)
            submissions.append(submission)
            output_digests_by_node.append(output_digests)
            node_rows.append(
                {
                    "envelope_digest": envelope.payload_digest,
                    "focus": source.focus,
                    "measurement_state": telemetry.measurement_state,
                    "node_id": source.node_id,
                    "output_blob_digests": list(output_digests),
                    "submission_digest": submission.payload_digest,
                    "target_digest": source.target_digest,
                    "telemetry_digest": telemetry.payload_digest,
                    "worker_identity_digest": worker_identity_digest,
                }
            )

        _append_payload(
            ledger,
            "ResearchTranscript",
            transcript.to_bytes(),
            expected_id=transcript.payload_digest,
        )
        transcript_entry_digests = tuple(
            _append_payload(
                ledger,
                "ResearchTranscriptEntry",
                payload,
                expected_id=sha256_digest(payload),
            )
            for payload in transcript.export_records()
        )

        domain_submissions: list[DiscoverySubmission] = []
        submission_artifacts: list[Artifact] = []
        for index, (source, research_submission, output_digests, domain_submission) in enumerate(
            zip(
                nodes,
                submissions,
                output_digests_by_node,
                preflight_domain_submissions,
                strict=True,
            )
        ):
            artifact = _submission_artifact(
                submission=domain_submission,
                scope=source.target_scope,
                storage=storage,
                transcript_entry_digest=transcript_entry_digests[index],
                output_blob_digests=output_digests,
            )
            _append_artifact(ledger, artifact)
            domain_submissions.append(domain_submission)
            submission_artifacts.append(artifact)
            node_rows[index]["discovery_artifact_digest"] = artifact.artifact_digest
            node_rows[index]["discovery_submission_digest"] = domain_submission.payload_digest
            node_rows[index]["transcript_entry_digest"] = transcript_entry_digests[index]

        statement_producer = f"source-blueprint:{blueprint.payload_digest}"
        statement_specs = (
            (root_statement, UniversalRootScope()),
            (hub_statement, HubZeroFiveArmScope()),
            (safe_statement, UniversalRootScope()),
            (conditional_statement, UniversalRootScope()),
        )
        statement_artifacts = tuple(
            _statement_artifact(
                statement=statement,
                scope=scope,
                storage=storage,
                producer=statement_producer,
            )
            for statement, scope in statement_specs
        )
        for artifact in statement_artifacts:
            _append_artifact(ledger, artifact)

        safe_research = tuple(
            artifact
            for source, artifact in zip(nodes, submission_artifacts, strict=True)
            if source.focus == "safe-zone"
        )
        hub_research = tuple(
            artifact
            for source, artifact in zip(nodes, submission_artifacts, strict=True)
            if source.focus == "hub-zero"
        )
        root, hub, safe_zone, formalizes, tests_edges, coverage_digest = _unresolved_graph(
            ledger=ledger,
            root_artifact=statement_artifacts[0],
            hub_artifact=statement_artifacts[1],
            safe_zone_artifact=statement_artifacts[2],
            conditional_artifact=statement_artifacts[3],
            formalization_artifact=submission_artifacts[0],
            safe_zone_research_artifacts=safe_research,
            hub_research_artifacts=hub_research,
        )

        if ledger.records(kind="ClosureRecord"):
            raise RuntimeError("PREAPPROVAL research workspace unexpectedly contains a closure")
        snapshot: dict[str, Any] = {
            "authority": False,
            "blueprint_digest": blueprint.payload_digest,
            "campaign_id": CAMPAIGN_ID,
            "campaign_seed_digest": seed_digest,
            "closure_record_created": False,
            "formalizes_edge_digest": formalizes.edge_digest,
            "hub_zero_claim_digest": hub.claim_digest,
            "node_count": len(nodes),
            "open_dependency_claim_digests": list(
                _sorted_digests((hub.claim_digest, safe_zone.claim_digest))
            ),
            "research_nodes": node_rows,
            "research_transcript_digest": transcript.payload_digest,
            "replay_input_digest": replay_input_digest,
            "root_claim_digest": root.claim_digest,
            "root_observational_status": "unresolved",
            "safe_zone_claim_digest": safe_zone.claim_digest,
            "schema_version": 1,
            "snapshot_profile": SNAPSHOT_PROFILE,
            "source_only_preapproval": True,
            "tests_edge_digests": list(
                sorted(edge.edge_digest for edge in tests_edges)
            ),
            "coverage_obligation_digest": coverage_digest,
            "worker_resource_measurements_complete": False,
        }
        snapshot_bytes = canonical_json_bytes(snapshot)
        snapshot_digest = sha256_digest(snapshot_bytes)
        _append_payload(
            ledger,
            "UniversalResearchCampaignSnapshot",
            snapshot_bytes,
            expected_id=snapshot_digest,
        )
        expected_records: list[tuple[str, str]] = [
            ("UniversalResearchCampaignInput", replay_input_digest),
            ("UniversalCampaignSeed", seed_digest),
            ("UniversalDiscoveryBlueprint", blueprint.payload_digest),
            ("ResearchSandboxPolicy", sandbox_policy_digest),
            ("ResearchTranscript", transcript.payload_digest),
            ("CoverageObligation", coverage_digest),
            ("UniversalResearchCampaignSnapshot", snapshot_digest),
        ]
        expected_records.extend(
            ("ResearchWorkerIdentity", row["worker_identity_digest"])
            for row in node_rows
        )
        expected_records.extend(
            ("ResearchNodeEnvelope", row["envelope_digest"])
            for row in node_rows
        )
        expected_records.extend(
            ("ResearchSubmission", row["submission_digest"])
            for row in node_rows
        )
        expected_records.extend(
            ("ResearchNodeTelemetry", row["telemetry_digest"])
            for row in node_rows
        )
        expected_records.extend(
            ("ResearchTranscriptEntry", digest)
            for digest in transcript_entry_digests
        )
        expected_records.extend(
            ("Artifact", artifact.artifact_digest)
            for artifact in (*submission_artifacts, *statement_artifacts)
        )
        expected_records.extend(
            ("Claim", claim.claim_digest) for claim in (root, hub, safe_zone)
        )
        expected_records.extend(
            ("EvidenceEdge", edge.edge_digest)
            for edge in (formalizes, *tests_edges)
        )
        _require_exact_campaign_records(ledger, expected_records)
        if snapshot_path.exists():
            if snapshot_path.is_symlink() or snapshot_path.read_bytes() != snapshot_bytes:
                raise RuntimeError("existing research snapshot differs from exact replay")
        else:
            _publish_snapshot_atomically(snapshot_path, snapshot_bytes)
        ledger.validate_integrity()

    return UniversalResearchCampaignResult(
        workspace_root=workspace_root,
        snapshot_digest=snapshot_digest,
        snapshot=snapshot,
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--workspace",
        type=Path,
        default=REPOSITORY_ROOT / "runtime" / "spider_universal_first_campaign",
        help="durable PREAPPROVAL research workspace",
    )
    parser.add_argument(
        "--safe-zone-followup",
        type=Path,
        default=None,
        help="optional arbitrary Markdown output targeting the safe-zone obligation",
    )
    parser.add_argument(
        "--hub-zero-followup",
        type=Path,
        default=None,
        help="optional arbitrary Markdown output targeting the five-arm premise",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    # The integration body is defined below once the generic opaque research
    # boundary has been imported.  Keeping CLI parsing here makes the source
    # path stable while that generic module remains independently testable.
    args = _parser().parse_args(argv)
    result = start_universal_spider_research_campaign(
        args.workspace,
        safe_zone_followup_path=args.safe_zone_followup,
        hub_zero_followup_path=args.hub_zero_followup,
    )
    print(canonical_json_bytes(result.snapshot).decode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
