#!/usr/bin/env python3
"""Materialize the second authority-inert universal-spider research round.

Round two is a cumulative successor: it imports the exact immutable records
and CAS blobs of the reviewed first research workspace, then appends three
independent opaque worker submissions.  It does not activate a campaign,
validate evidence, create a closure, or assign a claim status.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import stat
import sys
from typing import Any, Iterable

if __package__ in (None, ""):
    _bootstrap_root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(_bootstrap_root))
    sys.path.insert(0, str(_bootstrap_root / "src"))

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.graph import ClaimGraph, EvidenceEdgeKind
from proofgraph.ledger import CanonicalRecord, SQLiteLedger
from proofgraph.models import Artifact, Claim, ClaimStatus, EvidenceEdge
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
    DiscoverySubmission,
    HubZeroFiveArmScope,
    UniversalRootScope,
    hub_zero_five_arm_statement,
    safe_zone_assembly_statement,
)
from proofgraph_spider_universal.scopes import DiscoveryScope
from proofgraph_spider_universal_round2 import (
    ROUTE_TYPE_ORDER,
    ROUTING_PLAN_PROFILE,
    FrontierRoutingPlan,
    build_frontier_routing_plan,
)
from tools.run_spider_universal_research import (
    PROBLEM_VERSION,
    SOURCE_SEED_PATH,
    _append_artifact,
    _append_edge,
    _append_payload,
    _bounded_regular_bytes,
    _publish_snapshot_atomically,
    _require_exact_campaign_records,
    _require_managed_workspace_paths,
    _scope_ref,
    _sorted_digests,
)


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
PARENT_WORKSPACE = REPOSITORY_ROOT / "runtime" / "spider_universal_first_campaign"
PARENT_SNAPSHOT_DIGEST = (
    "sha256:2a505279125bcadf4a5e4565d09e94b1be4c82d871cd77cb19b9d86ab2f8739e"
)
PARENT_RECORD_SET_DIGEST = (
    "sha256:f511d080bbcc06ae76e8af1bd13681bf68a2a77fce5aea9a67b463f4e96ef0b2"
)
ROUND2_CAMPAIGN_ID = "spider-six-arm-universal-structured-discovery-round-2"
ROUND2_SNAPSHOT_PROFILE = "proofgraph.spiders.universal.research-round2-snapshot/1"
ROUND2_INPUT_PROFILE = "proofgraph.spiders.universal.research-round2-inputs/1"
ROUND2_MATERIALIZATION_PROFILE = (
    "proofgraph.spiders.universal.cumulative-research-materialization/1"
)
ROUND2_PARENT_ARTIFACT_KIND = (
    "proofgraph.spiders.universal.discovery/ResearchCampaignSnapshot@1"
)
ROUND2_ROUTING_RECORD_KIND = "UniversalResearchFrontierRoutingPlan"
ROUND2_ROUTING_FILENAME = "frontier.routing.json"
TRANSCRIPT_PRODUCER_PREFIX = "research-round2-transcript:"

FIRST_SAFE_REPORT = PARENT_WORKSPACE / "safe_zone_followup.md"
FIRST_HUB_REPORT = PARENT_WORKSPACE / "five_arm_hub_zero_followup.md"
FIRST_REDUCTION_SOURCE = (
    REPOSITORY_ROOT
    / "spider_universal_lean_pack"
    / "lean"
    / "ProofGraphSpiderUniversal"
    / "HubZeroReduction.lean"
)
FIRST_REDUCTION_AUDIT = (
    REPOSITORY_ROOT
    / "spider_universal_lean_pack"
    / "lean"
    / "ProofGraphSpiderUniversal"
    / "Audit.lean"
)
FIRST_REDUCTION_TOP_LEVEL = (
    REPOSITORY_ROOT
    / "spider_universal_lean_pack"
    / "lean"
    / "ProofGraphSpiderUniversal.lean"
)
FIRST_REDUCTION_LAKEFILE = (
    REPOSITORY_ROOT / "spider_universal_lean_pack" / "lakefile.toml"
)
FIRST_REDUCTION_TOOLCHAIN = (
    REPOSITORY_ROOT / "spider_universal_lean_pack" / "lean-toolchain"
)
FIRST_UNIFORM_TWO_SOURCE = (
    REPOSITORY_ROOT
    / "spider_universal_lean_pack"
    / "lean"
    / "ProofGraphSpiderUniversal"
    / "UniformTwoRoute.lean"
)
SPIDER_SEMANTICS_SOURCE = (
    REPOSITORY_ROOT
    / "spider_pack"
    / "lean"
    / "ProofGraphSpiders"
    / "Spider.lean"
)
UNIVERSAL_LITERATURE_SOURCE = (
    REPOSITORY_ROOT / "problems" / "spider_six_arm_universal" / "literature.md"
)


@dataclass(frozen=True, slots=True)
class UniversalResearchRound2Result:
    workspace_root: Path
    snapshot_digest: str
    snapshot: dict[str, Any]
    frontier_routing_plan_digest: str
    frontier_routing_plan: FrontierRoutingPlan


@dataclass(frozen=True, slots=True)
class _OutputSpec:
    path: Path
    media_type: str

    def __post_init__(self) -> None:
        if type(self.path) is not type(Path()):
            raise TypeError("round-two output paths must be exact platform Path values")
        if type(self.media_type) is not str or not self.media_type.strip():
            raise TypeError("round-two output media types must be nonempty strings")


@dataclass(frozen=True, slots=True)
class _Round2NodeSource:
    node_id: str
    target_digest: str
    target_claim_digest: str
    target_scope: DiscoveryScope
    instruction: str
    context_paths: tuple[Path, ...]
    outputs: tuple[_OutputSpec, ...]
    intended_relation: str
    focus: str

    def __post_init__(self) -> None:
        if type(self.node_id) is not str or not self.node_id:
            raise ValueError("round-two node ID is empty")
        if type(self.context_paths) is not tuple or type(self.outputs) is not tuple:
            raise TypeError("round-two node collections must be exact tuples")
        if not self.outputs or any(type(item) is not _OutputSpec for item in self.outputs):
            raise ValueError("round-two nodes require exact output specifications")
        if self.outputs[0].media_type != "text/markdown; charset=utf-8":
            raise ValueError("the primary round-two output must be UTF-8 Markdown")
        self.target_scope.__post_init__()


@dataclass(frozen=True, slots=True)
class _ParentState:
    snapshot_bytes: bytes
    snapshot: dict[str, Any]
    records: tuple[CanonicalRecord, ...]
    record_set_digest: str
    blobs: tuple[tuple[str, bytes], ...]
    claims: tuple[Claim, ...]
    edges: tuple[EvidenceEdge, ...]


def output_spec(path: Path, media_type: str) -> _OutputSpec:
    return _OutputSpec(path, media_type)


def _decode_object(payload: bytes, *, label: str) -> dict[str, Any]:
    try:
        decoded = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"{label} is not canonical JSON") from exc
    if type(decoded) is not dict or canonical_json_bytes(decoded) != payload:
        raise RuntimeError(f"{label} is not a canonical object")
    return decoded


def _record_set_digest(records: Iterable[CanonicalRecord]) -> str:
    rows = sorted((record.kind, record.content_id) for record in records)
    return sha256_digest(
        canonical_json_bytes(
            {
                "records": [
                    {"kind": kind, "record_id": record_id}
                    for kind, record_id in rows
                ],
                "schema_version": 1,
                "set_profile": "proofgraph.research.parent-ledger-record-set/1",
            }
        )
    )


def _require_round2_content_layout(workspace_root: Path) -> None:
    """Reject redirects in the fixed CAS constructor path before it writes."""

    content = workspace_root / "content"
    if not content.exists():
        return
    if content.is_symlink():
        raise ValueError("round-two content root must not be a symlink")
    content_root = content.resolve(strict=True)
    if content_root.parent != workspace_root.resolve(strict=True):
        raise ValueError("round-two content root escapes its workspace")
    for relative in (
        "v1",
        "v1/objects",
        "v1/objects/sha256",
        "v1/quarantine",
        "v1/quarantine/sha256",
    ):
        path = content / relative
        if path.is_symlink():
            raise ValueError(f"round-two CAS path must not be a symlink: {path}")
        try:
            metadata = path.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(metadata.st_mode):
            raise ValueError(f"round-two CAS path must be a directory: {path}")
        try:
            path.resolve(strict=True).relative_to(content_root)
        except (FileNotFoundError, RuntimeError, ValueError) as exc:
            raise ValueError(f"round-two CAS path escapes its content root: {path}") from exc


def _require_round2_routing_path(workspace_root: Path) -> Path:
    path = workspace_root / ROUND2_ROUTING_FILENAME
    if path.parent.resolve(strict=True) != workspace_root.resolve(strict=True):
        raise ValueError("round-two routing path escapes its workspace")
    if path.is_symlink():
        raise ValueError("round-two routing path must not be a symlink")
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return path
    if not stat.S_ISREG(metadata.st_mode):
        raise ValueError("round-two routing path must be a regular file")
    return path


def _load_parent_state(parent_workspace: Path) -> _ParentState:
    if type(parent_workspace) is not type(Path()):
        raise TypeError("parent workspace must be an exact platform Path")
    if parent_workspace.is_symlink() or not parent_workspace.is_dir():
        raise ValueError("parent workspace must be an exact existing directory")
    _require_managed_workspace_paths(parent_workspace)
    _require_round2_content_layout(parent_workspace)
    snapshot_path = parent_workspace / "campaign.snapshot.json"
    snapshot_bytes = _bounded_regular_bytes(snapshot_path, maximum=1024 * 1024)
    if sha256_digest(snapshot_bytes) != PARENT_SNAPSHOT_DIGEST:
        raise RuntimeError("round two requires the exact reviewed parent snapshot")
    snapshot = _decode_object(snapshot_bytes, label="parent campaign snapshot")
    if (
        snapshot.get("authority") is not False
        or snapshot.get("source_only_preapproval") is not True
        or snapshot.get("closure_record_created") is not False
        or snapshot.get("root_observational_status") != "unresolved"
    ):
        raise RuntimeError("parent campaign is outside the unresolved authority-inert boundary")

    parent_storage = FilesystemStorage(parent_workspace / "content")
    with SQLiteLedger(parent_workspace / "research.sqlite3") as ledger:
        ledger.validate_integrity()
        records = ledger.records()
        if len(records) != 35 or ledger.attempts():
            raise RuntimeError("parent campaign does not have its exact reviewed topology")
        if _record_set_digest(records) != PARENT_RECORD_SET_DIGEST:
            raise RuntimeError("parent campaign record set differs from the reviewed parent")
        snapshot_records = ledger.records(kind="UniversalResearchCampaignSnapshot")
        if (
            len(snapshot_records) != 1
            or snapshot_records[0].content_id != PARENT_SNAPSHOT_DIGEST
            or snapshot_records[0].canonical_bytes != snapshot_bytes
        ):
            raise RuntimeError("parent snapshot file and ledger record differ")
        for forbidden in (
            "AttemptRecord",
            "CampaignActivationRecord",
            "ClosureRecord",
            "ValidationRecord",
        ):
            if ledger.records(kind=forbidden):
                raise RuntimeError(f"parent campaign unexpectedly contains {forbidden}")

    blobs: dict[str, bytes] = {}
    claims: list[Claim] = []
    edges: list[EvidenceEdge] = []
    for record in records:
        if record.kind == "Artifact":
            artifact = Artifact.from_dict(
                _decode_object(record.canonical_bytes, label="parent Artifact")
            )
            artifact.require_valid_digest()
            blobs[artifact.payload_digest] = parent_storage.get(artifact.payload_digest)
        elif record.kind == "ResearchSubmission":
            submission = ResearchSubmission.from_bytes(record.canonical_bytes)
            for output in submission.outputs:
                retained = parent_storage.get(output.payload_digest)
                if retained != output.payload:
                    raise RuntimeError("parent research output differs from its CAS blob")
                blobs[output.payload_digest] = retained
        elif record.kind == "Claim":
            claims.append(
                Claim.from_dict(_decode_object(record.canonical_bytes, label="parent Claim"))
            )
        elif record.kind == "EvidenceEdge":
            edges.append(
                EvidenceEdge.from_dict(
                    _decode_object(record.canonical_bytes, label="parent EvidenceEdge")
                )
            )
    if len(blobs) != 13 or len(claims) != 3 or len(edges) != 3:
        raise RuntimeError("parent campaign blob or graph inventory drifted")
    ClaimGraph(claims, edges)
    return _ParentState(
        snapshot_bytes=snapshot_bytes,
        snapshot=snapshot,
        records=records,
        record_set_digest=_record_set_digest(records),
        blobs=tuple(sorted(blobs.items())),
        claims=tuple(claims),
        edges=tuple(edges),
    )


def _worker_identity_bytes(node_id: str) -> bytes:
    return canonical_json_bytes(
        {
            "authority": False,
            "identity_profile": "proofgraph.research.orchestrated-subagent-import/2",
            "node_id": node_id,
            "provider_identity_disclosed": False,
            "schema_version": 1,
            "worker_class": "open-ended-llm-research-worker",
        }
    )


def _round2_nodes(
    parent: _ParentState,
    *,
    safe_zone_outputs: tuple[_OutputSpec, ...],
    literature_outputs: tuple[_OutputSpec, ...],
    residual_outputs: tuple[_OutputSpec, ...],
) -> tuple[_Round2NodeSource, ...]:
    safe_statement = safe_zone_assembly_statement()
    hub_statement = hub_zero_five_arm_statement()
    return (
        _Round2NodeSource(
            node_id="safe-zone-formalization-round2",
            target_digest=safe_statement.payload_digest,
            target_claim_digest=parent.snapshot["safe_zone_claim_digest"],
            target_scope=UniversalRootScope(),
            instruction=(
                "Formalize the strongest correct reusable layers of the exact "
                "SafeZoneAssemblyObligation. Preserve every remaining quantified gap; "
                "kernel-check any claimed Lean theorem and return arbitrary useful files."
            ),
            context_paths=(
                FIRST_SAFE_REPORT,
                FIRST_REDUCTION_SOURCE,
                FIRST_UNIFORM_TWO_SOURCE,
                FIRST_REDUCTION_AUDIT,
                FIRST_REDUCTION_TOP_LEVEL,
                FIRST_REDUCTION_LAKEFILE,
                FIRST_REDUCTION_TOOLCHAIN,
                SPIDER_SEMANTICS_SOURCE,
            ),
            outputs=safe_zone_outputs,
            intended_relation="formalizes and tests the safe-zone assembly obligation",
            focus="safe-zone-formalization",
        ),
        _Round2NodeSource(
            node_id="five-arm-literature-verification-round2",
            target_digest=hub_statement.payload_digest,
            target_claim_digest=parent.snapshot["hub_zero_claim_digest"],
            target_scope=HubZeroFiveArmScope(),
            instruction=(
                "Independently verify the reported literature subregions against primary "
                "sources and the exact sorted >=2 hub-zero predicate. Separate quoted "
                "theorems, inference, finite checks, and remaining formal obligations."
            ),
            context_paths=(
                FIRST_HUB_REPORT,
                FIRST_REDUCTION_SOURCE,
                FIRST_UNIFORM_TWO_SOURCE,
                SPIDER_SEMANTICS_SOURCE,
            ),
            outputs=literature_outputs,
            intended_relation="tests the five-arm hub-zero premise against primary literature",
            focus="five-arm-literature",
        ),
        _Round2NodeSource(
            node_id="residual-s222pq-round2",
            target_digest=hub_statement.payload_digest,
            target_claim_digest=parent.snapshot["hub_zero_claim_digest"],
            target_scope=HubZeroFiveArmScope(),
            instruction=(
                "Explore the residual family S(2,2,2,p,q), 2 <= p <= q, for hub-zero "
                "graceful labelings. Seek constructions, obstructions, or bounded "
                "counterexamples and distinguish proof from checked evidence."
            ),
            context_paths=(
                FIRST_HUB_REPORT,
                UNIVERSAL_LITERATURE_SOURCE,
                FIRST_UNIFORM_TWO_SOURCE,
            ),
            outputs=residual_outputs,
            intended_relation="tests the residual S(2,2,2,p,q) hub-zero subfamily",
            focus="residual-s222pq",
        ),
    )


def _round2_submission_artifact(
    *,
    submission: DiscoverySubmission,
    scope: DiscoveryScope,
    transcript_entry_digest: str,
    output_blob_digests: tuple[str, ...],
    parent_snapshot_artifact_digest: str,
) -> Artifact:
    return Artifact(
        payload_digest=submission.payload_digest,
        kind=DISCOVERY_SUBMISSION_ARTIFACT_KIND,
        problem_version=PROBLEM_VERSION,
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        logical_scope=_scope_ref(scope),
        producer_attempt=f"{TRANSCRIPT_PRODUCER_PREFIX}{transcript_entry_digest}",
        parent_artifact_digests=(parent_snapshot_artifact_digest,),
        declared_trust_requirements={
            "authority": False,
            "classification": "untrusted-open-ended-research-output",
            "promotion_requires_separate_validation": True,
        },
        provenance={
            "campaign_id": ROUND2_CAMPAIGN_ID,
            "output_blob_digests": list(output_blob_digests),
            "parent_campaign_snapshot_digest": PARENT_SNAPSHOT_DIGEST,
            "research_transcript_entry_digest": transcript_entry_digest,
            "submission_payload_digest": submission.payload_digest,
        },
        media_type="application/vnd.proofgraph.spider-discovery-submission+json",
    ).with_digest()


def _preflight_existing_round2_ledger(
    ledger_path: Path,
    *,
    input_bytes: bytes,
    input_digest: str,
    expected_records: tuple[tuple[str, str], ...],
) -> None:
    if not ledger_path.exists():
        return
    with SQLiteLedger(ledger_path) as ledger:
        ledger.validate_integrity()
        records = ledger.records()
        if not records:
            return
        bindings = ledger.records(kind="UniversalResearchRound2Input")
        if (
            len(bindings) != 1
            or bindings[0].content_id != input_digest
            or bindings[0].canonical_bytes != input_bytes
        ):
            raise RuntimeError("existing round-two ledger differs from exact replay inputs")
        actual = {(record.kind, record.content_id) for record in records}
        unexpected = sorted(actual - set(expected_records))
        if unexpected:
            raise RuntimeError(
                "existing round-two ledger contains records outside the exact replay "
                f"topology: {unexpected!r}"
            )


def start_universal_spider_research_round2(
    workspace_root: Path,
    *,
    safe_zone_outputs: tuple[_OutputSpec, ...],
    literature_outputs: tuple[_OutputSpec, ...],
    residual_outputs: tuple[_OutputSpec, ...],
    parent_workspace: Path = PARENT_WORKSPACE,
) -> UniversalResearchRound2Result:
    """Import round one and retain three independent round-two outputs."""

    if type(workspace_root) is not type(Path()):
        raise TypeError("workspace_root must be an exact platform Path")
    for outputs in (safe_zone_outputs, literature_outputs, residual_outputs):
        if type(outputs) is not tuple or any(type(item) is not _OutputSpec for item in outputs):
            raise TypeError("round-two outputs must be exact _OutputSpec tuples")
    if workspace_root.exists() and workspace_root.is_symlink():
        raise ValueError("round-two workspace must not be a symlink")
    workspace_root.mkdir(parents=True, exist_ok=True)
    if not workspace_root.is_dir():
        raise ValueError("round-two workspace is not a directory")
    _require_managed_workspace_paths(workspace_root)
    _require_round2_content_layout(workspace_root)
    ledger_path = workspace_root / "research.sqlite3"
    snapshot_path = workspace_root / "campaign.snapshot.json"
    routing_path = _require_round2_routing_path(workspace_root)

    parent = _load_parent_state(parent_workspace)
    seed_bytes = _bounded_regular_bytes(
        SOURCE_SEED_PATH,
        maximum=1024 * 1024,
        require_canonical_json=True,
    )
    seed_digest = sha256_digest(seed_bytes)
    if seed_digest != parent.snapshot["campaign_seed_digest"]:
        raise RuntimeError("round-two seed differs from its parent campaign")
    nodes = _round2_nodes(
        parent,
        safe_zone_outputs=safe_zone_outputs,
        literature_outputs=literature_outputs,
        residual_outputs=residual_outputs,
    )
    captured_outputs = tuple(
        tuple(
            (spec.media_type, _bounded_regular_bytes(spec.path, maximum=1024 * 1024))
            for spec in source.outputs
        )
        for source in nodes
    )
    context_digests = tuple(
        _sorted_digests(
            (
                PARENT_SNAPSHOT_DIGEST,
                source.target_digest,
                *(
                    sha256_digest(_bounded_regular_bytes(path, maximum=1024 * 1024))
                    for path in source.context_paths
                ),
            )
        )
        for source in nodes
    )

    sandbox_policy_bytes = canonical_json_bytes(
        {
            "authority": False,
            "declared_limits_enforced": False,
            "enforcement_receipt_present": False,
            "policy_profile": "proofgraph.research.round2-historical-import/1",
            "schema_version": 1,
            "status": "orchestrated-subagent-output-import-not-production-execution",
            "worker_capabilities_reconstructed_completely": False,
        }
    )
    sandbox_policy_digest = sha256_digest(sandbox_policy_bytes)
    tool_policy = ResearchToolPolicy(
        sandbox_policy_digest=sandbox_policy_digest,
        allowed_tool_ids=("compiler", "filesystem-read", "lean", "python", "shell", "web"),
    )
    network_policy = ResearchNetworkPolicy(
        mode="allowlist",
        allowed_hosts=(
            "arxiv.org",
            "export.arxiv.org",
            "github.com",
            "ir.library.illinoisstate.edu",
            "msp.org",
            "onlinelibrary.wiley.com",
            "sites.math.duke.edu",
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

    transcript = ResearchTranscript(ROUND2_CAMPAIGN_ID)
    worker_identities: list[tuple[bytes, str]] = []
    envelopes: list[ResearchNodeEnvelope] = []
    submissions: list[ResearchSubmission] = []
    telemetry_rows: list[ResearchNodeTelemetry] = []
    domain_submissions: list[DiscoverySubmission] = []
    for source, raw_outputs, contexts in zip(
        nodes, captured_outputs, context_digests, strict=True
    ):
        primary_body = raw_outputs[0][1].decode("utf-8", errors="strict").strip()
        if not primary_body:
            raise ValueError("round-two primary Markdown output is empty")
        worker_bytes = _worker_identity_bytes(source.node_id)
        worker_digest = sha256_digest(worker_bytes)
        envelope = ResearchNodeEnvelope(
            node_id=source.node_id,
            frontier_digest=PARENT_SNAPSHOT_DIGEST,
            target_digest=source.target_digest,
            context_digests=contexts,
            instruction=source.instruction,
            budget=budget,
            tool_policy=tool_policy,
            network_policy=network_policy,
        )
        submission = wrap_worker_outputs(
            envelope,
            worker_digest,
            raw_outputs,
            claimed_scope_digest=source.target_scope.payload_digest,
            intended_relation=source.intended_relation,
            dependency_digests=contexts,
        )
        telemetry = ResearchNodeTelemetry(
            node_envelope_digest=envelope.payload_digest,
            worker_identity_digest=worker_digest,
            outcome="submitted",
            submission_digest=submission.payload_digest,
            diagnostic=(
                "Imported from an orchestrated open research node; exact bytes are "
                "retained, but no executor-issued resource measurements exist."
            ),
            measurement_state="unmeasured_external_import",
            wall_time_ms=None,
            peak_memory_bytes=None,
            tool_calls=None,
            network_requests=None,
        )
        transcript = transcript.append(envelope, submission, telemetry)
        output_digests = tuple(item.payload_digest for item in submission.outputs)
        domain_submission = DiscoverySubmission(
            campaign_seed_digest=seed_digest,
            frontier_snapshot_digest=PARENT_SNAPSHOT_DIGEST,
            submission_body=primary_body,
            attachment_payload_digests=_sorted_digests(output_digests),
            target_scope_hint=source.target_scope,
        )
        worker_identities.append((worker_bytes, worker_digest))
        envelopes.append(envelope)
        submissions.append(submission)
        telemetry_rows.append(telemetry)
        domain_submissions.append(domain_submission)

    input_bytes = canonical_json_bytes(
        {
            "campaign_id": ROUND2_CAMPAIGN_ID,
            "frontier_routing_implementation_digest": sha256_digest(
                _bounded_regular_bytes(
                    REPOSITORY_ROOT
                    / "src"
                    / "proofgraph_spider_universal_round2"
                    / "frontier_routing.py",
                    maximum=1024 * 1024,
                )
            ),
            "frontier_routing_profile": ROUTING_PLAN_PROFILE,
            "materialization_profile": ROUND2_MATERIALIZATION_PROFILE,
            "network_policy": network_policy.to_dict(),
            "nodes": [
                {
                    "context_digests": list(contexts),
                    "envelope_digest": envelope.payload_digest,
                    "focus": source.focus,
                    "intended_relation": source.intended_relation,
                    "output_media_types": [item.media_type for item in source.outputs],
                    "output_payload_digests": [
                        item.payload_digest for item in submission.outputs
                    ],
                    "submission_digest": submission.payload_digest,
                    "target_claim_digest": source.target_claim_digest,
                    "target_digest": source.target_digest,
                    "target_scope": source.target_scope.to_dict(),
                    "worker_identity_digest": worker_digest,
                }
                for source, contexts, envelope, submission, (_, worker_digest) in zip(
                    nodes,
                    context_digests,
                    envelopes,
                    submissions,
                    worker_identities,
                    strict=True,
                )
            ],
            "parent_ledger_record_set_digest": parent.record_set_digest,
            "parent_snapshot_digest": PARENT_SNAPSHOT_DIGEST,
            "research_budget": budget.to_dict(),
            "round1_runner_implementation_digest": sha256_digest(
                _bounded_regular_bytes(
                    REPOSITORY_ROOT / "tools" / "run_spider_universal_research.py",
                    maximum=1024 * 1024,
                )
            ),
            "round2_input_profile": ROUND2_INPUT_PROFILE,
            "round2_runner_implementation_digest": sha256_digest(
                _bounded_regular_bytes(Path(__file__).resolve(), maximum=1024 * 1024)
            ),
            "sandbox_policy_digest": sandbox_policy_digest,
            "schema_version": 1,
            "snapshot_profile": ROUND2_SNAPSHOT_PROFILE,
            "tool_policy": tool_policy.to_dict(),
        }
    )
    input_digest = sha256_digest(input_bytes)

    parent_import_bytes = canonical_json_bytes(
        {
            "authority": False,
            "import_profile": "proofgraph.research.cumulative-parent-import/1",
            "parent_ledger_record_count": len(parent.records),
            "parent_ledger_record_set_digest": parent.record_set_digest,
            "parent_snapshot_digest": PARENT_SNAPSHOT_DIGEST,
            "schema_version": 1,
        }
    )
    parent_import_digest = sha256_digest(parent_import_bytes)
    transcript_entry_payloads = transcript.export_records()
    transcript_entry_digests = tuple(
        sha256_digest(payload) for payload in transcript_entry_payloads
    )
    parent_snapshot_artifact = Artifact(
        payload_digest=PARENT_SNAPSHOT_DIGEST,
        kind=ROUND2_PARENT_ARTIFACT_KIND,
        problem_version=PROBLEM_VERSION,
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        logical_scope=_scope_ref(UniversalRootScope()),
        producer_attempt=f"research-parent-import:{parent_import_digest}",
        parent_artifact_digests=(),
        declared_trust_requirements={
            "authority": False,
            "classification": "parent-research-snapshot-only",
            "validation_required_before_use": True,
        },
        provenance={
            "campaign_id": ROUND2_CAMPAIGN_ID,
            "parent_ledger_record_set_digest": parent.record_set_digest,
            "parent_snapshot_digest": PARENT_SNAPSHOT_DIGEST,
        },
        media_type="application/vnd.proofgraph.spider-research-snapshot+json",
    ).with_digest()

    submission_artifacts = tuple(
        _round2_submission_artifact(
            submission=domain_submission,
            scope=source.target_scope,
            transcript_entry_digest=entry_digest,
            output_blob_digests=tuple(
                item.payload_digest for item in submission.outputs
            ),
            parent_snapshot_artifact_digest=parent_snapshot_artifact.artifact_digest,
        )
        for source, submission, domain_submission, entry_digest in zip(
            nodes,
            submissions,
            domain_submissions,
            transcript_entry_digests,
            strict=True,
        )
    )
    node_rows = [
        {
            "context_digests": list(envelope.context_digests),
            "discovery_artifact_digest": artifact.artifact_digest,
            "discovery_submission_digest": domain_submission.payload_digest,
            "focus": source.focus,
            "measurement_state": "unmeasured_external_import",
            "node_id": source.node_id,
            "output_blob_digests": [
                item.payload_digest for item in submission.outputs
            ],
            "research_submission_digest": submission.payload_digest,
            "target_claim_digest": source.target_claim_digest,
            "target_digest": source.target_digest,
            "telemetry_digest": telemetry.payload_digest,
            "transcript_entry_digest": entry_digest,
        }
        for source, envelope, submission, domain_submission, telemetry, entry_digest, artifact in zip(
            nodes,
            envelopes,
            submissions,
            domain_submissions,
            telemetry_rows,
            transcript_entry_digests,
            submission_artifacts,
            strict=True,
        )
    ]
    new_edges = tuple(
        EvidenceEdge(
            kind=EvidenceEdgeKind.TESTS.value,
            parent_claim_digest=source.target_claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=(artifact.artifact_digest,),
        ).with_digest()
        for source, artifact in zip(nodes, submission_artifacts, strict=True)
    )
    graph = ClaimGraph(parent.claims, (*parent.edges, *new_edges))
    for edge in new_edges:
        result = graph.structural_closure(
            claim_digest=edge.parent_claim_digest,
            supporting_edge_digest=edge.edge_digest,
            requested_status=ClaimStatus.PROVED,
            child_statuses={},
            evidence_valid=True,
            assembly_valid=True,
            coverage_valid=True,
        )
        if result.eligible or result.status is not None:
            raise RuntimeError("round-two tests edge unexpectedly became closable")

    snapshot: dict[str, Any] = {
        "authority": False,
        "campaign_id": ROUND2_CAMPAIGN_ID,
        "closure_record_created": False,
        "inherited_open_dependency_claim_digests": parent.snapshot[
            "open_dependency_claim_digests"
        ],
        "new_tests_edge_digests": sorted(edge.edge_digest for edge in new_edges),
        "node_count": len(nodes),
        "parent_ledger_record_count": len(parent.records),
        "parent_ledger_record_set_digest": parent.record_set_digest,
        "parent_snapshot_artifact_digest": parent_snapshot_artifact.artifact_digest,
        "parent_snapshot_digest": PARENT_SNAPSHOT_DIGEST,
        "replay_input_digest": input_digest,
        "research_nodes": node_rows,
        "research_transcript_digest": transcript.payload_digest,
        "root_claim_digest": parent.snapshot["root_claim_digest"],
        "root_observational_status": "unresolved",
        "schema_version": 1,
        "snapshot_profile": ROUND2_SNAPSHOT_PROFILE,
        "source_only_preapproval": True,
        "successor_frontier_route_count": len(ROUTE_TYPE_ORDER),
        "successor_frontier_route_types": list(ROUTE_TYPE_ORDER),
        "successor_routing_authority": False,
        "successor_routing_profile": ROUTING_PLAN_PROFILE,
        "worker_resource_measurements_complete": False,
    }
    snapshot_bytes = canonical_json_bytes(snapshot)
    snapshot_digest = sha256_digest(snapshot_bytes)
    frontier_routing_plan = build_frontier_routing_plan(
        parent_round2_snapshot_digest=snapshot_digest,
        safe_zone_submission_digest=submissions[0].payload_digest,
        safe_zone_output_digests=tuple(
            item.payload_digest for item in submissions[0].outputs
        ),
        literature_submission_digest=submissions[1].payload_digest,
        literature_output_digests=tuple(
            item.payload_digest for item in submissions[1].outputs
        ),
        residual_submission_digest=submissions[2].payload_digest,
        residual_output_digests=tuple(
            item.payload_digest for item in submissions[2].outputs
        ),
    )
    frontier_routing_bytes = frontier_routing_plan.to_bytes()
    frontier_routing_digest = frontier_routing_plan.payload_digest
    expected_records = [(item.kind, item.content_id) for item in parent.records]
    expected_records.extend(
        (
            ("UniversalResearchRound2Input", input_digest),
            ("UniversalResearchParentImport", parent_import_digest),
            ("ResearchSandboxPolicy", sandbox_policy_digest),
            ("ResearchTranscript", transcript.payload_digest),
            ("Artifact", parent_snapshot_artifact.artifact_digest),
            ("UniversalResearchRound2Snapshot", snapshot_digest),
            (ROUND2_ROUTING_RECORD_KIND, frontier_routing_digest),
        )
    )
    expected_records.extend(
        ("ResearchWorkerIdentity", digest) for _, digest in worker_identities
    )
    expected_records.extend(
        ("ResearchNodeEnvelope", item.payload_digest) for item in envelopes
    )
    expected_records.extend(
        ("ResearchSubmission", item.payload_digest) for item in submissions
    )
    expected_records.extend(
        ("ResearchNodeTelemetry", item.payload_digest) for item in telemetry_rows
    )
    expected_records.extend(
        ("ResearchTranscriptEntry", digest) for digest in transcript_entry_digests
    )
    expected_records.extend(
        ("Artifact", item.artifact_digest) for item in submission_artifacts
    )
    expected_records.extend(("EvidenceEdge", item.edge_digest) for item in new_edges)
    expected_record_tuple = tuple(expected_records)

    if snapshot_path.is_symlink():
        raise RuntimeError("existing round-two snapshot is a symlink")
    if snapshot_path.exists():
        existing = _bounded_regular_bytes(snapshot_path, maximum=1024 * 1024)
        if existing != snapshot_bytes:
            raise RuntimeError("existing round-two snapshot differs from exact replay")
    if routing_path.exists():
        existing_routing = _bounded_regular_bytes(
            routing_path, maximum=256 * 1024
        )
        if existing_routing != frontier_routing_bytes:
            raise RuntimeError("existing round-two routing plan differs from exact replay")
    _preflight_existing_round2_ledger(
        ledger_path,
        input_bytes=input_bytes,
        input_digest=input_digest,
        expected_records=expected_record_tuple,
    )

    storage = FilesystemStorage(workspace_root / "content")
    with SQLiteLedger(ledger_path) as ledger:
        _append_payload(
            ledger,
            "UniversalResearchRound2Input",
            input_bytes,
            expected_id=input_digest,
        )
        for record in parent.records:
            ledger.append_record(
                record.kind,
                record.canonical_bytes,
                identity_field=record.identity_field,
                expected_id=record.content_id,
            )
        for digest, payload in parent.blobs:
            storage.put(payload, expected_id=digest)
        _append_payload(
            ledger,
            "UniversalResearchParentImport",
            parent_import_bytes,
            expected_id=parent_import_digest,
        )
        _append_payload(
            ledger,
            "ResearchSandboxPolicy",
            sandbox_policy_bytes,
            expected_id=sandbox_policy_digest,
        )
        for worker_bytes, worker_digest in worker_identities:
            _append_payload(
                ledger,
                "ResearchWorkerIdentity",
                worker_bytes,
                expected_id=worker_digest,
            )
        for envelope, submission, telemetry in zip(
            envelopes, submissions, telemetry_rows, strict=True
        ):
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
            for output in submission.outputs:
                storage.put(output.payload, expected_id=output.payload_digest)
        _append_payload(
            ledger,
            "ResearchTranscript",
            transcript.to_bytes(),
            expected_id=transcript.payload_digest,
        )
        for payload, entry_digest in zip(
            transcript_entry_payloads, transcript_entry_digests, strict=True
        ):
            _append_payload(
                ledger,
                "ResearchTranscriptEntry",
                payload,
                expected_id=entry_digest,
            )

        storage.put(
            parent.snapshot_bytes, expected_id=PARENT_SNAPSHOT_DIGEST
        )
        _append_artifact(ledger, parent_snapshot_artifact)

        for artifact, domain_submission in zip(
            submission_artifacts, domain_submissions, strict=True
        ):
            storage.put(
                domain_submission.to_bytes(),
                expected_id=domain_submission.payload_digest,
            )
            _append_artifact(ledger, artifact)

        for edge in new_edges:
            _append_edge(ledger, edge)
        for forbidden in (
            "CampaignActivationRecord",
            "ClosureRecord",
            "ValidationRecord",
        ):
            if ledger.records(kind=forbidden):
                raise RuntimeError(f"round two unexpectedly contains {forbidden}")

        _append_payload(
            ledger,
            "UniversalResearchRound2Snapshot",
            snapshot_bytes,
            expected_id=snapshot_digest,
        )
        _append_payload(
            ledger,
            ROUND2_ROUTING_RECORD_KIND,
            frontier_routing_bytes,
            expected_id=frontier_routing_digest,
        )

        _require_exact_campaign_records(ledger, expected_record_tuple)
        if len(ledger.records()) != 63:
            raise RuntimeError("round-two cumulative record count drifted")
        ledger.validate_integrity()
        if snapshot_path.exists():
            if snapshot_path.is_symlink() or snapshot_path.read_bytes() != snapshot_bytes:
                raise RuntimeError("existing round-two snapshot differs from exact replay")
        else:
            _publish_snapshot_atomically(snapshot_path, snapshot_bytes)
        if routing_path.exists():
            if routing_path.is_symlink() or routing_path.read_bytes() != frontier_routing_bytes:
                raise RuntimeError("existing round-two routing plan differs from exact replay")
        else:
            _publish_snapshot_atomically(routing_path, frontier_routing_bytes)

    return UniversalResearchRound2Result(
        workspace_root,
        snapshot_digest,
        snapshot,
        frontier_routing_digest,
        frontier_routing_plan,
    )


def _default_safe_outputs() -> tuple[_OutputSpec, ...]:
    root = REPOSITORY_ROOT / "runtime" / "spider_universal_round2"
    lean = (
        REPOSITORY_ROOT
        / "spider_universal_lean_pack"
        / "lean"
        / "ProofGraphSpiderUniversal"
    )
    return (
        output_spec(
            root / "safe_zone_formalization.md",
            "text/markdown; charset=utf-8",
        ),
        output_spec(
            lean / "SafeZoneArithmetic.lean", "text/x-lean; charset=utf-8"
        ),
        output_spec(
            lean / "SafeZoneAssembly.lean", "text/x-lean; charset=utf-8"
        ),
        output_spec(
            lean / "SafeZoneParity.lean", "text/x-lean; charset=utf-8"
        ),
        output_spec(
            lean / "SafeZoneGround.lean", "text/x-lean; charset=utf-8"
        ),
        output_spec(
            lean / "SafeZoneRound2Audit.lean", "text/x-lean; charset=utf-8"
        ),
    )


def _default_literature_outputs() -> tuple[_OutputSpec, ...]:
    root = REPOSITORY_ROOT / "runtime" / "spider_universal_round2"
    return (output_spec(root / "five_arm_literature_verification.md", "text/markdown; charset=utf-8"),)


def _default_residual_outputs() -> tuple[_OutputSpec, ...]:
    root = REPOSITORY_ROOT / "runtime" / "spider_universal_round2"
    return (output_spec(root / "residual_s222pq.md", "text/markdown; charset=utf-8"),)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--workspace",
        type=Path,
        default=REPOSITORY_ROOT / "runtime" / "spider_universal_second_campaign",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    result = start_universal_spider_research_round2(
        args.workspace,
        safe_zone_outputs=_default_safe_outputs(),
        literature_outputs=_default_literature_outputs(),
        residual_outputs=_default_residual_outputs(),
    )
    print(canonical_json_bytes(result.snapshot).decode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
