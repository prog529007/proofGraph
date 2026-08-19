#!/usr/bin/env python3
"""Materialize five authority-inert universal-spider round-eight imports.

The programmatic API accepts explicit retained outputs for isolated tests.  The
repository defaults are bound to output packs that completed independent
review; durable materialization remains a separate, explicit CLI action.
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3
import stat
import sys
from typing import Any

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
)
from proofgraph_spider_universal.scopes import DiscoveryScope
from proofgraph_spider_universal_round2 import (
    FIVE_ARM_LITERATURE_ROUTE,
    LITERATURE_SOURCE_ROLE,
    ROUTE_TYPE_ORDER,
    ROUTING_PLAN_PROFILE,
    FiveArmLiteratureComplementRoute,
    FrontierRoute,
    FrontierRoutingPlan,
    SourceSubmissionBinding,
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
from tools.run_spider_universal_research_round5 import (
    _cas_inventory,
    _decode_object,
    _record_set_digest,
    _require_content_layout,
)
from tools.run_spider_universal_research_round7 import (
    _FrozenFile,
    _InheritedOutputRead,
    _InheritedRead,
    _OutputSpec,
    _PredecessorRead,
    _paths_overlap,
    _require_single_link_managed_files,
)


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
PARENT_WORKSPACE = REPOSITORY_ROOT / "runtime" / "spider_universal_seventh_campaign"
PARENT_SNAPSHOT_DIGEST = (
    "sha256:6aa4378d38be631145e9fcb01a35bdedb0fd3757ad4fd95e2cb7b1b1e66bec8f"
)
PARENT_SNAPSHOT_SIZE = 17_362
PARENT_REPLAY_INPUT_DIGEST = (
    "sha256:51de232923115325bc37f7d4acbc6feb7f61a295ee86a2bf95a5cbb2c55d964a"
)
PARENT_RECORD_SET_DIGEST = (
    "sha256:bd9a4bfb892cdbc44480d910dda71f9cb6ad8f3a2936a6261c8f3c1bfa81447a"
)
PARENT_ROUTING_PLAN_DIGEST = (
    "sha256:5708d4593a1957e16232681e3df1cae5710b1973c50f048baafac88b58feec1f"
)
ROUTING_PARENT_SNAPSHOT_DIGEST = (
    "sha256:82e4819bf8a979b9d7c4dce6702247a29b4f4a3049f5e2c34fe6f63f5996ac8d"
)
PARENT_RECORD_COUNT = 259
PARENT_BLOB_COUNT = 106
ROUND8_RECORD_COUNT = 301
ROUND8_DEFAULT_BLOB_COUNT = 126

MAX_ROUND8_OUTPUT_BLOBS = 8
MAX_ROUND8_OUTPUT_BLOB_BYTES = 1024 * 1024
MAX_ROUND8_NODE_OUTPUT_BYTES = 4 * 1024 * 1024
MAX_ROUND8_ALL_OUTPUT_BYTES = 16 * 1024 * 1024

ROUND8_CAMPAIGN_ID = "spider-six-arm-universal-structured-discovery-round-8"
ROUND8_SNAPSHOT_PROFILE = "proofgraph.spiders.universal.research-round8-snapshot/1"
ROUND8_INPUT_PROFILE = "proofgraph.spiders.universal.research-round8-inputs/1"
ROUND8_MATERIALIZATION_PROFILE = (
    "proofgraph.spiders.universal.cumulative-research-materialization/7"
)
ROUND8_ROUTE_SELECTION_PROFILE = (
    "proofgraph.spiders.universal.round8.exact-route-selection/1"
)
ROUND8_PARENT_ARTIFACT_KIND = (
    "proofgraph.spiders.universal.discovery/ResearchCampaignSnapshot@1"
)
ROUND8_ROUTING_ARTIFACT_KIND = (
    "proofgraph.spiders.universal.discovery/FrontierRoutingPlan@1"
)
TRANSCRIPT_PRODUCER_PREFIX = "research-round8-transcript:"
PARENT_SNAPSHOT_FILENAME = "campaign.snapshot.json"
ROUND8_ROUTE_INDEX_ORDER = (4, 4, 4, 4, 4)
FORBIDDEN_AUTHORITY_KINDS = (
    "AttemptRecord",
    "CampaignActivationRecord",
    "ClaimStatusRecord",
    "ClosureRecord",
    "ProofReceipt",
    "SuccessorClassificationRecord",
    "ValidationRecord",
)

# Released only after independent review PASS for all five output packs.
# The durable campaign remains separately gated on review of this materializer.
DEFAULT_OUTPUTS_RELEASED = True


@dataclass(frozen=True, slots=True)
class UniversalResearchRound8Result:
    workspace_root: Path
    snapshot_digest: str
    snapshot: dict[str, Any]


@dataclass(frozen=True, slots=True)
class _RouteSelection:
    route_index: int
    route: FrontierRoute

    def __post_init__(self) -> None:
        if type(self.route_index) is not int or self.route_index < 0:
            raise ValueError("round-eight route indexes must be nonnegative integers")
        self.route.__post_init__()

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": False,
            "parent_routing_plan_digest": PARENT_ROUTING_PLAN_DIGEST,
            "parent_snapshot_digest": PARENT_SNAPSHOT_DIGEST,
            "route_index": self.route_index,
            "route_payload_digest": self.route.payload_digest,
            "route_selection_profile": ROUND8_ROUTE_SELECTION_PROFILE,
            "route_type": self.route.route_type,
            "routing_parent_snapshot_digest": ROUTING_PARENT_SNAPSHOT_DIGEST,
            "schema_version": 1,
            "source_binding_digest": self.route.source_binding_digest,
        }

    @property
    def payload_digest(self) -> str:
        return sha256_digest(canonical_json_bytes(self.to_dict()))


@dataclass(frozen=True, slots=True)
class _Round8NodeSource:
    node_id: str
    target_claim_digest: str
    target_statement_digest: str
    target_scope: DiscoveryScope
    route_selection: _RouteSelection
    source_binding: SourceSubmissionBinding
    instruction: str
    static_contexts: tuple[_FrozenFile, ...]
    inherited_reads: tuple[_InheritedRead, ...]
    predecessor_reads: tuple[_PredecessorRead, ...]
    outputs: tuple[_OutputSpec, ...]
    primary_format: str
    intended_relation: str
    focus: str

    def __post_init__(self) -> None:
        if type(self.node_id) is not str or not self.node_id:
            raise ValueError("round-eight node ID is empty")
        if not self.outputs or any(type(item) is not _OutputSpec for item in self.outputs):
            raise ValueError("round-eight nodes require exact output specifications")
        expected_primary = {
            "markdown": "text/markdown; charset=utf-8",
            "canonical-json": "application/json",
        }.get(self.primary_format)
        if expected_primary is None or self.outputs[0].media_type != expected_primary:
            raise ValueError("round-eight primary output format or media type drifted")
        if any(type(item) is not _FrozenFile for item in self.static_contexts):
            raise TypeError("round-eight static contexts must be frozen files")
        if any(type(item) is not _InheritedRead for item in self.inherited_reads):
            raise TypeError("round-eight inherited dependencies have the wrong type")
        if any(type(item) is not _PredecessorRead for item in self.predecessor_reads):
            raise TypeError("round-eight predecessor dependencies have the wrong type")
        inherited = tuple(item.parent_node_index for item in self.inherited_reads)
        predecessors = tuple(item.node_index for item in self.predecessor_reads)
        if inherited != tuple(sorted(set(inherited))):
            raise ValueError("inherited round-seven nodes must be ordered and unique")
        if predecessors != tuple(sorted(set(predecessors))):
            raise ValueError("round-eight predecessor nodes must be ordered and unique")
        self.target_scope.__post_init__()
        self.route_selection.__post_init__()
        self.source_binding.__post_init__()
        if self.route_selection.route.source_binding_digest != self.source_binding.payload_digest:
            raise ValueError("round-eight route does not match its source binding")


@dataclass(frozen=True, slots=True)
class _ParentState:
    snapshot_bytes: bytes
    snapshot: dict[str, Any]
    routing_bytes: bytes
    routing_plan: FrontierRoutingPlan
    records: tuple[CanonicalRecord, ...]
    record_set_digest: str
    blobs: tuple[tuple[str, bytes], ...]
    claims: tuple[Claim, ...]
    edges: tuple[EvidenceEdge, ...]
    submissions: tuple[ResearchSubmission, ...]
    artifacts: tuple[Artifact, ...]


@dataclass(frozen=True, slots=True)
class _BuiltNode:
    source: _Round8NodeSource
    context_digests: tuple[str, ...]
    inherited_rows: tuple[dict[str, Any], ...]
    predecessor_rows: tuple[dict[str, Any], ...]
    worker_bytes: bytes
    worker_digest: str
    envelope: ResearchNodeEnvelope
    submission: ResearchSubmission
    telemetry: ResearchNodeTelemetry
    transcript_entry_bytes: bytes
    transcript_entry_digest: str
    domain_submission: DiscoverySubmission
    artifact: Artifact


def output_spec(path: Path, media_type: str) -> _OutputSpec:
    """Construct one explicit retained round-eight output specification."""

    return _OutputSpec(path, media_type)


def _frozen(relative: str, size: int, digest_hex: str) -> _FrozenFile:
    return _FrozenFile(REPOSITORY_ROOT / relative, size, f"sha256:{digest_hex}")


def _frozen_output(
    relative: str, media_type: str, size: int, digest_hex: str
) -> _OutputSpec:
    return _OutputSpec(
        REPOSITORY_ROOT / relative,
        media_type,
        expected_size=size,
        expected_digest=f"sha256:{digest_hex}",
    )


R5_CORE_REPORT = _frozen(
    "runtime/spider_universal_round5/five_arm_core_frontier.md",
    21094,
    "f4c50273b8ef125fcadb39002a312a94cdfdf482d35d5a09d1608e7fae49d50e",
)
R6_RECURRENCE_REPORT = _frozen(
    "runtime/spider_universal_round6/topfive_recurrence.md",
    15481,
    "a7a281f2f7ff94538049cdf2bfecc241e9545e334515c907a0be49eb3bc740c7",
)
R6_TOPFIVE_SOURCE = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFivePathCover.lean",
    16044,
    "6351f068b77dd4daa7b808862c50103268fa4ee717e9f4e024bd582d53bac224",
)
R6_TOPFIVE_AUDIT = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFivePathCoverAudit.lean",
    2075,
    "cb9200178f2d34b882b436fa2a0d9a273f54012294fd694856b4eb6c11f37e20",
)
R6_ZIPPER_SOURCE = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipper.lean",
    58294,
    "8e5fc0b217b32122fc8e7cbad58f1330004521fa06e75eb2024cc62737126067",
)
R7_ALL_GENERATOR_REPORT = _frozen(
    "runtime/spider_universal_round7/topfive_zipper_all_formalization.md",
    7946,
    "6f7fc50621152f75b1c901373377578e08549e9533e739b910d0924618b84256",
)
R7_ALL_GENERATOR_SOURCE = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipperAll.lean",
    58730,
    "6c8386a707cd646452ffff4e861eed3fc9bca58f8fe112e0988865f12d9d99b3",
)
R7_ALL_GENERATOR_AUDIT = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipperAllAudit.lean",
    5753,
    "43e568666e2190f3c68d9b72d2310205f3a0b2b42c327f0c418cb7d480327c1d",
)
R7_E_REPORT = _frozen(
    "runtime/spider_universal_round7/topfive_successor_search.md",
    14990,
    "56240e2d3e9e347332ea637459d35880af6268f5ca20c0f12bd5d643429238c2",
)
R7_G_REPORT = _frozen(
    "runtime/spider_universal_round7/topfive_structural_attack.md",
    18206,
    "803b6e0f071b4ac1127f8be0a47924f147f561d615b7bceaa7cbbd40bd0f06f3",
)
R7_FRONTIER_SCOPE = _frozen(
    "runtime/spider_universal_round7/topfive_frontier.scope.json",
    5759,
    "ef8b694cb3220332d361c11f87ffff2a3a6bd6767d532e25ddf832f6f00f2a58",
)
R7_FRONTIER_SOURCE = _frozen(
    "src/proofgraph_spider_universal_round7/frontier.py",
    57736,
    "87dee9c49b38c4eadaa43cec42b94228817881b1292fceb5f31aaeee259efc80",
)


def _read_source(path: Path, *, maximum: int, canonical_json: bool = False) -> bytes:
    try:
        return _bounded_regular_bytes(
            path, maximum=maximum, require_canonical_json=canonical_json
        )
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"round-eight source cannot be read safely: {path}") from exc


def _require_disjoint_workspaces(workspace_root: Path, parent_workspace: Path) -> None:
    if type(parent_workspace) is not type(Path()):
        raise TypeError("parent workspace must be an exact platform Path")
    try:
        child = workspace_root.resolve(strict=False)
        parent = parent_workspace.resolve(strict=False)
    except (OSError, RuntimeError) as exc:
        raise ValueError("round-eight workspace roots cannot be resolved safely") from exc
    if _paths_overlap(child, parent):
        raise ValueError("round-eight parent and child workspaces must be disjoint")


def _require_workspace_disjoint_from_sources(
    workspace_root: Path,
    output_groups: tuple[tuple[_OutputSpec, ...], ...],
) -> None:
    try:
        child = workspace_root.resolve(strict=False)
        repository = REPOSITORY_ROOT.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError("round-eight source boundaries cannot be resolved safely") from exc

    protected: list[Path] = [
        REPOSITORY_ROOT / "src",
        REPOSITORY_ROOT / "tests",
        REPOSITORY_ROOT / "tools",
        REPOSITORY_ROOT / "spider_pack",
        REPOSITORY_ROOT / "spider_universal_lean_pack",
        SOURCE_SEED_PATH,
        R5_CORE_REPORT.path,
        R6_RECURRENCE_REPORT.path,
        R6_TOPFIVE_SOURCE.path,
        R6_TOPFIVE_AUDIT.path,
        R6_ZIPPER_SOURCE.path,
        R7_ALL_GENERATOR_REPORT.path,
        R7_ALL_GENERATOR_SOURCE.path,
        R7_ALL_GENERATOR_AUDIT.path,
        R7_E_REPORT.path,
        R7_G_REPORT.path,
        R7_FRONTIER_SCOPE.path,
        R7_FRONTIER_SOURCE.path,
    ]
    protected.extend(spec.path for group in output_groups for spec in group)
    for path in protected:
        try:
            resolved = path.resolve(strict=False)
        except (OSError, RuntimeError) as exc:
            raise ValueError(
                f"round-eight source path cannot be resolved safely: {path}"
            ) from exc
        if _paths_overlap(child, resolved):
            raise ValueError("round-eight workspace and source paths must be disjoint")
        try:
            resolved.relative_to(repository)
        except ValueError:
            continue
        protected_parent = resolved if resolved.is_dir() else resolved.parent
        if _paths_overlap(child, protected_parent):
            raise ValueError(
                "round-eight workspace and repository source trees must be disjoint"
            )


def _read_frozen_file(item: _FrozenFile) -> bytes:
    item.__post_init__()
    payload = _read_source(item.path, maximum=1024 * 1024)
    if len(payload) != item.size or sha256_digest(payload) != item.digest:
        raise RuntimeError(f"frozen round-eight context drifted: {item.path}")
    return payload


def _storage_get(storage: FilesystemStorage, digest: str, *, label: str) -> bytes:
    try:
        return storage.get(digest)
    except (OSError, KeyError, ValueError) as exc:
        raise RuntimeError(f"{label} lacks retained bytes for {digest}") from exc


def _remember_blob(blobs: dict[str, bytes], digest: str, payload: bytes) -> None:
    previous = blobs.get(digest)
    if previous is not None and previous != payload:
        raise RuntimeError("one parent CAS digest names conflicting bytes")
    blobs[digest] = payload


def _claim_by_kind(claims: tuple[Claim, ...], kind: str) -> Claim:
    matches = tuple(claim for claim in claims if claim.kind == kind)
    if len(matches) != 1:
        raise RuntimeError(f"parent campaign must contain exactly one {kind!r} claim")
    return matches[0]


def _load_parent_state(parent_workspace: Path) -> _ParentState:
    if type(parent_workspace) is not type(Path()):
        raise TypeError("parent workspace must be an exact platform Path")
    if parent_workspace.is_symlink() or not parent_workspace.is_dir():
        raise ValueError("parent workspace must be an exact existing directory")
    parent_root = parent_workspace.resolve(strict=True)
    ledger_path = parent_workspace / "research.sqlite3"
    if ledger_path.parent.resolve(strict=True) != parent_root:
        raise ValueError("parent ledger path escapes its workspace")
    try:
        metadata = ledger_path.lstat()
    except FileNotFoundError as exc:
        raise ValueError(
            "parent ledger must be an existing regular non-symlink file"
        ) from exc
    if ledger_path.is_symlink() or not stat.S_ISREG(metadata.st_mode):
        raise ValueError("parent ledger must be an existing regular non-symlink file")
    _require_managed_workspace_paths(parent_workspace)
    _require_content_layout(parent_workspace, label="round-eight parent")
    _require_single_link_managed_files(parent_workspace, label="round-eight parent")
    parent_inventory = _cas_inventory(parent_workspace, label="round-eight parent")

    snapshot_path = parent_workspace / PARENT_SNAPSHOT_FILENAME
    snapshot_bytes = _read_source(
        snapshot_path, maximum=1024 * 1024, canonical_json=True
    )
    if (
        len(snapshot_bytes) != PARENT_SNAPSHOT_SIZE
        or sha256_digest(snapshot_bytes) != PARENT_SNAPSHOT_DIGEST
    ):
        raise RuntimeError("round eight requires the exact reviewed parent snapshot")
    snapshot = _decode_object(snapshot_bytes, label="round-seven campaign snapshot")
    if (
        snapshot.get("campaign_id")
        != "spider-six-arm-universal-structured-discovery-round-7"
        or snapshot.get("snapshot_profile")
        != "proofgraph.spiders.universal.research-round7-snapshot/1"
        or snapshot.get("authority") is not False
        or snapshot.get("source_only_preapproval") is not True
        or snapshot.get("root_observational_status") != "unresolved"
        or snapshot.get("activation_record_created") is not False
        or snapshot.get("attempt_record_created") is not False
        or snapshot.get("claim_status_record_created") is not False
        or snapshot.get("closure_record_created") is not False
        or snapshot.get("validation_record_created") is not False
        or snapshot.get("successor_classification_created") is not False
        or snapshot.get("routing_selection_authority") is not False
        or snapshot.get("replay_input_digest") != PARENT_REPLAY_INPUT_DIGEST
        or snapshot.get("parent_routing_plan_digest") != PARENT_ROUTING_PLAN_DIGEST
        or snapshot.get("expected_cumulative_ledger_record_count")
        != PARENT_RECORD_COUNT
        or snapshot.get("expected_cumulative_cas_object_count") != PARENT_BLOB_COUNT
        or snapshot.get("selected_route_indexes") != [4, 4, 4, 4]
        or snapshot.get("node_count") != 4
    ):
        raise RuntimeError("parent campaign is outside the unresolved authority-inert boundary")

    try:
        with SQLiteLedger(ledger_path) as ledger:
            ledger.validate_integrity()
            records = ledger.records()
            if len(records) != PARENT_RECORD_COUNT or ledger.attempts():
                raise RuntimeError("parent campaign does not have its exact reviewed topology")
            record_set_digest = _record_set_digest(records)
            if record_set_digest != PARENT_RECORD_SET_DIGEST:
                raise RuntimeError("parent campaign record set differs from the reviewed parent")
            snapshot_records = ledger.records(kind="UniversalResearchRound7Snapshot")
            if (
                len(snapshot_records) != 1
                or snapshot_records[0].content_id != PARENT_SNAPSHOT_DIGEST
                or snapshot_records[0].canonical_bytes != snapshot_bytes
            ):
                raise RuntimeError("parent snapshot file and ledger record differ")
            routing_records = ledger.records(kind="UniversalResearchFrontierRoutingPlan")
            if (
                len(routing_records) != 1
                or routing_records[0].content_id != PARENT_ROUTING_PLAN_DIGEST
            ):
                raise RuntimeError("parent lacks the exact inherited routing record")
            routing_bytes = routing_records[0].canonical_bytes
            for forbidden in FORBIDDEN_AUTHORITY_KINDS:
                if ledger.records(kind=forbidden):
                    raise RuntimeError(f"parent campaign unexpectedly contains {forbidden}")
    except sqlite3.Error as exc:
        raise RuntimeError("parent round-seven ledger cannot be read safely") from exc

    try:
        routing_plan = FrontierRoutingPlan.from_bytes(routing_bytes)
    except (TypeError, ValueError) as exc:
        raise RuntimeError("inherited frontier routing plan failed its strict schema") from exc
    if (
        routing_plan.to_bytes() != routing_bytes
        or routing_plan.payload_digest != PARENT_ROUTING_PLAN_DIGEST
        or routing_plan.parent_round2_snapshot_digest != ROUTING_PARENT_SNAPSHOT_DIGEST
        or routing_plan.authority is not False
        or routing_plan.claim_status is not None
        or routing_plan.core_records_created is not False
        or tuple(route.route_type for route in routing_plan.routes) != ROUTE_TYPE_ORDER
    ):
        raise RuntimeError("inherited frontier routing identity or authority boundary drifted")

    storage = FilesystemStorage(parent_workspace / "content")
    blobs: dict[str, bytes] = {}
    claims: list[Claim] = []
    edges: list[EvidenceEdge] = []
    submissions: list[ResearchSubmission] = []
    artifacts: list[Artifact] = []
    for record in records:
        if record.kind == "Artifact":
            artifact = Artifact.from_dict(
                _decode_object(record.canonical_bytes, label="parent Artifact")
            )
            artifact.require_valid_digest()
            artifacts.append(artifact)
            payload = _storage_get(storage, artifact.payload_digest, label="parent CAS")
            _remember_blob(blobs, artifact.payload_digest, payload)
        elif record.kind == "ResearchSubmission":
            submission = ResearchSubmission.from_bytes(record.canonical_bytes)
            submissions.append(submission)
            for output in submission.outputs:
                retained = _storage_get(storage, output.payload_digest, label="parent CAS")
                if retained != output.payload:
                    raise RuntimeError("parent research output differs from its CAS blob")
                _remember_blob(blobs, output.payload_digest, retained)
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

    counts = Counter(record.kind for record in records)
    expected_counts = {
        "Artifact": 44,
        "Claim": 3,
        "EvidenceEdge": 29,
        "ResearchNodeEnvelope": 29,
        "ResearchNodeTelemetry": 29,
        "ResearchSubmission": 29,
        "ResearchTranscript": 7,
        "ResearchTranscriptEntry": 29,
        "ResearchWorkerIdentity": 29,
    }
    if any(counts[kind] != count for kind, count in expected_counts.items()):
        raise RuntimeError("parent campaign principal record-kind counts drifted")
    if (
        len(blobs) != PARENT_BLOB_COUNT
        or frozenset(blobs) != parent_inventory
        or len(claims) != 3
        or len(edges) != 29
        or len(submissions) != 29
        or len(artifacts) != 44
    ):
        raise RuntimeError("parent campaign blob, graph, or submission inventory drifted")
    ClaimGraph(claims, edges)

    submissions_by_digest = {item.payload_digest: item for item in submissions}
    artifacts_by_digest = {item.artifact_digest: item for item in artifacts}
    for binding in routing_plan.source_bindings:
        submission = submissions_by_digest.get(binding.research_submission_digest)
        if submission is None:
            raise RuntimeError("routing source binding lacks its retained parent submission")
        output_digests = tuple(item.payload_digest for item in submission.outputs)
        if (
            output_digests != binding.output_payload_digests
            or output_digests[0] != binding.primary_output_payload_digest
        ):
            raise RuntimeError("routing source binding differs from retained parent outputs")

    parent_rows = snapshot.get("research_nodes")
    if type(parent_rows) is not list or len(parent_rows) != 4:
        raise RuntimeError("parent round-seven node inventory drifted")
    for index, row in enumerate(parent_rows):
        if type(row) is not dict or row.get("node_index") != index:
            raise RuntimeError("parent round-seven node order drifted")
        submission = submissions_by_digest.get(row.get("research_submission_digest"))
        artifact = artifacts_by_digest.get(row.get("discovery_artifact_digest"))
        if submission is None or artifact is None:
            raise RuntimeError("parent round-seven node lacks its retained records")
        if [item.payload_digest for item in submission.outputs] != row.get(
            "output_blob_digests"
        ):
            raise RuntimeError("parent round-seven node output identity drifted")

    safe_claim = _claim_by_kind(tuple(claims), "safe-zone-assembly-obligation")
    hub_claim = _claim_by_kind(tuple(claims), "hub-zero-five-arm-premise")
    if set(snapshot["inherited_open_dependency_claim_digests"]) != {
        safe_claim.claim_digest,
        hub_claim.claim_digest,
    }:
        raise RuntimeError("parent open dependency inventory drifted")

    return _ParentState(
        snapshot_bytes=snapshot_bytes,
        snapshot=snapshot,
        routing_bytes=routing_bytes,
        routing_plan=routing_plan,
        records=records,
        record_set_digest=record_set_digest,
        blobs=tuple(sorted(blobs.items())),
        claims=tuple(claims),
        edges=tuple(edges),
        submissions=tuple(submissions),
        artifacts=tuple(artifacts),
    )


def _inherited(node_index: int, *outputs: tuple[int, _FrozenFile]) -> _InheritedRead:
    return _InheritedRead(
        node_index,
        tuple(_InheritedOutputRead(index, frozen_file) for index, frozen_file in outputs),
    )


def _selected_route_sources(
    parent: _ParentState,
    *,
    generic_f_sorting_outputs: tuple[_OutputSpec, ...],
    complement_refresh_g_outputs: tuple[_OutputSpec, ...],
    refresh_h_discovery_outputs: tuple[_OutputSpec, ...],
    complement_refresh_h_outputs: tuple[_OutputSpec, ...],
    frontier_synthesis_outputs: tuple[_OutputSpec, ...],
) -> tuple[_Round8NodeSource, ...]:
    plan = parent.routing_plan
    if (
        len(plan.routes) != 7
        or type(plan.routes[4]) is not FiveArmLiteratureComplementRoute
        or plan.routes[4].route_type != FIVE_ARM_LITERATURE_ROUTE
    ):
        raise RuntimeError("parent routing plan lacks the exact round-eight route")
    bindings = {item.source_role: item for item in plan.source_bindings}
    binding = bindings.get(LITERATURE_SOURCE_ROLE)
    if binding is None:
        raise RuntimeError("parent routing plan lacks the round-eight source binding")
    hub_claim = _claim_by_kind(parent.claims, "hub-zero-five-arm-premise")
    statement_digest = hub_zero_five_arm_statement().payload_digest
    scope = HubZeroFiveArmScope()

    def node(
        *,
        node_id: str,
        instruction: str,
        static_contexts: tuple[_FrozenFile, ...],
        inherited_reads: tuple[_InheritedRead, ...],
        predecessor_reads: tuple[_PredecessorRead, ...],
        outputs: tuple[_OutputSpec, ...],
        primary_format: str,
        relation: str,
        focus: str,
    ) -> _Round8NodeSource:
        return _Round8NodeSource(
            node_id=node_id,
            target_claim_digest=hub_claim.claim_digest,
            target_statement_digest=statement_digest,
            target_scope=scope,
            route_selection=_RouteSelection(4, plan.routes[4]),
            source_binding=binding,
            instruction=instruction,
            static_contexts=static_contexts,
            inherited_reads=inherited_reads,
            predecessor_reads=predecessor_reads,
            outputs=outputs,
            primary_format=primary_format,
            intended_relation=relation,
            focus=focus,
        )

    nodes = (
        node(
            node_id="topfive-generic-f-sorting-formalization-round8",
            instruction=(
                "Retain the reviewed generic dependent whole-block sorting bridge "
                "for every finite alpha-generator word and its Lean audit."
            ),
            static_contexts=(),
            inherited_reads=(
                _inherited(
                    0,
                    (0, R7_ALL_GENERATOR_REPORT),
                    (1, R7_ALL_GENERATOR_SOURCE),
                    (2, R7_ALL_GENERATOR_AUDIT),
                ),
            ),
            predecessor_reads=(),
            outputs=generic_f_sorting_outputs,
            primary_format="markdown",
            relation="tests route 4 by sorting every finite alpha-generator word",
            focus="topfive-generic-f-sorting-lean-formalization",
        ),
        node(
            node_id="topfive-complement-refresh-g-formalization-round8",
            instruction=(
                "Retain the reviewed generic complement-refresh construction, "
                "the exact G family, and its Lean audit."
            ),
            static_contexts=(R6_TOPFIVE_SOURCE, R6_ZIPPER_SOURCE),
            inherited_reads=(_inherited(2, (0, R7_G_REPORT)),),
            predecessor_reads=(),
            outputs=complement_refresh_g_outputs,
            primary_format="markdown",
            relation="tests route 4 by kernel-checking complement refresh and G",
            focus="topfive-complement-refresh-g-lean-formalization",
        ),
        node(
            node_id="topfive-refresh-h-discovery-round8",
            instruction=(
                "Retain the reviewed H-family discovery, exact separation from "
                "F, E, and G, and its reproducibility telemetry."
            ),
            static_contexts=(
                R5_CORE_REPORT,
                R6_RECURRENCE_REPORT,
                R6_TOPFIVE_SOURCE,
                R6_TOPFIVE_AUDIT,
            ),
            inherited_reads=(
                _inherited(1, (0, R7_E_REPORT)),
                _inherited(2, (0, R7_G_REPORT)),
                _inherited(3, (0, R7_FRONTIER_SCOPE), (1, R7_FRONTIER_SOURCE)),
            ),
            predecessor_reads=(),
            outputs=refresh_h_discovery_outputs,
            primary_format="markdown",
            relation="tests route 4 with the new positive refresh family H",
            focus="topfive-refresh-h-discovery",
        ),
        node(
            node_id="topfive-complement-refresh-h-formalization-round8",
            instruction=(
                "Retain the reviewed E-base complement-refresh application, "
                "the exact H family, and its Lean audit."
            ),
            static_contexts=(),
            inherited_reads=(_inherited(1, (0, R7_E_REPORT)),),
            predecessor_reads=(
                _PredecessorRead(1, (0, 1, 2)),
                _PredecessorRead(2, (0,)),
            ),
            outputs=complement_refresh_h_outputs,
            primary_format="markdown",
            relation="tests route 4 by kernel-checking the refresh family H",
            focus="topfive-complement-refresh-h-lean-formalization",
        ),
        node(
            node_id="topfive-typed-frontier-synthesis-round8",
            instruction=(
                "Retain the canonical typed round-eight frontier scope and its "
                "isolated implementation, API, and hostile-test attachments."
            ),
            static_contexts=(),
            inherited_reads=(),
            predecessor_reads=(
                _PredecessorRead(0, (0, 1, 2)),
                _PredecessorRead(1, (0, 1, 2)),
                _PredecessorRead(2, (0,)),
            ),
            outputs=frontier_synthesis_outputs,
            primary_format="canonical-json",
            relation="tests route 4 by synthesizing its typed H-subtracted frontier",
            focus="topfive-typed-frontier-synthesis",
        ),
    )
    if tuple(item.route_selection.route_index for item in nodes) != ROUND8_ROUTE_INDEX_ORDER:
        raise RuntimeError("round-eight node order drifted")
    for node_index, source in enumerate(nodes):
        source.__post_init__()
        if any(item.node_index >= node_index for item in source.predecessor_reads):
            raise RuntimeError("round-eight predecessors must point to earlier nodes")
    return nodes


def _worker_identity_bytes(node_id: str) -> bytes:
    return canonical_json_bytes(
        {
            "authority": False,
            "identity_profile": "proofgraph.research.orchestrated-subagent-import/8",
            "node_id": node_id,
            "provider_identity_disclosed": False,
            "schema_version": 1,
            "worker_class": "open-ended-llm-research-worker",
        }
    )


def _node_binding_row(source: _Round8NodeSource) -> dict[str, Any]:
    return {
        "parent_source_binding_digest": source.source_binding.payload_digest,
        "route_index": source.route_selection.route_index,
        "route_payload_digest": source.route_selection.route.payload_digest,
        "route_selection_digest": source.route_selection.payload_digest,
        "route_type": source.route_selection.route.route_type,
    }


def _submission_artifact(
    *,
    source: _Round8NodeSource,
    submission: DiscoverySubmission,
    transcript_entry_digest: str,
    output_blob_digests: tuple[str, ...],
    parent_snapshot_artifact_digest: str,
    routing_plan_artifact_digest: str,
    inherited_rows: tuple[dict[str, Any], ...],
    predecessor_rows: tuple[dict[str, Any], ...],
) -> Artifact:
    inherited_artifacts = tuple(
        row["discovery_artifact_digest"] for row in inherited_rows
    )
    predecessor_artifacts = tuple(
        row["discovery_artifact_digest"] for row in predecessor_rows
    )
    return Artifact(
        payload_digest=submission.payload_digest,
        kind=DISCOVERY_SUBMISSION_ARTIFACT_KIND,
        problem_version=PROBLEM_VERSION,
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        logical_scope=_scope_ref(source.target_scope),
        producer_attempt=f"{TRANSCRIPT_PRODUCER_PREFIX}{transcript_entry_digest}",
        parent_artifact_digests=tuple(
            sorted(
                {
                    parent_snapshot_artifact_digest,
                    routing_plan_artifact_digest,
                    *inherited_artifacts,
                    *predecessor_artifacts,
                }
            )
        ),
        declared_trust_requirements={
            "authority": False,
            "classification": "untrusted-open-ended-research-output",
            "promotion_requires_separate_validation": True,
        },
        provenance={
            "campaign_id": ROUND8_CAMPAIGN_ID,
            "inherited_parent_dependencies": list(inherited_rows),
            "output_blob_digests": list(output_blob_digests),
            "parent_frontier_routing_plan_digest": PARENT_ROUTING_PLAN_DIGEST,
            "parent_snapshot_digest": PARENT_SNAPSHOT_DIGEST,
            "parent_source_binding_digest": source.source_binding.payload_digest,
            "predecessor_dependencies": list(predecessor_rows),
            "research_transcript_entry_digest": transcript_entry_digest,
            "route_index": source.route_selection.route_index,
            "route_payload_digest": source.route_selection.route.payload_digest,
            "route_selection_digest": source.route_selection.payload_digest,
            "route_type": source.route_selection.route.route_type,
            "submission_payload_digest": submission.payload_digest,
        },
        media_type="application/vnd.proofgraph.spider-discovery-submission+json",
    ).with_digest()


def _preflight_existing_round8_ledger(
    ledger_path: Path,
    *,
    workspace_root: Path,
    input_bytes: bytes,
    input_digest: str,
    expected_records: tuple[tuple[str, str], ...],
    expected_blob_digests: frozenset[str],
) -> None:
    _require_single_link_managed_files(workspace_root, label="round-eight")
    existing_blobs = _cas_inventory(workspace_root, label="round-eight")
    unexpected_blobs = sorted(existing_blobs - expected_blob_digests)
    if unexpected_blobs:
        raise RuntimeError(
            "existing round-eight CAS contains objects outside the exact replay "
            f"topology: {unexpected_blobs!r}"
        )
    if not ledger_path.exists():
        return
    try:
        with SQLiteLedger(ledger_path) as ledger:
            ledger.validate_integrity()
            records = ledger.records()
            if not records:
                return
            if ledger.attempts():
                raise RuntimeError("existing round-eight ledger contains attempt state")
            bindings = ledger.records(kind="UniversalResearchRound8Input")
            if (
                len(bindings) != 1
                or bindings[0].content_id != input_digest
                or bindings[0].canonical_bytes != input_bytes
            ):
                raise RuntimeError(
                    "existing round-eight ledger differs from exact replay inputs"
                )
            actual = {(record.kind, record.content_id) for record in records}
            unexpected = sorted(actual - set(expected_records))
            if unexpected:
                raise RuntimeError(
                    "existing round-eight ledger contains records outside the exact "
                    f"replay topology: {unexpected!r}"
                )
    except sqlite3.Error as exc:
        raise RuntimeError("existing round-eight ledger cannot be read safely") from exc


def start_universal_spider_research_round8(
    workspace_root: Path,
    *,
    generic_f_sorting_outputs: tuple[_OutputSpec, ...],
    complement_refresh_g_outputs: tuple[_OutputSpec, ...],
    refresh_h_discovery_outputs: tuple[_OutputSpec, ...],
    complement_refresh_h_outputs: tuple[_OutputSpec, ...],
    frontier_synthesis_outputs: tuple[_OutputSpec, ...],
    parent_workspace: Path = PARENT_WORKSPACE,
) -> UniversalResearchRound8Result:
    """Import exact round seven and retain five round-eight node outputs."""

    if type(workspace_root) is not type(Path()):
        raise TypeError("workspace_root must be an exact platform Path")
    output_groups = (
        generic_f_sorting_outputs,
        complement_refresh_g_outputs,
        refresh_h_discovery_outputs,
        complement_refresh_h_outputs,
        frontier_synthesis_outputs,
    )
    for outputs in output_groups:
        if type(outputs) is not tuple or any(type(item) is not _OutputSpec for item in outputs):
            raise TypeError("round-eight outputs must be exact _OutputSpec tuples")
        if not 1 <= len(outputs) <= MAX_ROUND8_OUTPUT_BLOBS:
            raise ValueError(
                f"round-eight nodes require 1..{MAX_ROUND8_OUTPUT_BLOBS} outputs"
            )
        for item in outputs:
            item.__post_init__()
    if len(generic_f_sorting_outputs) < 3:
        raise ValueError("round-eight generic-F sorting requires at least three outputs")
    if len(complement_refresh_g_outputs) < 3:
        raise ValueError("round-eight G formalization requires at least three outputs")
    if len(complement_refresh_h_outputs) < 3:
        raise ValueError("round-eight H formalization requires at least three outputs")
    if len(frontier_synthesis_outputs) < 4:
        raise ValueError("round-eight typed frontier synthesis requires at least four outputs")

    _require_disjoint_workspaces(workspace_root, parent_workspace)
    _require_workspace_disjoint_from_sources(workspace_root, output_groups)
    if workspace_root.exists() and workspace_root.is_symlink():
        raise ValueError("round-eight workspace must not be a symlink")
    parent = _load_parent_state(parent_workspace)
    try:
        workspace_root.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ValueError("round-eight workspace cannot be created safely") from exc
    if not workspace_root.is_dir():
        raise ValueError("round-eight workspace is not a directory")
    _require_managed_workspace_paths(workspace_root)
    _require_content_layout(workspace_root, label="round-eight")
    _require_single_link_managed_files(workspace_root, label="round-eight")
    ledger_path = workspace_root / "research.sqlite3"
    snapshot_path = workspace_root / "campaign.snapshot.json"

    nodes = _selected_route_sources(
        parent,
        generic_f_sorting_outputs=generic_f_sorting_outputs,
        complement_refresh_g_outputs=complement_refresh_g_outputs,
        refresh_h_discovery_outputs=refresh_h_discovery_outputs,
        complement_refresh_h_outputs=complement_refresh_h_outputs,
        frontier_synthesis_outputs=frontier_synthesis_outputs,
    )
    captured_rows: list[tuple[tuple[str, bytes], ...]] = []
    all_output_bytes = 0
    for source in nodes:
        captured: list[tuple[str, bytes]] = []
        node_bytes = 0
        for spec in source.outputs:
            payload = _read_source(spec.path, maximum=MAX_ROUND8_OUTPUT_BLOB_BYTES)
            if spec.expected_size is not None and (
                len(payload) != spec.expected_size
                or sha256_digest(payload) != spec.expected_digest
            ):
                raise RuntimeError(f"frozen round-eight output drifted: {spec.path}")
            node_bytes += len(payload)
            all_output_bytes += len(payload)
            if node_bytes > MAX_ROUND8_NODE_OUTPUT_BYTES:
                raise ValueError("round-eight node output aggregate exceeds its byte cap")
            if all_output_bytes > MAX_ROUND8_ALL_OUTPUT_BYTES:
                raise ValueError("round-eight campaign output aggregate exceeds its byte cap")
            captured.append((spec.media_type, payload))
        primary = captured[0][1]
        try:
            decoded = primary.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("round-eight primary output must be UTF-8") from exc
        if source.primary_format == "markdown":
            if not decoded.strip():
                raise ValueError("round-eight primary Markdown output is empty")
        else:
            try:
                canonical = canonical_json_bytes(json.loads(decoded))
            except (UnicodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
                raise ValueError("round-eight frontier scope must be canonical JSON") from exc
            if canonical != primary:
                raise ValueError("round-eight frontier scope must be canonical JSON")
        captured_rows.append(tuple(captured))
    captured_outputs = tuple(captured_rows)

    context_payloads: dict[Path, bytes] = {}
    for source in nodes:
        contexts = list(source.static_contexts)
        contexts.extend(
            output.frozen_file
            for dependency in source.inherited_reads
            for output in dependency.outputs
        )
        for item in contexts:
            if item.path not in context_payloads:
                context_payloads[item.path] = _read_frozen_file(item)

    seed_bytes = _read_source(SOURCE_SEED_PATH, maximum=1024 * 1024, canonical_json=True)
    seed_digest = sha256_digest(seed_bytes)
    round1_records = tuple(
        record
        for record in parent.records
        if record.kind == "UniversalResearchCampaignSnapshot"
    )
    if len(round1_records) != 1:
        raise RuntimeError("parent campaign lacks its unique round-one snapshot")
    round1_snapshot = _decode_object(
        round1_records[0].canonical_bytes,
        label="imported round-one campaign snapshot",
    )
    if seed_digest != round1_snapshot.get("campaign_seed_digest"):
        raise RuntimeError("round-eight seed differs from the inherited campaign seed")

    sandbox_policy_bytes = canonical_json_bytes(
        {
            "authority": False,
            "declared_limits_enforced": False,
            "enforcement_receipt_present": False,
            "policy_profile": "proofgraph.research.round8-historical-import/1",
            "schema_version": 1,
            "status": "orchestrated-subagent-output-import-not-production-execution",
            "worker_capabilities_reconstructed_completely": False,
        }
    )
    sandbox_policy_digest = sha256_digest(sandbox_policy_bytes)
    tool_policy = ResearchToolPolicy(
        sandbox_policy_digest=sandbox_policy_digest,
        allowed_tool_ids=("compiler", "filesystem-read", "lean", "python", "shell"),
    )
    network_policy = ResearchNetworkPolicy(mode="disabled", allowed_hosts=())
    budget = ResearchResourceBudget(
        max_output_blobs=MAX_ROUND8_OUTPUT_BLOBS,
        max_output_blob_bytes=MAX_ROUND8_OUTPUT_BLOB_BYTES,
        max_total_output_bytes=MAX_ROUND8_NODE_OUTPUT_BYTES,
        max_wall_time_ms=6 * 60 * 60 * 1000,
        max_peak_memory_bytes=64 * 1024 * 1024 * 1024,
        max_tool_calls=10_000,
        max_network_requests=0,
    )

    parent_import_bytes = canonical_json_bytes(
        {
            "authority": False,
            "import_profile": "proofgraph.research.cumulative-parent-import/1",
            "parent_frontier_routing_plan_digest": PARENT_ROUTING_PLAN_DIGEST,
            "parent_ledger_record_count": len(parent.records),
            "parent_ledger_record_set_digest": parent.record_set_digest,
            "parent_snapshot_digest": PARENT_SNAPSHOT_DIGEST,
            "schema_version": 1,
        }
    )
    parent_import_digest = sha256_digest(parent_import_bytes)
    parent_snapshot_artifact = Artifact(
        payload_digest=PARENT_SNAPSHOT_DIGEST,
        kind=ROUND8_PARENT_ARTIFACT_KIND,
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
            "campaign_id": ROUND8_CAMPAIGN_ID,
            "parent_ledger_record_set_digest": parent.record_set_digest,
            "parent_snapshot_digest": PARENT_SNAPSHOT_DIGEST,
        },
        media_type="application/vnd.proofgraph.spider-research-snapshot+json",
    ).with_digest()
    routing_plan_artifact = Artifact(
        payload_digest=PARENT_ROUTING_PLAN_DIGEST,
        kind=ROUND8_ROUTING_ARTIFACT_KIND,
        problem_version=PROBLEM_VERSION,
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        logical_scope=_scope_ref(UniversalRootScope()),
        producer_attempt=f"research-parent-routing-import:{parent_import_digest}",
        parent_artifact_digests=(parent_snapshot_artifact.artifact_digest,),
        declared_trust_requirements={
            "authority": False,
            "classification": "parent-authority-inert-frontier-routing-plan",
            "validation_required_before_use": True,
        },
        provenance={
            "campaign_id": ROUND8_CAMPAIGN_ID,
            "parent_snapshot_digest": PARENT_SNAPSHOT_DIGEST,
            "routing_parent_snapshot_digest": ROUTING_PARENT_SNAPSHOT_DIGEST,
            "routing_plan_digest": PARENT_ROUTING_PLAN_DIGEST,
            "routing_plan_profile": ROUTING_PLAN_PROFILE,
        },
        media_type="application/vnd.proofgraph.spider-frontier-routing-plan+json",
    ).with_digest()

    parent_rows = parent.snapshot["research_nodes"]
    parent_submissions = {item.payload_digest: item for item in parent.submissions}
    parent_artifacts = {item.artifact_digest: item for item in parent.artifacts}
    transcript = ResearchTranscript(ROUND8_CAMPAIGN_ID)
    built_nodes: list[_BuiltNode] = []
    for source, raw_outputs in zip(nodes, captured_outputs, strict=True):
        inherited_rows: list[dict[str, Any]] = []
        inherited_output_digests: list[str] = []
        for dependency in source.inherited_reads:
            try:
                parent_row = parent_rows[dependency.parent_node_index]
            except (IndexError, TypeError) as exc:
                raise RuntimeError("inherited round-seven node index is invalid") from exc
            submission_digest = parent_row.get("research_submission_digest")
            artifact_digest = parent_row.get("discovery_artifact_digest")
            submission = parent_submissions.get(submission_digest)
            if submission is None or artifact_digest not in parent_artifacts:
                raise RuntimeError("inherited round-seven dependency lacks retained records")
            selected_digests: list[str] = []
            selected_indexes: list[int] = []
            for output_read in dependency.outputs:
                try:
                    output = submission.outputs[output_read.output_index]
                except IndexError as exc:
                    raise RuntimeError("inherited round-seven output index is invalid") from exc
                if output.payload_digest != output_read.frozen_file.digest:
                    raise RuntimeError("inherited round-seven output identity drifted")
                selected_indexes.append(output_read.output_index)
                selected_digests.append(output.payload_digest)
            inherited_output_digests.extend(selected_digests)
            inherited_rows.append(
                {
                    "discovery_artifact_digest": artifact_digest,
                    "node_id": parent_row["node_id"],
                    "output_indexes": selected_indexes,
                    "output_payload_digests": selected_digests,
                    "parent_node_index": dependency.parent_node_index,
                    "research_submission_digest": submission_digest,
                }
            )

        predecessor_rows: list[dict[str, Any]] = []
        predecessor_output_digests: list[str] = []
        for dependency in source.predecessor_reads:
            predecessor = built_nodes[dependency.node_index]
            selected_digests: list[str] = []
            for output_index in dependency.output_indexes:
                try:
                    output = predecessor.submission.outputs[output_index]
                except IndexError as exc:
                    raise RuntimeError("round-eight predecessor output index is invalid") from exc
                selected_digests.append(output.payload_digest)
            predecessor_output_digests.extend(selected_digests)
            predecessor_rows.append(
                {
                    "discovery_artifact_digest": predecessor.artifact.artifact_digest,
                    "node_id": predecessor.source.node_id,
                    "node_index": dependency.node_index,
                    "output_indexes": list(dependency.output_indexes),
                    "output_payload_digests": selected_digests,
                    "research_submission_digest": predecessor.submission.payload_digest,
                }
            )

        context_digests = _sorted_digests(
            set(
                (
                    PARENT_SNAPSHOT_DIGEST,
                    PARENT_ROUTING_PLAN_DIGEST,
                    source.target_statement_digest,
                    source.route_selection.payload_digest,
                    source.route_selection.route.payload_digest,
                    source.source_binding.payload_digest,
                    *(item.digest for item in source.static_contexts),
                    *inherited_output_digests,
                    *predecessor_output_digests,
                )
            )
        )
        worker_bytes = _worker_identity_bytes(source.node_id)
        worker_digest = sha256_digest(worker_bytes)
        envelope = ResearchNodeEnvelope(
            node_id=source.node_id,
            frontier_digest=PARENT_ROUTING_PLAN_DIGEST,
            target_digest=source.route_selection.payload_digest,
            context_digests=context_digests,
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
            dependency_digests=context_digests,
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
        entry_bytes = transcript.export_records()[-1]
        entry_digest = sha256_digest(entry_bytes)
        output_digests = tuple(item.payload_digest for item in submission.outputs)
        primary_body = raw_outputs[0][1].decode("utf-8", errors="strict").strip()
        domain_submission = DiscoverySubmission(
            campaign_seed_digest=seed_digest,
            frontier_snapshot_digest=PARENT_SNAPSHOT_DIGEST,
            submission_body=primary_body,
            attachment_payload_digests=_sorted_digests(output_digests),
            target_scope_hint=source.target_scope,
        )
        artifact = _submission_artifact(
            source=source,
            submission=domain_submission,
            transcript_entry_digest=entry_digest,
            output_blob_digests=output_digests,
            parent_snapshot_artifact_digest=parent_snapshot_artifact.artifact_digest,
            routing_plan_artifact_digest=routing_plan_artifact.artifact_digest,
            inherited_rows=tuple(inherited_rows),
            predecessor_rows=tuple(predecessor_rows),
        )
        built_nodes.append(
            _BuiltNode(
                source=source,
                context_digests=context_digests,
                inherited_rows=tuple(inherited_rows),
                predecessor_rows=tuple(predecessor_rows),
                worker_bytes=worker_bytes,
                worker_digest=worker_digest,
                envelope=envelope,
                submission=submission,
                telemetry=telemetry,
                transcript_entry_bytes=entry_bytes,
                transcript_entry_digest=entry_digest,
                domain_submission=domain_submission,
                artifact=artifact,
            )
        )

    if tuple(item.transcript_entry_bytes for item in built_nodes) != transcript.export_records():
        raise RuntimeError("round-eight transcript entry identities drifted")

    input_node_rows: list[dict[str, Any]] = []
    for node_index, item in enumerate(built_nodes):
        source = item.source
        input_node_rows.append(
            {
                **_node_binding_row(source),
                "context_digests": list(item.context_digests),
                "envelope_digest": item.envelope.payload_digest,
                "focus": source.focus,
                "inherited_parent_dependencies": list(item.inherited_rows),
                "intended_relation": source.intended_relation,
                "node_id": source.node_id,
                "node_index": node_index,
                "output_media_types": [output.media_type for output in source.outputs],
                "output_payload_digests": [
                    output.payload_digest for output in item.submission.outputs
                ],
                "parent_source_submission_digest": (
                    source.source_binding.research_submission_digest
                ),
                "predecessor_dependencies": list(item.predecessor_rows),
                "submission_digest": item.submission.payload_digest,
                "target_claim_digest": source.target_claim_digest,
                "target_digest": source.route_selection.payload_digest,
                "target_scope": source.target_scope.to_dict(),
                "target_statement_digest": source.target_statement_digest,
                "worker_identity_digest": item.worker_digest,
            }
        )

    input_bytes = canonical_json_bytes(
        {
            "campaign_id": ROUND8_CAMPAIGN_ID,
            "frontier_routing_implementation_digest": sha256_digest(
                _read_source(
                    REPOSITORY_ROOT
                    / "src"
                    / "proofgraph_spider_universal_round2"
                    / "frontier_routing.py",
                    maximum=1024 * 1024,
                )
            ),
            "frontier_routing_profile": ROUTING_PLAN_PROFILE,
            "materialization_profile": ROUND8_MATERIALIZATION_PROFILE,
            "network_policy": network_policy.to_dict(),
            "nodes": input_node_rows,
            "parent_cas_object_count": PARENT_BLOB_COUNT,
            "parent_ledger_record_count": PARENT_RECORD_COUNT,
            "parent_ledger_record_set_digest": parent.record_set_digest,
            "parent_replay_input_digest": PARENT_REPLAY_INPUT_DIGEST,
            "parent_routing_plan_digest": PARENT_ROUTING_PLAN_DIGEST,
            "parent_snapshot_digest": PARENT_SNAPSHOT_DIGEST,
            "research_budget": budget.to_dict(),
            **{
                f"round{number}_runner_implementation_digest": sha256_digest(
                    _read_source(
                        REPOSITORY_ROOT
                        / "tools"
                        / (
                            "run_spider_universal_research.py"
                            if number == 1
                            else f"run_spider_universal_research_round{number}.py"
                        ),
                        maximum=1024 * 1024,
                    )
                )
                for number in range(1, 8)
            },
            "round8_configuration": {
                "all_output_byte_cap": MAX_ROUND8_ALL_OUTPUT_BYTES,
                "node_output_blob_cap": MAX_ROUND8_OUTPUT_BLOBS,
                "node_output_byte_cap": MAX_ROUND8_NODE_OUTPUT_BYTES,
                "output_blob_byte_cap": MAX_ROUND8_OUTPUT_BLOB_BYTES,
                "route_index_order": list(ROUND8_ROUTE_INDEX_ORDER),
            },
            "round8_input_profile": ROUND8_INPUT_PROFILE,
            "round8_runner_implementation_digest": sha256_digest(
                _read_source(Path(__file__).resolve(), maximum=1024 * 1024)
            ),
            "sandbox_policy_digest": sandbox_policy_digest,
            "schema_version": 1,
            "snapshot_profile": ROUND8_SNAPSHOT_PROFILE,
            "tool_policy": tool_policy.to_dict(),
        }
    )
    input_digest = sha256_digest(input_bytes)

    new_edges = tuple(
        EvidenceEdge(
            kind=EvidenceEdgeKind.TESTS.value,
            parent_claim_digest=item.source.target_claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=(item.artifact.artifact_digest,),
        ).with_digest()
        for item in built_nodes
    )
    graph = ClaimGraph(parent.claims, (*parent.edges, *new_edges))
    for edge in new_edges:
        closure = graph.structural_closure(
            claim_digest=edge.parent_claim_digest,
            supporting_edge_digest=edge.edge_digest,
            requested_status=ClaimStatus.PROVED,
            child_statuses={},
            evidence_valid=True,
            assembly_valid=True,
            coverage_valid=True,
        )
        if closure.eligible or closure.status is not None:
            raise RuntimeError("round-eight tests edge unexpectedly became closable")

    node_rows: list[dict[str, Any]] = []
    for node_index, item in enumerate(built_nodes):
        source = item.source
        node_rows.append(
            {
                **_node_binding_row(source),
                "context_digests": list(item.context_digests),
                "discovery_artifact_digest": item.artifact.artifact_digest,
                "discovery_submission_digest": item.domain_submission.payload_digest,
                "focus": source.focus,
                "inherited_parent_dependencies": list(item.inherited_rows),
                "measurement_state": "unmeasured_external_import",
                "node_id": source.node_id,
                "node_index": node_index,
                "output_blob_digests": [
                    output.payload_digest for output in item.submission.outputs
                ],
                "parent_source_submission_digest": (
                    source.source_binding.research_submission_digest
                ),
                "predecessor_dependencies": list(item.predecessor_rows),
                "research_submission_digest": item.submission.payload_digest,
                "target_claim_digest": source.target_claim_digest,
                "target_digest": source.route_selection.payload_digest,
                "target_statement_digest": source.target_statement_digest,
                "telemetry_digest": item.telemetry.payload_digest,
                "transcript_entry_digest": item.transcript_entry_digest,
            }
        )

    expected_blob_digests = frozenset(
        {
            *(digest for digest, _ in parent.blobs),
            PARENT_SNAPSHOT_DIGEST,
            PARENT_ROUTING_PLAN_DIGEST,
            *(
                output.payload_digest
                for item in built_nodes
                for output in item.submission.outputs
            ),
            *(item.domain_submission.payload_digest for item in built_nodes),
        }
    )
    selected_routes = tuple(item.source.route_selection.route for item in built_nodes)
    snapshot: dict[str, Any] = {
        "activation_record_created": False,
        "attempt_record_created": False,
        "authority": False,
        "campaign_id": ROUND8_CAMPAIGN_ID,
        "claim_status_record_created": False,
        "closure_record_created": False,
        "expected_cumulative_cas_object_count": len(expected_blob_digests),
        "expected_cumulative_ledger_record_count": ROUND8_RECORD_COUNT,
        "inherited_open_dependency_claim_digests": parent.snapshot[
            "inherited_open_dependency_claim_digests"
        ],
        "inherited_parent_dependency_count": sum(
            len(item.inherited_rows) for item in built_nodes
        ),
        "new_tests_edge_digests": sorted(edge.edge_digest for edge in new_edges),
        "node_count": len(built_nodes),
        "parent_cas_object_count": PARENT_BLOB_COUNT,
        "parent_ledger_record_count": len(parent.records),
        "parent_ledger_record_set_digest": parent.record_set_digest,
        "parent_routing_plan_artifact_digest": routing_plan_artifact.artifact_digest,
        "parent_routing_plan_digest": PARENT_ROUTING_PLAN_DIGEST,
        "parent_snapshot_artifact_digest": parent_snapshot_artifact.artifact_digest,
        "parent_snapshot_digest": PARENT_SNAPSHOT_DIGEST,
        "predecessor_dependency_count": sum(
            len(item.predecessor_rows) for item in built_nodes
        ),
        "replay_input_digest": input_digest,
        "research_nodes": node_rows,
        "research_transcript_digest": transcript.payload_digest,
        "root_claim_digest": parent.snapshot["root_claim_digest"],
        "root_observational_status": "unresolved",
        "routing_selection_authority": False,
        "schema_version": 1,
        "selected_route_count": len(selected_routes),
        "selected_route_indexes": list(ROUND8_ROUTE_INDEX_ORDER),
        "selected_route_payload_digests": [route.payload_digest for route in selected_routes],
        "selected_route_types": [route.route_type for route in selected_routes],
        "selected_unique_route_indexes": [4],
        "snapshot_profile": ROUND8_SNAPSHOT_PROFILE,
        "source_only_preapproval": True,
        "successor_classification_created": False,
        "validation_record_created": False,
        "worker_resource_measurements_complete": False,
    }
    snapshot_bytes = canonical_json_bytes(snapshot)
    snapshot_digest = sha256_digest(snapshot_bytes)

    expected_records = [(record.kind, record.content_id) for record in parent.records]
    expected_records.extend(
        (
            ("UniversalResearchRound8Input", input_digest),
            ("UniversalResearchParentImport", parent_import_digest),
            ("ResearchSandboxPolicy", sandbox_policy_digest),
            ("ResearchTranscript", transcript.payload_digest),
            ("Artifact", parent_snapshot_artifact.artifact_digest),
            ("Artifact", routing_plan_artifact.artifact_digest),
            ("UniversalResearchRound8Snapshot", snapshot_digest),
        )
    )
    expected_records.extend(
        ("ResearchWorkerIdentity", item.worker_digest) for item in built_nodes
    )
    expected_records.extend(
        ("ResearchNodeEnvelope", item.envelope.payload_digest) for item in built_nodes
    )
    expected_records.extend(
        ("ResearchSubmission", item.submission.payload_digest) for item in built_nodes
    )
    expected_records.extend(
        ("ResearchNodeTelemetry", item.telemetry.payload_digest) for item in built_nodes
    )
    expected_records.extend(
        ("ResearchTranscriptEntry", item.transcript_entry_digest)
        for item in built_nodes
    )
    expected_records.extend(("Artifact", item.artifact.artifact_digest) for item in built_nodes)
    expected_records.extend(("EvidenceEdge", edge.edge_digest) for edge in new_edges)
    expected_record_tuple = tuple(expected_records)
    if len(expected_record_tuple) != ROUND8_RECORD_COUNT:
        raise RuntimeError("round-eight expected record construction drifted")

    _require_single_link_managed_files(workspace_root, label="round-eight")
    if snapshot_path.is_symlink():
        raise RuntimeError("existing round-eight snapshot is a symlink")
    if snapshot_path.exists():
        existing = _read_source(snapshot_path, maximum=1024 * 1024)
        if existing != snapshot_bytes:
            raise RuntimeError("existing round-eight snapshot differs from exact replay")
    _preflight_existing_round8_ledger(
        ledger_path,
        workspace_root=workspace_root,
        input_bytes=input_bytes,
        input_digest=input_digest,
        expected_records=expected_record_tuple,
        expected_blob_digests=expected_blob_digests,
    )

    _require_single_link_managed_files(workspace_root, label="round-eight")
    storage = FilesystemStorage(workspace_root / "content")
    with SQLiteLedger(ledger_path) as ledger:
        _append_payload(
            ledger, "UniversalResearchRound8Input", input_bytes, expected_id=input_digest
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
        for item in built_nodes:
            _append_payload(
                ledger,
                "ResearchWorkerIdentity",
                item.worker_bytes,
                expected_id=item.worker_digest,
            )
            _append_payload(
                ledger,
                "ResearchNodeEnvelope",
                item.envelope.to_bytes(),
                expected_id=item.envelope.payload_digest,
            )
            _append_payload(
                ledger,
                "ResearchSubmission",
                item.submission.to_bytes(),
                expected_id=item.submission.payload_digest,
            )
            _append_payload(
                ledger,
                "ResearchNodeTelemetry",
                item.telemetry.to_bytes(),
                expected_id=item.telemetry.payload_digest,
            )
            for output in item.submission.outputs:
                storage.put(output.payload, expected_id=output.payload_digest)
        _append_payload(
            ledger,
            "ResearchTranscript",
            transcript.to_bytes(),
            expected_id=transcript.payload_digest,
        )
        for item in built_nodes:
            _append_payload(
                ledger,
                "ResearchTranscriptEntry",
                item.transcript_entry_bytes,
                expected_id=item.transcript_entry_digest,
            )

        storage.put(parent.snapshot_bytes, expected_id=PARENT_SNAPSHOT_DIGEST)
        _append_artifact(ledger, parent_snapshot_artifact)
        storage.put(parent.routing_bytes, expected_id=PARENT_ROUTING_PLAN_DIGEST)
        _append_artifact(ledger, routing_plan_artifact)
        for item in built_nodes:
            storage.put(
                item.domain_submission.to_bytes(),
                expected_id=item.domain_submission.payload_digest,
            )
            _append_artifact(ledger, item.artifact)
        for edge in new_edges:
            _append_edge(ledger, edge)

        for forbidden in FORBIDDEN_AUTHORITY_KINDS:
            if ledger.records(kind=forbidden):
                raise RuntimeError(f"round eight unexpectedly contains {forbidden}")
        if ledger.attempts():
            raise RuntimeError("round eight unexpectedly contains attempt state")
        _append_payload(
            ledger,
            "UniversalResearchRound8Snapshot",
            snapshot_bytes,
            expected_id=snapshot_digest,
        )
        _require_exact_campaign_records(ledger, expected_record_tuple)
        if len(ledger.records()) != ROUND8_RECORD_COUNT:
            raise RuntimeError("round-eight cumulative record count drifted")
        final_inventory = _cas_inventory(workspace_root, label="round-eight")
        if final_inventory != expected_blob_digests:
            raise RuntimeError("round-eight exact CAS inventory drifted")
        ledger.validate_integrity()
        if snapshot_path.exists():
            if snapshot_path.is_symlink() or snapshot_path.read_bytes() != snapshot_bytes:
                raise RuntimeError("existing round-eight snapshot differs from exact replay")
        else:
            _publish_snapshot_atomically(snapshot_path, snapshot_bytes)

    return UniversalResearchRound8Result(workspace_root, snapshot_digest, snapshot)


def _require_default_release() -> None:
    if DEFAULT_OUTPUTS_RELEASED is not True:
        raise RuntimeError(
            "round-eight default outputs are not released after independent review"
        )


def _default_generic_f_sorting_outputs() -> tuple[_OutputSpec, ...]:
    _require_default_release()
    return (
        _frozen_output(
            "runtime/spider_universal_round8/topfive_zipper_sorted_all_formalization.md",
            "text/markdown; charset=utf-8",
            5118,
            "d3aff57347f224369e938adf76cb68662bd02f54617a17ba345300aa9657bac6",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipperSortedAll.lean",
            "text/x-lean; charset=utf-8",
            9392,
            "c5fef57b4cac9b86c85b6a6737e16831203a398706c9c6e8b0036d1715a02200",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipperSortedAllAudit.lean",
            "text/x-lean; charset=utf-8",
            3303,
            "f4ce2c4a3658b696065b8badfcb9ebfe157b951fffc739ffc2fd3b4e9ab73a5a",
        ),
    )


def _default_complement_refresh_g_outputs() -> tuple[_OutputSpec, ...]:
    _require_default_release()
    return (
        _frozen_output(
            "runtime/spider_universal_round8/topfive_complement_refresh_formalization.md",
            "text/markdown; charset=utf-8",
            8431,
            "da177afc9d8355274b7270d5a63f001d504a441ae61b893bab0e3dadc446fa38",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveComplementRefresh.lean",
            "text/x-lean; charset=utf-8",
            54088,
            "9a4bb9afdfb7b922c3b7c94c41b444a2001fd755cb5348961235191ee24831c6",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveComplementRefreshAudit.lean",
            "text/x-lean; charset=utf-8",
            4423,
            "a1403d83c1bb83e60f8e95a49a4c604f07c1c5d949a0d2f607e9284800945256",
        ),
    )


def _default_refresh_h_discovery_outputs() -> tuple[_OutputSpec, ...]:
    _require_default_release()
    return (
        _frozen_output(
            "runtime/spider_universal_round8/topfive_successor_discovery.md",
            "text/markdown; charset=utf-8",
            23147,
            "8f95e04e2837adb30e042e1c4d1bb86042ede2b060da82ee05ee6edddb185d42",
        ),
    )


def _default_complement_refresh_h_outputs() -> tuple[_OutputSpec, ...]:
    _require_default_release()
    return (
        _frozen_output(
            "runtime/spider_universal_round8/topfive_complement_refresh_even_formalization.md",
            "text/markdown; charset=utf-8",
            8613,
            "16c338bcb94711597260c88927c48103a5dae4f2df93d45e56173a7ffb098ce2",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveComplementRefreshEven.lean",
            "text/x-lean; charset=utf-8",
            8454,
            "745c82355db93297c6884db64cfa59c24c82e91a2e5d34c4d426e022cc9b561e",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveComplementRefreshEvenAudit.lean",
            "text/x-lean; charset=utf-8",
            3919,
            "be9df8f3655145411b9b0dd4a5ecae7adadc339d5e2d249ca822fc14075a64ed",
        ),
    )


def _default_frontier_synthesis_outputs() -> tuple[_OutputSpec, ...]:
    _require_default_release()
    return (
        _frozen_output(
            "runtime/spider_universal_round8/topfive_frontier.scope.json",
            "application/json",
            11397,
            "6db7c8959a7ca3a659d94e036a8cd3e1d5046078be4a0e73d9023325724eb782",
        ),
        _frozen_output(
            "src/proofgraph_spider_universal_round8/frontier.py",
            "text/x-python; charset=utf-8",
            50128,
            "fbdac25de44b8a7e96ea38f277d20ddfd31275eb8d5c0fe71a7c372de5e799b9",
        ),
        _frozen_output(
            "src/proofgraph_spider_universal_round8/__init__.py",
            "text/x-python; charset=utf-8",
            1418,
            "49dae086d4d321c54d9fb279f2f59fac0cff3d9171d600e18c62c0aeda8caa72",
        ),
        _frozen_output(
            "tests/test_spider_universal_round8_frontier.py",
            "text/x-python; charset=utf-8",
            33886,
            "0609112659a918715ab0e26033aac6761f6bc5fcf053439a72e182a08a6ad408",
        ),
    )


def _media_type_for_path(path: Path, *, node_index: int, output_index: int) -> str:
    if node_index == 4 and output_index == 0:
        return "application/json"
    return {
        ".md": "text/markdown; charset=utf-8",
        ".lean": "text/x-lean; charset=utf-8",
        ".json": "application/json",
        ".py": "text/x-python; charset=utf-8",
    }.get(path.suffix, "application/octet-stream")


def _explicit_or_default(
    values: list[Path] | None,
    *,
    node_index: int,
    default_factory,
) -> tuple[_OutputSpec, ...]:
    if values:
        return tuple(
            output_spec(
                path,
                _media_type_for_path(path, node_index=node_index, output_index=index),
            )
            for index, path in enumerate(values)
        )
    return default_factory()


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--workspace",
        type=Path,
        default=REPOSITORY_ROOT / "runtime" / "spider_universal_eighth_campaign",
    )
    parser.add_argument("--generic-f-sorting-output", type=Path, action="append")
    parser.add_argument("--complement-refresh-g-output", type=Path, action="append")
    parser.add_argument("--refresh-h-discovery-output", type=Path, action="append")
    parser.add_argument("--complement-refresh-h-output", type=Path, action="append")
    parser.add_argument("--frontier-synthesis-output", type=Path, action="append")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    result = start_universal_spider_research_round8(
        args.workspace,
        generic_f_sorting_outputs=_explicit_or_default(
            args.generic_f_sorting_output,
            node_index=0,
            default_factory=_default_generic_f_sorting_outputs,
        ),
        complement_refresh_g_outputs=_explicit_or_default(
            args.complement_refresh_g_output,
            node_index=1,
            default_factory=_default_complement_refresh_g_outputs,
        ),
        refresh_h_discovery_outputs=_explicit_or_default(
            args.refresh_h_discovery_output,
            node_index=2,
            default_factory=_default_refresh_h_discovery_outputs,
        ),
        complement_refresh_h_outputs=_explicit_or_default(
            args.complement_refresh_h_output,
            node_index=3,
            default_factory=_default_complement_refresh_h_outputs,
        ),
        frontier_synthesis_outputs=_explicit_or_default(
            args.frontier_synthesis_output,
            node_index=4,
            default_factory=_default_frontier_synthesis_outputs,
        ),
    )
    print(canonical_json_bytes(result.snapshot).decode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
