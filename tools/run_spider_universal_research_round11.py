#!/usr/bin/env python3
"""Materialize six reviewed post-round-ten universal-spider imports.

The programmatic API accepts explicit retained outputs for isolated tests.  The
repository defaults are exact reviewed bytes, while the CLI deliberately uses
an automatically removed temporary workspace unless ``--workspace`` is given.
This materializer is authority-inert and does not revise the retained frontier.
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
import tempfile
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
PARENT_WORKSPACE = REPOSITORY_ROOT / "runtime" / "spider_universal_tenth_campaign"
PARENT_SNAPSHOT_DIGEST = (
    "sha256:c4e56b3991bb958d1b844a675ea1753cecdb10713381a1ad2cd73ac29226b623"
)
PARENT_SNAPSHOT_SIZE = 29_503
PARENT_REPLAY_INPUT_DIGEST = (
    "sha256:6c7c7c35240a3ba748e25d8ed25cf592f772b2e28144cbb401571ad3cc89e6a5"
)
PARENT_RECORD_SET_DIGEST = (
    "sha256:2b2e5146fab488a98d884b12348875d2eba70e7cb293edd82e2c8a4da1d6b63a"
)
PARENT_ROUTING_PLAN_DIGEST = (
    "sha256:5708d4593a1957e16232681e3df1cae5710b1973c50f048baafac88b58feec1f"
)
ROUTING_PARENT_SNAPSHOT_DIGEST = (
    "sha256:82e4819bf8a979b9d7c4dce6702247a29b4f4a3049f5e2c34fe6f63f5996ac8d"
)
PARENT_RECORD_COUNT = 392
PARENT_BLOB_COUNT = 160
ROUND11_RECORD_COUNT = 441
ROUND11_DEFAULT_BLOB_COUNT = 175

MAX_ROUND11_OUTPUT_BLOBS = 8
MAX_ROUND11_OUTPUT_BLOB_BYTES = 1024 * 1024
MAX_ROUND11_NODE_OUTPUT_BYTES = 4 * 1024 * 1024
MAX_ROUND11_ALL_OUTPUT_BYTES = 16 * 1024 * 1024

ROUND11_CAMPAIGN_ID = "spider-six-arm-universal-structured-discovery-round-11"
ROUND11_SNAPSHOT_PROFILE = "proofgraph.spiders.universal.research-round11-snapshot/1"
ROUND11_INPUT_PROFILE = "proofgraph.spiders.universal.research-round11-inputs/1"
ROUND11_MATERIALIZATION_PROFILE = (
    "proofgraph.spiders.universal.cumulative-research-materialization/10"
)
ROUND11_ROUTE_SELECTION_PROFILE = (
    "proofgraph.spiders.universal.round11.exact-route-selection/1"
)
ROUND11_PARENT_ARTIFACT_KIND = (
    "proofgraph.spiders.universal.discovery/ResearchCampaignSnapshot@1"
)
ROUND11_ROUTING_ARTIFACT_KIND = (
    "proofgraph.spiders.universal.discovery/FrontierRoutingPlan@1"
)
TRANSCRIPT_PRODUCER_PREFIX = "research-round11-transcript:"
PARENT_SNAPSHOT_FILENAME = "campaign.snapshot.json"
ROUND11_ROUTE_INDEX_ORDER = (4, 4, 4, 4, 4, 4)
ROUND11_OUTPUT_ARITIES = (1, 1, 1, 1, 3, 1)
FORBIDDEN_AUTHORITY_KINDS = (
    "AttemptRecord",
    "CampaignActivationRecord",
    "ClaimStatusRecord",
    "ClosureRecord",
    "ProofReceipt",
    "SuccessorClassificationRecord",
    "ValidationRecord",
)

# Every default output is independently reviewed.  The materializer itself
# still requires a separate hostile review before any durable default exists.
DEFAULT_OUTPUTS_RELEASED = True
TEMP_ONLY_DEFAULT_REPLAY = True
DURABLE_WORKSPACE = REPOSITORY_ROOT / "runtime" / "spider_universal_eleventh_campaign"


@dataclass(frozen=True, slots=True)
class UniversalResearchRound11Result:
    workspace_root: Path
    snapshot_digest: str
    snapshot: dict[str, Any]


@dataclass(frozen=True, slots=True)
class _RouteSelection:
    route_index: int
    route: FrontierRoute

    def __post_init__(self) -> None:
        if type(self.route_index) is not int or self.route_index < 0:
            raise ValueError("round-eleven route indexes must be nonnegative integers")
        self.route.__post_init__()

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": False,
            "parent_routing_plan_digest": PARENT_ROUTING_PLAN_DIGEST,
            "parent_snapshot_digest": PARENT_SNAPSHOT_DIGEST,
            "route_index": self.route_index,
            "route_payload_digest": self.route.payload_digest,
            "route_selection_profile": ROUND11_ROUTE_SELECTION_PROFILE,
            "route_type": self.route.route_type,
            "routing_parent_snapshot_digest": ROUTING_PARENT_SNAPSHOT_DIGEST,
            "schema_version": 1,
            "source_binding_digest": self.route.source_binding_digest,
        }

    @property
    def payload_digest(self) -> str:
        return sha256_digest(canonical_json_bytes(self.to_dict()))


@dataclass(frozen=True, slots=True)
class _Round11NodeSource:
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
    intended_relation: str
    focus: str

    def __post_init__(self) -> None:
        if type(self.node_id) is not str or not self.node_id:
            raise ValueError("round-eleven node ID is empty")
        if not self.outputs or any(type(item) is not _OutputSpec for item in self.outputs):
            raise ValueError("round-eleven nodes require exact output specifications")
        if self.outputs[0].media_type != "text/markdown; charset=utf-8":
            raise ValueError("round-eleven primary output must be Markdown")
        if any(type(item) is not _FrozenFile for item in self.static_contexts):
            raise TypeError("round-eleven static contexts must be frozen files")
        if any(type(item) is not _InheritedRead for item in self.inherited_reads):
            raise TypeError("round-eleven inherited dependencies have the wrong type")
        if any(type(item) is not _PredecessorRead for item in self.predecessor_reads):
            raise TypeError("round-eleven predecessor dependencies have the wrong type")
        inherited = tuple(item.parent_node_index for item in self.inherited_reads)
        predecessors = tuple(item.node_index for item in self.predecessor_reads)
        if inherited != tuple(sorted(set(inherited))):
            raise ValueError("inherited round-ten nodes must be ordered and unique")
        if predecessors != tuple(sorted(set(predecessors))):
            raise ValueError("round-eleven predecessor nodes must be ordered and unique")
        self.target_scope.__post_init__()
        self.route_selection.__post_init__()
        self.source_binding.__post_init__()
        if self.route_selection.route.source_binding_digest != self.source_binding.payload_digest:
            raise ValueError("round-eleven route does not match its source binding")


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
    source: _Round11NodeSource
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
    """Construct one explicit retained round-eleven output specification."""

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


R7_G_REPORT = _frozen(
    "runtime/spider_universal_round7/topfive_structural_attack.md",
    18206,
    "803b6e0f071b4ac1127f8be0a47924f147f561d615b7bceaa7cbbd40bd0f06f3",
)
TOPFIVE_SOURCE = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFivePathCover.lean",
    16044,
    "6351f068b77dd4daa7b808862c50103268fa4ee717e9f4e024bd582d53bac224",
)
ZIPPER_SOURCE = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipper.lean",
    58294,
    "8e5fc0b217b32122fc8e7cbad58f1330004521fa06e75eb2024cc62737126067",
)
ENDPOINT_SEVEN_SOURCE = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointSevenFamily.lean",
    15901,
    "5930b0336e09638676b7f0c84cc997c4e917f5c30aadf1fa4cc60410bbfdbd3e",
)
ENDPOINT_TEN_SOURCE = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointTenFamily.lean",
    47721,
    "f3c9d3f8c2d028926897e1403f6020646346dade10dcf441b5009f57599133ab",
)
ENDPOINT_TWELVE_SOURCE = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointTwelveFamily.lean",
    51705,
    "2b92dd6e27b6ae93e4fb23fabcd1b6b10e11e413c76bb20098d0141f49859119",
)
WALECKI_CUTS_SOURCE = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/WaleckiCuts.lean",
    59527,
    "8aeb16b82ffc411baaef3e66a0ce60f7c82f0ea8d8045fc25bdc4a8efb7df084",
)
PARTIAL_C3_REPORT = _frozen(
    "runtime/spider_universal_round12/terminal_a0a1_three_face.md",
    17022,
    "6a7f359c7ca467b68b3449b2baf542a88328599da25759655c8a4d11c8b1c5fb",
)


def _read_source(path: Path, *, maximum: int, canonical_json: bool = False) -> bytes:
    try:
        return _bounded_regular_bytes(
            path, maximum=maximum, require_canonical_json=canonical_json
        )
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"round-eleven source cannot be read safely: {path}") from exc


def _require_disjoint_workspaces(workspace_root: Path, parent_workspace: Path) -> None:
    if type(parent_workspace) is not type(Path()):
        raise TypeError("parent workspace must be an exact platform Path")
    try:
        child = workspace_root.resolve(strict=False)
        parent = parent_workspace.resolve(strict=False)
    except (OSError, RuntimeError) as exc:
        raise ValueError("round-eleven workspace roots cannot be resolved safely") from exc
    if _paths_overlap(child, parent):
        raise ValueError("round-eleven parent and child workspaces must be disjoint")


def _require_workspace_disjoint_from_sources(
    workspace_root: Path,
    output_groups: tuple[tuple[_OutputSpec, ...], ...],
) -> None:
    try:
        child = workspace_root.resolve(strict=False)
        repository = REPOSITORY_ROOT.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError("round-eleven source boundaries cannot be resolved safely") from exc

    protected: list[Path] = [
        REPOSITORY_ROOT / "src",
        REPOSITORY_ROOT / "tests",
        REPOSITORY_ROOT / "tools",
        REPOSITORY_ROOT / "spider_pack",
        REPOSITORY_ROOT / "spider_universal_lean_pack",
        SOURCE_SEED_PATH,
        R7_G_REPORT.path,
        TOPFIVE_SOURCE.path,
        ZIPPER_SOURCE.path,
        ENDPOINT_SEVEN_SOURCE.path,
        ENDPOINT_TEN_SOURCE.path,
        ENDPOINT_TWELVE_SOURCE.path,
        WALECKI_CUTS_SOURCE.path,
        PARTIAL_C3_REPORT.path,
        R10_LONG_TAIL_PAPER.path,
        R10_LONG_TAIL_SOURCE.path,
        R10_TERMINAL_J_PAPER.path,
        R10_TERMINAL_J_FORMAL_REPORT.path,
        R10_TERMINAL_J_SOURCE.path,
        R10_TERMINAL_J_AUDIT.path,
        R10_A0_INVERSE_REPORT.path,
        R10_C3_COMPLETE_PAPER.path,
    ]
    protected.extend(spec.path for group in output_groups for spec in group)
    for path in protected:
        try:
            resolved = path.resolve(strict=False)
        except (OSError, RuntimeError) as exc:
            raise ValueError(f"round-eleven source path cannot be resolved safely: {path}") from exc
        if _paths_overlap(child, resolved):
            raise ValueError("round-eleven workspace and source paths must be disjoint")
        try:
            resolved.relative_to(repository)
        except ValueError:
            continue
        protected_parent = resolved if resolved.is_dir() else resolved.parent
        if _paths_overlap(child, protected_parent):
            raise ValueError(
                "round-eleven workspace and repository source trees must be disjoint"
            )


def _read_frozen_file(item: _FrozenFile) -> bytes:
    item.__post_init__()
    payload = _read_source(item.path, maximum=1024 * 1024)
    if len(payload) != item.size or sha256_digest(payload) != item.digest:
        raise RuntimeError(f"frozen round-eleven context drifted: {item.path}")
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
    _require_content_layout(parent_workspace, label="round-eleven parent")
    _require_single_link_managed_files(parent_workspace, label="round-eleven parent")
    parent_inventory = _cas_inventory(parent_workspace, label="round-eleven parent")

    snapshot_path = parent_workspace / PARENT_SNAPSHOT_FILENAME
    snapshot_bytes = _read_source(
        snapshot_path, maximum=1024 * 1024, canonical_json=True
    )
    if (
        len(snapshot_bytes) != PARENT_SNAPSHOT_SIZE
        or sha256_digest(snapshot_bytes) != PARENT_SNAPSHOT_DIGEST
    ):
        raise RuntimeError("round eleven requires the exact reviewed parent snapshot")
    snapshot = _decode_object(snapshot_bytes, label="round-ten campaign snapshot")
    if (
        snapshot.get("campaign_id")
        != "spider-six-arm-universal-structured-discovery-round-10"
        or snapshot.get("snapshot_profile")
        != "proofgraph.spiders.universal.research-round10-snapshot/1"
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
        or snapshot.get("selected_route_indexes") != [4, 4, 4, 4, 4, 4, 4]
        or snapshot.get("output_arities") != [1, 3, 1, 3, 1, 1, 3]
        or snapshot.get("node_count") != 7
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
            snapshot_records = ledger.records(kind="UniversalResearchRound10Snapshot")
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
        raise RuntimeError("parent round-ten ledger cannot be read safely") from exc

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
        "Artifact": 66,
        "Claim": 3,
        "EvidenceEdge": 45,
        "ResearchNodeEnvelope": 45,
        "ResearchNodeTelemetry": 45,
        "ResearchSubmission": 45,
        "ResearchTranscript": 10,
        "ResearchTranscriptEntry": 45,
        "ResearchWorkerIdentity": 45,
    }
    if any(counts[kind] != count for kind, count in expected_counts.items()):
        raise RuntimeError("parent campaign principal record-kind counts drifted")
    if (
        len(blobs) != PARENT_BLOB_COUNT
        or frozenset(blobs) != parent_inventory
        or len(claims) != 3
        or len(edges) != 45
        or len(submissions) != 45
        or len(artifacts) != 66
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
    if type(parent_rows) is not list or len(parent_rows) != 7:
        raise RuntimeError("parent round-ten node inventory drifted")
    for index, row in enumerate(parent_rows):
        if type(row) is not dict or row.get("node_index") != index:
            raise RuntimeError("parent round-ten node order drifted")
        submission = submissions_by_digest.get(row.get("research_submission_digest"))
        artifact = artifacts_by_digest.get(row.get("discovery_artifact_digest"))
        if submission is None or artifact is None:
            raise RuntimeError("parent round-ten node lacks its retained records")
        if [item.payload_digest for item in submission.outputs] != row.get(
            "output_blob_digests"
        ):
            raise RuntimeError("parent round-ten node output identity drifted")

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


R10_LONG_TAIL_PAPER = _frozen(
    "runtime/spider_universal_round11/topfive_terminal_boundary_long_tail.md",
    12268,
    "5588a075450ab3a794d9acb3a67365491af18eeced33be72a804f4aa6854e6ba",
)
R10_LONG_TAIL_SOURCE = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TerminalBoundaryLongTail.lean",
    23789,
    "71eeb2feeedb5fd02dc1578e32b6665906c9e7c53bd834ae137d6dab1f294094",
)
R10_TERMINAL_J_PAPER = _frozen(
    "runtime/spider_universal_round12/topfive_terminal_j_alpha_forest.md",
    17934,
    "abe797ec5258ef644730670900d5d72577f3a366cc73e73da4c0a233eabb6687",
)
R10_TERMINAL_J_FORMAL_REPORT = _frozen(
    "runtime/spider_universal_round13/topfive_terminal_j_alpha_forest_formalization.md",
    8403,
    "895b6a48bc8eccfacd70a8893c84552091e90c58ef5f055837dd8c1f29e490f9",
)
R10_TERMINAL_J_SOURCE = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveTerminalJAlphaForest.lean",
    68300,
    "a20e9af11f79ef6f554621a34c45b53c8f955b2eacf06fb7b675cab5761cbef8",
)
R10_TERMINAL_J_AUDIT = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveTerminalJAlphaForestAudit.lean",
    8548,
    "1919dfcaad9358d7b2e151095668dd6067f83c4b1bdddfb24a0dc8bac29e35e1",
)
R10_A0_INVERSE_REPORT = _frozen(
    "runtime/spider_universal_round13/terminal_a0_inverse_and_threshold_bases.md",
    20800,
    "df6f68077ab300c6f7a6e5ec9118bb8ff7bf0a403bde0ee989e733da23fb000e",
)
R10_C3_COMPLETE_PAPER = _frozen(
    "runtime/spider_universal_round13/terminal_a0a1a2_three_complete.md",
    19493,
    "919af479b07d5154c6daa8350dfbdd0c293b1863caf240e4c49a4e5159ed04ec",
)


def _selected_route_sources(
    parent: _ParentState,
    *,
    fixed_endpoint_outputs: tuple[_OutputSpec, ...],
    cge4_alpha_outputs: tuple[_OutputSpec, ...],
    finite_carrier_outputs: tuple[_OutputSpec, ...],
    u_paper_outputs: tuple[_OutputSpec, ...],
    u_lean_outputs: tuple[_OutputSpec, ...],
    balanced_cross_cone_outputs: tuple[_OutputSpec, ...],
) -> tuple[_Round11NodeSource, ...]:
    plan = parent.routing_plan
    if (
        len(plan.routes) != 7
        or type(plan.routes[4]) is not FiveArmLiteratureComplementRoute
        or plan.routes[4].route_type != FIVE_ARM_LITERATURE_ROUTE
    ):
        raise RuntimeError("parent routing plan lacks the exact round-eleven route")
    bindings = {item.source_role: item for item in plan.source_bindings}
    binding = bindings.get(LITERATURE_SOURCE_ROLE)
    if binding is None:
        raise RuntimeError("parent routing plan lacks the round-eleven source binding")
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
        relation: str,
        focus: str,
    ) -> _Round11NodeSource:
        return _Round11NodeSource(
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
            intended_relation=relation,
            focus=focus,
        )

    nodes = (
        node(
            node_id="terminal-c3-fixed-endpoint-obstruction-round11",
            instruction=(
                "Retain the corrected signed-leaf obstruction showing why fixed "
                "endpoints cannot preserve the reviewed seam-five c=3 carrier."
            ),
            static_contexts=(
                PARTIAL_C3_REPORT,
                ENDPOINT_SEVEN_SOURCE,
                ENDPOINT_TEN_SOURCE,
                ENDPOINT_TWELVE_SOURCE,
            ),
            inherited_reads=(_inherited(5, (0, R10_C3_COMPLETE_PAPER)),),
            predecessor_reads=(),
            outputs=fixed_endpoint_outputs,
            relation="tests route 4 by delimiting fixed-endpoint seam-five carriers",
            focus="terminal-c3-fixed-endpoint-obstruction",
        ),
        node(
            node_id="terminal-cge4-alpha-forests-round11",
            instruction=(
                "Retain the corrected four-forest c>=4 paper construction and its "
                "complete bounded TopFive census."
            ),
            static_contexts=(TOPFIVE_SOURCE, ZIPPER_SOURCE),
            inherited_reads=(
                _inherited(2, (0, R10_TERMINAL_J_PAPER)),
                _inherited(
                    3,
                    (0, R10_TERMINAL_J_FORMAL_REPORT),
                    (1, R10_TERMINAL_J_SOURCE),
                    (2, R10_TERMINAL_J_AUDIT),
                ),
                _inherited(4, (0, R10_A0_INVERSE_REPORT)),
                _inherited(5, (0, R10_C3_COMPLETE_PAPER)),
            ),
            predecessor_reads=(),
            outputs=cge4_alpha_outputs,
            relation="tests route 4 with four sparse c>=4 alpha forests",
            focus="terminal-cge4-alpha-forests",
        ),
        node(
            node_id="terminal-cge4-finite-carrier-obstruction-round11",
            instruction=(
                "Retain the finite-carrier noncofiniteness theorem and the nine "
                "explicit total-36 hub-zero certificates."
            ),
            static_contexts=(),
            inherited_reads=(),
            predecessor_reads=(_PredecessorRead(1, (0,)),),
            outputs=finite_carrier_outputs,
            relation="tests route 4 by proving fixed-base alpha forests noncofinite",
            focus="terminal-cge4-finite-carrier-obstruction",
        ),
        node(
            node_id="terminal-u-ray-paper-round11",
            instruction=(
                "Retain the reviewed unconditional paper proof of the complete "
                "U_n=(2,2,3,4,n) hub-zero ray."
            ),
            static_contexts=(ENDPOINT_SEVEN_SOURCE, TOPFIVE_SOURCE),
            inherited_reads=(
                _inherited(0, (0, R10_LONG_TAIL_PAPER)),
                _inherited(1, (1, R10_LONG_TAIL_SOURCE)),
                _inherited(4, (0, R10_A0_INVERSE_REPORT)),
            ),
            predecessor_reads=(_PredecessorRead(1, (0,)),),
            outputs=u_paper_outputs,
            relation="tests route 4 with the complete paper-level U ray",
            focus="terminal-u-ray-paper",
        ),
        node(
            node_id="terminal-u-ray-lean-round11",
            instruction=(
                "Retain the reviewed Lean report, main module, and audit for the "
                "unconditional U ray."
            ),
            static_contexts=(ENDPOINT_SEVEN_SOURCE, WALECKI_CUTS_SOURCE),
            inherited_reads=(_inherited(1, (1, R10_LONG_TAIL_SOURCE)),),
            predecessor_reads=(_PredecessorRead(3, (0,)),),
            outputs=u_lean_outputs,
            relation="tests route 4 by kernel-checking the complete U ray",
            focus="terminal-u-ray-lean-formalization",
        ),
        node(
            node_id="terminal-balanced-cross-cone-obstruction-round11",
            instruction=(
                "Retain the twice-corrected balanced cross-cone obstruction for "
                "direct diagonal alpha-gap orbits and retained-tail reflection."
            ),
            static_contexts=(R7_G_REPORT,),
            inherited_reads=(),
            predecessor_reads=(_PredecessorRead(2, (0,)),),
            outputs=balanced_cross_cone_outputs,
            relation="tests route 4 by delimiting two balanced-cone carrier classes",
            focus="terminal-balanced-cross-cone-obstruction",
        ),
    )
    if tuple(item.route_selection.route_index for item in nodes) != ROUND11_ROUTE_INDEX_ORDER:
        raise RuntimeError("round-eleven node order drifted")
    if tuple(len(item.outputs) for item in nodes) != ROUND11_OUTPUT_ARITIES:
        raise RuntimeError("round-eleven output grouping drifted")
    for node_index, source in enumerate(nodes):
        source.__post_init__()
        if any(item.node_index >= node_index for item in source.predecessor_reads):
            raise RuntimeError("round-eleven predecessors must point to earlier nodes")
    return nodes


def _worker_identity_bytes(node_id: str) -> bytes:
    return canonical_json_bytes(
        {
            "authority": False,
            "identity_profile": "proofgraph.research.orchestrated-subagent-import/11",
            "node_id": node_id,
            "provider_identity_disclosed": False,
            "schema_version": 1,
            "worker_class": "open-ended-llm-research-worker",
        }
    )


def _node_binding_row(source: _Round11NodeSource) -> dict[str, Any]:
    return {
        "parent_source_binding_digest": source.source_binding.payload_digest,
        "route_index": source.route_selection.route_index,
        "route_payload_digest": source.route_selection.route.payload_digest,
        "route_selection_digest": source.route_selection.payload_digest,
        "route_type": source.route_selection.route.route_type,
    }


def _static_context_rows(source: _Round11NodeSource) -> list[dict[str, Any]]:
    return [
        {"payload_digest": item.digest, "payload_size": item.size}
        for item in source.static_contexts
    ]


def _submission_artifact(
    *,
    source: _Round11NodeSource,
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
            "campaign_id": ROUND11_CAMPAIGN_ID,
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
            "static_context_dependencies": _static_context_rows(source),
            "submission_payload_digest": submission.payload_digest,
        },
        media_type="application/vnd.proofgraph.spider-discovery-submission+json",
    ).with_digest()


def _preflight_existing_round11_ledger(
    ledger_path: Path,
    *,
    workspace_root: Path,
    input_bytes: bytes,
    input_digest: str,
    expected_records: tuple[tuple[str, str], ...],
    expected_blob_digests: frozenset[str],
) -> None:
    _require_single_link_managed_files(workspace_root, label="round-eleven")
    existing_blobs = _cas_inventory(workspace_root, label="round-eleven")
    unexpected_blobs = sorted(existing_blobs - expected_blob_digests)
    if unexpected_blobs:
        raise RuntimeError(
            "existing round-eleven CAS contains objects outside the exact replay "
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
                raise RuntimeError("existing round-eleven ledger contains attempt state")
            bindings = ledger.records(kind="UniversalResearchRound11Input")
            if (
                len(bindings) != 1
                or bindings[0].content_id != input_digest
                or bindings[0].canonical_bytes != input_bytes
            ):
                raise RuntimeError(
                    "existing round-eleven ledger differs from exact replay inputs"
                )
            actual = {(record.kind, record.content_id) for record in records}
            unexpected = sorted(actual - set(expected_records))
            if unexpected:
                raise RuntimeError(
                    "existing round-eleven ledger contains records outside the exact "
                    f"replay topology: {unexpected!r}"
                )
    except sqlite3.Error as exc:
        raise RuntimeError("existing round-eleven ledger cannot be read safely") from exc


def start_universal_spider_research_round11(
    workspace_root: Path,
    *,
    fixed_endpoint_outputs: tuple[_OutputSpec, ...],
    cge4_alpha_outputs: tuple[_OutputSpec, ...],
    finite_carrier_outputs: tuple[_OutputSpec, ...],
    u_paper_outputs: tuple[_OutputSpec, ...],
    u_lean_outputs: tuple[_OutputSpec, ...],
    balanced_cross_cone_outputs: tuple[_OutputSpec, ...],
    parent_workspace: Path = PARENT_WORKSPACE,
) -> UniversalResearchRound11Result:
    """Import exact round ten and retain six reviewed semantic nodes."""

    if type(workspace_root) is not type(Path()):
        raise TypeError("workspace_root must be an exact platform Path")
    output_groups = (
        fixed_endpoint_outputs,
        cge4_alpha_outputs,
        finite_carrier_outputs,
        u_paper_outputs,
        u_lean_outputs,
        balanced_cross_cone_outputs,
    )
    for node_index, (outputs, arity) in enumerate(
        zip(output_groups, ROUND11_OUTPUT_ARITIES, strict=True)
    ):
        if type(outputs) is not tuple or any(type(item) is not _OutputSpec for item in outputs):
            raise TypeError("round-eleven outputs must be exact _OutputSpec tuples")
        if len(outputs) != arity:
            raise ValueError(
                f"round-eleven node {node_index} requires exactly {arity} outputs"
            )
        if len(outputs) > MAX_ROUND11_OUTPUT_BLOBS:
            raise ValueError(
                f"round-eleven nodes permit at most {MAX_ROUND11_OUTPUT_BLOBS} outputs"
            )
        for item in outputs:
            item.__post_init__()

    _require_disjoint_workspaces(workspace_root, parent_workspace)
    _require_workspace_disjoint_from_sources(workspace_root, output_groups)
    if workspace_root.exists() and workspace_root.is_symlink():
        raise ValueError("round-eleven workspace must not be a symlink")
    parent = _load_parent_state(parent_workspace)
    try:
        workspace_root.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ValueError("round-eleven workspace cannot be created safely") from exc
    if not workspace_root.is_dir():
        raise ValueError("round-eleven workspace is not a directory")
    _require_managed_workspace_paths(workspace_root)
    _require_content_layout(workspace_root, label="round-eleven")
    _require_single_link_managed_files(workspace_root, label="round-eleven")
    ledger_path = workspace_root / "research.sqlite3"
    snapshot_path = workspace_root / "campaign.snapshot.json"

    nodes = _selected_route_sources(
        parent,
        fixed_endpoint_outputs=fixed_endpoint_outputs,
        cge4_alpha_outputs=cge4_alpha_outputs,
        finite_carrier_outputs=finite_carrier_outputs,
        u_paper_outputs=u_paper_outputs,
        u_lean_outputs=u_lean_outputs,
        balanced_cross_cone_outputs=balanced_cross_cone_outputs,
    )
    captured_rows: list[tuple[tuple[str, bytes], ...]] = []
    all_output_bytes = 0
    for source in nodes:
        captured: list[tuple[str, bytes]] = []
        node_bytes = 0
        for spec in source.outputs:
            payload = _read_source(spec.path, maximum=MAX_ROUND11_OUTPUT_BLOB_BYTES)
            if spec.expected_size is not None and (
                len(payload) != spec.expected_size
                or sha256_digest(payload) != spec.expected_digest
            ):
                raise RuntimeError(f"frozen round-eleven output drifted: {spec.path}")
            node_bytes += len(payload)
            all_output_bytes += len(payload)
            if node_bytes > MAX_ROUND11_NODE_OUTPUT_BYTES:
                raise ValueError("round-eleven node output aggregate exceeds its byte cap")
            if all_output_bytes > MAX_ROUND11_ALL_OUTPUT_BYTES:
                raise ValueError("round-eleven campaign output aggregate exceeds its byte cap")
            captured.append((spec.media_type, payload))
        primary = captured[0][1]
        try:
            decoded = primary.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("round-eleven primary output must be UTF-8") from exc
        if not decoded.strip():
            raise ValueError("round-eleven primary Markdown output is empty")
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
    parent_blob_map = dict(parent.blobs)
    for path, payload in context_payloads.items():
        digest = sha256_digest(payload)
        if digest == PARTIAL_C3_REPORT.digest:
            continue
        if parent_blob_map.get(digest) != payload:
            raise RuntimeError(
                f"round-eleven static context lacks exact round-ten CAS lineage: {path}"
            )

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
        raise RuntimeError("round-eleven seed differs from the inherited campaign seed")

    sandbox_policy_bytes = canonical_json_bytes(
        {
            "authority": False,
            "declared_limits_enforced": False,
            "enforcement_receipt_present": False,
            "policy_profile": "proofgraph.research.round11-historical-import/1",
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
        max_output_blobs=MAX_ROUND11_OUTPUT_BLOBS,
        max_output_blob_bytes=MAX_ROUND11_OUTPUT_BLOB_BYTES,
        max_total_output_bytes=MAX_ROUND11_NODE_OUTPUT_BYTES,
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
        kind=ROUND11_PARENT_ARTIFACT_KIND,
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
            "campaign_id": ROUND11_CAMPAIGN_ID,
            "parent_ledger_record_set_digest": parent.record_set_digest,
            "parent_snapshot_digest": PARENT_SNAPSHOT_DIGEST,
        },
        media_type="application/vnd.proofgraph.spider-research-snapshot+json",
    ).with_digest()
    routing_plan_artifact = Artifact(
        payload_digest=PARENT_ROUTING_PLAN_DIGEST,
        kind=ROUND11_ROUTING_ARTIFACT_KIND,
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
            "campaign_id": ROUND11_CAMPAIGN_ID,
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
    transcript = ResearchTranscript(ROUND11_CAMPAIGN_ID)
    built_nodes: list[_BuiltNode] = []
    for source, raw_outputs in zip(nodes, captured_outputs, strict=True):
        inherited_rows: list[dict[str, Any]] = []
        inherited_output_digests: list[str] = []
        for dependency in source.inherited_reads:
            try:
                parent_row = parent_rows[dependency.parent_node_index]
            except (IndexError, TypeError) as exc:
                raise RuntimeError("inherited round-ten node index is invalid") from exc
            submission_digest = parent_row.get("research_submission_digest")
            artifact_digest = parent_row.get("discovery_artifact_digest")
            submission = parent_submissions.get(submission_digest)
            if submission is None or artifact_digest not in parent_artifacts:
                raise RuntimeError("inherited round-ten dependency lacks retained records")
            selected_digests: list[str] = []
            selected_indexes: list[int] = []
            for output_read in dependency.outputs:
                try:
                    output = submission.outputs[output_read.output_index]
                except IndexError as exc:
                    raise RuntimeError("inherited round-ten output index is invalid") from exc
                if output.payload_digest != output_read.frozen_file.digest:
                    raise RuntimeError("inherited round-ten output identity drifted")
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
                    raise RuntimeError("round-eleven predecessor output index is invalid") from exc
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
        raise RuntimeError("round-eleven transcript entry identities drifted")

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
                "static_context_dependencies": _static_context_rows(source),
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
            "campaign_id": ROUND11_CAMPAIGN_ID,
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
            "materialization_profile": ROUND11_MATERIALIZATION_PROFILE,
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
                for number in range(1, 11)
            },
            "round11_configuration": {
                "all_output_byte_cap": MAX_ROUND11_ALL_OUTPUT_BYTES,
                "node_output_blob_cap": MAX_ROUND11_OUTPUT_BLOBS,
                "node_output_byte_cap": MAX_ROUND11_NODE_OUTPUT_BYTES,
                "output_arities": list(ROUND11_OUTPUT_ARITIES),
                "output_blob_byte_cap": MAX_ROUND11_OUTPUT_BLOB_BYTES,
                "route_index_order": list(ROUND11_ROUTE_INDEX_ORDER),
                "temp_only_default_replay": True,
            },
            "round11_input_profile": ROUND11_INPUT_PROFILE,
            "round11_runner_implementation_digest": sha256_digest(
                _read_source(Path(__file__).resolve(), maximum=1024 * 1024)
            ),
            "sandbox_policy_digest": sandbox_policy_digest,
            "schema_version": 1,
            "snapshot_profile": ROUND11_SNAPSHOT_PROFILE,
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
            raise RuntimeError("round-eleven tests edge unexpectedly became closable")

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
                "static_context_dependencies": _static_context_rows(source),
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
        "campaign_id": ROUND11_CAMPAIGN_ID,
        "claim_status_record_created": False,
        "closure_record_created": False,
        "expected_cumulative_cas_object_count": len(expected_blob_digests),
        "expected_cumulative_ledger_record_count": ROUND11_RECORD_COUNT,
        "inherited_open_dependency_claim_digests": parent.snapshot[
            "inherited_open_dependency_claim_digests"
        ],
        "inherited_parent_dependency_count": sum(
            len(item.inherited_rows) for item in built_nodes
        ),
        "new_tests_edge_digests": sorted(edge.edge_digest for edge in new_edges),
        "node_count": len(built_nodes),
        "output_arities": list(ROUND11_OUTPUT_ARITIES),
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
        "selected_route_indexes": list(ROUND11_ROUTE_INDEX_ORDER),
        "selected_route_payload_digests": [route.payload_digest for route in selected_routes],
        "selected_route_types": [route.route_type for route in selected_routes],
        "selected_unique_route_indexes": [4],
        "snapshot_profile": ROUND11_SNAPSHOT_PROFILE,
        "source_only_preapproval": True,
        "successor_classification_created": False,
        "temp_only_default_replay": True,
        "validation_record_created": False,
        "worker_resource_measurements_complete": False,
    }
    snapshot_bytes = canonical_json_bytes(snapshot)
    snapshot_digest = sha256_digest(snapshot_bytes)

    expected_records = [(record.kind, record.content_id) for record in parent.records]
    expected_records.extend(
        (
            ("UniversalResearchRound11Input", input_digest),
            ("UniversalResearchParentImport", parent_import_digest),
            ("ResearchSandboxPolicy", sandbox_policy_digest),
            ("ResearchTranscript", transcript.payload_digest),
            ("Artifact", parent_snapshot_artifact.artifact_digest),
            ("Artifact", routing_plan_artifact.artifact_digest),
            ("UniversalResearchRound11Snapshot", snapshot_digest),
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
    if len(expected_record_tuple) != ROUND11_RECORD_COUNT:
        raise RuntimeError("round-eleven expected record construction drifted")

    _require_single_link_managed_files(workspace_root, label="round-eleven")
    if snapshot_path.is_symlink():
        raise RuntimeError("existing round-eleven snapshot is a symlink")
    if snapshot_path.exists():
        existing = _read_source(snapshot_path, maximum=1024 * 1024)
        if existing != snapshot_bytes:
            raise RuntimeError("existing round-eleven snapshot differs from exact replay")
    _preflight_existing_round11_ledger(
        ledger_path,
        workspace_root=workspace_root,
        input_bytes=input_bytes,
        input_digest=input_digest,
        expected_records=expected_record_tuple,
        expected_blob_digests=expected_blob_digests,
    )

    _require_single_link_managed_files(workspace_root, label="round-eleven")
    storage = FilesystemStorage(workspace_root / "content")
    with SQLiteLedger(ledger_path) as ledger:
        _append_payload(
            ledger, "UniversalResearchRound11Input", input_bytes, expected_id=input_digest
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
                raise RuntimeError(f"round eleven unexpectedly contains {forbidden}")
        if ledger.attempts():
            raise RuntimeError("round eleven unexpectedly contains attempt state")
        _append_payload(
            ledger,
            "UniversalResearchRound11Snapshot",
            snapshot_bytes,
            expected_id=snapshot_digest,
        )
        _require_exact_campaign_records(ledger, expected_record_tuple)
        if len(ledger.records()) != ROUND11_RECORD_COUNT:
            raise RuntimeError("round-eleven cumulative record count drifted")
        final_inventory = _cas_inventory(workspace_root, label="round-eleven")
        if final_inventory != expected_blob_digests:
            raise RuntimeError("round-eleven exact CAS inventory drifted")
        ledger.validate_integrity()
        if snapshot_path.exists():
            if snapshot_path.is_symlink() or snapshot_path.read_bytes() != snapshot_bytes:
                raise RuntimeError("existing round-eleven snapshot differs from exact replay")
        else:
            _publish_snapshot_atomically(snapshot_path, snapshot_bytes)

    return UniversalResearchRound11Result(workspace_root, snapshot_digest, snapshot)


def _require_default_release() -> None:
    if DEFAULT_OUTPUTS_RELEASED is not True:
        raise RuntimeError(
            "round-eleven default outputs are not released after independent review"
        )


def _default_fixed_endpoint_outputs() -> tuple[_OutputSpec, ...]:
    _require_default_release()
    return (
        _frozen_output(
            "runtime/spider_universal_round14/terminal_c3_seam5_fixed_endpoint_obstruction.md",
            "text/markdown; charset=utf-8",
            13135,
            "5f6529a1ac456e975bf55f63e7b9fce889d6b41f39cbc035eecef8476f4ba938",
        ),
    )


def _default_cge4_alpha_outputs() -> tuple[_OutputSpec, ...]:
    _require_default_release()
    return (
        _frozen_output(
            "runtime/spider_universal_round14/terminal_a0a1_three_cge4_alpha_forests.md",
            "text/markdown; charset=utf-8",
            21491,
            "3f2d6e6b87040cbf5b71fde08070478f3f991d39bf718ca1bb8c909c06ff7aef",
        ),
    )


def _default_finite_carrier_outputs() -> tuple[_OutputSpec, ...]:
    _require_default_release()
    return (
        _frozen_output(
            "runtime/spider_universal_round15/terminal_cge4_finite_carrier_obstruction.md",
            "text/markdown; charset=utf-8",
            14010,
            "fdd0dbf2edf35d294c610286e4f7d6500b84b44360592cb4475cdfccacb453f3",
        ),
    )


def _default_u_paper_outputs() -> tuple[_OutputSpec, ...]:
    _require_default_release()
    return (
        _frozen_output(
            "runtime/spider_universal_round15/terminal_u_ray_hubzero.md",
            "text/markdown; charset=utf-8",
            13330,
            "2faf5052424e06d77cd161a09f90e82a5a5c58181891c783fd83143a67c08d8c",
        ),
    )


def _default_u_lean_outputs() -> tuple[_OutputSpec, ...]:
    _require_default_release()
    return (
        _frozen_output(
            "runtime/spider_universal_round15/terminal_u_ray_formalization.md",
            "text/markdown; charset=utf-8",
            8707,
            "4b0c203286367658554beac88837debd06ce7712551149451281917a8316592b",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TerminalURay.lean",
            "text/x-lean; charset=utf-8",
            21825,
            "1cf23addd235c0a5c23c2aa6415155caf62540b88bcbc4bfd251d9f204e7ff06",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TerminalURayAudit.lean",
            "text/x-lean; charset=utf-8",
            4021,
            "a0249f4da52234ee7bc2acf13e136aea3d5adc9682b5e41bef26932e45cfe87c",
        ),
    )


def _default_balanced_cross_cone_outputs() -> tuple[_OutputSpec, ...]:
    _require_default_release()
    return (
        _frozen_output(
            "runtime/spider_universal_round16/terminal_balanced_cross_cone_obstructions.md",
            "text/markdown; charset=utf-8",
            17940,
            "7bfede42885e88c1550943b1791ddfe9f84d605f4239c5fe1b918fb7e0932455",
        ),
    )


def _media_type_for_path(path: Path) -> str:
    return {
        ".md": "text/markdown; charset=utf-8",
        ".lean": "text/x-lean; charset=utf-8",
        ".json": "application/json",
        ".py": "text/x-python; charset=utf-8",
    }.get(path.suffix, "application/octet-stream")


def _explicit_or_default(
    values: list[Path] | None,
    *,
    default_factory,
) -> tuple[_OutputSpec, ...]:
    if values:
        return tuple(output_spec(path, _media_type_for_path(path)) for path in values)
    return default_factory()


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--workspace",
        type=Path,
        default=None,
        help="explicit durable workspace; omitted means an auto-cleaned temporary replay",
    )
    parser.add_argument("--fixed-endpoint-output", type=Path, action="append")
    parser.add_argument("--cge4-alpha-output", type=Path, action="append")
    parser.add_argument("--finite-carrier-output", type=Path, action="append")
    parser.add_argument("--u-paper-output", type=Path, action="append")
    parser.add_argument("--u-lean-output", type=Path, action="append")
    parser.add_argument("--balanced-cross-cone-output", type=Path, action="append")
    return parser


def _run_from_args(args: argparse.Namespace, workspace: Path) -> UniversalResearchRound11Result:
    return start_universal_spider_research_round11(
        workspace,
        fixed_endpoint_outputs=_explicit_or_default(
            args.fixed_endpoint_output,
            default_factory=_default_fixed_endpoint_outputs,
        ),
        cge4_alpha_outputs=_explicit_or_default(
            args.cge4_alpha_output,
            default_factory=_default_cge4_alpha_outputs,
        ),
        finite_carrier_outputs=_explicit_or_default(
            args.finite_carrier_output,
            default_factory=_default_finite_carrier_outputs,
        ),
        u_paper_outputs=_explicit_or_default(
            args.u_paper_output,
            default_factory=_default_u_paper_outputs,
        ),
        u_lean_outputs=_explicit_or_default(
            args.u_lean_output,
            default_factory=_default_u_lean_outputs,
        ),
        balanced_cross_cone_outputs=_explicit_or_default(
            args.balanced_cross_cone_output,
            default_factory=_default_balanced_cross_cone_outputs,
        ),
    )


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.workspace is None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-spider-round11-replay-") as raw:
            result = _run_from_args(args, Path(raw))
            print(canonical_json_bytes(result.snapshot).decode("utf-8"))
    else:
        result = _run_from_args(args, args.workspace)
        print(canonical_json_bytes(result.snapshot).decode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
