#!/usr/bin/env python3
"""Materialize seven reviewed post-round-nine universal-spider imports.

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
PARENT_WORKSPACE = REPOSITORY_ROOT / "runtime" / "spider_universal_ninth_campaign"
PARENT_SNAPSHOT_DIGEST = (
    "sha256:3ca1b40e3c525fb05f1b8795b4ae05286feced4333efd0538f5add4371454303"
)
PARENT_SNAPSHOT_SIZE = 17_660
PARENT_REPLAY_INPUT_DIGEST = (
    "sha256:be345131889857bc12ca0e42ff1c1dcdd47e14e47ccc7d3717cda8e440b4f1d7"
)
PARENT_RECORD_SET_DIGEST = (
    "sha256:e70d02cb564547084d4b33bb93cf31079289e18dc84516f70eccd3c74b17f872"
)
PARENT_ROUTING_PLAN_DIGEST = (
    "sha256:5708d4593a1957e16232681e3df1cae5710b1973c50f048baafac88b58feec1f"
)
ROUTING_PARENT_SNAPSHOT_DIGEST = (
    "sha256:82e4819bf8a979b9d7c4dce6702247a29b4f4a3049f5e2c34fe6f63f5996ac8d"
)
PARENT_RECORD_COUNT = 336
PARENT_BLOB_COUNT = 139
ROUND10_RECORD_COUNT = 392
ROUND10_DEFAULT_BLOB_COUNT = 160

MAX_ROUND10_OUTPUT_BLOBS = 8
MAX_ROUND10_OUTPUT_BLOB_BYTES = 1024 * 1024
MAX_ROUND10_NODE_OUTPUT_BYTES = 4 * 1024 * 1024
MAX_ROUND10_ALL_OUTPUT_BYTES = 16 * 1024 * 1024

ROUND10_CAMPAIGN_ID = "spider-six-arm-universal-structured-discovery-round-10"
ROUND10_SNAPSHOT_PROFILE = "proofgraph.spiders.universal.research-round10-snapshot/1"
ROUND10_INPUT_PROFILE = "proofgraph.spiders.universal.research-round10-inputs/1"
ROUND10_MATERIALIZATION_PROFILE = (
    "proofgraph.spiders.universal.cumulative-research-materialization/9"
)
ROUND10_ROUTE_SELECTION_PROFILE = (
    "proofgraph.spiders.universal.round10.exact-route-selection/1"
)
ROUND10_PARENT_ARTIFACT_KIND = (
    "proofgraph.spiders.universal.discovery/ResearchCampaignSnapshot@1"
)
ROUND10_ROUTING_ARTIFACT_KIND = (
    "proofgraph.spiders.universal.discovery/FrontierRoutingPlan@1"
)
TRANSCRIPT_PRODUCER_PREFIX = "research-round10-transcript:"
PARENT_SNAPSHOT_FILENAME = "campaign.snapshot.json"
ROUND10_ROUTE_INDEX_ORDER = (4, 4, 4, 4, 4, 4, 4)
ROUND10_OUTPUT_ARITIES = (1, 3, 1, 3, 1, 1, 3)
FORBIDDEN_AUTHORITY_KINDS = (
    "AttemptRecord",
    "CampaignActivationRecord",
    "ClaimStatusRecord",
    "ClosureRecord",
    "ProofReceipt",
    "SuccessorClassificationRecord",
    "ValidationRecord",
)

# The output bytes were independently reviewed.  The materializer itself still
# requires a separate hostile review before any durable default is introduced.
DEFAULT_OUTPUTS_RELEASED = True
TEMP_ONLY_DEFAULT_REPLAY = True
DURABLE_WORKSPACE = REPOSITORY_ROOT / "runtime" / "spider_universal_tenth_campaign"


@dataclass(frozen=True, slots=True)
class UniversalResearchRound10Result:
    workspace_root: Path
    snapshot_digest: str
    snapshot: dict[str, Any]


@dataclass(frozen=True, slots=True)
class _RouteSelection:
    route_index: int
    route: FrontierRoute

    def __post_init__(self) -> None:
        if type(self.route_index) is not int or self.route_index < 0:
            raise ValueError("round-ten route indexes must be nonnegative integers")
        self.route.__post_init__()

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": False,
            "parent_routing_plan_digest": PARENT_ROUTING_PLAN_DIGEST,
            "parent_snapshot_digest": PARENT_SNAPSHOT_DIGEST,
            "route_index": self.route_index,
            "route_payload_digest": self.route.payload_digest,
            "route_selection_profile": ROUND10_ROUTE_SELECTION_PROFILE,
            "route_type": self.route.route_type,
            "routing_parent_snapshot_digest": ROUTING_PARENT_SNAPSHOT_DIGEST,
            "schema_version": 1,
            "source_binding_digest": self.route.source_binding_digest,
        }

    @property
    def payload_digest(self) -> str:
        return sha256_digest(canonical_json_bytes(self.to_dict()))


@dataclass(frozen=True, slots=True)
class _Round10NodeSource:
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
            raise ValueError("round-ten node ID is empty")
        if not self.outputs or any(type(item) is not _OutputSpec for item in self.outputs):
            raise ValueError("round-ten nodes require exact output specifications")
        if self.outputs[0].media_type != "text/markdown; charset=utf-8":
            raise ValueError("round-ten primary output must be Markdown")
        if any(type(item) is not _FrozenFile for item in self.static_contexts):
            raise TypeError("round-ten static contexts must be frozen files")
        if any(type(item) is not _InheritedRead for item in self.inherited_reads):
            raise TypeError("round-ten inherited dependencies have the wrong type")
        if any(type(item) is not _PredecessorRead for item in self.predecessor_reads):
            raise TypeError("round-ten predecessor dependencies have the wrong type")
        inherited = tuple(item.parent_node_index for item in self.inherited_reads)
        predecessors = tuple(item.node_index for item in self.predecessor_reads)
        if inherited != tuple(sorted(set(inherited))):
            raise ValueError("inherited round-nine nodes must be ordered and unique")
        if predecessors != tuple(sorted(set(predecessors))):
            raise ValueError("round-ten predecessor nodes must be ordered and unique")
        self.target_scope.__post_init__()
        self.route_selection.__post_init__()
        self.source_binding.__post_init__()
        if self.route_selection.route.source_binding_digest != self.source_binding.payload_digest:
            raise ValueError("round-ten route does not match its source binding")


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
    source: _Round10NodeSource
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
    """Construct one explicit retained round-ten output specification."""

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
R6_LITERATURE_REPORT = _frozen(
    "runtime/spider_universal_round6/topfive_literature.md",
    14963,
    "1a80f19e882d5bfab79d8fadc2c33ebf0548745df60c8382f7e19e2c7659eec8",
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
R8_H_REPORT = _frozen(
    "runtime/spider_universal_round8/topfive_successor_discovery.md",
    23147,
    "8f95e04e2837adb30e042e1c4d1bb86042ede2b060da82ee05ee6edddb185d42",
)
HUB_ZERO_SOURCE = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/HubZeroReduction.lean",
    7937,
    "6e310ff58011759017aae450d97c9679c821724c151d74e708295311935350d1",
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
ZIPPER_ALL_SOURCE = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipperAll.lean",
    58730,
    "6c8386a707cd646452ffff4e861eed3fc9bca58f8fe112e0988865f12d9d99b3",
)
ZIPPER_SORTED_ALL_SOURCE = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipperSortedAll.lean",
    9392,
    "c5fef57b4cac9b86c85b6a6737e16831203a398706c9c6e8b0036d1715a02200",
)
ENDPOINT_SEVEN_SOURCE = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointSevenFamily.lean",
    15901,
    "5930b0336e09638676b7f0c84cc997c4e917f5c30aadf1fa4cc60410bbfdbd3e",
)
WALECKI_CUTS_SOURCE = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/WaleckiCuts.lean",
    59527,
    "8aeb16b82ffc411baaef3e66a0ce60f7c82f0ea8d8045fc25bdc4a8efb7df084",
)
INTERIOR_ENDPOINT_SOURCE = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/InteriorEndpointFamily.lean",
    23210,
    "ae514e32250eed39eec86867c0cd015668d784ab725a1006d062a58193784b62",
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
        raise ValueError(f"round-ten source cannot be read safely: {path}") from exc


def _require_disjoint_workspaces(workspace_root: Path, parent_workspace: Path) -> None:
    if type(parent_workspace) is not type(Path()):
        raise TypeError("parent workspace must be an exact platform Path")
    try:
        child = workspace_root.resolve(strict=False)
        parent = parent_workspace.resolve(strict=False)
    except (OSError, RuntimeError) as exc:
        raise ValueError("round-ten workspace roots cannot be resolved safely") from exc
    if _paths_overlap(child, parent):
        raise ValueError("round-ten parent and child workspaces must be disjoint")


def _require_workspace_disjoint_from_sources(
    workspace_root: Path,
    output_groups: tuple[tuple[_OutputSpec, ...], ...],
) -> None:
    try:
        child = workspace_root.resolve(strict=False)
        repository = REPOSITORY_ROOT.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError("round-ten source boundaries cannot be resolved safely") from exc

    protected: list[Path] = [
        REPOSITORY_ROOT / "src",
        REPOSITORY_ROOT / "tests",
        REPOSITORY_ROOT / "tools",
        REPOSITORY_ROOT / "spider_pack",
        REPOSITORY_ROOT / "spider_universal_lean_pack",
        SOURCE_SEED_PATH,
        R5_CORE_REPORT.path,
        R6_RECURRENCE_REPORT.path,
        R6_LITERATURE_REPORT.path,
        R7_E_REPORT.path,
        R7_G_REPORT.path,
        R8_H_REPORT.path,
        HUB_ZERO_SOURCE.path,
        TOPFIVE_SOURCE.path,
        ZIPPER_SOURCE.path,
        ZIPPER_ALL_SOURCE.path,
        ZIPPER_SORTED_ALL_SOURCE.path,
        ENDPOINT_SEVEN_SOURCE.path,
        WALECKI_CUTS_SOURCE.path,
        INTERIOR_ENDPOINT_SOURCE.path,
        PARTIAL_C3_REPORT.path,
    ]
    protected.extend(spec.path for group in output_groups for spec in group)
    for path in protected:
        try:
            resolved = path.resolve(strict=False)
        except (OSError, RuntimeError) as exc:
            raise ValueError(f"round-ten source path cannot be resolved safely: {path}") from exc
        if _paths_overlap(child, resolved):
            raise ValueError("round-ten workspace and source paths must be disjoint")
        try:
            resolved.relative_to(repository)
        except ValueError:
            continue
        protected_parent = resolved if resolved.is_dir() else resolved.parent
        if _paths_overlap(child, protected_parent):
            raise ValueError(
                "round-ten workspace and repository source trees must be disjoint"
            )


def _read_frozen_file(item: _FrozenFile) -> bytes:
    item.__post_init__()
    payload = _read_source(item.path, maximum=1024 * 1024)
    if len(payload) != item.size or sha256_digest(payload) != item.digest:
        raise RuntimeError(f"frozen round-ten context drifted: {item.path}")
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
    _require_content_layout(parent_workspace, label="round-ten parent")
    _require_single_link_managed_files(parent_workspace, label="round-ten parent")
    parent_inventory = _cas_inventory(parent_workspace, label="round-ten parent")

    snapshot_path = parent_workspace / PARENT_SNAPSHOT_FILENAME
    snapshot_bytes = _read_source(
        snapshot_path, maximum=1024 * 1024, canonical_json=True
    )
    if (
        len(snapshot_bytes) != PARENT_SNAPSHOT_SIZE
        or sha256_digest(snapshot_bytes) != PARENT_SNAPSHOT_DIGEST
    ):
        raise RuntimeError("round ten requires the exact reviewed parent snapshot")
    snapshot = _decode_object(snapshot_bytes, label="round-nine campaign snapshot")
    if (
        snapshot.get("campaign_id")
        != "spider-six-arm-universal-structured-discovery-round-9"
        or snapshot.get("snapshot_profile")
        != "proofgraph.spiders.universal.research-round9-snapshot/1"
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
            snapshot_records = ledger.records(kind="UniversalResearchRound9Snapshot")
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
        raise RuntimeError("parent round-nine ledger cannot be read safely") from exc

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
        "Artifact": 57,
        "Claim": 3,
        "EvidenceEdge": 38,
        "ResearchNodeEnvelope": 38,
        "ResearchNodeTelemetry": 38,
        "ResearchSubmission": 38,
        "ResearchTranscript": 9,
        "ResearchTranscriptEntry": 38,
        "ResearchWorkerIdentity": 38,
    }
    if any(counts[kind] != count for kind, count in expected_counts.items()):
        raise RuntimeError("parent campaign principal record-kind counts drifted")
    if (
        len(blobs) != PARENT_BLOB_COUNT
        or frozenset(blobs) != parent_inventory
        or len(claims) != 3
        or len(edges) != 38
        or len(submissions) != 38
        or len(artifacts) != 57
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
        raise RuntimeError("parent round-nine node inventory drifted")
    for index, row in enumerate(parent_rows):
        if type(row) is not dict or row.get("node_index") != index:
            raise RuntimeError("parent round-nine node order drifted")
        submission = submissions_by_digest.get(row.get("research_submission_digest"))
        artifact = artifacts_by_digest.get(row.get("discovery_artifact_digest"))
        if submission is None or artifact is None:
            raise RuntimeError("parent round-nine node lacks its retained records")
        if [item.payload_digest for item in submission.outputs] != row.get(
            "output_blob_digests"
        ):
            raise RuntimeError("parent round-nine node output identity drifted")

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


R9_K_DISCOVERY = _frozen(
    "runtime/spider_universal_round9/topfive_successor_discovery.md",
    22880,
    "bc1bf5a79da54be30d72efa798a1481635f21359ca8b2763bdd4388059ed1e84",
)
R9_REFRESH_EXHAUSTION = _frozen(
    "runtime/spider_universal_round10/topfive_refresh_exhaustion.md",
    18069,
    "072fe4d8113dee5edd7b83981473005060f45a63fa773ceaee0a1e50eb1fe48c",
)
R9_ZIPPER_J_REPORT = _frozen(
    "runtime/spider_universal_round11/topfive_zipper_j_formalization.md",
    8722,
    "a0ea2471b60d0ab9bbbfdef29393ee004ae4e98e4a27f1ebdfb0f64387e3244e",
)
R9_ZIPPER_J_SOURCE = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipperJ.lean",
    28276,
    "4e010f2c6f2b2353efbd035ace32890d809c7baa4cbe728d53a1898c2654c798",
)


def _selected_route_sources(
    parent: _ParentState,
    *,
    long_tail_paper_outputs: tuple[_OutputSpec, ...],
    long_tail_lean_outputs: tuple[_OutputSpec, ...],
    terminal_j_paper_outputs: tuple[_OutputSpec, ...],
    terminal_j_lean_outputs: tuple[_OutputSpec, ...],
    a0_inverse_outputs: tuple[_OutputSpec, ...],
    c3_complete_paper_outputs: tuple[_OutputSpec, ...],
    c3_complete_lean_outputs: tuple[_OutputSpec, ...],
) -> tuple[_Round10NodeSource, ...]:
    plan = parent.routing_plan
    if (
        len(plan.routes) != 7
        or type(plan.routes[4]) is not FiveArmLiteratureComplementRoute
        or plan.routes[4].route_type != FIVE_ARM_LITERATURE_ROUTE
    ):
        raise RuntimeError("parent routing plan lacks the exact round-ten route")
    bindings = {item.source_role: item for item in plan.source_bindings}
    binding = bindings.get(LITERATURE_SOURCE_ROLE)
    if binding is None:
        raise RuntimeError("parent routing plan lacks the round-ten source binding")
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
    ) -> _Round10NodeSource:
        return _Round10NodeSource(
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
            node_id="terminal-boundary-long-tail-paper-round10",
            instruction=(
                "Retain the reviewed finite-crack paper proof for the complete "
                "long-tail family L, with its exact authority and nonclaim boundary."
            ),
            static_contexts=(R6_LITERATURE_REPORT, R5_CORE_REPORT, HUB_ZERO_SOURCE),
            inherited_reads=(
                _inherited(0, (0, R9_K_DISCOVERY)),
                _inherited(2, (0, R9_REFRESH_EXHAUSTION)),
            ),
            predecessor_reads=(),
            outputs=long_tail_paper_outputs,
            relation="tests route 4 with the complete hub-zero long-tail family L",
            focus="terminal-boundary-long-tail-paper",
        ),
        node(
            node_id="terminal-boundary-long-tail-lean-round10",
            instruction=(
                "Retain the reviewed Lean report, main module, and audit for the "
                "complete long-tail family L."
            ),
            static_contexts=(ENDPOINT_SEVEN_SOURCE, WALECKI_CUTS_SOURCE),
            inherited_reads=(),
            predecessor_reads=(_PredecessorRead(0, (0,)),),
            outputs=long_tail_lean_outputs,
            relation="tests route 4 by kernel-checking the complete long-tail family L",
            focus="terminal-boundary-long-tail-lean-formalization",
        ),
        node(
            node_id="terminal-j-alpha-forest-paper-round10",
            instruction=(
                "Retain the reviewed mixed-orientation four-generator terminal-J "
                "alpha-forest paper construction."
            ),
            static_contexts=(
                TOPFIVE_SOURCE,
                ZIPPER_SOURCE,
                ZIPPER_ALL_SOURCE,
                ZIPPER_SORTED_ALL_SOURCE,
            ),
            inherited_reads=(
                _inherited(0, (0, R9_K_DISCOVERY)),
                _inherited(2, (0, R9_REFRESH_EXHAUSTION)),
                _inherited(3, (0, R9_ZIPPER_J_REPORT), (1, R9_ZIPPER_J_SOURCE)),
            ),
            predecessor_reads=(_PredecessorRead(0, (0,)),),
            outputs=terminal_j_paper_outputs,
            relation="tests route 4 with the branching terminal-J alpha forest",
            focus="terminal-j-alpha-forest-paper",
        ),
        node(
            node_id="terminal-j-alpha-forest-lean-round10",
            instruction=(
                "Retain the reviewed Lean report, mixed-orientation carrier, and "
                "audit for the terminal-J alpha forest."
            ),
            static_contexts=(ZIPPER_SOURCE,),
            inherited_reads=(),
            predecessor_reads=(_PredecessorRead(2, (0,)),),
            outputs=terminal_j_lean_outputs,
            relation="tests route 4 by kernel-checking the terminal-J alpha forest",
            focus="terminal-j-alpha-forest-lean-formalization",
        ),
        node(
            node_id="terminal-a0-inverse-threshold-round10",
            instruction=(
                "Retain the reviewed inverse normal form, obstruction, and threshold "
                "base report for the a0=2 terminal stratum."
            ),
            static_contexts=(
                R5_CORE_REPORT,
                R6_RECURRENCE_REPORT,
                R7_E_REPORT,
                R7_G_REPORT,
                R8_H_REPORT,
                TOPFIVE_SOURCE,
                ZIPPER_SOURCE,
            ),
            inherited_reads=(_inherited(0, (0, R9_K_DISCOVERY)),),
            predecessor_reads=(
                _PredecessorRead(0, (0,)),
                _PredecessorRead(2, (0,)),
            ),
            outputs=a0_inverse_outputs,
            relation="tests route 4 by delimiting fixed alpha forests in the a0=2 stratum",
            focus="terminal-a0-inverse-and-threshold-bases",
        ),
        node(
            node_id="terminal-c3-complete-paper-round10",
            instruction=(
                "Retain the reviewed complete paper proof for the sorted "
                "(3,3,3,d,n) face, including all finite rows and cracks."
            ),
            static_contexts=(PARTIAL_C3_REPORT, TOPFIVE_SOURCE),
            inherited_reads=(_inherited(2, (0, R9_REFRESH_EXHAUSTION)),),
            predecessor_reads=(_PredecessorRead(0, (0,)),),
            outputs=c3_complete_paper_outputs,
            relation="tests route 4 with the complete paper-level c=3 face",
            focus="terminal-c3-complete-paper",
        ),
        node(
            node_id="terminal-c3-complete-lean-round10",
            instruction=(
                "Retain the reviewed Lean report, main module, and audit for the "
                "c=3 face with its explicit interior-endpoint premise boundary."
            ),
            static_contexts=(INTERIOR_ENDPOINT_SOURCE, ZIPPER_SOURCE),
            inherited_reads=(),
            predecessor_reads=(
                _PredecessorRead(1, (1,)),
                _PredecessorRead(5, (0,)),
            ),
            outputs=c3_complete_lean_outputs,
            relation="tests route 4 with the kernel-checked conditional c=3 face",
            focus="terminal-c3-complete-lean-formalization",
        ),
    )
    if tuple(item.route_selection.route_index for item in nodes) != ROUND10_ROUTE_INDEX_ORDER:
        raise RuntimeError("round-ten node order drifted")
    if tuple(len(item.outputs) for item in nodes) != ROUND10_OUTPUT_ARITIES:
        raise RuntimeError("round-ten output grouping drifted")
    for node_index, source in enumerate(nodes):
        source.__post_init__()
        if any(item.node_index >= node_index for item in source.predecessor_reads):
            raise RuntimeError("round-ten predecessors must point to earlier nodes")
    return nodes


def _worker_identity_bytes(node_id: str) -> bytes:
    return canonical_json_bytes(
        {
            "authority": False,
            "identity_profile": "proofgraph.research.orchestrated-subagent-import/10",
            "node_id": node_id,
            "provider_identity_disclosed": False,
            "schema_version": 1,
            "worker_class": "open-ended-llm-research-worker",
        }
    )


def _node_binding_row(source: _Round10NodeSource) -> dict[str, Any]:
    return {
        "parent_source_binding_digest": source.source_binding.payload_digest,
        "route_index": source.route_selection.route_index,
        "route_payload_digest": source.route_selection.route.payload_digest,
        "route_selection_digest": source.route_selection.payload_digest,
        "route_type": source.route_selection.route.route_type,
    }


def _static_context_rows(source: _Round10NodeSource) -> list[dict[str, Any]]:
    return [
        {"payload_digest": item.digest, "payload_size": item.size}
        for item in source.static_contexts
    ]


def _submission_artifact(
    *,
    source: _Round10NodeSource,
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
            "campaign_id": ROUND10_CAMPAIGN_ID,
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


def _preflight_existing_round10_ledger(
    ledger_path: Path,
    *,
    workspace_root: Path,
    input_bytes: bytes,
    input_digest: str,
    expected_records: tuple[tuple[str, str], ...],
    expected_blob_digests: frozenset[str],
) -> None:
    _require_single_link_managed_files(workspace_root, label="round-ten")
    existing_blobs = _cas_inventory(workspace_root, label="round-ten")
    unexpected_blobs = sorted(existing_blobs - expected_blob_digests)
    if unexpected_blobs:
        raise RuntimeError(
            "existing round-ten CAS contains objects outside the exact replay "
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
                raise RuntimeError("existing round-ten ledger contains attempt state")
            bindings = ledger.records(kind="UniversalResearchRound10Input")
            if (
                len(bindings) != 1
                or bindings[0].content_id != input_digest
                or bindings[0].canonical_bytes != input_bytes
            ):
                raise RuntimeError(
                    "existing round-ten ledger differs from exact replay inputs"
                )
            actual = {(record.kind, record.content_id) for record in records}
            unexpected = sorted(actual - set(expected_records))
            if unexpected:
                raise RuntimeError(
                    "existing round-ten ledger contains records outside the exact "
                    f"replay topology: {unexpected!r}"
                )
    except sqlite3.Error as exc:
        raise RuntimeError("existing round-ten ledger cannot be read safely") from exc


def start_universal_spider_research_round10(
    workspace_root: Path,
    *,
    long_tail_paper_outputs: tuple[_OutputSpec, ...],
    long_tail_lean_outputs: tuple[_OutputSpec, ...],
    terminal_j_paper_outputs: tuple[_OutputSpec, ...],
    terminal_j_lean_outputs: tuple[_OutputSpec, ...],
    a0_inverse_outputs: tuple[_OutputSpec, ...],
    c3_complete_paper_outputs: tuple[_OutputSpec, ...],
    c3_complete_lean_outputs: tuple[_OutputSpec, ...],
    parent_workspace: Path = PARENT_WORKSPACE,
) -> UniversalResearchRound10Result:
    """Import exact round nine and retain seven reviewed semantic nodes."""

    if type(workspace_root) is not type(Path()):
        raise TypeError("workspace_root must be an exact platform Path")
    output_groups = (
        long_tail_paper_outputs,
        long_tail_lean_outputs,
        terminal_j_paper_outputs,
        terminal_j_lean_outputs,
        a0_inverse_outputs,
        c3_complete_paper_outputs,
        c3_complete_lean_outputs,
    )
    for node_index, (outputs, arity) in enumerate(
        zip(output_groups, ROUND10_OUTPUT_ARITIES, strict=True)
    ):
        if type(outputs) is not tuple or any(type(item) is not _OutputSpec for item in outputs):
            raise TypeError("round-ten outputs must be exact _OutputSpec tuples")
        if len(outputs) != arity:
            raise ValueError(
                f"round-ten node {node_index} requires exactly {arity} outputs"
            )
        if len(outputs) > MAX_ROUND10_OUTPUT_BLOBS:
            raise ValueError(
                f"round-ten nodes permit at most {MAX_ROUND10_OUTPUT_BLOBS} outputs"
            )
        for item in outputs:
            item.__post_init__()

    _require_disjoint_workspaces(workspace_root, parent_workspace)
    _require_workspace_disjoint_from_sources(workspace_root, output_groups)
    if workspace_root.exists() and workspace_root.is_symlink():
        raise ValueError("round-ten workspace must not be a symlink")
    parent = _load_parent_state(parent_workspace)
    try:
        workspace_root.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ValueError("round-ten workspace cannot be created safely") from exc
    if not workspace_root.is_dir():
        raise ValueError("round-ten workspace is not a directory")
    _require_managed_workspace_paths(workspace_root)
    _require_content_layout(workspace_root, label="round-ten")
    _require_single_link_managed_files(workspace_root, label="round-ten")
    ledger_path = workspace_root / "research.sqlite3"
    snapshot_path = workspace_root / "campaign.snapshot.json"

    nodes = _selected_route_sources(
        parent,
        long_tail_paper_outputs=long_tail_paper_outputs,
        long_tail_lean_outputs=long_tail_lean_outputs,
        terminal_j_paper_outputs=terminal_j_paper_outputs,
        terminal_j_lean_outputs=terminal_j_lean_outputs,
        a0_inverse_outputs=a0_inverse_outputs,
        c3_complete_paper_outputs=c3_complete_paper_outputs,
        c3_complete_lean_outputs=c3_complete_lean_outputs,
    )
    captured_rows: list[tuple[tuple[str, bytes], ...]] = []
    all_output_bytes = 0
    for source in nodes:
        captured: list[tuple[str, bytes]] = []
        node_bytes = 0
        for spec in source.outputs:
            payload = _read_source(spec.path, maximum=MAX_ROUND10_OUTPUT_BLOB_BYTES)
            if spec.expected_size is not None and (
                len(payload) != spec.expected_size
                or sha256_digest(payload) != spec.expected_digest
            ):
                raise RuntimeError(f"frozen round-ten output drifted: {spec.path}")
            node_bytes += len(payload)
            all_output_bytes += len(payload)
            if node_bytes > MAX_ROUND10_NODE_OUTPUT_BYTES:
                raise ValueError("round-ten node output aggregate exceeds its byte cap")
            if all_output_bytes > MAX_ROUND10_ALL_OUTPUT_BYTES:
                raise ValueError("round-ten campaign output aggregate exceeds its byte cap")
            captured.append((spec.media_type, payload))
        primary = captured[0][1]
        try:
            decoded = primary.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("round-ten primary output must be UTF-8") from exc
        if not decoded.strip():
            raise ValueError("round-ten primary Markdown output is empty")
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
                f"round-ten static context lacks exact round-nine CAS lineage: {path}"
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
        raise RuntimeError("round-ten seed differs from the inherited campaign seed")

    sandbox_policy_bytes = canonical_json_bytes(
        {
            "authority": False,
            "declared_limits_enforced": False,
            "enforcement_receipt_present": False,
            "policy_profile": "proofgraph.research.round10-historical-import/1",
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
        max_output_blobs=MAX_ROUND10_OUTPUT_BLOBS,
        max_output_blob_bytes=MAX_ROUND10_OUTPUT_BLOB_BYTES,
        max_total_output_bytes=MAX_ROUND10_NODE_OUTPUT_BYTES,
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
        kind=ROUND10_PARENT_ARTIFACT_KIND,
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
            "campaign_id": ROUND10_CAMPAIGN_ID,
            "parent_ledger_record_set_digest": parent.record_set_digest,
            "parent_snapshot_digest": PARENT_SNAPSHOT_DIGEST,
        },
        media_type="application/vnd.proofgraph.spider-research-snapshot+json",
    ).with_digest()
    routing_plan_artifact = Artifact(
        payload_digest=PARENT_ROUTING_PLAN_DIGEST,
        kind=ROUND10_ROUTING_ARTIFACT_KIND,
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
            "campaign_id": ROUND10_CAMPAIGN_ID,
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
    transcript = ResearchTranscript(ROUND10_CAMPAIGN_ID)
    built_nodes: list[_BuiltNode] = []
    for source, raw_outputs in zip(nodes, captured_outputs, strict=True):
        inherited_rows: list[dict[str, Any]] = []
        inherited_output_digests: list[str] = []
        for dependency in source.inherited_reads:
            try:
                parent_row = parent_rows[dependency.parent_node_index]
            except (IndexError, TypeError) as exc:
                raise RuntimeError("inherited round-nine node index is invalid") from exc
            submission_digest = parent_row.get("research_submission_digest")
            artifact_digest = parent_row.get("discovery_artifact_digest")
            submission = parent_submissions.get(submission_digest)
            if submission is None or artifact_digest not in parent_artifacts:
                raise RuntimeError("inherited round-nine dependency lacks retained records")
            selected_digests: list[str] = []
            selected_indexes: list[int] = []
            for output_read in dependency.outputs:
                try:
                    output = submission.outputs[output_read.output_index]
                except IndexError as exc:
                    raise RuntimeError("inherited round-nine output index is invalid") from exc
                if output.payload_digest != output_read.frozen_file.digest:
                    raise RuntimeError("inherited round-nine output identity drifted")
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
                    raise RuntimeError("round-ten predecessor output index is invalid") from exc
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
        raise RuntimeError("round-ten transcript entry identities drifted")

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
            "campaign_id": ROUND10_CAMPAIGN_ID,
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
            "materialization_profile": ROUND10_MATERIALIZATION_PROFILE,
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
                for number in range(1, 10)
            },
            "round10_configuration": {
                "all_output_byte_cap": MAX_ROUND10_ALL_OUTPUT_BYTES,
                "node_output_blob_cap": MAX_ROUND10_OUTPUT_BLOBS,
                "node_output_byte_cap": MAX_ROUND10_NODE_OUTPUT_BYTES,
                "output_arities": list(ROUND10_OUTPUT_ARITIES),
                "output_blob_byte_cap": MAX_ROUND10_OUTPUT_BLOB_BYTES,
                "route_index_order": list(ROUND10_ROUTE_INDEX_ORDER),
                "temp_only_default_replay": True,
            },
            "round10_input_profile": ROUND10_INPUT_PROFILE,
            "round10_runner_implementation_digest": sha256_digest(
                _read_source(Path(__file__).resolve(), maximum=1024 * 1024)
            ),
            "sandbox_policy_digest": sandbox_policy_digest,
            "schema_version": 1,
            "snapshot_profile": ROUND10_SNAPSHOT_PROFILE,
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
            raise RuntimeError("round-ten tests edge unexpectedly became closable")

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
        "campaign_id": ROUND10_CAMPAIGN_ID,
        "claim_status_record_created": False,
        "closure_record_created": False,
        "expected_cumulative_cas_object_count": len(expected_blob_digests),
        "expected_cumulative_ledger_record_count": ROUND10_RECORD_COUNT,
        "inherited_open_dependency_claim_digests": parent.snapshot[
            "inherited_open_dependency_claim_digests"
        ],
        "inherited_parent_dependency_count": sum(
            len(item.inherited_rows) for item in built_nodes
        ),
        "new_tests_edge_digests": sorted(edge.edge_digest for edge in new_edges),
        "node_count": len(built_nodes),
        "output_arities": list(ROUND10_OUTPUT_ARITIES),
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
        "selected_route_indexes": list(ROUND10_ROUTE_INDEX_ORDER),
        "selected_route_payload_digests": [route.payload_digest for route in selected_routes],
        "selected_route_types": [route.route_type for route in selected_routes],
        "selected_unique_route_indexes": [4],
        "snapshot_profile": ROUND10_SNAPSHOT_PROFILE,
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
            ("UniversalResearchRound10Input", input_digest),
            ("UniversalResearchParentImport", parent_import_digest),
            ("ResearchSandboxPolicy", sandbox_policy_digest),
            ("ResearchTranscript", transcript.payload_digest),
            ("Artifact", parent_snapshot_artifact.artifact_digest),
            ("Artifact", routing_plan_artifact.artifact_digest),
            ("UniversalResearchRound10Snapshot", snapshot_digest),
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
    if len(expected_record_tuple) != ROUND10_RECORD_COUNT:
        raise RuntimeError("round-ten expected record construction drifted")

    _require_single_link_managed_files(workspace_root, label="round-ten")
    if snapshot_path.is_symlink():
        raise RuntimeError("existing round-ten snapshot is a symlink")
    if snapshot_path.exists():
        existing = _read_source(snapshot_path, maximum=1024 * 1024)
        if existing != snapshot_bytes:
            raise RuntimeError("existing round-ten snapshot differs from exact replay")
    _preflight_existing_round10_ledger(
        ledger_path,
        workspace_root=workspace_root,
        input_bytes=input_bytes,
        input_digest=input_digest,
        expected_records=expected_record_tuple,
        expected_blob_digests=expected_blob_digests,
    )

    _require_single_link_managed_files(workspace_root, label="round-ten")
    storage = FilesystemStorage(workspace_root / "content")
    with SQLiteLedger(ledger_path) as ledger:
        _append_payload(
            ledger, "UniversalResearchRound10Input", input_bytes, expected_id=input_digest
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
                raise RuntimeError(f"round ten unexpectedly contains {forbidden}")
        if ledger.attempts():
            raise RuntimeError("round ten unexpectedly contains attempt state")
        _append_payload(
            ledger,
            "UniversalResearchRound10Snapshot",
            snapshot_bytes,
            expected_id=snapshot_digest,
        )
        _require_exact_campaign_records(ledger, expected_record_tuple)
        if len(ledger.records()) != ROUND10_RECORD_COUNT:
            raise RuntimeError("round-ten cumulative record count drifted")
        final_inventory = _cas_inventory(workspace_root, label="round-ten")
        if final_inventory != expected_blob_digests:
            raise RuntimeError("round-ten exact CAS inventory drifted")
        ledger.validate_integrity()
        if snapshot_path.exists():
            if snapshot_path.is_symlink() or snapshot_path.read_bytes() != snapshot_bytes:
                raise RuntimeError("existing round-ten snapshot differs from exact replay")
        else:
            _publish_snapshot_atomically(snapshot_path, snapshot_bytes)

    return UniversalResearchRound10Result(workspace_root, snapshot_digest, snapshot)


def _require_default_release() -> None:
    if DEFAULT_OUTPUTS_RELEASED is not True:
        raise RuntimeError(
            "round-ten default outputs are not released after independent review"
        )


def _default_long_tail_paper_outputs() -> tuple[_OutputSpec, ...]:
    _require_default_release()
    return (
        _frozen_output(
            "runtime/spider_universal_round11/topfive_terminal_boundary_long_tail.md",
            "text/markdown; charset=utf-8",
            12268,
            "5588a075450ab3a794d9acb3a67365491af18eeced33be72a804f4aa6854e6ba",
        ),
    )


def _default_long_tail_lean_outputs() -> tuple[_OutputSpec, ...]:
    _require_default_release()
    return (
        _frozen_output(
            "runtime/spider_universal_round12/terminal_boundary_long_tail_formalization.md",
            "text/markdown; charset=utf-8",
            5844,
            "ce19977b72eb8f36fb29cb363594d51246ac8d99af32fc25498a650a48b32c29",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TerminalBoundaryLongTail.lean",
            "text/x-lean; charset=utf-8",
            23789,
            "71eeb2feeedb5fd02dc1578e32b6665906c9e7c53bd834ae137d6dab1f294094",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TerminalBoundaryLongTailAudit.lean",
            "text/x-lean; charset=utf-8",
            4512,
            "83d998c85091e3ac64d191cf98e9c26655a0258f415813d6a7b4b5cae376c232",
        ),
    )


def _default_terminal_j_paper_outputs() -> tuple[_OutputSpec, ...]:
    _require_default_release()
    return (
        _frozen_output(
            "runtime/spider_universal_round12/topfive_terminal_j_alpha_forest.md",
            "text/markdown; charset=utf-8",
            17934,
            "abe797ec5258ef644730670900d5d72577f3a366cc73e73da4c0a233eabb6687",
        ),
    )


def _default_terminal_j_lean_outputs() -> tuple[_OutputSpec, ...]:
    _require_default_release()
    return (
        _frozen_output(
            "runtime/spider_universal_round13/topfive_terminal_j_alpha_forest_formalization.md",
            "text/markdown; charset=utf-8",
            8403,
            "895b6a48bc8eccfacd70a8893c84552091e90c58ef5f055837dd8c1f29e490f9",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveTerminalJAlphaForest.lean",
            "text/x-lean; charset=utf-8",
            68300,
            "a20e9af11f79ef6f554621a34c45b53c8f955b2eacf06fb7b675cab5761cbef8",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveTerminalJAlphaForestAudit.lean",
            "text/x-lean; charset=utf-8",
            8548,
            "1919dfcaad9358d7b2e151095668dd6067f83c4b1bdddfb24a0dc8bac29e35e1",
        ),
    )


def _default_a0_inverse_outputs() -> tuple[_OutputSpec, ...]:
    _require_default_release()
    return (
        _frozen_output(
            "runtime/spider_universal_round13/terminal_a0_inverse_and_threshold_bases.md",
            "text/markdown; charset=utf-8",
            20800,
            "df6f68077ab300c6f7a6e5ec9118bb8ff7bf0a403bde0ee989e733da23fb000e",
        ),
    )


def _default_c3_complete_paper_outputs() -> tuple[_OutputSpec, ...]:
    _require_default_release()
    return (
        _frozen_output(
            "runtime/spider_universal_round13/terminal_a0a1a2_three_complete.md",
            "text/markdown; charset=utf-8",
            19493,
            "919af479b07d5154c6daa8350dfbdd0c293b1863caf240e4c49a4e5159ed04ec",
        ),
    )


def _default_c3_complete_lean_outputs() -> tuple[_OutputSpec, ...]:
    _require_default_release()
    return (
        _frozen_output(
            "runtime/spider_universal_round13/terminal_a0a1a2_three_complete_formalization.md",
            "text/markdown; charset=utf-8",
            7459,
            "4887fc0e56a1cc9e368d9107d64ecb6dafd1d2684079354aba857c80bd127068",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TerminalA0A1A2ThreeComplete.lean",
            "text/x-lean; charset=utf-8",
            119959,
            "3d4fba7be379af6f28bc1cf8d3c8b88112a79427ca3c86864b1f530ebe8c3377",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TerminalA0A1A2ThreeCompleteAudit.lean",
            "text/x-lean; charset=utf-8",
            14407,
            "aa696f87c2f9f59aa798148f2e171be3d08cd5f43b9349b26b996f3a78035d69",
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
    parser.add_argument("--long-tail-paper-output", type=Path, action="append")
    parser.add_argument("--long-tail-lean-output", type=Path, action="append")
    parser.add_argument("--terminal-j-paper-output", type=Path, action="append")
    parser.add_argument("--terminal-j-lean-output", type=Path, action="append")
    parser.add_argument("--a0-inverse-output", type=Path, action="append")
    parser.add_argument("--c3-complete-paper-output", type=Path, action="append")
    parser.add_argument("--c3-complete-lean-output", type=Path, action="append")
    return parser


def _run_from_args(args: argparse.Namespace, workspace: Path) -> UniversalResearchRound10Result:
    return start_universal_spider_research_round10(
        workspace,
        long_tail_paper_outputs=_explicit_or_default(
            args.long_tail_paper_output,
            default_factory=_default_long_tail_paper_outputs,
        ),
        long_tail_lean_outputs=_explicit_or_default(
            args.long_tail_lean_output,
            default_factory=_default_long_tail_lean_outputs,
        ),
        terminal_j_paper_outputs=_explicit_or_default(
            args.terminal_j_paper_output,
            default_factory=_default_terminal_j_paper_outputs,
        ),
        terminal_j_lean_outputs=_explicit_or_default(
            args.terminal_j_lean_output,
            default_factory=_default_terminal_j_lean_outputs,
        ),
        a0_inverse_outputs=_explicit_or_default(
            args.a0_inverse_output,
            default_factory=_default_a0_inverse_outputs,
        ),
        c3_complete_paper_outputs=_explicit_or_default(
            args.c3_complete_paper_output,
            default_factory=_default_c3_complete_paper_outputs,
        ),
        c3_complete_lean_outputs=_explicit_or_default(
            args.c3_complete_lean_output,
            default_factory=_default_c3_complete_lean_outputs,
        ),
    )


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.workspace is None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-spider-round10-replay-") as raw:
            result = _run_from_args(args, Path(raw))
            print(canonical_json_bytes(result.snapshot).decode("utf-8"))
    else:
        result = _run_from_args(args, args.workspace)
        print(canonical_json_bytes(result.snapshot).decode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
