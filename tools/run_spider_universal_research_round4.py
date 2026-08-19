#!/usr/bin/env python3
"""Materialize the seven reviewed universal-spider round-four research nodes.

Round four is an authority-inert cumulative successor of the exact reviewed
round-three workspace.  It imports that workspace byte-for-byte, reuses the
exact round-two routing object inherited by round three, and retains seven
ordered research submissions on routes 6, 6, 5, 5, 5, 4, and 4.  The worker
outputs are opaque historical imports.  This module creates no attempt,
activation, validation, closure, claim-status, or successor-authority record.
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
import json
from pathlib import Path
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
    ONE_OUTLIER_ROUTE,
    RESIDUAL_CPQ_ROUTE,
    RESIDUAL_SOURCE_ROLE,
    ROUTE_TYPE_ORDER,
    ROUTING_PLAN_PROFILE,
    FiveArmLiteratureComplementRoute,
    FrontierRoute,
    FrontierRoutingPlan,
    OneOutlierGracefulPathRoute,
    ResidualCPQConstructionRoute,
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
from tools.run_spider_universal_research_round3 import (
    _cas_inventory,
    _decode_object,
    _record_set_digest,
    _require_content_layout,
)


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
PARENT_WORKSPACE = REPOSITORY_ROOT / "runtime" / "spider_universal_third_campaign"
PARENT_SNAPSHOT_DIGEST = (
    "sha256:1d4e75a8d764938acb94d559f8668bf5511a842476e7d5d2b88b9a8dc10a6e13"
)
PARENT_RECORD_SET_DIGEST = (
    "sha256:2d15e67681ff40c114f19a9c8f8aece4193da999f812e80cc5226614e6cac262"
)
PARENT_ROUTING_PLAN_DIGEST = (
    "sha256:5708d4593a1957e16232681e3df1cae5710b1973c50f048baafac88b58feec1f"
)
ROUTING_PARENT_SNAPSHOT_DIGEST = (
    "sha256:82e4819bf8a979b9d7c4dce6702247a29b4f4a3049f5e2c34fe6f63f5996ac8d"
)
PARENT_REPLAY_INPUT_DIGEST = (
    "sha256:61453d8b77411ac5de0ddfb03f767697525bc889d35aab777dfa206891d26d45"
)
PARENT_RECORD_COUNT = 84
PARENT_BLOB_COUNT = 33
ROUND4_RECORD_COUNT = 140
ROUND4_DEFAULT_BLOB_COUNT = 58

MAX_ROUND4_OUTPUT_BLOBS = 8
MAX_ROUND4_OUTPUT_BLOB_BYTES = 1024 * 1024
MAX_ROUND4_NODE_OUTPUT_BYTES = 4 * 1024 * 1024
MAX_ROUND4_ALL_OUTPUT_BYTES = 16 * 1024 * 1024

ROUND4_CAMPAIGN_ID = "spider-six-arm-universal-structured-discovery-round-4"
ROUND4_SNAPSHOT_PROFILE = "proofgraph.spiders.universal.research-round4-snapshot/1"
ROUND4_INPUT_PROFILE = "proofgraph.spiders.universal.research-round4-inputs/1"
ROUND4_MATERIALIZATION_PROFILE = (
    "proofgraph.spiders.universal.cumulative-research-materialization/3"
)
ROUND4_ROUTE_SELECTION_PROFILE = (
    "proofgraph.spiders.universal.round4.exact-route-selection/1"
)
ROUND4_PARENT_ARTIFACT_KIND = (
    "proofgraph.spiders.universal.discovery/ResearchCampaignSnapshot@1"
)
ROUND4_ROUTING_ARTIFACT_KIND = (
    "proofgraph.spiders.universal.discovery/FrontierRoutingPlan@1"
)
TRANSCRIPT_PRODUCER_PREFIX = "research-round4-transcript:"

PARENT_SNAPSHOT_FILENAME = "campaign.snapshot.json"
ROUND4_ROUTE_INDEX_ORDER = (6, 6, 5, 5, 5, 4, 4)
FORBIDDEN_AUTHORITY_KINDS = (
    "AttemptRecord",
    "CampaignActivationRecord",
    "ClaimStatusRecord",
    "ClosureRecord",
    "ProofReceipt",
    "SuccessorClassificationRecord",
    "ValidationRecord",
)

ROUND2_ROOT = REPOSITORY_ROOT / "runtime" / "spider_universal_round2"
ROUND3_ROOT = REPOSITORY_ROOT / "runtime" / "spider_universal_round3"
ROUND4_ROOT = REPOSITORY_ROOT / "runtime" / "spider_universal_round4"
LEAN_ROOT = (
    REPOSITORY_ROOT
    / "spider_universal_lean_pack"
    / "lean"
    / "ProofGraphSpiderUniversal"
)


@dataclass(frozen=True, slots=True)
class UniversalResearchRound4Result:
    workspace_root: Path
    snapshot_digest: str
    snapshot: dict[str, Any]


@dataclass(frozen=True, slots=True)
class _OutputSpec:
    path: Path
    media_type: str
    expected_size: int | None = None
    expected_digest: str | None = None

    def __post_init__(self) -> None:
        if type(self.path) is not type(Path()):
            raise TypeError("round-four output paths must be exact platform Path values")
        if type(self.media_type) is not str or not self.media_type.strip():
            raise TypeError("round-four output media types must be nonempty strings")
        if self.expected_size is not None and (
            type(self.expected_size) is not int or self.expected_size <= 0
        ):
            raise TypeError("frozen round-four output sizes must be positive integers")
        if self.expected_digest is not None and (
            type(self.expected_digest) is not str
            or not self.expected_digest.startswith("sha256:")
            or len(self.expected_digest) != 71
        ):
            raise TypeError("frozen round-four output digests must be SHA-256 digests")
        if (self.expected_size is None) != (self.expected_digest is None):
            raise TypeError("frozen round-four output identity must be complete")


@dataclass(frozen=True, slots=True)
class _FrozenFile:
    path: Path
    size: int
    digest: str

    def __post_init__(self) -> None:
        if type(self.path) is not type(Path()):
            raise TypeError("round-four context paths must be exact platform Path values")
        if type(self.size) is not int or self.size <= 0:
            raise TypeError("round-four frozen context sizes must be positive integers")
        if (
            type(self.digest) is not str
            or not self.digest.startswith("sha256:")
            or len(self.digest) != 71
        ):
            raise TypeError("round-four frozen contexts require SHA-256 digests")


@dataclass(frozen=True, slots=True)
class _RouteSelection:
    route_index: int
    route: FrontierRoute

    def __post_init__(self) -> None:
        if type(self.route_index) is not int or self.route_index < 0:
            raise ValueError("round-four route indexes must be nonnegative integers")
        self.route.__post_init__()

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": False,
            "parent_routing_plan_digest": PARENT_ROUTING_PLAN_DIGEST,
            "parent_snapshot_digest": PARENT_SNAPSHOT_DIGEST,
            "route_index": self.route_index,
            "route_payload_digest": self.route.payload_digest,
            "route_selection_profile": ROUND4_ROUTE_SELECTION_PROFILE,
            "route_type": self.route.route_type,
            "routing_parent_snapshot_digest": ROUTING_PARENT_SNAPSHOT_DIGEST,
            "schema_version": 1,
            "source_binding_digest": self.route.source_binding_digest,
        }

    @property
    def payload_digest(self) -> str:
        return sha256_digest(canonical_json_bytes(self.to_dict()))


@dataclass(frozen=True, slots=True)
class _PredecessorRead:
    node_index: int
    output_indexes: tuple[int, ...]

    def __post_init__(self) -> None:
        if type(self.node_index) is not int or self.node_index < 0:
            raise ValueError("round-four predecessor indexes must be nonnegative")
        if (
            type(self.output_indexes) is not tuple
            or not self.output_indexes
            or any(type(index) is not int or index < 0 for index in self.output_indexes)
            or tuple(sorted(set(self.output_indexes))) != self.output_indexes
        ):
            raise ValueError("round-four predecessor output indexes must be ordered")


@dataclass(frozen=True, slots=True)
class _Round4NodeSource:
    node_id: str
    target_claim_digest: str
    target_statement_digest: str
    target_scope: DiscoveryScope
    route_selection: _RouteSelection
    source_binding: SourceSubmissionBinding
    instruction: str
    static_contexts: tuple[_FrozenFile, ...]
    predecessor_reads: tuple[_PredecessorRead, ...]
    outputs: tuple[_OutputSpec, ...]
    intended_relation: str
    focus: str

    def __post_init__(self) -> None:
        if type(self.node_id) is not str or not self.node_id:
            raise ValueError("round-four node ID is empty")
        if type(self.static_contexts) is not tuple or type(self.outputs) is not tuple:
            raise TypeError("round-four node collections must be exact tuples")
        if not self.outputs or any(type(item) is not _OutputSpec for item in self.outputs):
            raise ValueError("round-four nodes require exact output specifications")
        if self.outputs[0].media_type != "text/markdown; charset=utf-8":
            raise ValueError("the primary round-four output must be UTF-8 Markdown")
        if any(type(item) is not _FrozenFile for item in self.static_contexts):
            raise TypeError("round-four static contexts must be frozen files")
        if any(type(item) is not _PredecessorRead for item in self.predecessor_reads):
            raise TypeError("round-four predecessor reads have the wrong type")
        predecessor_indexes = tuple(item.node_index for item in self.predecessor_reads)
        if predecessor_indexes != tuple(sorted(set(predecessor_indexes))):
            raise ValueError("round-four predecessor nodes must be ordered and unique")
        self.target_scope.__post_init__()
        self.route_selection.__post_init__()
        self.source_binding.__post_init__()
        if self.route_selection.route.source_binding_digest != self.source_binding.payload_digest:
            raise ValueError("round-four route does not match its parent source binding")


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


@dataclass(frozen=True, slots=True)
class _BuiltNode:
    source: _Round4NodeSource
    context_digests: tuple[str, ...]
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
    """Construct one retained-output specification for a replay or test."""

    return _OutputSpec(path, media_type)


def _frozen(relative: str, size: int, digest_hex: str) -> _FrozenFile:
    return _FrozenFile(REPOSITORY_ROOT / relative, size, f"sha256:{digest_hex}")


def _frozen_output(relative: str, media_type: str, size: int, digest_hex: str) -> _OutputSpec:
    return _OutputSpec(
        REPOSITORY_ROOT / relative,
        media_type,
        expected_size=size,
        expected_digest=f"sha256:{digest_hex}",
    )


ROUND3_Q_REPORT = _frozen(
    "runtime/spider_universal_round3/one_outlier_q_completion.md",
    12047,
    "9a639a0febf9eb7769322333b2a39e786ebea513d53f65969450619e402b97a8",
)
ROUND2_RESIDUAL_REPORT = _frozen(
    "runtime/spider_universal_round2/residual_s222pq.md",
    17656,
    "705d7b26b92071a1afb0d1916d014836d5ee39f3694af4ffad7a7d96f11d6800",
)
ROUND2_SNAPSHOT = _frozen(
    "runtime/spider_universal_second_campaign/campaign.snapshot.json",
    6655,
    "82e4819bf8a979b9d7c4dce6702247a29b4f4a3049f5e2c34fe6f63f5996ac8d",
)
ROUND1_FIVE_ARM_REPORT = _frozen(
    "runtime/spider_universal_first_campaign/five_arm_hub_zero_followup.md",
    13104,
    "095c5a9fc7f9a022d40be6679ec1ab35d15abd7ac09c0b6f1cbb7ecfa896d5a8",
)
ROUND2_LITERATURE_REPORT = _frozen(
    "runtime/spider_universal_round2/five_arm_literature_verification.md",
    15618,
    "e23852fe2a3ef87e519b657034f22bfae81eed45a24897354615d053cc7e64f5",
)
LITERATURE_CONTEXT = _frozen(
    "problems/spider_six_arm_universal/literature.md",
    1331,
    "ee62658a34ecf5d02d71197e9dd49aaf841d41087abe1f1d70fdb0b8e772bcb4",
)
SPIDER_SOURCE = _frozen(
    "spider_pack/lean/ProofGraphSpiders/Spider.lean",
    11199,
    "42998951f476e63ba48f36b01a61e7eb09067b95498e421bb20a1bd7ac2b1718",
)
HUB_ZERO_SOURCE = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/HubZeroReduction.lean",
    7937,
    "6e310ff58011759017aae450d97c9679c821724c151d74e708295311935350d1",
)
SAFE_ZONE_COMPLETION_SOURCE = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/SafeZoneParityCompletion.lean",
    26333,
    "eba6b58b9c9dcea80b0fb7d81c7fe167ce66c58a8be600a485af90522c052c33",
)


def _read_frozen_file(item: _FrozenFile) -> bytes:
    item.__post_init__()
    payload = _bounded_regular_bytes(item.path, maximum=1024 * 1024)
    if len(payload) != item.size or sha256_digest(payload) != item.digest:
        raise RuntimeError(f"frozen round-four context drifted: {item.path}")
    return payload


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
    _require_managed_workspace_paths(parent_workspace)
    parent_inventory = _cas_inventory(parent_workspace, label="round-four parent")

    snapshot_path = parent_workspace / PARENT_SNAPSHOT_FILENAME
    snapshot_bytes = _bounded_regular_bytes(
        snapshot_path,
        maximum=1024 * 1024,
        require_canonical_json=True,
    )
    if sha256_digest(snapshot_bytes) != PARENT_SNAPSHOT_DIGEST:
        raise RuntimeError("round four requires the exact reviewed parent snapshot")
    snapshot = _decode_object(snapshot_bytes, label="round-three campaign snapshot")
    if (
        snapshot.get("campaign_id") != "spider-six-arm-universal-structured-discovery-round-3"
        or snapshot.get("snapshot_profile")
        != "proofgraph.spiders.universal.research-round3-snapshot/1"
        or snapshot.get("authority") is not False
        or snapshot.get("source_only_preapproval") is not True
        or snapshot.get("root_observational_status") != "unresolved"
        or snapshot.get("activation_record_created") is not False
        or snapshot.get("attempt_record_created") is not False
        or snapshot.get("claim_status_record_created") is not False
        or snapshot.get("closure_record_created") is not False
        or snapshot.get("validation_record_created") is not False
        or snapshot.get("routing_selection_authority") is not False
        or snapshot.get("replay_input_digest") != PARENT_REPLAY_INPUT_DIGEST
        or snapshot.get("parent_routing_plan_digest") != PARENT_ROUTING_PLAN_DIGEST
    ):
        raise RuntimeError("parent campaign is outside the unresolved authority-inert boundary")

    parent_storage = FilesystemStorage(parent_workspace / "content")
    with SQLiteLedger(parent_workspace / "research.sqlite3") as ledger:
        ledger.validate_integrity()
        records = ledger.records()
        if len(records) != PARENT_RECORD_COUNT or ledger.attempts():
            raise RuntimeError("parent campaign does not have its exact reviewed topology")
        record_set_digest = _record_set_digest(records)
        if record_set_digest != PARENT_RECORD_SET_DIGEST:
            raise RuntimeError("parent campaign record set differs from the reviewed parent")
        snapshot_records = ledger.records(kind="UniversalResearchRound3Snapshot")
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

    blobs: dict[str, bytes] = {}
    claims: list[Claim] = []
    edges: list[EvidenceEdge] = []
    submissions: list[ResearchSubmission] = []
    for record in records:
        if record.kind == "Artifact":
            artifact = Artifact.from_dict(
                _decode_object(record.canonical_bytes, label="parent Artifact")
            )
            artifact.require_valid_digest()
            payload = parent_storage.get(artifact.payload_digest)
            _remember_blob(blobs, artifact.payload_digest, payload)
        elif record.kind == "ResearchSubmission":
            submission = ResearchSubmission.from_bytes(record.canonical_bytes)
            submissions.append(submission)
            for output in submission.outputs:
                retained = parent_storage.get(output.payload_digest)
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

    kind_counts = Counter(record.kind for record in records)
    exact_counts = {
        "Artifact": 15,
        "Claim": 3,
        "EvidenceEdge": 8,
        "ResearchNodeEnvelope": 8,
        "ResearchNodeTelemetry": 8,
        "ResearchSubmission": 8,
        "ResearchTranscript": 3,
        "ResearchTranscriptEntry": 8,
        "ResearchWorkerIdentity": 8,
    }
    if any(kind_counts[kind] != count for kind, count in exact_counts.items()):
        raise RuntimeError("parent campaign principal record-kind counts drifted")
    if (
        len(blobs) != PARENT_BLOB_COUNT
        or frozenset(blobs) != parent_inventory
        or len(claims) != 3
        or len(edges) != 8
        or len(submissions) != 8
    ):
        raise RuntimeError("parent campaign blob, graph, or submission inventory drifted")
    ClaimGraph(claims, edges)

    submissions_by_digest = {item.payload_digest: item for item in submissions}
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
    )


def _selected_route_sources(
    parent: _ParentState,
    *,
    one_outlier_q_outputs: tuple[_OutputSpec, ...],
    endpoint_ten_outputs: tuple[_OutputSpec, ...],
    residual_cpq_discovery_outputs: tuple[_OutputSpec, ...],
    residual_cpq_formalization_outputs: tuple[_OutputSpec, ...],
    endpoint_twelve_outputs: tuple[_OutputSpec, ...],
    five_arm_complement_outputs: tuple[_OutputSpec, ...],
    walecki_cuts_outputs: tuple[_OutputSpec, ...],
) -> tuple[_Round4NodeSource, ...]:
    plan = parent.routing_plan
    if (
        len(plan.routes) != 7
        or type(plan.routes[4]) is not FiveArmLiteratureComplementRoute
        or type(plan.routes[5]) is not ResidualCPQConstructionRoute
        or type(plan.routes[6]) is not OneOutlierGracefulPathRoute
        or plan.routes[4].route_type != FIVE_ARM_LITERATURE_ROUTE
        or plan.routes[5].route_type != RESIDUAL_CPQ_ROUTE
        or plan.routes[6].route_type != ONE_OUTLIER_ROUTE
    ):
        raise RuntimeError("parent routing plan lacks the exact round-four routes")
    bindings = {item.source_role: item for item in plan.source_bindings}
    residual_binding = bindings.get(RESIDUAL_SOURCE_ROLE)
    literature_binding = bindings.get(LITERATURE_SOURCE_ROLE)
    if residual_binding is None or literature_binding is None:
        raise RuntimeError("parent routing plan lacks a round-four source binding")
    hub_claim = _claim_by_kind(parent.claims, "hub-zero-five-arm-premise")
    statement_digest = hub_zero_five_arm_statement().payload_digest
    scope = HubZeroFiveArmScope()

    def node(
        *,
        node_id: str,
        route_index: int,
        binding: SourceSubmissionBinding,
        instruction: str,
        static_contexts: tuple[_FrozenFile, ...],
        predecessor_reads: tuple[_PredecessorRead, ...],
        outputs: tuple[_OutputSpec, ...],
        intended_relation: str,
        focus: str,
    ) -> _Round4NodeSource:
        return _Round4NodeSource(
            node_id=node_id,
            target_claim_digest=hub_claim.claim_digest,
            target_statement_digest=statement_digest,
            target_scope=scope,
            route_selection=_RouteSelection(route_index, plan.routes[route_index]),
            source_binding=binding,
            instruction=instruction,
            static_contexts=static_contexts,
            predecessor_reads=predecessor_reads,
            outputs=outputs,
            intended_relation=intended_relation,
            focus=focus,
        )

    nodes = (
        node(
            node_id="one-outlier-q-formal-promotion-round4",
            route_index=6,
            binding=residual_binding,
            instruction=(
                "Retain the reviewed Lean promotion of exact route 6, including its "
                "explicit endpoint-ten premise and audit boundary."
            ),
            static_contexts=(
                ROUND3_Q_REPORT,
                ROUND2_RESIDUAL_REPORT,
                SAFE_ZONE_COMPLETION_SOURCE,
            ),
            predecessor_reads=(),
            outputs=one_outlier_q_outputs,
            intended_relation="tests route 6 by kernel-checking its exact Q(q) construction",
            focus="residual-s2223q-q-formal-promotion",
        ),
        node(
            node_id="endpoint-ten-family-round4",
            route_index=6,
            binding=residual_binding,
            instruction=(
                "Retain the reviewed endpoint-ten construction that discharges the "
                "sole premise exposed by the preceding route-6 formalization."
            ),
            static_contexts=(ROUND3_Q_REPORT,),
            predecessor_reads=(_PredecessorRead(0, (0, 1, 2)),),
            outputs=endpoint_ten_outputs,
            intended_relation="tests the exact endpoint-ten dependency of route 6",
            focus="endpoint-ten-graceful-family",
        ),
        node(
            node_id="residual-cpq-discovery-round4",
            route_index=5,
            binding=residual_binding,
            instruction=(
                "Retain the reviewed open-ended discovery report for exact route 5, "
                "including proved fixed-p rays and its still-open boundary."
            ),
            static_contexts=(ROUND2_SNAPSHOT, ROUND2_RESIDUAL_REPORT, ROUND3_Q_REPORT),
            predecessor_reads=(),
            outputs=residual_cpq_discovery_outputs,
            intended_relation="tests route 5 with the residual C(p,q) discovery result",
            focus="residual-s222pq-cpq-discovery",
        ),
        node(
            node_id="residual-cpq-formalization-round4",
            route_index=5,
            binding=residual_binding,
            instruction=(
                "Retain the reviewed Lean encoding of C(p,q), its spider bridge, and "
                "the conditional complete p=4 ray."
            ),
            static_contexts=(
                ROUND2_RESIDUAL_REPORT,
                ROUND3_Q_REPORT,
                HUB_ZERO_SOURCE,
                SAFE_ZONE_COMPLETION_SOURCE,
            ),
            predecessor_reads=(
                _PredecessorRead(0, (1,)),
                _PredecessorRead(2, (0,)),
            ),
            outputs=residual_cpq_formalization_outputs,
            intended_relation="tests route 5 by formalizing its exact sufficient construction",
            focus="residual-s222pq-cpq-formalization",
        ),
        node(
            node_id="endpoint-twelve-family-round4",
            route_index=5,
            binding=residual_binding,
            instruction=(
                "Retain the reviewed endpoint-twelve construction that discharges "
                "the explicit infinite-family premise in the p=4 formalization."
            ),
            static_contexts=(),
            predecessor_reads=(
                _PredecessorRead(1, (0, 1, 2)),
                _PredecessorRead(2, (0,)),
                _PredecessorRead(3, (0, 1)),
            ),
            outputs=endpoint_twelve_outputs,
            intended_relation="tests the endpoint-twelve dependency exposed on route 5",
            focus="endpoint-twelve-graceful-family",
        ),
        node(
            node_id="five-arm-complement-discovery-round4",
            route_index=4,
            binding=literature_binding,
            instruction=(
                "Retain the reviewed Walecki cut-and-reset discovery report on exact "
                "route 4 without broadening its five sparse family claims."
            ),
            static_contexts=(
                HUB_ZERO_SOURCE,
                SPIDER_SOURCE,
                ROUND1_FIVE_ARM_REPORT,
                ROUND2_LITERATURE_REPORT,
                ROUND2_RESIDUAL_REPORT,
                LITERATURE_CONTEXT,
            ),
            predecessor_reads=(_PredecessorRead(0, (1,)),),
            outputs=five_arm_complement_outputs,
            intended_relation="tests route 4 with invariant Walecki-cut subfamilies",
            focus="five-arm-literature-complement-discovery",
        ),
        node(
            node_id="walecki-cuts-formalization-round4",
            route_index=4,
            binding=literature_binding,
            instruction=(
                "Retain the reviewed Lean promotion of the invariant Walecki-cut "
                "construction and its independent audit entry point."
            ),
            static_contexts=(HUB_ZERO_SOURCE, SAFE_ZONE_COMPLETION_SOURCE),
            predecessor_reads=(
                _PredecessorRead(0, (1,)),
                _PredecessorRead(1, (1,)),
                _PredecessorRead(5, (0,)),
            ),
            outputs=walecki_cuts_outputs,
            intended_relation="tests route 4 by kernel-checking its Walecki-cut construction",
            focus="five-arm-walecki-cuts-formalization",
        ),
    )
    if tuple(source.route_selection.route_index for source in nodes) != ROUND4_ROUTE_INDEX_ORDER:
        raise RuntimeError("round-four node order drifted")
    for node_index, source in enumerate(nodes):
        source.__post_init__()
        if any(item.node_index >= node_index for item in source.predecessor_reads):
            raise RuntimeError("round-four dependencies must point to earlier nodes")
    return nodes


def _worker_identity_bytes(node_id: str) -> bytes:
    return canonical_json_bytes(
        {
            "authority": False,
            "identity_profile": "proofgraph.research.orchestrated-subagent-import/4",
            "node_id": node_id,
            "provider_identity_disclosed": False,
            "schema_version": 1,
            "worker_class": "open-ended-llm-research-worker",
        }
    )


def _node_binding_row(source: _Round4NodeSource) -> dict[str, Any]:
    selection = source.route_selection
    return {
        "parent_source_binding_digest": source.source_binding.payload_digest,
        "route_index": selection.route_index,
        "route_payload_digest": selection.route.payload_digest,
        "route_selection_digest": selection.payload_digest,
        "route_type": selection.route.route_type,
    }


def _submission_artifact(
    *,
    source: _Round4NodeSource,
    submission: DiscoverySubmission,
    transcript_entry_digest: str,
    output_blob_digests: tuple[str, ...],
    parent_snapshot_artifact_digest: str,
    routing_plan_artifact_digest: str,
    predecessor_rows: tuple[dict[str, Any], ...],
) -> Artifact:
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
            "campaign_id": ROUND4_CAMPAIGN_ID,
            "output_blob_digests": list(output_blob_digests),
            "parent_frontier_routing_plan_digest": PARENT_ROUTING_PLAN_DIGEST,
            "parent_snapshot_digest": PARENT_SNAPSHOT_DIGEST,
            "parent_source_binding_digest": source.source_binding.payload_digest,
            "predecessor_discovery_artifact_digests": list(predecessor_artifacts),
            "predecessor_output_blob_digests": sorted(
                digest
                for row in predecessor_rows
                for digest in row["output_payload_digests"]
            ),
            "predecessor_research_submission_digests": [
                row["research_submission_digest"] for row in predecessor_rows
            ],
            "research_transcript_entry_digest": transcript_entry_digest,
            "route_index": source.route_selection.route_index,
            "route_payload_digest": source.route_selection.route.payload_digest,
            "route_selection_digest": source.route_selection.payload_digest,
            "route_type": source.route_selection.route.route_type,
            "submission_payload_digest": submission.payload_digest,
        },
        media_type="application/vnd.proofgraph.spider-discovery-submission+json",
    ).with_digest()


def _preflight_existing_round4_ledger(
    ledger_path: Path,
    *,
    workspace_root: Path,
    input_bytes: bytes,
    input_digest: str,
    expected_records: tuple[tuple[str, str], ...],
    expected_blob_digests: frozenset[str],
) -> None:
    existing_blobs = _cas_inventory(workspace_root, label="round-four")
    unexpected_blobs = sorted(existing_blobs - expected_blob_digests)
    if unexpected_blobs:
        raise RuntimeError(
            "existing round-four CAS contains objects outside the exact replay "
            f"topology: {unexpected_blobs!r}"
        )
    if not ledger_path.exists():
        return
    with SQLiteLedger(ledger_path) as ledger:
        ledger.validate_integrity()
        records = ledger.records()
        if not records:
            return
        if ledger.attempts():
            raise RuntimeError("existing round-four ledger contains attempt state")
        bindings = ledger.records(kind="UniversalResearchRound4Input")
        if (
            len(bindings) != 1
            or bindings[0].content_id != input_digest
            or bindings[0].canonical_bytes != input_bytes
        ):
            raise RuntimeError("existing round-four ledger differs from exact replay inputs")
        actual = {(record.kind, record.content_id) for record in records}
        unexpected = sorted(actual - set(expected_records))
        if unexpected:
            raise RuntimeError(
                "existing round-four ledger contains records outside the exact replay "
                f"topology: {unexpected!r}"
            )


def start_universal_spider_research_round4(
    workspace_root: Path,
    *,
    one_outlier_q_outputs: tuple[_OutputSpec, ...],
    endpoint_ten_outputs: tuple[_OutputSpec, ...],
    residual_cpq_discovery_outputs: tuple[_OutputSpec, ...],
    residual_cpq_formalization_outputs: tuple[_OutputSpec, ...],
    endpoint_twelve_outputs: tuple[_OutputSpec, ...],
    five_arm_complement_outputs: tuple[_OutputSpec, ...],
    walecki_cuts_outputs: tuple[_OutputSpec, ...],
    parent_workspace: Path = PARENT_WORKSPACE,
) -> UniversalResearchRound4Result:
    """Import round three and retain all seven exact round-four node outputs."""

    if type(workspace_root) is not type(Path()):
        raise TypeError("workspace_root must be an exact platform Path")
    output_groups = (
        one_outlier_q_outputs,
        endpoint_ten_outputs,
        residual_cpq_discovery_outputs,
        residual_cpq_formalization_outputs,
        endpoint_twelve_outputs,
        five_arm_complement_outputs,
        walecki_cuts_outputs,
    )
    # This cap is deliberately checked before any path, parent, or workspace read.
    for outputs in output_groups:
        if type(outputs) is not tuple or any(type(item) is not _OutputSpec for item in outputs):
            raise TypeError("round-four outputs must be exact _OutputSpec tuples")
        if not 1 <= len(outputs) <= MAX_ROUND4_OUTPUT_BLOBS:
            raise ValueError(
                f"round-four nodes require 1..{MAX_ROUND4_OUTPUT_BLOBS} outputs"
            )
        for item in outputs:
            item.__post_init__()

    if workspace_root.exists() and workspace_root.is_symlink():
        raise ValueError("round-four workspace must not be a symlink")
    workspace_root.mkdir(parents=True, exist_ok=True)
    if not workspace_root.is_dir():
        raise ValueError("round-four workspace is not a directory")
    _require_managed_workspace_paths(workspace_root)
    _require_content_layout(workspace_root, label="round-four")
    ledger_path = workspace_root / "research.sqlite3"
    snapshot_path = workspace_root / "campaign.snapshot.json"

    parent = _load_parent_state(parent_workspace)
    nodes = _selected_route_sources(
        parent,
        one_outlier_q_outputs=one_outlier_q_outputs,
        endpoint_ten_outputs=endpoint_ten_outputs,
        residual_cpq_discovery_outputs=residual_cpq_discovery_outputs,
        residual_cpq_formalization_outputs=residual_cpq_formalization_outputs,
        endpoint_twelve_outputs=endpoint_twelve_outputs,
        five_arm_complement_outputs=five_arm_complement_outputs,
        walecki_cuts_outputs=walecki_cuts_outputs,
    )

    captured_output_rows: list[tuple[tuple[str, bytes], ...]] = []
    all_output_bytes = 0
    for source in nodes:
        captured: list[tuple[str, bytes]] = []
        node_output_bytes = 0
        for spec in source.outputs:
            payload = _bounded_regular_bytes(
                spec.path,
                maximum=MAX_ROUND4_OUTPUT_BLOB_BYTES,
            )
            if spec.expected_size is not None and (
                len(payload) != spec.expected_size
                or sha256_digest(payload) != spec.expected_digest
            ):
                raise RuntimeError(f"frozen round-four output drifted: {spec.path}")
            node_output_bytes += len(payload)
            all_output_bytes += len(payload)
            if node_output_bytes > MAX_ROUND4_NODE_OUTPUT_BYTES:
                raise ValueError("round-four node output aggregate exceeds its byte cap")
            if all_output_bytes > MAX_ROUND4_ALL_OUTPUT_BYTES:
                raise ValueError("round-four campaign output aggregate exceeds its byte cap")
            captured.append((spec.media_type, payload))
        primary = captured[0][1].decode("utf-8", errors="strict").strip()
        if not primary:
            raise ValueError("round-four primary Markdown output is empty")
        captured_output_rows.append(tuple(captured))
    captured_outputs = tuple(captured_output_rows)

    context_payloads: dict[Path, bytes] = {}
    for source in nodes:
        for item in source.static_contexts:
            if item.path not in context_payloads:
                context_payloads[item.path] = _read_frozen_file(item)

    seed_bytes = _bounded_regular_bytes(
        SOURCE_SEED_PATH,
        maximum=1024 * 1024,
        require_canonical_json=True,
    )
    seed_digest = sha256_digest(seed_bytes)
    round1_snapshot_records = tuple(
        record for record in parent.records if record.kind == "UniversalResearchCampaignSnapshot"
    )
    if len(round1_snapshot_records) != 1:
        raise RuntimeError("parent campaign lacks its unique round-one snapshot")
    round1_snapshot = _decode_object(
        round1_snapshot_records[0].canonical_bytes,
        label="imported round-one campaign snapshot",
    )
    if seed_digest != round1_snapshot.get("campaign_seed_digest"):
        raise RuntimeError("round-four seed differs from the inherited campaign seed")

    sandbox_policy_bytes = canonical_json_bytes(
        {
            "authority": False,
            "declared_limits_enforced": False,
            "enforcement_receipt_present": False,
            "policy_profile": "proofgraph.research.round4-historical-import/1",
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
            "ajc.maths.uq.edu.au",
            "arxiv.org",
            "export.arxiv.org",
            "github.com",
            "msp.org",
            "onlinelibrary.wiley.com",
            "summit.sfu.ca",
            "www.sciencedirect.com",
        ),
    )
    budget = ResearchResourceBudget(
        max_output_blobs=MAX_ROUND4_OUTPUT_BLOBS,
        max_output_blob_bytes=MAX_ROUND4_OUTPUT_BLOB_BYTES,
        max_total_output_bytes=MAX_ROUND4_NODE_OUTPUT_BYTES,
        max_wall_time_ms=6 * 60 * 60 * 1000,
        max_peak_memory_bytes=64 * 1024 * 1024 * 1024,
        max_tool_calls=10_000,
        max_network_requests=1_000,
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
        kind=ROUND4_PARENT_ARTIFACT_KIND,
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
            "campaign_id": ROUND4_CAMPAIGN_ID,
            "parent_ledger_record_set_digest": parent.record_set_digest,
            "parent_snapshot_digest": PARENT_SNAPSHOT_DIGEST,
        },
        media_type="application/vnd.proofgraph.spider-research-snapshot+json",
    ).with_digest()
    routing_plan_artifact = Artifact(
        payload_digest=PARENT_ROUTING_PLAN_DIGEST,
        kind=ROUND4_ROUTING_ARTIFACT_KIND,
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
            "campaign_id": ROUND4_CAMPAIGN_ID,
            "parent_snapshot_digest": PARENT_SNAPSHOT_DIGEST,
            "routing_parent_snapshot_digest": ROUTING_PARENT_SNAPSHOT_DIGEST,
            "routing_plan_digest": PARENT_ROUTING_PLAN_DIGEST,
            "routing_plan_profile": ROUTING_PLAN_PROFILE,
        },
        media_type="application/vnd.proofgraph.spider-frontier-routing-plan+json",
    ).with_digest()

    transcript = ResearchTranscript(ROUND4_CAMPAIGN_ID)
    built_nodes: list[_BuiltNode] = []
    for node_index, (source, raw_outputs) in enumerate(
        zip(nodes, captured_outputs, strict=True)
    ):
        predecessor_rows: list[dict[str, Any]] = []
        predecessor_output_digests: list[str] = []
        for dependency in source.predecessor_reads:
            predecessor = built_nodes[dependency.node_index]
            selected_output_digests: list[str] = []
            for output_index in dependency.output_indexes:
                try:
                    output = predecessor.submission.outputs[output_index]
                except IndexError as exc:
                    raise RuntimeError("round-four predecessor output index is invalid") from exc
                selected_output_digests.append(output.payload_digest)
            predecessor_output_digests.extend(selected_output_digests)
            predecessor_rows.append(
                {
                    "discovery_artifact_digest": predecessor.artifact.artifact_digest,
                    "node_id": predecessor.source.node_id,
                    "node_index": dependency.node_index,
                    "output_indexes": list(dependency.output_indexes),
                    "output_payload_digests": selected_output_digests,
                    "research_submission_digest": predecessor.submission.payload_digest,
                }
            )

        static_digests = [item.digest for item in source.static_contexts]
        context_digests = _sorted_digests(
            set(
                (
                    PARENT_SNAPSHOT_DIGEST,
                    PARENT_ROUTING_PLAN_DIGEST,
                    source.target_statement_digest,
                    source.route_selection.payload_digest,
                    source.route_selection.route.payload_digest,
                    source.source_binding.payload_digest,
                    *static_digests,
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
        transcript_entry_bytes = transcript.export_records()[-1]
        transcript_entry_digest = sha256_digest(transcript_entry_bytes)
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
            transcript_entry_digest=transcript_entry_digest,
            output_blob_digests=output_digests,
            parent_snapshot_artifact_digest=parent_snapshot_artifact.artifact_digest,
            routing_plan_artifact_digest=routing_plan_artifact.artifact_digest,
            predecessor_rows=tuple(predecessor_rows),
        )
        built_nodes.append(
            _BuiltNode(
                source=source,
                context_digests=context_digests,
                predecessor_rows=tuple(predecessor_rows),
                worker_bytes=worker_bytes,
                worker_digest=worker_digest,
                envelope=envelope,
                submission=submission,
                telemetry=telemetry,
                transcript_entry_bytes=transcript_entry_bytes,
                transcript_entry_digest=transcript_entry_digest,
                domain_submission=domain_submission,
                artifact=artifact,
            )
        )

    transcript_entry_payloads = transcript.export_records()
    if tuple(item.transcript_entry_bytes for item in built_nodes) != transcript_entry_payloads:
        raise RuntimeError("round-four transcript entry identities drifted")

    input_node_rows: list[dict[str, Any]] = []
    for node_index, item in enumerate(built_nodes):
        source = item.source
        input_node_rows.append(
            {
                **_node_binding_row(source),
                "context_digests": list(item.context_digests),
                "envelope_digest": item.envelope.payload_digest,
                "focus": source.focus,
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
            "campaign_id": ROUND4_CAMPAIGN_ID,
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
            "materialization_profile": ROUND4_MATERIALIZATION_PROFILE,
            "network_policy": network_policy.to_dict(),
            "nodes": input_node_rows,
            "parent_cas_object_count": PARENT_BLOB_COUNT,
            "parent_ledger_record_count": PARENT_RECORD_COUNT,
            "parent_ledger_record_set_digest": parent.record_set_digest,
            "parent_replay_input_digest": PARENT_REPLAY_INPUT_DIGEST,
            "parent_routing_plan_digest": PARENT_ROUTING_PLAN_DIGEST,
            "parent_snapshot_digest": PARENT_SNAPSHOT_DIGEST,
            "research_budget": budget.to_dict(),
            "round1_runner_implementation_digest": sha256_digest(
                _bounded_regular_bytes(
                    REPOSITORY_ROOT / "tools" / "run_spider_universal_research.py",
                    maximum=1024 * 1024,
                )
            ),
            "round2_runner_implementation_digest": sha256_digest(
                _bounded_regular_bytes(
                    REPOSITORY_ROOT / "tools" / "run_spider_universal_research_round2.py",
                    maximum=1024 * 1024,
                )
            ),
            "round3_runner_implementation_digest": sha256_digest(
                _bounded_regular_bytes(
                    REPOSITORY_ROOT / "tools" / "run_spider_universal_research_round3.py",
                    maximum=1024 * 1024,
                )
            ),
            "round4_configuration": {
                "all_output_byte_cap": MAX_ROUND4_ALL_OUTPUT_BYTES,
                "node_output_blob_cap": MAX_ROUND4_OUTPUT_BLOBS,
                "node_output_byte_cap": MAX_ROUND4_NODE_OUTPUT_BYTES,
                "output_blob_byte_cap": MAX_ROUND4_OUTPUT_BLOB_BYTES,
                "route_index_order": list(ROUND4_ROUTE_INDEX_ORDER),
            },
            "round4_input_profile": ROUND4_INPUT_PROFILE,
            "round4_runner_implementation_digest": sha256_digest(
                _bounded_regular_bytes(Path(__file__).resolve(), maximum=1024 * 1024)
            ),
            "sandbox_policy_digest": sandbox_policy_digest,
            "schema_version": 1,
            "snapshot_profile": ROUND4_SNAPSHOT_PROFILE,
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
            raise RuntimeError("round-four tests edge unexpectedly became closable")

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
        "campaign_id": ROUND4_CAMPAIGN_ID,
        "claim_status_record_created": False,
        "closure_record_created": False,
        "expected_cumulative_cas_object_count": len(expected_blob_digests),
        "expected_cumulative_ledger_record_count": ROUND4_RECORD_COUNT,
        "inherited_open_dependency_claim_digests": parent.snapshot[
            "inherited_open_dependency_claim_digests"
        ],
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
        "selected_route_indexes": list(ROUND4_ROUTE_INDEX_ORDER),
        "selected_route_payload_digests": [route.payload_digest for route in selected_routes],
        "selected_route_types": [route.route_type for route in selected_routes],
        "selected_unique_route_indexes": [4, 5, 6],
        "snapshot_profile": ROUND4_SNAPSHOT_PROFILE,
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
            ("UniversalResearchRound4Input", input_digest),
            ("UniversalResearchParentImport", parent_import_digest),
            ("ResearchSandboxPolicy", sandbox_policy_digest),
            ("ResearchTranscript", transcript.payload_digest),
            ("Artifact", parent_snapshot_artifact.artifact_digest),
            ("Artifact", routing_plan_artifact.artifact_digest),
            ("UniversalResearchRound4Snapshot", snapshot_digest),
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
        ("ResearchTranscriptEntry", item.transcript_entry_digest) for item in built_nodes
    )
    expected_records.extend(
        ("Artifact", item.artifact.artifact_digest) for item in built_nodes
    )
    expected_records.extend(("EvidenceEdge", edge.edge_digest) for edge in new_edges)
    expected_record_tuple = tuple(expected_records)
    if len(expected_record_tuple) != ROUND4_RECORD_COUNT:
        raise RuntimeError("round-four expected record construction drifted")

    if snapshot_path.is_symlink():
        raise RuntimeError("existing round-four snapshot is a symlink")
    if snapshot_path.exists():
        existing = _bounded_regular_bytes(snapshot_path, maximum=1024 * 1024)
        if existing != snapshot_bytes:
            raise RuntimeError("existing round-four snapshot differs from exact replay")
    _preflight_existing_round4_ledger(
        ledger_path,
        workspace_root=workspace_root,
        input_bytes=input_bytes,
        input_digest=input_digest,
        expected_records=expected_record_tuple,
        expected_blob_digests=expected_blob_digests,
    )

    storage = FilesystemStorage(workspace_root / "content")
    with SQLiteLedger(ledger_path) as ledger:
        _append_payload(
            ledger,
            "UniversalResearchRound4Input",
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
                raise RuntimeError(f"round four unexpectedly contains {forbidden}")
        if ledger.attempts():
            raise RuntimeError("round four unexpectedly contains attempt state")

        _append_payload(
            ledger,
            "UniversalResearchRound4Snapshot",
            snapshot_bytes,
            expected_id=snapshot_digest,
        )
        _require_exact_campaign_records(ledger, expected_record_tuple)
        if len(ledger.records()) != ROUND4_RECORD_COUNT:
            raise RuntimeError("round-four cumulative record count drifted")
        final_blob_digests = _cas_inventory(workspace_root, label="round-four")
        if final_blob_digests != expected_blob_digests:
            raise RuntimeError("round-four exact CAS inventory drifted")
        ledger.validate_integrity()
        if snapshot_path.exists():
            if snapshot_path.is_symlink() or snapshot_path.read_bytes() != snapshot_bytes:
                raise RuntimeError("existing round-four snapshot differs from exact replay")
        else:
            _publish_snapshot_atomically(snapshot_path, snapshot_bytes)

    return UniversalResearchRound4Result(workspace_root, snapshot_digest, snapshot)


def _default_one_outlier_q_outputs() -> tuple[_OutputSpec, ...]:
    return (
        _frozen_output(
            "runtime/spider_universal_round4/one_outlier_q_formal_promotion.md",
            "text/markdown; charset=utf-8",
            5132,
            "d2c596e630ae5bcb9082c3983564b7a523469c5830ef94951de85be390456dce",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/OneOutlierQ.lean",
            "text/x-lean; charset=utf-8",
            34513,
            "959ec5a66247253da1456eb2ab8b5d817c429b6198d36d3777e76c30a02de203",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/OneOutlierQAudit.lean",
            "text/x-lean; charset=utf-8",
            2698,
            "bdd5b98f41ead9a9661cc5798cf7d7e96fe1a950cfd7277488364e5775fa0619",
        ),
    )


def _default_endpoint_ten_outputs() -> tuple[_OutputSpec, ...]:
    return (
        _frozen_output(
            "runtime/spider_universal_round4/endpoint_ten_family.md",
            "text/markdown; charset=utf-8",
            8557,
            "b54797af2c73a4e997d990f3932d478032f2caabdaa6ba2ce92514e6c275d504",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointTenFamily.lean",
            "text/x-lean; charset=utf-8",
            47721,
            "f3c9d3f8c2d028926897e1403f6020646346dade10dcf441b5009f57599133ab",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointTenFamilyAudit.lean",
            "text/x-lean; charset=utf-8",
            2154,
            "5c1f81634fa6d674260401328efefaeb00a416b6abf02aa46bfa67f5244e9882",
        ),
    )


def _default_residual_cpq_discovery_outputs() -> tuple[_OutputSpec, ...]:
    return (
        _frozen_output(
            "runtime/spider_universal_round4/residual_cpq_p_ge_4.md",
            "text/markdown; charset=utf-8",
            14378,
            "0c1ead576f49ca27fac050717518fe1dac099aed11f3811fb2834422f450a282",
        ),
    )


def _default_residual_cpq_formalization_outputs() -> tuple[_OutputSpec, ...]:
    return (
        _frozen_output(
            "runtime/spider_universal_round4/residual_cpq_formalization.md",
            "text/markdown; charset=utf-8",
            6866,
            "f784c4852a92d25c87a7ed2d56bbbd1cec9bfcafd74d8430668ef70c340e4d12",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ResidualCPQ.lean",
            "text/x-lean; charset=utf-8",
            44051,
            "af86a98d1ba6f1881c9277213526ac059b34c3a8d25990a956c13af44abdb745",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ResidualCPQAudit.lean",
            "text/x-lean; charset=utf-8",
            2009,
            "3296e3f788373852a644a449ceabc118588d118e88d647918b6a796053299e23",
        ),
    )


def _default_endpoint_twelve_outputs() -> tuple[_OutputSpec, ...]:
    return (
        _frozen_output(
            "runtime/spider_universal_round4/endpoint_twelve_family.md",
            "text/markdown; charset=utf-8",
            9252,
            "78ceae0ab152f0d6a70c2bfc21f642cf294028845326a4339ba23d80afe44345",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointTwelveFamily.lean",
            "text/x-lean; charset=utf-8",
            51705,
            "2b92dd6e27b6ae93e4fb23fabcd1b6b10e11e413c76bb20098d0141f49859119",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointTwelveFamilyAudit.lean",
            "text/x-lean; charset=utf-8",
            2118,
            "3b3c1c8679a691697230615b12b25d90a195f61f662aa95ca1659be8795532b3",
        ),
    )


def _default_five_arm_complement_outputs() -> tuple[_OutputSpec, ...]:
    return (
        _frozen_output(
            "runtime/spider_universal_round4/five_arm_complement.md",
            "text/markdown; charset=utf-8",
            18326,
            "2007e20aa48f83a7e32750acc6ecd7dc7c7842a52582249c3c3940cf21a4f928",
        ),
    )


def _default_walecki_cuts_outputs() -> tuple[_OutputSpec, ...]:
    return (
        _frozen_output(
            "runtime/spider_universal_round4/walecki_cuts_formalization.md",
            "text/markdown; charset=utf-8",
            8359,
            "2c6f6a761891e8c9c52f3c334fa5581a96f571513d307e2de4e31c87dd5052b1",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/WaleckiCuts.lean",
            "text/x-lean; charset=utf-8",
            59527,
            "8aeb16b82ffc411baaef3e66a0ce60f7c82f0ea8d8045fc25bdc4a8efb7df084",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/WaleckiCutsAudit.lean",
            "text/x-lean; charset=utf-8",
            1245,
            "adcc01055b0f1a36cd07e4b95ab90a51fab8b5e4fd5b98c8e102fe7e4fc58797",
        ),
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--workspace",
        type=Path,
        default=REPOSITORY_ROOT / "runtime" / "spider_universal_fourth_campaign",
    )
    parser.add_argument("--one-outlier-q-primary-output", type=Path)
    parser.add_argument("--endpoint-ten-primary-output", type=Path)
    parser.add_argument("--residual-cpq-discovery-primary-output", type=Path)
    parser.add_argument("--residual-cpq-formalization-primary-output", type=Path)
    parser.add_argument("--endpoint-twelve-primary-output", type=Path)
    parser.add_argument("--five-arm-complement-primary-output", type=Path)
    parser.add_argument("--walecki-cuts-primary-output", type=Path)
    return parser


def _override_or_default(
    path: Path | None,
    default: tuple[_OutputSpec, ...],
) -> tuple[_OutputSpec, ...]:
    if path is None:
        return default
    # A primary-report override does not erase Lean/audit attachments that
    # later nodes actually read.  Single-output discovery nodes naturally
    # remain single-output tuples.
    return (
        output_spec(path, "text/markdown; charset=utf-8"),
        *default[1:],
    )


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    result = start_universal_spider_research_round4(
        args.workspace,
        one_outlier_q_outputs=_override_or_default(
            args.one_outlier_q_primary_output,
            _default_one_outlier_q_outputs(),
        ),
        endpoint_ten_outputs=_override_or_default(
            args.endpoint_ten_primary_output,
            _default_endpoint_ten_outputs(),
        ),
        residual_cpq_discovery_outputs=_override_or_default(
            args.residual_cpq_discovery_primary_output,
            _default_residual_cpq_discovery_outputs(),
        ),
        residual_cpq_formalization_outputs=_override_or_default(
            args.residual_cpq_formalization_primary_output,
            _default_residual_cpq_formalization_outputs(),
        ),
        endpoint_twelve_outputs=_override_or_default(
            args.endpoint_twelve_primary_output,
            _default_endpoint_twelve_outputs(),
        ),
        five_arm_complement_outputs=_override_or_default(
            args.five_arm_complement_primary_output,
            _default_five_arm_complement_outputs(),
        ),
        walecki_cuts_outputs=_override_or_default(
            args.walecki_cuts_primary_output,
            _default_walecki_cuts_outputs(),
        ),
    )
    print(canonical_json_bytes(result.snapshot).decode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
