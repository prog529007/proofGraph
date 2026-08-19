#!/usr/bin/env python3
"""Materialize the five reviewed universal-spider round-five research nodes.

This is an authority-inert cumulative successor of the exact reviewed
round-four workspace.  It retains five ordered opaque historical imports on
routes 5, 5, 5, 5, and 4.  It creates no attempt, activation, validation,
closure, claim-status, proof-receipt, or successor-authority record.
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
    RESIDUAL_CPQ_ROUTE,
    RESIDUAL_SOURCE_ROLE,
    ROUTE_TYPE_ORDER,
    ROUTING_PLAN_PROFILE,
    FiveArmLiteratureComplementRoute,
    FrontierRoute,
    FrontierRoutingPlan,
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
from tools.run_spider_universal_research_round4 import (
    _cas_inventory,
    _decode_object,
    _record_set_digest,
    _require_content_layout,
)


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
PARENT_WORKSPACE = REPOSITORY_ROOT / "runtime" / "spider_universal_fourth_campaign"
PARENT_SNAPSHOT_DIGEST = (
    "sha256:80290c44ee3b6f753e4902ae0f8b189be3a2e80a726d1d23d65aaff9933ebf69"
)
PARENT_REPLAY_INPUT_DIGEST = (
    "sha256:e6cc4bc64c9902c4f73cdcce786ea2a64278aca6be927882c24687df319e0710"
)
PARENT_RECORD_SET_DIGEST = (
    "sha256:35884285bd0c528e317e22a999736acaafe9d6d0877db2f40af60339d902fd34"
)
PARENT_ROUTING_PLAN_DIGEST = (
    "sha256:5708d4593a1957e16232681e3df1cae5710b1973c50f048baafac88b58feec1f"
)
ROUTING_PARENT_SNAPSHOT_DIGEST = (
    "sha256:82e4819bf8a979b9d7c4dce6702247a29b4f4a3049f5e2c34fe6f63f5996ac8d"
)
PARENT_RECORD_COUNT = 140
PARENT_BLOB_COUNT = 58
ROUND5_RECORD_COUNT = 182
ROUND5_DEFAULT_BLOB_COUNT = 75

MAX_ROUND5_OUTPUT_BLOBS = 8
MAX_ROUND5_OUTPUT_BLOB_BYTES = 1024 * 1024
MAX_ROUND5_NODE_OUTPUT_BYTES = 4 * 1024 * 1024
MAX_ROUND5_ALL_OUTPUT_BYTES = 16 * 1024 * 1024

ROUND5_CAMPAIGN_ID = "spider-six-arm-universal-structured-discovery-round-5"
ROUND5_SNAPSHOT_PROFILE = "proofgraph.spiders.universal.research-round5-snapshot/1"
ROUND5_INPUT_PROFILE = "proofgraph.spiders.universal.research-round5-inputs/1"
ROUND5_MATERIALIZATION_PROFILE = (
    "proofgraph.spiders.universal.cumulative-research-materialization/4"
)
ROUND5_ROUTE_SELECTION_PROFILE = (
    "proofgraph.spiders.universal.round5.exact-route-selection/1"
)
ROUND5_PARENT_ARTIFACT_KIND = (
    "proofgraph.spiders.universal.discovery/ResearchCampaignSnapshot@1"
)
ROUND5_ROUTING_ARTIFACT_KIND = (
    "proofgraph.spiders.universal.discovery/FrontierRoutingPlan@1"
)
TRANSCRIPT_PRODUCER_PREFIX = "research-round5-transcript:"
PARENT_SNAPSHOT_FILENAME = "campaign.snapshot.json"
ROUND5_ROUTE_INDEX_ORDER = (5, 5, 5, 5, 4)
FORBIDDEN_AUTHORITY_KINDS = (
    "AttemptRecord",
    "CampaignActivationRecord",
    "ClaimStatusRecord",
    "ClosureRecord",
    "ProofReceipt",
    "SuccessorClassificationRecord",
    "ValidationRecord",
)


@dataclass(frozen=True, slots=True)
class UniversalResearchRound5Result:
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
            raise TypeError("round-five output paths must be exact platform Path values")
        if type(self.media_type) is not str or not self.media_type.strip():
            raise TypeError("round-five output media types must be nonempty strings")
        if self.expected_size is not None and (
            type(self.expected_size) is not int or self.expected_size <= 0
        ):
            raise TypeError("frozen round-five output sizes must be positive integers")
        if self.expected_digest is not None and (
            type(self.expected_digest) is not str
            or not self.expected_digest.startswith("sha256:")
            or len(self.expected_digest) != 71
        ):
            raise TypeError("frozen round-five outputs require SHA-256 digests")
        if (self.expected_size is None) != (self.expected_digest is None):
            raise TypeError("frozen round-five output identity must be complete")


@dataclass(frozen=True, slots=True)
class _FrozenFile:
    path: Path
    size: int
    digest: str

    def __post_init__(self) -> None:
        if type(self.path) is not type(Path()):
            raise TypeError("round-five context paths must be exact platform Path values")
        if type(self.size) is not int or self.size <= 0:
            raise TypeError("round-five context sizes must be positive integers")
        if (
            type(self.digest) is not str
            or not self.digest.startswith("sha256:")
            or len(self.digest) != 71
        ):
            raise TypeError("round-five contexts require SHA-256 digests")


@dataclass(frozen=True, slots=True)
class _InheritedOutputRead:
    output_index: int
    frozen_file: _FrozenFile

    def __post_init__(self) -> None:
        if type(self.output_index) is not int or self.output_index < 0:
            raise ValueError("inherited output indexes must be nonnegative integers")
        if type(self.frozen_file) is not _FrozenFile:
            raise TypeError("inherited round-four output must be a frozen file")
        self.frozen_file.__post_init__()


@dataclass(frozen=True, slots=True)
class _InheritedRead:
    parent_node_index: int
    outputs: tuple[_InheritedOutputRead, ...]

    def __post_init__(self) -> None:
        if type(self.parent_node_index) is not int or self.parent_node_index < 0:
            raise ValueError("inherited node indexes must be nonnegative integers")
        if type(self.outputs) is not tuple or not self.outputs:
            raise ValueError("inherited dependencies require output reads")
        if any(type(item) is not _InheritedOutputRead for item in self.outputs):
            raise TypeError("inherited dependency output has the wrong type")
        indexes = tuple(item.output_index for item in self.outputs)
        if indexes != tuple(sorted(set(indexes))):
            raise ValueError("inherited output indexes must be ordered and unique")
        for item in self.outputs:
            item.__post_init__()


@dataclass(frozen=True, slots=True)
class _PredecessorRead:
    node_index: int
    output_indexes: tuple[int, ...]

    def __post_init__(self) -> None:
        if type(self.node_index) is not int or self.node_index < 0:
            raise ValueError("predecessor indexes must be nonnegative integers")
        if (
            type(self.output_indexes) is not tuple
            or not self.output_indexes
            or any(type(index) is not int or index < 0 for index in self.output_indexes)
            or tuple(sorted(set(self.output_indexes))) != self.output_indexes
        ):
            raise ValueError("predecessor output indexes must be ordered and unique")


@dataclass(frozen=True, slots=True)
class _RouteSelection:
    route_index: int
    route: FrontierRoute

    def __post_init__(self) -> None:
        if type(self.route_index) is not int or self.route_index < 0:
            raise ValueError("round-five route indexes must be nonnegative integers")
        self.route.__post_init__()

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": False,
            "parent_routing_plan_digest": PARENT_ROUTING_PLAN_DIGEST,
            "parent_snapshot_digest": PARENT_SNAPSHOT_DIGEST,
            "route_index": self.route_index,
            "route_payload_digest": self.route.payload_digest,
            "route_selection_profile": ROUND5_ROUTE_SELECTION_PROFILE,
            "route_type": self.route.route_type,
            "routing_parent_snapshot_digest": ROUTING_PARENT_SNAPSHOT_DIGEST,
            "schema_version": 1,
            "source_binding_digest": self.route.source_binding_digest,
        }

    @property
    def payload_digest(self) -> str:
        return sha256_digest(canonical_json_bytes(self.to_dict()))


@dataclass(frozen=True, slots=True)
class _Round5NodeSource:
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
            raise ValueError("round-five node ID is empty")
        if not self.outputs or any(type(item) is not _OutputSpec for item in self.outputs):
            raise ValueError("round-five nodes require exact output specifications")
        if self.outputs[0].media_type != "text/markdown; charset=utf-8":
            raise ValueError("round-five primary outputs must be UTF-8 Markdown")
        if any(type(item) is not _FrozenFile for item in self.static_contexts):
            raise TypeError("round-five static contexts must be frozen files")
        if any(type(item) is not _InheritedRead for item in self.inherited_reads):
            raise TypeError("round-five inherited dependencies have the wrong type")
        if any(type(item) is not _PredecessorRead for item in self.predecessor_reads):
            raise TypeError("round-five predecessor dependencies have the wrong type")
        inherited_indexes = tuple(item.parent_node_index for item in self.inherited_reads)
        predecessor_indexes = tuple(item.node_index for item in self.predecessor_reads)
        if inherited_indexes != tuple(sorted(set(inherited_indexes))):
            raise ValueError("inherited round-four nodes must be ordered and unique")
        if predecessor_indexes != tuple(sorted(set(predecessor_indexes))):
            raise ValueError("round-five predecessor nodes must be ordered and unique")
        self.target_scope.__post_init__()
        self.route_selection.__post_init__()
        self.source_binding.__post_init__()
        if self.route_selection.route.source_binding_digest != self.source_binding.payload_digest:
            raise ValueError("round-five route does not match its source binding")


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
    source: _Round5NodeSource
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
    """Construct one retained round-five output specification."""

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


ROUND2_SNAPSHOT = _frozen(
    "runtime/spider_universal_second_campaign/campaign.snapshot.json",
    6655,
    "82e4819bf8a979b9d7c4dce6702247a29b4f4a3049f5e2c34fe6f63f5996ac8d",
)
ROUND2_RESIDUAL_REPORT = _frozen(
    "runtime/spider_universal_round2/residual_s222pq.md",
    17656,
    "705d7b26b92071a1afb0d1916d014836d5ee39f3694af4ffad7a7d96f11d6800",
)
ROUND3_Q_REPORT = _frozen(
    "runtime/spider_universal_round3/one_outlier_q_completion.md",
    12047,
    "9a639a0febf9eb7769322333b2a39e786ebea513d53f65969450619e402b97a8",
)
ROUND2_LITERATURE_REPORT = _frozen(
    "runtime/spider_universal_round2/five_arm_literature_verification.md",
    15618,
    "e23852fe2a3ef87e519b657034f22bfae81eed45a24897354615d053cc7e64f5",
)
HUB_ZERO_SOURCE = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/HubZeroReduction.lean",
    7937,
    "6e310ff58011759017aae450d97c9679c821724c151d74e708295311935350d1",
)
SPIDER_SOURCE = _frozen(
    "spider_pack/lean/ProofGraphSpiders/Spider.lean",
    11199,
    "42998951f476e63ba48f36b01a61e7eb09067b95498e421bb20a1bd7ac2b1718",
)

R4_ENDPOINT_TEN_REPORT = _frozen(
    "runtime/spider_universal_round4/endpoint_ten_family.md",
    8557,
    "b54797af2c73a4e997d990f3932d478032f2caabdaa6ba2ce92514e6c275d504",
)
R4_ENDPOINT_TEN_SOURCE = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointTenFamily.lean",
    47721,
    "f3c9d3f8c2d028926897e1403f6020646346dade10dcf441b5009f57599133ab",
)
R4_RESIDUAL_DISCOVERY = _frozen(
    "runtime/spider_universal_round4/residual_cpq_p_ge_4.md",
    14378,
    "0c1ead576f49ca27fac050717518fe1dac099aed11f3811fb2834422f450a282",
)
R4_RESIDUAL_FORMAL_REPORT = _frozen(
    "runtime/spider_universal_round4/residual_cpq_formalization.md",
    6866,
    "f784c4852a92d25c87a7ed2d56bbbd1cec9bfcafd74d8430668ef70c340e4d12",
)
R4_RESIDUAL_SOURCE = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ResidualCPQ.lean",
    44051,
    "af86a98d1ba6f1881c9277213526ac059b34c3a8d25990a956c13af44abdb745",
)
R4_RESIDUAL_AUDIT = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ResidualCPQAudit.lean",
    2009,
    "3296e3f788373852a644a449ceabc118588d118e88d647918b6a796053299e23",
)
R4_ENDPOINT_TWELVE_REPORT = _frozen(
    "runtime/spider_universal_round4/endpoint_twelve_family.md",
    9252,
    "78ceae0ab152f0d6a70c2bfc21f642cf294028845326a4339ba23d80afe44345",
)
R4_ENDPOINT_TWELVE_SOURCE = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointTwelveFamily.lean",
    51705,
    "2b92dd6e27b6ae93e4fb23fabcd1b6b10e11e413c76bb20098d0141f49859119",
)
R4_COMPLEMENT_REPORT = _frozen(
    "runtime/spider_universal_round4/five_arm_complement.md",
    18326,
    "2007e20aa48f83a7e32750acc6ecd7dc7c7842a52582249c3c3940cf21a4f928",
)
R4_WALECKI_REPORT = _frozen(
    "runtime/spider_universal_round4/walecki_cuts_formalization.md",
    8359,
    "2c6f6a761891e8c9c52f3c334fa5581a96f571513d307e2de4e31c87dd5052b1",
)
R4_WALECKI_SOURCE = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/WaleckiCuts.lean",
    59527,
    "8aeb16b82ffc411baaef3e66a0ce60f7c82f0ea8d8045fc25bdc4a8efb7df084",
)
R4_WALECKI_AUDIT = _frozen(
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/WaleckiCutsAudit.lean",
    1245,
    "adcc01055b0f1a36cd07e4b95ab90a51fab8b5e4fd5b98c8e102fe7e4fc58797",
)


def _read_source(path: Path, *, maximum: int, canonical_json: bool = False) -> bytes:
    try:
        return _bounded_regular_bytes(
            path,
            maximum=maximum,
            require_canonical_json=canonical_json,
        )
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"round-five source cannot be read safely: {path}") from exc


def _read_frozen_file(item: _FrozenFile) -> bytes:
    item.__post_init__()
    payload = _read_source(item.path, maximum=1024 * 1024)
    if len(payload) != item.size or sha256_digest(payload) != item.digest:
        raise RuntimeError(f"frozen round-five context drifted: {item.path}")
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
    parent_ledger_path = parent_workspace / "research.sqlite3"
    if parent_ledger_path.parent.resolve(strict=True) != parent_root:
        raise ValueError("parent ledger path escapes its workspace")
    try:
        parent_ledger_metadata = parent_ledger_path.lstat()
    except FileNotFoundError as exc:
        raise ValueError(
            "parent ledger must be an existing regular non-symlink file"
        ) from exc
    if parent_ledger_path.is_symlink() or not stat.S_ISREG(
        parent_ledger_metadata.st_mode
    ):
        raise ValueError(
            "parent ledger must be an existing regular non-symlink file"
        )
    _require_managed_workspace_paths(parent_workspace)
    parent_inventory = _cas_inventory(parent_workspace, label="round-five parent")

    snapshot_path = parent_workspace / PARENT_SNAPSHOT_FILENAME
    snapshot_bytes = _read_source(
        snapshot_path,
        maximum=1024 * 1024,
        canonical_json=True,
    )
    if len(snapshot_bytes) != 24826 or sha256_digest(snapshot_bytes) != PARENT_SNAPSHOT_DIGEST:
        raise RuntimeError("round five requires the exact reviewed parent snapshot")
    snapshot = _decode_object(snapshot_bytes, label="round-four campaign snapshot")
    if (
        snapshot.get("campaign_id") != "spider-six-arm-universal-structured-discovery-round-4"
        or snapshot.get("snapshot_profile")
        != "proofgraph.spiders.universal.research-round4-snapshot/1"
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
        or snapshot.get("expected_cumulative_ledger_record_count") != PARENT_RECORD_COUNT
        or snapshot.get("expected_cumulative_cas_object_count") != PARENT_BLOB_COUNT
        or snapshot.get("selected_route_indexes") != [6, 6, 5, 5, 5, 4, 4]
    ):
        raise RuntimeError("parent campaign is outside the unresolved authority-inert boundary")

    try:
        with SQLiteLedger(parent_ledger_path) as ledger:
            ledger.validate_integrity()
            records = ledger.records()
            if len(records) != PARENT_RECORD_COUNT or ledger.attempts():
                raise RuntimeError("parent campaign does not have its exact reviewed topology")
            record_set_digest = _record_set_digest(records)
            if record_set_digest != PARENT_RECORD_SET_DIGEST:
                raise RuntimeError("parent campaign record set differs from the reviewed parent")
            snapshot_records = ledger.records(kind="UniversalResearchRound4Snapshot")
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
        raise RuntimeError("parent round-four ledger cannot be read safely") from exc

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

    parent_storage = FilesystemStorage(parent_workspace / "content")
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
            payload = _storage_get(parent_storage, artifact.payload_digest, label="parent CAS")
            _remember_blob(blobs, artifact.payload_digest, payload)
        elif record.kind == "ResearchSubmission":
            submission = ResearchSubmission.from_bytes(record.canonical_bytes)
            submissions.append(submission)
            for output in submission.outputs:
                retained = _storage_get(parent_storage, output.payload_digest, label="parent CAS")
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
        "Artifact": 24,
        "Claim": 3,
        "EvidenceEdge": 15,
        "ResearchNodeEnvelope": 15,
        "ResearchNodeTelemetry": 15,
        "ResearchSubmission": 15,
        "ResearchTranscript": 4,
        "ResearchTranscriptEntry": 15,
        "ResearchWorkerIdentity": 15,
    }
    if any(counts[kind] != count for kind, count in expected_counts.items()):
        raise RuntimeError("parent campaign principal record-kind counts drifted")
    if (
        len(blobs) != PARENT_BLOB_COUNT
        or frozenset(blobs) != parent_inventory
        or len(claims) != 3
        or len(edges) != 15
        or len(submissions) != 15
        or len(artifacts) != 24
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
        raise RuntimeError("parent round-four node inventory drifted")
    for index, row in enumerate(parent_rows):
        if type(row) is not dict or row.get("node_index") != index:
            raise RuntimeError("parent round-four node order drifted")
        submission = submissions_by_digest.get(row.get("research_submission_digest"))
        artifact = artifacts_by_digest.get(row.get("discovery_artifact_digest"))
        if submission is None or artifact is None:
            raise RuntimeError("parent round-four node lacks its retained records")
        if [item.payload_digest for item in submission.outputs] != row.get(
            "output_blob_digests"
        ):
            raise RuntimeError("parent round-four node output identity drifted")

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
    exceptional_discovery_outputs: tuple[_OutputSpec, ...],
    exceptional_formalization_outputs: tuple[_OutputSpec, ...],
    large_p_discovery_outputs: tuple[_OutputSpec, ...],
    large_p_formalization_outputs: tuple[_OutputSpec, ...],
    true_core_outputs: tuple[_OutputSpec, ...],
) -> tuple[_Round5NodeSource, ...]:
    plan = parent.routing_plan
    if (
        len(plan.routes) != 7
        or type(plan.routes[4]) is not FiveArmLiteratureComplementRoute
        or type(plan.routes[5]) is not ResidualCPQConstructionRoute
        or plan.routes[4].route_type != FIVE_ARM_LITERATURE_ROUTE
        or plan.routes[5].route_type != RESIDUAL_CPQ_ROUTE
    ):
        raise RuntimeError("parent routing plan lacks the exact round-five routes")
    bindings = {item.source_role: item for item in plan.source_bindings}
    residual_binding = bindings.get(RESIDUAL_SOURCE_ROLE)
    literature_binding = bindings.get(LITERATURE_SOURCE_ROLE)
    if residual_binding is None or literature_binding is None:
        raise RuntimeError("parent routing plan lacks a round-five source binding")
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
        inherited_reads: tuple[_InheritedRead, ...],
        predecessor_reads: tuple[_PredecessorRead, ...],
        outputs: tuple[_OutputSpec, ...],
        relation: str,
        focus: str,
    ) -> _Round5NodeSource:
        return _Round5NodeSource(
            node_id=node_id,
            target_claim_digest=hub_claim.claim_digest,
            target_statement_digest=statement_digest,
            target_scope=scope,
            route_selection=_RouteSelection(route_index, plan.routes[route_index]),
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
            node_id="cpq-exceptional-small-p-discovery-round5",
            route_index=5,
            binding=residual_binding,
            instruction=(
                "Retain the hostile-reviewed discovery proof for every exceptional "
                "small fixed-p C(p,q) ray on exact route 5."
            ),
            static_contexts=(ROUND2_SNAPSHOT, ROUND2_RESIDUAL_REPORT),
            inherited_reads=(
                _inherited(1, (0, R4_ENDPOINT_TEN_REPORT), (1, R4_ENDPOINT_TEN_SOURCE)),
                _inherited(2, (0, R4_RESIDUAL_DISCOVERY)),
                _inherited(
                    3,
                    (0, R4_RESIDUAL_FORMAL_REPORT),
                    (1, R4_RESIDUAL_SOURCE),
                    (2, R4_RESIDUAL_AUDIT),
                ),
            ),
            predecessor_reads=(),
            outputs=exceptional_discovery_outputs,
            relation="tests route 5 on the eight exceptional small-p rays",
            focus="residual-cpq-exceptional-small-p-discovery",
        ),
        node(
            node_id="cpq-exceptional-formalization-round5",
            route_index=5,
            binding=residual_binding,
            instruction=(
                "Retain the reviewed EndpointSeven and ResidualCPQExceptional Lean "
                "formalization with both audit entry points."
            ),
            static_contexts=(),
            inherited_reads=(
                _inherited(1, (1, R4_ENDPOINT_TEN_SOURCE)),
                _inherited(3, (1, R4_RESIDUAL_SOURCE)),
            ),
            predecessor_reads=(_PredecessorRead(0, (0,)),),
            outputs=exceptional_formalization_outputs,
            relation="tests route 5 by formalizing all exceptional fixed-p rays",
            focus="residual-cpq-exceptional-formalization",
        ),
        node(
            node_id="cpq-large-p-discovery-round5",
            route_index=5,
            binding=residual_binding,
            instruction=(
                "Retain the hostile-reviewed fourteen-step construction for the "
                "complete large-p C(p,q) frontier on exact route 5."
            ),
            static_contexts=(ROUND2_SNAPSHOT, ROUND2_RESIDUAL_REPORT, ROUND3_Q_REPORT),
            inherited_reads=(
                _inherited(1, (0, R4_ENDPOINT_TEN_REPORT), (1, R4_ENDPOINT_TEN_SOURCE)),
                _inherited(2, (0, R4_RESIDUAL_DISCOVERY)),
                _inherited(
                    3,
                    (0, R4_RESIDUAL_FORMAL_REPORT),
                    (1, R4_RESIDUAL_SOURCE),
                    (2, R4_RESIDUAL_AUDIT),
                ),
                _inherited(
                    4,
                    (0, R4_ENDPOINT_TWELVE_REPORT),
                    (1, R4_ENDPOINT_TWELVE_SOURCE),
                ),
            ),
            predecessor_reads=(_PredecessorRead(0, (0,)),),
            outputs=large_p_discovery_outputs,
            relation="tests route 5 with the complete large-p recurrence",
            focus="residual-cpq-large-p-discovery",
        ),
        node(
            node_id="cpq-large-p-formalization-round5",
            route_index=5,
            binding=residual_binding,
            instruction=(
                "Retain the reviewed ResidualCPQAll Lean formalization and audit, "
                "including its explicit interior-endpoint premise."
            ),
            static_contexts=(ROUND3_Q_REPORT,),
            inherited_reads=(
                _inherited(2, (0, R4_RESIDUAL_DISCOVERY)),
                _inherited(
                    3,
                    (0, R4_RESIDUAL_FORMAL_REPORT),
                    (1, R4_RESIDUAL_SOURCE),
                    (2, R4_RESIDUAL_AUDIT),
                ),
            ),
            predecessor_reads=(_PredecessorRead(2, (0,)),),
            outputs=large_p_formalization_outputs,
            relation="tests route 5 by formalizing the complete large-p construction",
            focus="residual-cpq-large-p-formalization",
        ),
        node(
            node_id="five-arm-true-core-frontier-round5",
            route_index=4,
            binding=literature_binding,
            instruction=(
                "Retain the reviewed true-core rooted-path-cover reduction and exact "
                "bounded frontier after subtracting the C and Walecki families."
            ),
            static_contexts=(
                ROUND2_SNAPSHOT,
                ROUND2_LITERATURE_REPORT,
                HUB_ZERO_SOURCE,
                SPIDER_SOURCE,
            ),
            inherited_reads=(
                _inherited(5, (0, R4_COMPLEMENT_REPORT)),
                _inherited(
                    6,
                    (0, R4_WALECKI_REPORT),
                    (1, R4_WALECKI_SOURCE),
                    (2, R4_WALECKI_AUDIT),
                ),
            ),
            predecessor_reads=(
                _PredecessorRead(0, (0,)),
                _PredecessorRead(2, (0,)),
            ),
            outputs=true_core_outputs,
            relation="tests route 4 on the exact post-C post-Walecki true core",
            focus="five-arm-true-core-frontier",
        ),
    )
    if tuple(item.route_selection.route_index for item in nodes) != ROUND5_ROUTE_INDEX_ORDER:
        raise RuntimeError("round-five node order drifted")
    for node_index, source in enumerate(nodes):
        source.__post_init__()
        if any(item.node_index >= node_index for item in source.predecessor_reads):
            raise RuntimeError("round-five predecessors must point to earlier nodes")
    return nodes


def _worker_identity_bytes(node_id: str) -> bytes:
    return canonical_json_bytes(
        {
            "authority": False,
            "identity_profile": "proofgraph.research.orchestrated-subagent-import/5",
            "node_id": node_id,
            "provider_identity_disclosed": False,
            "schema_version": 1,
            "worker_class": "open-ended-llm-research-worker",
        }
    )


def _node_binding_row(source: _Round5NodeSource) -> dict[str, Any]:
    return {
        "parent_source_binding_digest": source.source_binding.payload_digest,
        "route_index": source.route_selection.route_index,
        "route_payload_digest": source.route_selection.route.payload_digest,
        "route_selection_digest": source.route_selection.payload_digest,
        "route_type": source.route_selection.route.route_type,
    }


def _submission_artifact(
    *,
    source: _Round5NodeSource,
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
            "campaign_id": ROUND5_CAMPAIGN_ID,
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


def _preflight_existing_round5_ledger(
    ledger_path: Path,
    *,
    workspace_root: Path,
    input_bytes: bytes,
    input_digest: str,
    expected_records: tuple[tuple[str, str], ...],
    expected_blob_digests: frozenset[str],
) -> None:
    existing_blobs = _cas_inventory(workspace_root, label="round-five")
    unexpected_blobs = sorted(existing_blobs - expected_blob_digests)
    if unexpected_blobs:
        raise RuntimeError(
            "existing round-five CAS contains objects outside the exact replay "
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
                raise RuntimeError("existing round-five ledger contains attempt state")
            bindings = ledger.records(kind="UniversalResearchRound5Input")
            if (
                len(bindings) != 1
                or bindings[0].content_id != input_digest
                or bindings[0].canonical_bytes != input_bytes
            ):
                raise RuntimeError("existing round-five ledger differs from exact replay inputs")
            actual = {(record.kind, record.content_id) for record in records}
            unexpected = sorted(actual - set(expected_records))
            if unexpected:
                raise RuntimeError(
                    "existing round-five ledger contains records outside the exact replay "
                    f"topology: {unexpected!r}"
                )
    except sqlite3.Error as exc:
        raise RuntimeError("existing round-five ledger cannot be read safely") from exc


def start_universal_spider_research_round5(
    workspace_root: Path,
    *,
    exceptional_discovery_outputs: tuple[_OutputSpec, ...],
    exceptional_formalization_outputs: tuple[_OutputSpec, ...],
    large_p_discovery_outputs: tuple[_OutputSpec, ...],
    large_p_formalization_outputs: tuple[_OutputSpec, ...],
    true_core_outputs: tuple[_OutputSpec, ...],
    parent_workspace: Path = PARENT_WORKSPACE,
) -> UniversalResearchRound5Result:
    """Import exact round four and retain all five round-five node outputs."""

    if type(workspace_root) is not type(Path()):
        raise TypeError("workspace_root must be an exact platform Path")
    output_groups = (
        exceptional_discovery_outputs,
        exceptional_formalization_outputs,
        large_p_discovery_outputs,
        large_p_formalization_outputs,
        true_core_outputs,
    )
    # Validate collection shape and count before reading any path or parent.
    for outputs in output_groups:
        if type(outputs) is not tuple or any(type(item) is not _OutputSpec for item in outputs):
            raise TypeError("round-five outputs must be exact _OutputSpec tuples")
        if not 1 <= len(outputs) <= MAX_ROUND5_OUTPUT_BLOBS:
            raise ValueError(
                f"round-five nodes require 1..{MAX_ROUND5_OUTPUT_BLOBS} outputs"
            )
        for item in outputs:
            item.__post_init__()

    if workspace_root.exists() and workspace_root.is_symlink():
        raise ValueError("round-five workspace must not be a symlink")
    # Load and validate the exact parent before creating any child path.  In
    # particular, a missing parent ledger must never be created by SQLite.
    parent = _load_parent_state(parent_workspace)
    try:
        workspace_root.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ValueError("round-five workspace cannot be created safely") from exc
    if not workspace_root.is_dir():
        raise ValueError("round-five workspace is not a directory")
    _require_managed_workspace_paths(workspace_root)
    _require_content_layout(workspace_root, label="round-five")
    ledger_path = workspace_root / "research.sqlite3"
    snapshot_path = workspace_root / "campaign.snapshot.json"

    nodes = _selected_route_sources(
        parent,
        exceptional_discovery_outputs=exceptional_discovery_outputs,
        exceptional_formalization_outputs=exceptional_formalization_outputs,
        large_p_discovery_outputs=large_p_discovery_outputs,
        large_p_formalization_outputs=large_p_formalization_outputs,
        true_core_outputs=true_core_outputs,
    )

    captured_output_rows: list[tuple[tuple[str, bytes], ...]] = []
    all_output_bytes = 0
    for source in nodes:
        captured: list[tuple[str, bytes]] = []
        node_bytes = 0
        for spec in source.outputs:
            payload = _read_source(spec.path, maximum=MAX_ROUND5_OUTPUT_BLOB_BYTES)
            if spec.expected_size is not None and (
                len(payload) != spec.expected_size
                or sha256_digest(payload) != spec.expected_digest
            ):
                raise RuntimeError(f"frozen round-five output drifted: {spec.path}")
            node_bytes += len(payload)
            all_output_bytes += len(payload)
            if node_bytes > MAX_ROUND5_NODE_OUTPUT_BYTES:
                raise ValueError("round-five node output aggregate exceeds its byte cap")
            if all_output_bytes > MAX_ROUND5_ALL_OUTPUT_BYTES:
                raise ValueError("round-five campaign output aggregate exceeds its byte cap")
            captured.append((spec.media_type, payload))
        try:
            primary = captured[0][1].decode("utf-8", errors="strict").strip()
        except UnicodeDecodeError as exc:
            raise ValueError("round-five primary Markdown output must be UTF-8") from exc
        if not primary:
            raise ValueError("round-five primary Markdown output is empty")
        captured_output_rows.append(tuple(captured))
    captured_outputs = tuple(captured_output_rows)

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

    seed_bytes = _read_source(
        SOURCE_SEED_PATH,
        maximum=1024 * 1024,
        canonical_json=True,
    )
    seed_digest = sha256_digest(seed_bytes)
    round1_records = tuple(
        record for record in parent.records if record.kind == "UniversalResearchCampaignSnapshot"
    )
    if len(round1_records) != 1:
        raise RuntimeError("parent campaign lacks its unique round-one snapshot")
    round1_snapshot = _decode_object(
        round1_records[0].canonical_bytes,
        label="imported round-one campaign snapshot",
    )
    if seed_digest != round1_snapshot.get("campaign_seed_digest"):
        raise RuntimeError("round-five seed differs from the inherited campaign seed")

    sandbox_policy_bytes = canonical_json_bytes(
        {
            "authority": False,
            "declared_limits_enforced": False,
            "enforcement_receipt_present": False,
            "policy_profile": "proofgraph.research.round5-historical-import/1",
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
        max_output_blobs=MAX_ROUND5_OUTPUT_BLOBS,
        max_output_blob_bytes=MAX_ROUND5_OUTPUT_BLOB_BYTES,
        max_total_output_bytes=MAX_ROUND5_NODE_OUTPUT_BYTES,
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
        kind=ROUND5_PARENT_ARTIFACT_KIND,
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
            "campaign_id": ROUND5_CAMPAIGN_ID,
            "parent_ledger_record_set_digest": parent.record_set_digest,
            "parent_snapshot_digest": PARENT_SNAPSHOT_DIGEST,
        },
        media_type="application/vnd.proofgraph.spider-research-snapshot+json",
    ).with_digest()
    routing_plan_artifact = Artifact(
        payload_digest=PARENT_ROUTING_PLAN_DIGEST,
        kind=ROUND5_ROUTING_ARTIFACT_KIND,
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
            "campaign_id": ROUND5_CAMPAIGN_ID,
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
    transcript = ResearchTranscript(ROUND5_CAMPAIGN_ID)
    built_nodes: list[_BuiltNode] = []
    for node_index, (source, raw_outputs) in enumerate(
        zip(nodes, captured_outputs, strict=True)
    ):
        inherited_rows: list[dict[str, Any]] = []
        inherited_output_digests: list[str] = []
        for dependency in source.inherited_reads:
            try:
                parent_row = parent_rows[dependency.parent_node_index]
            except (IndexError, TypeError) as exc:
                raise RuntimeError("inherited round-four node index is invalid") from exc
            submission_digest = parent_row.get("research_submission_digest")
            artifact_digest = parent_row.get("discovery_artifact_digest")
            submission = parent_submissions.get(submission_digest)
            if submission is None or artifact_digest not in parent_artifacts:
                raise RuntimeError("inherited round-four dependency lacks retained records")
            selected_digests: list[str] = []
            selected_indexes: list[int] = []
            for output_read in dependency.outputs:
                try:
                    output = submission.outputs[output_read.output_index]
                except IndexError as exc:
                    raise RuntimeError("inherited round-four output index is invalid") from exc
                if output.payload_digest != output_read.frozen_file.digest:
                    raise RuntimeError("inherited round-four output identity drifted")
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
                    raise RuntimeError("round-five predecessor output index is invalid") from exc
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
        raise RuntimeError("round-five transcript entry identities drifted")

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
            "campaign_id": ROUND5_CAMPAIGN_ID,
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
            "materialization_profile": ROUND5_MATERIALIZATION_PROFILE,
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
                _read_source(
                    REPOSITORY_ROOT / "tools" / "run_spider_universal_research.py",
                    maximum=1024 * 1024,
                )
            ),
            "round2_runner_implementation_digest": sha256_digest(
                _read_source(
                    REPOSITORY_ROOT / "tools" / "run_spider_universal_research_round2.py",
                    maximum=1024 * 1024,
                )
            ),
            "round3_runner_implementation_digest": sha256_digest(
                _read_source(
                    REPOSITORY_ROOT / "tools" / "run_spider_universal_research_round3.py",
                    maximum=1024 * 1024,
                )
            ),
            "round4_runner_implementation_digest": sha256_digest(
                _read_source(
                    REPOSITORY_ROOT / "tools" / "run_spider_universal_research_round4.py",
                    maximum=1024 * 1024,
                )
            ),
            "round5_configuration": {
                "all_output_byte_cap": MAX_ROUND5_ALL_OUTPUT_BYTES,
                "node_output_blob_cap": MAX_ROUND5_OUTPUT_BLOBS,
                "node_output_byte_cap": MAX_ROUND5_NODE_OUTPUT_BYTES,
                "output_blob_byte_cap": MAX_ROUND5_OUTPUT_BLOB_BYTES,
                "route_index_order": list(ROUND5_ROUTE_INDEX_ORDER),
            },
            "round5_input_profile": ROUND5_INPUT_PROFILE,
            "round5_runner_implementation_digest": sha256_digest(
                _read_source(Path(__file__).resolve(), maximum=1024 * 1024)
            ),
            "sandbox_policy_digest": sandbox_policy_digest,
            "schema_version": 1,
            "snapshot_profile": ROUND5_SNAPSHOT_PROFILE,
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
            raise RuntimeError("round-five tests edge unexpectedly became closable")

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
        "campaign_id": ROUND5_CAMPAIGN_ID,
        "claim_status_record_created": False,
        "closure_record_created": False,
        "expected_cumulative_cas_object_count": len(expected_blob_digests),
        "expected_cumulative_ledger_record_count": ROUND5_RECORD_COUNT,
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
        "selected_route_indexes": list(ROUND5_ROUTE_INDEX_ORDER),
        "selected_route_payload_digests": [route.payload_digest for route in selected_routes],
        "selected_route_types": [route.route_type for route in selected_routes],
        "selected_unique_route_indexes": [4, 5],
        "snapshot_profile": ROUND5_SNAPSHOT_PROFILE,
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
            ("UniversalResearchRound5Input", input_digest),
            ("UniversalResearchParentImport", parent_import_digest),
            ("ResearchSandboxPolicy", sandbox_policy_digest),
            ("ResearchTranscript", transcript.payload_digest),
            ("Artifact", parent_snapshot_artifact.artifact_digest),
            ("Artifact", routing_plan_artifact.artifact_digest),
            ("UniversalResearchRound5Snapshot", snapshot_digest),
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
    if len(expected_record_tuple) != ROUND5_RECORD_COUNT:
        raise RuntimeError("round-five expected record construction drifted")

    if snapshot_path.is_symlink():
        raise RuntimeError("existing round-five snapshot is a symlink")
    if snapshot_path.exists():
        existing = _read_source(snapshot_path, maximum=1024 * 1024)
        if existing != snapshot_bytes:
            raise RuntimeError("existing round-five snapshot differs from exact replay")
    _preflight_existing_round5_ledger(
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
            "UniversalResearchRound5Input",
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
                raise RuntimeError(f"round five unexpectedly contains {forbidden}")
        if ledger.attempts():
            raise RuntimeError("round five unexpectedly contains attempt state")
        _append_payload(
            ledger,
            "UniversalResearchRound5Snapshot",
            snapshot_bytes,
            expected_id=snapshot_digest,
        )
        _require_exact_campaign_records(ledger, expected_record_tuple)
        if len(ledger.records()) != ROUND5_RECORD_COUNT:
            raise RuntimeError("round-five cumulative record count drifted")
        final_inventory = _cas_inventory(workspace_root, label="round-five")
        if final_inventory != expected_blob_digests:
            raise RuntimeError("round-five exact CAS inventory drifted")
        ledger.validate_integrity()
        if snapshot_path.exists():
            if snapshot_path.is_symlink() or snapshot_path.read_bytes() != snapshot_bytes:
                raise RuntimeError("existing round-five snapshot differs from exact replay")
        else:
            _publish_snapshot_atomically(snapshot_path, snapshot_bytes)

    return UniversalResearchRound5Result(workspace_root, snapshot_digest, snapshot)


def _default_exceptional_discovery_outputs() -> tuple[_OutputSpec, ...]:
    return (
        _frozen_output(
            "runtime/spider_universal_round5/cpq_exceptional_small_p.md",
            "text/markdown; charset=utf-8",
            20081,
            "69a5380bea41e55867d961247d0988cee33de222bacc7a75dacd46981e7029e9",
        ),
    )


def _default_exceptional_formalization_outputs() -> tuple[_OutputSpec, ...]:
    return (
        _frozen_output(
            "runtime/spider_universal_round5/cpq_exceptional_formalization.md",
            "text/markdown; charset=utf-8",
            7509,
            "abb30eee9cfe249495ca237ab44c2857c660562183d9570c5e23a6a2b04bbe0f",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointSevenFamily.lean",
            "text/x-lean; charset=utf-8",
            15901,
            "5930b0336e09638676b7f0c84cc997c4e917f5c30aadf1fa4cc60410bbfdbd3e",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointSevenFamilyAudit.lean",
            "text/x-lean; charset=utf-8",
            1086,
            "5c116c56e25d2a03fadb08fa8633bfd91750d3f34ac05b1f273283c782ab5f6f",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ResidualCPQExceptional.lean",
            "text/x-lean; charset=utf-8",
            60002,
            "773d33fbfabade579c5cb4ed18a42c4c89a78b246c85c1eb335e4a313a6f334b",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ResidualCPQExceptionalAudit.lean",
            "text/x-lean; charset=utf-8",
            2963,
            "228e454921d8648aaf4e35e66556b287038aef6e6204b7dec9b9305c6423c32e",
        ),
    )


def _default_large_p_discovery_outputs() -> tuple[_OutputSpec, ...]:
    return (
        _frozen_output(
            "runtime/spider_universal_round5/cpq_p_ge_26.md",
            "text/markdown; charset=utf-8",
            17796,
            "932ff239879cddbaf0dfba5d477a950c3b429fd70463703fab743c70d8d8f250",
        ),
    )


def _default_large_p_formalization_outputs() -> tuple[_OutputSpec, ...]:
    return (
        _frozen_output(
            "runtime/spider_universal_round5/cpq_p_ge_26_formalization.md",
            "text/markdown; charset=utf-8",
            10673,
            "c0179d157ceb457a56846d802b3caa64bb9a08d3628aafbe0148a8f453b71896",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ResidualCPQAll.lean",
            "text/x-lean; charset=utf-8",
            55650,
            "0575304dfd4047b71428ead848c35c64960a62b6b5118a0a0bf8f7b92ad71074",
        ),
        _frozen_output(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ResidualCPQAllAudit.lean",
            "text/x-lean; charset=utf-8",
            2610,
            "8d50f9484061fa4028cad3df9d061e7164fd430828a2af8b95c34c15227e57e5",
        ),
    )


def _default_true_core_outputs() -> tuple[_OutputSpec, ...]:
    return (
        _frozen_output(
            "runtime/spider_universal_round5/five_arm_core_frontier.md",
            "text/markdown; charset=utf-8",
            21094,
            "f4c50273b8ef125fcadb39002a312a94cdfdf482d35d5a09d1608e7fae49d50e",
        ),
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--workspace",
        type=Path,
        default=REPOSITORY_ROOT / "runtime" / "spider_universal_fifth_campaign",
    )
    parser.add_argument("--exceptional-discovery-primary-output", type=Path)
    parser.add_argument("--exceptional-formalization-primary-output", type=Path)
    parser.add_argument("--large-p-discovery-primary-output", type=Path)
    parser.add_argument("--large-p-formalization-primary-output", type=Path)
    parser.add_argument("--true-core-primary-output", type=Path)
    return parser


def _override_or_default(
    path: Path | None,
    default: tuple[_OutputSpec, ...],
) -> tuple[_OutputSpec, ...]:
    if path is None:
        return default
    return (output_spec(path, "text/markdown; charset=utf-8"), *default[1:])


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    result = start_universal_spider_research_round5(
        args.workspace,
        exceptional_discovery_outputs=_override_or_default(
            args.exceptional_discovery_primary_output,
            _default_exceptional_discovery_outputs(),
        ),
        exceptional_formalization_outputs=_override_or_default(
            args.exceptional_formalization_primary_output,
            _default_exceptional_formalization_outputs(),
        ),
        large_p_discovery_outputs=_override_or_default(
            args.large_p_discovery_primary_output,
            _default_large_p_discovery_outputs(),
        ),
        large_p_formalization_outputs=_override_or_default(
            args.large_p_formalization_primary_output,
            _default_large_p_formalization_outputs(),
        ),
        true_core_outputs=_override_or_default(
            args.true_core_primary_output,
            _default_true_core_outputs(),
        ),
    )
    print(canonical_json_bytes(result.snapshot).decode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
