#!/usr/bin/env python3
"""Materialize the two machine-selected universal-spider round-three nodes.

Round three is an authority-inert cumulative successor of the exact reviewed
round-two workspace.  It strictly parses round two's canonical frontier plan,
selects only its four Safe-Zone parity routes and its ``S(2,2,2,3,q)`` route,
and retains the resulting free-form worker outputs.  It does not activate a
campaign, validate evidence, close a claim, or assign a claim status.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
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
    MAX_ROUTING_BYTES,
    ONE_OUTLIER_ROUTE,
    RESIDUAL_SOURCE_ROLE,
    ROUTE_TYPE_ORDER,
    ROUTING_PLAN_PROFILE,
    SAFE_ZONE_SOURCE_ROLE,
    FrontierRoute,
    FrontierRoutingPlan,
    OneOutlierGracefulPathRoute,
    SafeZoneExactRangeRoute,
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


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
PARENT_WORKSPACE = REPOSITORY_ROOT / "runtime" / "spider_universal_second_campaign"
PARENT_SNAPSHOT_DIGEST = (
    "sha256:82e4819bf8a979b9d7c4dce6702247a29b4f4a3049f5e2c34fe6f63f5996ac8d"
)
PARENT_ROUTING_PLAN_DIGEST = (
    "sha256:5708d4593a1957e16232681e3df1cae5710b1973c50f048baafac88b58feec1f"
)
PARENT_RECORD_SET_DIGEST = (
    "sha256:1ba428e5749db190a5549a82effe5e60152fa0087e20dd09282d94caf100f02f"
)
PARENT_RECORD_COUNT = 63
PARENT_BLOB_COUNT = 25
MAX_ROUND3_OUTPUT_BLOBS = 8
MAX_ROUND3_OUTPUT_BLOB_BYTES = 1024 * 1024
MAX_ROUND3_TOTAL_OUTPUT_BYTES = 4 * 1024 * 1024
MAX_ROUND3_CAS_OBJECTS = 4096
MAX_ROUND3_CAS_OBJECT_BYTES = 4 * 1024 * 1024
MAX_ROUND3_CAS_TOTAL_BYTES = 64 * 1024 * 1024

ROUND3_CAMPAIGN_ID = "spider-six-arm-universal-structured-discovery-round-3"
ROUND3_SNAPSHOT_PROFILE = "proofgraph.spiders.universal.research-round3-snapshot/1"
ROUND3_INPUT_PROFILE = "proofgraph.spiders.universal.research-round3-inputs/1"
ROUND3_MATERIALIZATION_PROFILE = (
    "proofgraph.spiders.universal.cumulative-research-materialization/2"
)
ROUND3_ROUTE_SELECTION_PROFILE = (
    "proofgraph.spiders.universal.round3.exact-route-selection/1"
)
ROUND3_PARENT_ARTIFACT_KIND = (
    "proofgraph.spiders.universal.discovery/ResearchCampaignSnapshot@1"
)
ROUND3_ROUTING_ARTIFACT_KIND = (
    "proofgraph.spiders.universal.discovery/FrontierRoutingPlan@1"
)
TRANSCRIPT_PRODUCER_PREFIX = "research-round3-transcript:"

PARENT_SNAPSHOT_FILENAME = "campaign.snapshot.json"
PARENT_ROUTING_FILENAME = "frontier.routing.json"

ROUND2_SAFE_REPORT = (
    REPOSITORY_ROOT / "runtime" / "spider_universal_round2" / "safe_zone_formalization.md"
)
ROUND2_RESIDUAL_REPORT = (
    REPOSITORY_ROOT / "runtime" / "spider_universal_round2" / "residual_s222pq.md"
)
LEAN_ROOT = (
    REPOSITORY_ROOT
    / "spider_universal_lean_pack"
    / "lean"
    / "ProofGraphSpiderUniversal"
)
SAFE_ZONE_ARITHMETIC_SOURCE = LEAN_ROOT / "SafeZoneArithmetic.lean"
SAFE_ZONE_ASSEMBLY_SOURCE = LEAN_ROOT / "SafeZoneAssembly.lean"
SAFE_ZONE_PARITY_SOURCE = LEAN_ROOT / "SafeZoneParity.lean"
SAFE_ZONE_GROUND_SOURCE = LEAN_ROOT / "SafeZoneGround.lean"
SAFE_ZONE_ROUND2_AUDIT_SOURCE = LEAN_ROOT / "SafeZoneRound2Audit.lean"


@dataclass(frozen=True, slots=True)
class UniversalResearchRound3Result:
    workspace_root: Path
    snapshot_digest: str
    snapshot: dict[str, Any]


@dataclass(frozen=True, slots=True)
class _OutputSpec:
    path: Path
    media_type: str

    def __post_init__(self) -> None:
        if type(self.path) is not type(Path()):
            raise TypeError("round-three output paths must be exact platform Path values")
        if type(self.media_type) is not str or not self.media_type.strip():
            raise TypeError("round-three output media types must be nonempty strings")


@dataclass(frozen=True, slots=True)
class _RouteSelection:
    route_indexes: tuple[int, ...]
    routes: tuple[FrontierRoute, ...]

    def __post_init__(self) -> None:
        if type(self.route_indexes) is not tuple or type(self.routes) is not tuple:
            raise TypeError("round-three route selections must use exact tuples")
        if not self.routes or len(self.route_indexes) != len(self.routes):
            raise ValueError("round-three route selection is incomplete")
        if any(type(index) is not int or index < 0 for index in self.route_indexes):
            raise ValueError("round-three route indexes must be nonnegative integers")
        if tuple(sorted(self.route_indexes)) != self.route_indexes:
            raise ValueError("round-three route indexes must be strictly ordered")
        if len(set(self.route_indexes)) != len(self.route_indexes):
            raise ValueError("round-three route indexes must be unique")
        for route in self.routes:
            route.__post_init__()

    @property
    def route_types(self) -> tuple[str, ...]:
        return tuple(route.route_type for route in self.routes)

    @property
    def route_payload_digests(self) -> tuple[str, ...]:
        return tuple(route.payload_digest for route in self.routes)

    @property
    def parent_source_binding_digests(self) -> tuple[str, ...]:
        # This tuple is route-aligned; repeated values are meaningful.
        return tuple(route.source_binding_digest for route in self.routes)

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": False,
            "parent_routing_plan_digest": PARENT_ROUTING_PLAN_DIGEST,
            "parent_snapshot_digest": PARENT_SNAPSHOT_DIGEST,
            "parent_source_binding_digests": list(
                self.parent_source_binding_digests
            ),
            "route_indexes": list(self.route_indexes),
            "route_payload_digests": list(self.route_payload_digests),
            "route_selection_profile": ROUND3_ROUTE_SELECTION_PROFILE,
            "route_types": list(self.route_types),
            "schema_version": 1,
        }

    @property
    def payload_digest(self) -> str:
        return sha256_digest(canonical_json_bytes(self.to_dict()))


@dataclass(frozen=True, slots=True)
class _Round3NodeSource:
    node_id: str
    target_claim_digest: str
    target_statement_digest: str
    target_scope: DiscoveryScope
    route_selection: _RouteSelection
    source_binding: SourceSubmissionBinding
    instruction: str
    context_paths: tuple[Path, ...]
    outputs: tuple[_OutputSpec, ...]
    intended_relation: str
    focus: str

    def __post_init__(self) -> None:
        if type(self.node_id) is not str or not self.node_id:
            raise ValueError("round-three node ID is empty")
        if type(self.context_paths) is not tuple or type(self.outputs) is not tuple:
            raise TypeError("round-three node collections must be exact tuples")
        if not self.outputs or any(type(item) is not _OutputSpec for item in self.outputs):
            raise ValueError("round-three nodes require exact output specifications")
        if self.outputs[0].media_type != "text/markdown; charset=utf-8":
            raise ValueError("the primary round-three output must be UTF-8 Markdown")
        self.target_scope.__post_init__()
        self.route_selection.__post_init__()
        self.source_binding.__post_init__()
        expected_binding = self.source_binding.payload_digest
        if any(
            digest != expected_binding
            for digest in self.route_selection.parent_source_binding_digests
        ):
            raise ValueError("round-three routes do not match their parent source binding")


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


def output_spec(path: Path, media_type: str) -> _OutputSpec:
    """Construct one exact retained-output specification."""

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


def _require_content_layout(workspace_root: Path, *, label: str) -> None:
    """Reject redirects in the fixed CAS constructor path before any write."""

    content = workspace_root / "content"
    if not content.exists():
        return
    if content.is_symlink():
        raise ValueError(f"{label} content root must not be a symlink")
    content_root = content.resolve(strict=True)
    if content_root.parent != workspace_root.resolve(strict=True):
        raise ValueError(f"{label} content root escapes its workspace")
    for relative in (
        "v1",
        "v1/objects",
        "v1/objects/sha256",
        "v1/quarantine",
        "v1/quarantine/sha256",
    ):
        path = content / relative
        if path.is_symlink():
            raise ValueError(f"{label} CAS path must not be a symlink: {path}")
        try:
            metadata = path.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(metadata.st_mode):
            raise ValueError(f"{label} CAS path must be a directory: {path}")
        try:
            path.resolve(strict=True).relative_to(content_root)
        except (FileNotFoundError, RuntimeError, ValueError) as exc:
            raise ValueError(f"{label} CAS path escapes its content root: {path}") from exc

    allowed_children = (
        (content, {"v1"}),
        (content / "v1", {"objects", "quarantine"}),
        (content / "v1" / "objects", {"sha256"}),
        (content / "v1" / "quarantine", {"sha256"}),
    )
    for directory, allowed in allowed_children:
        if not directory.exists():
            continue
        for child in directory.iterdir():
            if child.name not in allowed:
                raise ValueError(f"{label} CAS layout has an unexpected entry: {child}")


def _read_cas_object(
    shard_descriptor: int,
    filename: str,
    *,
    label: str,
) -> bytes:
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = -1
    try:
        descriptor = os.open(filename, flags, dir_fd=shard_descriptor)
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError(f"{label} CAS object is not a regular file: {filename}")
        if before.st_size > MAX_ROUND3_CAS_OBJECT_BYTES:
            raise ValueError(f"{label} CAS object exceeds its byte cap: {filename}")
        chunks: list[bytes] = []
        consumed = 0
        while True:
            chunk = os.read(descriptor, min(64 * 1024, MAX_ROUND3_CAS_OBJECT_BYTES + 1 - consumed))
            if not chunk:
                break
            chunks.append(chunk)
            consumed += len(chunk)
            if consumed > MAX_ROUND3_CAS_OBJECT_BYTES:
                raise ValueError(f"{label} CAS object exceeds its byte cap: {filename}")
        after = os.fstat(descriptor)
        if (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        ) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise RuntimeError(f"{label} CAS object changed while it was read: {filename}")
        return b"".join(chunks)
    except OSError as exc:
        raise RuntimeError(f"failed to inspect {label} CAS object: {filename}") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _cas_inventory(workspace_root: Path, *, label: str) -> frozenset[str]:
    """Return and byte-verify the complete ordinary CAS object inventory."""

    _require_content_layout(workspace_root, label=label)
    content = workspace_root / "content"
    if not content.exists():
        return frozenset()
    objects = content / "v1" / "objects" / "sha256"
    quarantine = content / "v1" / "quarantine" / "sha256"
    if not objects.exists():
        if quarantine.exists() and any(quarantine.iterdir()):
            raise ValueError(f"{label} CAS quarantine must be empty")
        return frozenset()

    digests: set[str] = set()
    total_bytes = 0
    entry_count = 0
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        namespace_descriptor = os.open(objects, flags)
    except OSError as exc:
        raise RuntimeError(f"failed to open {label} CAS namespace") from exc
    try:
        with os.scandir(namespace_descriptor) as shards:
            for shard in shards:
                entry_count += 1
                if entry_count > MAX_ROUND3_CAS_OBJECTS * 2:
                    raise ValueError(f"{label} CAS entry count exceeds its cap")
                if (
                    len(shard.name) != 2
                    or any(character not in "0123456789abcdef" for character in shard.name)
                    or shard.is_symlink()
                    or not shard.is_dir(follow_symlinks=False)
                ):
                    raise ValueError(f"{label} CAS has an invalid shard: {shard.name}")
                try:
                    shard_descriptor = os.open(shard.name, flags, dir_fd=namespace_descriptor)
                except OSError as exc:
                    raise RuntimeError(
                        f"failed to open {label} CAS shard: {shard.name}"
                    ) from exc
                try:
                    with os.scandir(shard_descriptor) as objects_in_shard:
                        for item in objects_in_shard:
                            entry_count += 1
                            if entry_count > MAX_ROUND3_CAS_OBJECTS * 2:
                                raise ValueError(f"{label} CAS entry count exceeds its cap")
                            if (
                                len(item.name) != 62
                                or any(
                                    character not in "0123456789abcdef"
                                    for character in item.name
                                )
                                or item.is_symlink()
                                or not item.is_file(follow_symlinks=False)
                            ):
                                raise ValueError(
                                    f"{label} CAS has an invalid object: "
                                    f"{shard.name}/{item.name}"
                                )
                            if len(digests) >= MAX_ROUND3_CAS_OBJECTS:
                                raise ValueError(f"{label} CAS object count exceeds its cap")
                            digest = f"sha256:{shard.name}{item.name}"
                            payload = _read_cas_object(
                                shard_descriptor,
                                item.name,
                                label=label,
                            )
                            total_bytes += len(payload)
                            if total_bytes > MAX_ROUND3_CAS_TOTAL_BYTES:
                                raise ValueError(f"{label} CAS aggregate bytes exceed their cap")
                            if sha256_digest(payload) != digest:
                                raise RuntimeError(
                                    f"{label} CAS object bytes do not match {digest}"
                                )
                            digests.add(digest)
                finally:
                    os.close(shard_descriptor)
    finally:
        os.close(namespace_descriptor)

    if quarantine.exists():
        for child in quarantine.iterdir():
            raise ValueError(f"{label} CAS quarantine must be empty: {child}")
    return frozenset(digests)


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
    parent_cas_inventory = _cas_inventory(
        parent_workspace,
        label="round-three parent",
    )

    snapshot_path = parent_workspace / PARENT_SNAPSHOT_FILENAME
    snapshot_bytes = _bounded_regular_bytes(snapshot_path, maximum=1024 * 1024)
    if sha256_digest(snapshot_bytes) != PARENT_SNAPSHOT_DIGEST:
        raise RuntimeError("round three requires the exact reviewed parent snapshot")
    snapshot = _decode_object(snapshot_bytes, label="parent campaign snapshot")
    if (
        snapshot.get("authority") is not False
        or snapshot.get("source_only_preapproval") is not True
        or snapshot.get("closure_record_created") is not False
        or snapshot.get("root_observational_status") != "unresolved"
        or snapshot.get("successor_routing_authority") is not False
        or snapshot.get("successor_frontier_route_types") != list(ROUTE_TYPE_ORDER)
    ):
        raise RuntimeError("parent campaign is outside the unresolved authority-inert boundary")

    routing_path = parent_workspace / PARENT_ROUTING_FILENAME
    if routing_path.parent.resolve(strict=True) != parent_workspace.resolve(strict=True):
        raise ValueError("parent routing path escapes its workspace")
    routing_bytes = _bounded_regular_bytes(routing_path, maximum=MAX_ROUTING_BYTES)
    if sha256_digest(routing_bytes) != PARENT_ROUTING_PLAN_DIGEST:
        raise RuntimeError("round three requires the exact reviewed frontier routing plan")
    try:
        routing_plan = FrontierRoutingPlan.from_bytes(routing_bytes)
    except (TypeError, ValueError) as exc:
        raise RuntimeError("parent frontier routing plan failed its strict schema") from exc
    if (
        routing_plan.to_bytes() != routing_bytes
        or routing_plan.payload_digest != PARENT_ROUTING_PLAN_DIGEST
        or routing_plan.parent_round2_snapshot_digest != PARENT_SNAPSHOT_DIGEST
        or routing_plan.authority is not False
        or routing_plan.claim_status is not None
        or routing_plan.core_records_created is not False
    ):
        raise RuntimeError("parent frontier routing plan identity or authority boundary drifted")

    parent_storage = FilesystemStorage(parent_workspace / "content")
    with SQLiteLedger(parent_workspace / "research.sqlite3") as ledger:
        ledger.validate_integrity()
        records = ledger.records()
        if len(records) != PARENT_RECORD_COUNT or ledger.attempts():
            raise RuntimeError("parent campaign does not have its exact reviewed topology")
        record_set_digest = _record_set_digest(records)
        if record_set_digest != PARENT_RECORD_SET_DIGEST:
            raise RuntimeError("parent campaign record set differs from the reviewed parent")
        snapshot_records = ledger.records(kind="UniversalResearchRound2Snapshot")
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
            or routing_records[0].canonical_bytes != routing_bytes
        ):
            raise RuntimeError("parent routing file and ledger record differ")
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
    submissions: list[ResearchSubmission] = []
    for record in records:
        if record.kind == "Artifact":
            artifact = Artifact.from_dict(
                _decode_object(record.canonical_bytes, label="parent Artifact")
            )
            artifact.require_valid_digest()
            blobs[artifact.payload_digest] = parent_storage.get(artifact.payload_digest)
        elif record.kind == "ResearchSubmission":
            submission = ResearchSubmission.from_bytes(record.canonical_bytes)
            submissions.append(submission)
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
    if (
        len(blobs) != PARENT_BLOB_COUNT
        or frozenset(blobs) != parent_cas_inventory
        or len(claims) != 3
        or len(edges) != 6
        or len(submissions) != 6
    ):
        raise RuntimeError("parent campaign blob, graph, or submission inventory drifted")
    ClaimGraph(claims, edges)

    submissions_by_digest = {item.payload_digest: item for item in submissions}
    for binding in routing_plan.source_bindings:
        submission = submissions_by_digest.get(binding.research_submission_digest)
        if submission is None:
            raise RuntimeError("parent routing source binding lacks its retained submission")
        output_digests = tuple(item.payload_digest for item in submission.outputs)
        if (
            output_digests != binding.output_payload_digests
            or output_digests[0] != binding.primary_output_payload_digest
        ):
            raise RuntimeError("parent routing source binding differs from retained outputs")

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
    safe_zone_parity_outputs: tuple[_OutputSpec, ...],
    one_outlier_q_outputs: tuple[_OutputSpec, ...],
) -> tuple[_Round3NodeSource, ...]:
    plan = parent.routing_plan
    safe_routes = plan.routes[0:4]
    one_outlier_routes = (plan.routes[6],)
    if (
        tuple(type(route) for route in safe_routes)
        != (SafeZoneExactRangeRoute,) * 4
        or tuple(route.route_type for route in safe_routes) != ROUTE_TYPE_ORDER[0:4]
    ):
        raise RuntimeError("parent routing plan does not expose the exact Safe-Zone routes")
    one_outlier = one_outlier_routes[0]
    if (
        type(one_outlier) is not OneOutlierGracefulPathRoute
        or one_outlier.route_type != ONE_OUTLIER_ROUTE
        or ONE_OUTLIER_ROUTE != ROUTE_TYPE_ORDER[6]
    ):
        raise RuntimeError("parent routing plan does not expose the exact one-outlier route")

    bindings = {item.source_role: item for item in plan.source_bindings}
    safe_binding = bindings.get(SAFE_ZONE_SOURCE_ROLE)
    residual_binding = bindings.get(RESIDUAL_SOURCE_ROLE)
    if safe_binding is None or residual_binding is None:
        raise RuntimeError("parent routing plan lacks a selected route source binding")

    safe_claim = _claim_by_kind(parent.claims, "safe-zone-assembly-obligation")
    hub_claim = _claim_by_kind(parent.claims, "hub-zero-five-arm-premise")
    return (
        _Round3NodeSource(
            node_id="safe-zone-parity-exact-ranges-round3",
            target_claim_digest=safe_claim.claim_digest,
            target_statement_digest=safe_zone_assembly_statement().payload_digest,
            target_scope=UniversalRootScope(),
            route_selection=_RouteSelection((0, 1, 2, 3), safe_routes),
            source_binding=safe_binding,
            instruction=(
                "Attack exactly routes 0 through 3 of the retained round-two frontier "
                "plan: the even/odd complementary-label and primary-difference exact-"
                "range obligations. Produce the strongest reusable proof or formal "
                "progress, preserving any gap. The outputs remain research-only until "
                "separately validated."
            ),
            context_paths=(
                ROUND2_SAFE_REPORT,
                SAFE_ZONE_ARITHMETIC_SOURCE,
                SAFE_ZONE_ASSEMBLY_SOURCE,
                SAFE_ZONE_PARITY_SOURCE,
                SAFE_ZONE_GROUND_SOURCE,
                SAFE_ZONE_ROUND2_AUDIT_SOURCE,
            ),
            outputs=safe_zone_parity_outputs,
            intended_relation=(
                "tests exactly the four selected Safe-Zone parity exact-range routes"
            ),
            focus="safe-zone-parity-exact-ranges",
        ),
        _Round3NodeSource(
            node_id="residual-s2223q-one-outlier-round3",
            target_claim_digest=hub_claim.claim_digest,
            target_statement_digest=hub_zero_five_arm_statement().payload_digest,
            target_scope=HubZeroFiveArmScope(),
            route_selection=_RouteSelection((6,), one_outlier_routes),
            source_binding=residual_binding,
            instruction=(
                "Attack exactly route 6 of the retained round-two frontier plan, "
                "residual-s2223q-one-outlier-path: prove or refute its stated Q(q) "
                "sequence/permutation obligation for q >= 7 with its exact base-"
                "certificate dependency. Do not silently broaden the target."
            ),
            context_paths=(ROUND2_RESIDUAL_REPORT,),
            outputs=one_outlier_q_outputs,
            intended_relation=(
                "tests exactly the selected residual S(2,2,2,3,q) one-outlier route"
            ),
            focus="residual-s2223q-one-outlier-path",
        ),
    )


def _worker_identity_bytes(node_id: str) -> bytes:
    return canonical_json_bytes(
        {
            "authority": False,
            "identity_profile": "proofgraph.research.orchestrated-subagent-import/3",
            "node_id": node_id,
            "provider_identity_disclosed": False,
            "schema_version": 1,
            "worker_class": "open-ended-llm-research-worker",
        }
    )


def _round3_submission_artifact(
    *,
    source: _Round3NodeSource,
    submission: DiscoverySubmission,
    transcript_entry_digest: str,
    output_blob_digests: tuple[str, ...],
    parent_snapshot_artifact_digest: str,
    routing_plan_artifact_digest: str,
) -> Artifact:
    selection = source.route_selection
    return Artifact(
        payload_digest=submission.payload_digest,
        kind=DISCOVERY_SUBMISSION_ARTIFACT_KIND,
        problem_version=PROBLEM_VERSION,
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        logical_scope=_scope_ref(source.target_scope),
        producer_attempt=f"{TRANSCRIPT_PRODUCER_PREFIX}{transcript_entry_digest}",
        parent_artifact_digests=tuple(
            sorted((parent_snapshot_artifact_digest, routing_plan_artifact_digest))
        ),
        declared_trust_requirements={
            "authority": False,
            "classification": "untrusted-open-ended-research-output",
            "promotion_requires_separate_validation": True,
        },
        provenance={
            "campaign_id": ROUND3_CAMPAIGN_ID,
            "output_blob_digests": list(output_blob_digests),
            "parent_frontier_routing_plan_digest": PARENT_ROUTING_PLAN_DIGEST,
            "parent_snapshot_digest": PARENT_SNAPSHOT_DIGEST,
            "parent_source_binding_digests": list(
                selection.parent_source_binding_digests
            ),
            "research_transcript_entry_digest": transcript_entry_digest,
            "route_indexes": list(selection.route_indexes),
            "route_payload_digests": list(selection.route_payload_digests),
            "route_selection_digest": selection.payload_digest,
            "route_types": list(selection.route_types),
            "submission_payload_digest": submission.payload_digest,
        },
        media_type="application/vnd.proofgraph.spider-discovery-submission+json",
    ).with_digest()


def _preflight_existing_round3_ledger(
    ledger_path: Path,
    *,
    workspace_root: Path,
    input_bytes: bytes,
    input_digest: str,
    expected_records: tuple[tuple[str, str], ...],
    expected_blob_digests: frozenset[str],
) -> None:
    existing_blobs = _cas_inventory(workspace_root, label="round-three")
    unexpected_blobs = sorted(existing_blobs - expected_blob_digests)
    if unexpected_blobs:
        raise RuntimeError(
            "existing round-three CAS contains objects outside the exact replay "
            f"topology: {unexpected_blobs!r}"
        )
    if not ledger_path.exists():
        return
    with SQLiteLedger(ledger_path) as ledger:
        ledger.validate_integrity()
        records = ledger.records()
        if not records:
            return
        bindings = ledger.records(kind="UniversalResearchRound3Input")
        if (
            len(bindings) != 1
            or bindings[0].content_id != input_digest
            or bindings[0].canonical_bytes != input_bytes
        ):
            raise RuntimeError("existing round-three ledger differs from exact replay inputs")
        actual = {(record.kind, record.content_id) for record in records}
        unexpected = sorted(actual - set(expected_records))
        if unexpected:
            raise RuntimeError(
                "existing round-three ledger contains records outside the exact replay "
                f"topology: {unexpected!r}"
            )


def _node_binding_row(source: _Round3NodeSource) -> dict[str, Any]:
    selection = source.route_selection
    return {
        "parent_source_binding_digests": list(
            selection.parent_source_binding_digests
        ),
        "route_indexes": list(selection.route_indexes),
        "route_payload_digests": list(selection.route_payload_digests),
        "route_selection_digest": selection.payload_digest,
        "route_types": list(selection.route_types),
    }


def start_universal_spider_research_round3(
    workspace_root: Path,
    *,
    safe_zone_parity_outputs: tuple[_OutputSpec, ...],
    one_outlier_q_outputs: tuple[_OutputSpec, ...],
    parent_workspace: Path = PARENT_WORKSPACE,
) -> UniversalResearchRound3Result:
    """Import round two and retain outputs for its two exact selected nodes."""

    if type(workspace_root) is not type(Path()):
        raise TypeError("workspace_root must be an exact platform Path")
    for outputs in (safe_zone_parity_outputs, one_outlier_q_outputs):
        if type(outputs) is not tuple or any(type(item) is not _OutputSpec for item in outputs):
            raise TypeError("round-three outputs must be exact _OutputSpec tuples")
        if not 1 <= len(outputs) <= MAX_ROUND3_OUTPUT_BLOBS:
            raise ValueError(
                f"round-three nodes require 1..{MAX_ROUND3_OUTPUT_BLOBS} outputs"
            )
        for item in outputs:
            item.__post_init__()
    if workspace_root.exists() and workspace_root.is_symlink():
        raise ValueError("round-three workspace must not be a symlink")
    workspace_root.mkdir(parents=True, exist_ok=True)
    if not workspace_root.is_dir():
        raise ValueError("round-three workspace is not a directory")
    _require_managed_workspace_paths(workspace_root)
    _require_content_layout(workspace_root, label="round-three")
    ledger_path = workspace_root / "research.sqlite3"
    snapshot_path = workspace_root / "campaign.snapshot.json"

    parent = _load_parent_state(parent_workspace)
    seed_bytes = _bounded_regular_bytes(
        SOURCE_SEED_PATH,
        maximum=1024 * 1024,
        require_canonical_json=True,
    )
    seed_digest = sha256_digest(seed_bytes)
    round1_snapshot_records = tuple(
        record
        for record in parent.records
        if record.kind == "UniversalResearchCampaignSnapshot"
    )
    if len(round1_snapshot_records) != 1:
        raise RuntimeError("parent campaign lacks its unique round-one snapshot")
    round1_snapshot = _decode_object(
        round1_snapshot_records[0].canonical_bytes,
        label="imported round-one campaign snapshot",
    )
    if seed_digest != round1_snapshot.get("campaign_seed_digest"):
        raise RuntimeError("round-three seed differs from the inherited campaign seed")

    nodes = _selected_route_sources(
        parent,
        safe_zone_parity_outputs=safe_zone_parity_outputs,
        one_outlier_q_outputs=one_outlier_q_outputs,
    )
    captured_output_rows: list[tuple[tuple[str, bytes], ...]] = []
    for source in nodes:
        captured: list[tuple[str, bytes]] = []
        aggregate_bytes = 0
        for spec in source.outputs:
            payload = _bounded_regular_bytes(
                spec.path,
                maximum=MAX_ROUND3_OUTPUT_BLOB_BYTES,
            )
            aggregate_bytes += len(payload)
            if aggregate_bytes > MAX_ROUND3_TOTAL_OUTPUT_BYTES:
                raise ValueError("round-three output aggregate exceeds its byte cap")
            captured.append((spec.media_type, payload))
        captured_output_rows.append(tuple(captured))
    captured_outputs = tuple(captured_output_rows)
    context_digests = tuple(
        _sorted_digests(
            set(
                (
                    PARENT_SNAPSHOT_DIGEST,
                    PARENT_ROUTING_PLAN_DIGEST,
                    source.target_statement_digest,
                    source.route_selection.payload_digest,
                    *source.route_selection.route_payload_digests,
                    *source.route_selection.parent_source_binding_digests,
                    *(
                        sha256_digest(
                            _bounded_regular_bytes(path, maximum=1024 * 1024)
                        )
                        for path in source.context_paths
                    ),
                )
            )
        )
        for source in nodes
    )

    sandbox_policy_bytes = canonical_json_bytes(
        {
            "authority": False,
            "declared_limits_enforced": False,
            "enforcement_receipt_present": False,
            "policy_profile": "proofgraph.research.round3-historical-import/1",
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
        max_output_blobs=8,
        max_output_blob_bytes=1024 * 1024,
        max_total_output_bytes=4 * 1024 * 1024,
        max_wall_time_ms=6 * 60 * 60 * 1000,
        max_peak_memory_bytes=64 * 1024 * 1024 * 1024,
        max_tool_calls=10_000,
        max_network_requests=1_000,
    )

    transcript = ResearchTranscript(ROUND3_CAMPAIGN_ID)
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
            raise ValueError("round-three primary Markdown output is empty")
        worker_bytes = _worker_identity_bytes(source.node_id)
        worker_digest = sha256_digest(worker_bytes)
        envelope = ResearchNodeEnvelope(
            node_id=source.node_id,
            frontier_digest=PARENT_ROUTING_PLAN_DIGEST,
            target_digest=source.route_selection.payload_digest,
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

    input_node_rows = []
    for source, contexts, envelope, submission, (_, worker_digest) in zip(
        nodes,
        context_digests,
        envelopes,
        submissions,
        worker_identities,
        strict=True,
    ):
        input_node_rows.append(
            {
                **_node_binding_row(source),
                "context_digests": list(contexts),
                "envelope_digest": envelope.payload_digest,
                "focus": source.focus,
                "intended_relation": source.intended_relation,
                "output_media_types": [item.media_type for item in source.outputs],
                "output_payload_digests": [
                    item.payload_digest for item in submission.outputs
                ],
                "parent_source_submission_digest": (
                    source.source_binding.research_submission_digest
                ),
                "submission_digest": submission.payload_digest,
                "target_claim_digest": source.target_claim_digest,
                "target_digest": source.route_selection.payload_digest,
                "target_scope": source.target_scope.to_dict(),
                "target_statement_digest": source.target_statement_digest,
                "worker_identity_digest": worker_digest,
            }
        )

    input_bytes = canonical_json_bytes(
        {
            "campaign_id": ROUND3_CAMPAIGN_ID,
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
            "materialization_profile": ROUND3_MATERIALIZATION_PROFILE,
            "network_policy": network_policy.to_dict(),
            "nodes": input_node_rows,
            "parent_ledger_record_set_digest": parent.record_set_digest,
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
            "round3_input_profile": ROUND3_INPUT_PROFILE,
            "round3_runner_implementation_digest": sha256_digest(
                _bounded_regular_bytes(Path(__file__).resolve(), maximum=1024 * 1024)
            ),
            "sandbox_policy_digest": sandbox_policy_digest,
            "schema_version": 1,
            "snapshot_profile": ROUND3_SNAPSHOT_PROFILE,
            "tool_policy": tool_policy.to_dict(),
        }
    )
    input_digest = sha256_digest(input_bytes)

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
    transcript_entry_payloads = transcript.export_records()
    transcript_entry_digests = tuple(
        sha256_digest(payload) for payload in transcript_entry_payloads
    )

    parent_snapshot_artifact = Artifact(
        payload_digest=PARENT_SNAPSHOT_DIGEST,
        kind=ROUND3_PARENT_ARTIFACT_KIND,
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
            "campaign_id": ROUND3_CAMPAIGN_ID,
            "parent_ledger_record_set_digest": parent.record_set_digest,
            "parent_snapshot_digest": PARENT_SNAPSHOT_DIGEST,
        },
        media_type="application/vnd.proofgraph.spider-research-snapshot+json",
    ).with_digest()
    routing_plan_artifact = Artifact(
        payload_digest=PARENT_ROUTING_PLAN_DIGEST,
        kind=ROUND3_ROUTING_ARTIFACT_KIND,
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
            "campaign_id": ROUND3_CAMPAIGN_ID,
            "parent_snapshot_digest": PARENT_SNAPSHOT_DIGEST,
            "routing_plan_digest": PARENT_ROUTING_PLAN_DIGEST,
            "routing_plan_profile": ROUTING_PLAN_PROFILE,
        },
        media_type="application/vnd.proofgraph.spider-frontier-routing-plan+json",
    ).with_digest()
    submission_artifacts = tuple(
        _round3_submission_artifact(
            source=source,
            submission=domain_submission,
            transcript_entry_digest=entry_digest,
            output_blob_digests=tuple(
                item.payload_digest for item in submission.outputs
            ),
            parent_snapshot_artifact_digest=parent_snapshot_artifact.artifact_digest,
            routing_plan_artifact_digest=routing_plan_artifact.artifact_digest,
        )
        for source, submission, domain_submission, entry_digest in zip(
            nodes,
            submissions,
            domain_submissions,
            transcript_entry_digests,
            strict=True,
        )
    )

    node_rows = []
    for source, envelope, submission, domain_submission, telemetry, entry_digest, artifact in zip(
        nodes,
        envelopes,
        submissions,
        domain_submissions,
        telemetry_rows,
        transcript_entry_digests,
        submission_artifacts,
        strict=True,
    ):
        node_rows.append(
            {
                **_node_binding_row(source),
                "context_digests": list(envelope.context_digests),
                "discovery_artifact_digest": artifact.artifact_digest,
                "discovery_submission_digest": domain_submission.payload_digest,
                "focus": source.focus,
                "measurement_state": "unmeasured_external_import",
                "node_id": source.node_id,
                "output_blob_digests": [
                    item.payload_digest for item in submission.outputs
                ],
                "parent_source_submission_digest": (
                    source.source_binding.research_submission_digest
                ),
                "research_submission_digest": submission.payload_digest,
                "target_claim_digest": source.target_claim_digest,
                "target_digest": source.route_selection.payload_digest,
                "target_statement_digest": source.target_statement_digest,
                "telemetry_digest": telemetry.payload_digest,
                "transcript_entry_digest": entry_digest,
            }
        )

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
            raise RuntimeError("round-three tests edge unexpectedly became closable")

    selected_routes = tuple(
        route
        for source in nodes
        for route in source.route_selection.routes
    )
    snapshot: dict[str, Any] = {
        "activation_record_created": False,
        "attempt_record_created": False,
        "authority": False,
        "campaign_id": ROUND3_CAMPAIGN_ID,
        "claim_status_record_created": False,
        "closure_record_created": False,
        "inherited_open_dependency_claim_digests": parent.snapshot[
            "inherited_open_dependency_claim_digests"
        ],
        "new_tests_edge_digests": sorted(edge.edge_digest for edge in new_edges),
        "node_count": len(nodes),
        "parent_ledger_record_count": len(parent.records),
        "parent_ledger_record_set_digest": parent.record_set_digest,
        "parent_routing_plan_artifact_digest": routing_plan_artifact.artifact_digest,
        "parent_routing_plan_digest": PARENT_ROUTING_PLAN_DIGEST,
        "parent_snapshot_artifact_digest": parent_snapshot_artifact.artifact_digest,
        "parent_snapshot_digest": PARENT_SNAPSHOT_DIGEST,
        "replay_input_digest": input_digest,
        "research_nodes": node_rows,
        "research_transcript_digest": transcript.payload_digest,
        "root_claim_digest": parent.snapshot["root_claim_digest"],
        "root_observational_status": "unresolved",
        "routing_selection_authority": False,
        "schema_version": 1,
        "selected_route_count": len(selected_routes),
        "selected_route_indexes": [0, 1, 2, 3, 6],
        "selected_route_payload_digests": [
            route.payload_digest for route in selected_routes
        ],
        "selected_route_types": [route.route_type for route in selected_routes],
        "snapshot_profile": ROUND3_SNAPSHOT_PROFILE,
        "source_only_preapproval": True,
        "successor_classification_created": False,
        "validation_record_created": False,
        "worker_resource_measurements_complete": False,
    }
    snapshot_bytes = canonical_json_bytes(snapshot)
    snapshot_digest = sha256_digest(snapshot_bytes)

    expected_records = [(item.kind, item.content_id) for item in parent.records]
    expected_records.extend(
        (
            ("UniversalResearchRound3Input", input_digest),
            ("UniversalResearchParentImport", parent_import_digest),
            ("ResearchSandboxPolicy", sandbox_policy_digest),
            ("ResearchTranscript", transcript.payload_digest),
            ("Artifact", parent_snapshot_artifact.artifact_digest),
            ("Artifact", routing_plan_artifact.artifact_digest),
            ("UniversalResearchRound3Snapshot", snapshot_digest),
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
    expected_blob_digests = frozenset(
        {
            *(digest for digest, _ in parent.blobs),
            PARENT_SNAPSHOT_DIGEST,
            PARENT_ROUTING_PLAN_DIGEST,
            *(
                output.payload_digest
                for submission in submissions
                for output in submission.outputs
            ),
            *(item.payload_digest for item in domain_submissions),
        }
    )
    if snapshot_path.is_symlink():
        raise RuntimeError("existing round-three snapshot is a symlink")
    if snapshot_path.exists():
        existing = _bounded_regular_bytes(snapshot_path, maximum=1024 * 1024)
        if existing != snapshot_bytes:
            raise RuntimeError("existing round-three snapshot differs from exact replay")
    _preflight_existing_round3_ledger(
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
            "UniversalResearchRound3Input",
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

        storage.put(parent.snapshot_bytes, expected_id=PARENT_SNAPSHOT_DIGEST)
        _append_artifact(ledger, parent_snapshot_artifact)
        storage.put(parent.routing_bytes, expected_id=PARENT_ROUTING_PLAN_DIGEST)
        _append_artifact(ledger, routing_plan_artifact)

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
            "AttemptRecord",
            "CampaignActivationRecord",
            "ClaimStatusRecord",
            "ClosureRecord",
            "ValidationRecord",
        ):
            if ledger.records(kind=forbidden):
                raise RuntimeError(f"round three unexpectedly contains {forbidden}")
        if ledger.attempts():
            raise RuntimeError("round three unexpectedly contains attempt state")

        _append_payload(
            ledger,
            "UniversalResearchRound3Snapshot",
            snapshot_bytes,
            expected_id=snapshot_digest,
        )
        _require_exact_campaign_records(ledger, expected_record_tuple)
        if len(ledger.records()) != 84:
            raise RuntimeError("round-three cumulative record count drifted")
        final_blob_digests = _cas_inventory(workspace_root, label="round-three")
        if final_blob_digests != expected_blob_digests:
            raise RuntimeError("round-three exact CAS inventory drifted")
        ledger.validate_integrity()
        if snapshot_path.exists():
            if snapshot_path.is_symlink() or snapshot_path.read_bytes() != snapshot_bytes:
                raise RuntimeError("existing round-three snapshot differs from exact replay")
        else:
            _publish_snapshot_atomically(snapshot_path, snapshot_bytes)

    return UniversalResearchRound3Result(workspace_root, snapshot_digest, snapshot)


def _default_safe_zone_parity_outputs() -> tuple[_OutputSpec, ...]:
    root = REPOSITORY_ROOT / "runtime" / "spider_universal_round3"
    return (
        output_spec(
            root / "safe_zone_parity_completion.md",
            "text/markdown; charset=utf-8",
        ),
        output_spec(
            LEAN_ROOT / "SafeZoneParityCompletion.lean",
            "text/x-lean; charset=utf-8",
        ),
        output_spec(
            LEAN_ROOT / "SafeZoneRound3Audit.lean",
            "text/x-lean; charset=utf-8",
        ),
    )


def _default_one_outlier_q_outputs() -> tuple[_OutputSpec, ...]:
    root = REPOSITORY_ROOT / "runtime" / "spider_universal_round3"
    return (
        output_spec(
            root / "one_outlier_q_completion.md",
            "text/markdown; charset=utf-8",
        ),
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--workspace",
        type=Path,
        default=REPOSITORY_ROOT / "runtime" / "spider_universal_third_campaign",
    )
    parser.add_argument(
        "--safe-zone-primary-output",
        type=Path,
        help="override defaults with one Safe-Zone Markdown output",
    )
    parser.add_argument(
        "--one-outlier-q-primary-output",
        type=Path,
        help="override defaults with one Q(q) Markdown output",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    safe_outputs = (
        _default_safe_zone_parity_outputs()
        if args.safe_zone_primary_output is None
        else (
            output_spec(
                args.safe_zone_primary_output,
                "text/markdown; charset=utf-8",
            ),
        )
    )
    q_outputs = (
        _default_one_outlier_q_outputs()
        if args.one_outlier_q_primary_output is None
        else (
            output_spec(
                args.one_outlier_q_primary_output,
                "text/markdown; charset=utf-8",
            ),
        )
    )
    result = start_universal_spider_research_round3(
        args.workspace,
        safe_zone_parity_outputs=safe_outputs,
        one_outlier_q_outputs=q_outputs,
    )
    print(canonical_json_bytes(result.snapshot).decode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
