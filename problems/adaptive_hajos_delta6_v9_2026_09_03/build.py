#!/usr/bin/env python3
"""Build the exact V9 continuation target from the frozen V8 campaign."""

from __future__ import annotations

import argparse
import base64
from collections import defaultdict
import hashlib
import io
import json
import lzma
import os
from pathlib import Path
import sqlite3
import sys
import tarfile
import textwrap
from typing import Any


REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
if str(REPOSITORY_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT / "src"))

from proofgraph.canonical import canonical_json_bytes, record_digest  # noqa: E402
from proofgraph.ledger import SQLiteLedger  # noqa: E402
from proofgraph_research.adaptive import AdaptiveJournal  # noqa: E402
from proofgraph_research.adaptive_observer import (  # noqa: E402
    AdaptiveExplorationObserver,
)


DEFAULT_V8_RUN_ROOT = Path(
    "/root/proofgraph-runs/adaptive-hajos-delta6-v8-20260902"
)
MAX_PROBLEM_BYTES = 8 * 1024 * 1024

# These constants freeze the completed V8 authority boundary. The builder
# refuses to silently package a resumed, mutated, or different campaign.
EXPECTED_LAUNCH_DIGEST = (
    "sha256:7748283131e66a590927276a97de7ad20dd3d14bc9794a7e1f1f7f70bcf40829"
)
EXPECTED_EXPLORATION_DIGEST = (
    "sha256:cd213c5c924232935d27c2eecd586fef9316fc312d63b6e18ac000e69322c067"
)
EXPECTED_ROOT_QUESTION_DIGEST = (
    "sha256:792cbb883b19289a3f8a9a4ba4526b2c648052646559290796eba7ce6ed5510f"
)
EXPECTED_ROOT_NODE_DIGEST = (
    "sha256:f176d5d7ad00082db2583bb88a5da621f519bc78c10f3f7314334bb94f84adc5"
)
EXPECTED_WORKER_IDENTITY_DIGEST = (
    "sha256:c52a660c37c601d4d688f87b182c795cc59cfd9e0ec27dc9933ad43f7124e76c"
)
EXPECTED_CHECKER_IDENTITY_DIGEST = (
    "sha256:0714cd63fc761aff7455e193bb7e5ee78697ea230c1bf6c004dfcd0a69c25026"
)
EXPECTED_PROPOSAL_HEAD = (
    "sha256:d28a5a14580da4daae33c3786d316d2b7f46e72734ce3659becf2c5a60d5ba9d"
)
EXPECTED_DECISION_HEAD = (
    "sha256:e0aabbaf35f5e3a395831b1ef22a2af2c7b42525b70a423b0859c608dcaaa6ed"
)
EXPECTED_ACTIVATION_HEAD = (
    "sha256:7517c7d419896f22b4518496599f8196a04192c7de2c15d2f34acf199e31165f"
)
EXPECTED_TERMINAL_HEAD = (
    "sha256:2c02410bb340eab02286f6e252553b9b73beb9f11ec0d97f983a3b7cc4e600b4"
)
EXPECTED_STATUS_DIGEST = (
    "sha256:5eabde780397b7036f8eea622a602cd8dfba80d2da67fccb307b8e21dd202d50"
)
EXPECTED_SNAPSHOT_DIGEST = (
    "sha256:dd78e642b15c13ffa3c69dba5f49673065b237c8a0ec60dadc8c023ca70821f0"
)
EXPECTED_ADAPTIVE_RECORD_SET_DIGEST = (
    "sha256:58d7147e60ec501f326dc47643c3fea65fac20a602763df6d120573f020c4c84"
)
EXPECTED_RECORD_COUNTS = {
    "AdaptiveExpansionDecision": 140,
    "AdaptiveExplorationSpec": 1,
    "AdaptiveNodeActivation": 38,
    "AdaptiveNodeSpec": 141,
    "AdaptiveNodeTerminal": 38,
    "AdaptiveSuccessorProposal": 140,
}
EXPECTED_TERMINAL_COUNTS = {"blocked": 1, "failed": 3, "progress": 34}
EXPECTED_STATUS_FIELDS = {
    "authority_effect": "none",
    "broker": {
        "acknowledged": 38,
        "completed": 0,
        "dead_letter": 0,
        "leased": 0,
        "pending": 0,
    },
    "campaign_count": 38,
    "closure_created": False,
    "diagnostic": (
        "run_wall_time_exhausted;adaptive_node_failures:3:"
        "sha256:76e75a9a6fdfa3d1d4a928c4fca6aa867d981ed2dc2bf5c37223064ce8cbab42"
    ),
    "materialized_nodes": 141,
    "pending_proposals": 0,
    "status": "budget_exhausted",
    "terminal_nodes": 38,
}
EXPECTED_SNAPSHOT_COUNTS = {
    "blocked": 1,
    "budget_exhausted_decisions": 0,
    "completed": 34,
    "deduplicated_decisions": 0,
    "exhausted": 0,
    "failed": 3,
    "handoff_reserve_nodes": 0,
    "handoff_reserve_remaining": 0,
    "handoff_reserve_used": 0,
    "materialized_decisions": 140,
    "materialized_nodes": 141,
    "pending_proposals": 0,
    "proposals": 140,
    "ready": 68,
    "rejected_decisions": 0,
    "running": 0,
    "schema_version": 1,
    "total_edges": 539,
    "total_nodes": 141,
    "visible_edges": 539,
    "visible_nodes": 141,
    "waiting_dependencies": 35,
}
EXPECTED_ACCEPTED_TERMINALS = 35
EXPECTED_FAILED_TERMINALS = 3

RECOVERY_CONFIGS = (
    {
        "campaign_digest": (
            "sha256:3f6aac982a52243ebd38164e2e8b44a4e23b291188aeb3d1845b4d9e28517784"
        ),
        "diagnostic": "invalid-jsonl-events:ValueError",
        "file_count": 18,
        "manifest_digest": (
            "sha256:3f5765d63e79111bb374710ab191837d05d26a65afc6e3a2795d3b32306595dd"
        ),
        "node_digest": (
            "sha256:76e75a9a6fdfa3d1d4a928c4fca6aa867d981ed2dc2bf5c37223064ce8cbab42"
        ),
        "observation_digest": (
            "sha256:322df80085162053296b72aa9e6057bc82a6664d758e49a48d42266cd3a5c365"
        ),
        "ordinal": 28,
        "parent_checkpoint_digest": (
            "sha256:3c41a1e0a5ce669187babca068a5130cb2a2f4f8c012b8de18f9a6e9cc7321fc"
        ),
        "status": "invalid_events",
        "total_bytes": 423_285,
    },
    {
        "campaign_digest": (
            "sha256:0505230020c91bcf4eb1b830bfa11290d08b18b115760bc723c089ceb0100491"
        ),
        "diagnostic": "invalid-output-manifest:ValueError",
        "file_count": 11,
        "manifest_digest": (
            "sha256:ee27d7093dba0b005eb4f5dbdc33a1231f8cf223c7d0a480f6e7b726f51d1de1"
        ),
        "node_digest": (
            "sha256:e550dc750be365fa03c07b8e02ef7e0bb03cf988d4a28e851ae017fe062829da"
        ),
        "observation_digest": (
            "sha256:5193871fb2a8f614924c41146f72c85fac9c146d59dca1d9e805361d07400f4d"
        ),
        "ordinal": 32,
        "parent_checkpoint_digest": (
            "sha256:c2c297336b4a53244112b06a00bd9edb90f411410f6324110d98e3f9e31ba6d7"
        ),
        "status": "invalid_manifest",
        "total_bytes": 213_164,
    },
    {
        "campaign_digest": (
            "sha256:cdc3f142d32d383e5ab937774781c2dff504b951b909a58588de4d86f55aaff6"
        ),
        "diagnostic": "campaign-wall-deadline",
        "file_count": 19,
        "manifest_digest": (
            "sha256:f5c1ac6cb4b0fa38bd59df73c548aef7ebe73915525241e13d96769ffa0049bd"
        ),
        "node_digest": (
            "sha256:fc7d90d27748b8cc059e978f9663acfc91b6a72b80b2515b2683f50a413489db"
        ),
        "observation_digest": (
            "sha256:e2070d2c82075a2922e57189511ea7ac6c5b0bb4b8f23d2d3339505e44b6968f"
        ),
        "ordinal": 37,
        "parent_checkpoint_digest": (
            "sha256:332a5bb8cdca564d4a84659e35eaff1cc07e39976820282a121e6f3ce91f0325"
        ),
        "status": "timed_out",
        "total_bytes": 509_827,
    },
)

ADAPTIVE_PROFILES = {
    "AdaptiveExplorationSpec": "proofgraph.research.adaptive.exploration-spec/1",
    "AdaptiveNodeSpec": "proofgraph.research.adaptive.node-spec/1",
    "AdaptiveSuccessorProposal": (
        "proofgraph.research.adaptive.successor-proposal/1"
    ),
    "AdaptiveExpansionDecision": (
        "proofgraph.research.adaptive.expansion-decision/1"
    ),
    "AdaptiveNodeActivation": "proofgraph.research.adaptive.node-activation/1",
    "AdaptiveNodeTerminal": "proofgraph.research.adaptive.node-terminal/1",
}
CODEX_OBSERVATION_MEDIA_TYPE = (
    "application/vnd.proofgraph.codex-run-observation+json"
)


PREAMBLE = r"""Adaptive ProofGraph V9: fresh continuation of the V8 Hajos delta-six frontier

Frozen mathematical target
--------------------------

Let G be a connected finite loopless simple undirected Eulerian graph on n
vertices with maximum degree at most 6. Prove or disprove that E(G) has an
exact edge partition into at most floor((n - 1) / 2) simple cycles.

Graphs are finite, undirected, simple, and loopless. A cycle is simple. A cycle
decomposition consists of pairwise edge-disjoint cycles whose union is exactly
E(G). The parity and rounding in floor((n - 1) / 2) are part of the target.

What this continuation is
-------------------------

This is a NEW adaptive campaign. Do not treat it as a resume of V8: V8's
deadline, worker identity, broker, leases, and runtime are deliberately absent.
A compressed archive below carries its exact durable research frontier.

V8 reached its fixed 24-hour deadline without proving or disproving the root
theorem. It ended with 141 materialized nodes, 539 graph edges, and 38 terminal
nodes: 34 progress, 1 blocked, and 3 failed. Thirty-five terminal attempts
produced packets accepted by the static adaptive checker. That checker
established packet shape, exact input/output bindings, and declared telemetry
constraints; it did NOT establish mathematical truth. Everything inherited
here remains authority-inert research material and must be verified before use.

The archive is a library, not a strategy prescription. Old V8 node digests are
provenance only and MUST NOT be used as V9 dependency node digests. Express
useful follow-up work as a small fresh V9 frontier, use local sibling dependency
IDs for fresh joins, and cite this V9 target digest as the envelope input that
transitively binds the archive.

Strong V8 frontier
------------------

* Potential15ConditionalJoin.lean is an independently audited conditional
  assembly over a verified finite-simple-graph adapter. Its eleven transport
  branches compile, use the genuine active-subtype order bridge, and no longer
  ask callers for arbitrary EdgeBag balance or edited AtMostOne assumptions.
  It is not the graph theorem: dispatch, concrete branch certificates, the
  order-14 baseline, and an unrestricted external case remain premises.
* ReducedShapeProvenance.lean replaces a major shortcut. It selects affected
  cycles from an arbitrary bounded decomposition and proves exact old-cycle
  lists for the one-edge, exhaustive two-edge, and four-edge K1/K2/K3 cases.
  An independent audit accepted the classifier and supplied the rotated K1-BCDA
  and same-second absent-matching adapters. The obsolete three-rim-edge
  inference has a concrete Fin-5 counterexample and must not be revived.
* The final V8 node was formalizing graph-level predicates and certificates for
  the eleven terminal neighbourhoods. The campaign deadline killed it before
  a valid research-packet submission. Its 19-file workspace is included as
  UNACCEPTED recovery evidence. TerminalBranchPredicates.lean is substantial
  unfinished work, not a checked result.
* Earlier inherited order-13/order-14 computational and formal work remains
  nested in the V8 target object. It is useful context, not authority, and the
  arbitrary-order theorem remains open.

Mandatory first priority
------------------------

Recover and verify the final timed-out workspace before broadening the search.
Reconstruct recovery/workspace/manifest.json from the unaccepted section,
materialize its digest-named blobs to their manifest paths, and focus first on
TerminalBranchPredicates.lean. Compile it in the exact supplied Lean runtime,
repair incomplete declarations, audit for hidden/circular assumptions, and
derive the advertised graph-level inventory, edit, isolation, connected-away,
Eulerian, degree, and cycle-list facts from explicit terminal predicates.

Only after that boundary is genuinely checked should a causal join integrate
it with the accepted provenance classifier, its two rotation adapters, the
finite-simple-graph adapter, and Potential15ConditionalJoin. Keep this order in
the first fresh successor frontier: recovery/repair, independent verification,
then dependency-bound integration. Do not substitute another conditional
wrapper for the missing graph-level mathematics. After integration, attack
dispatch completeness, the precise noncircular external cases, and the exact
order-14 premise. Alternative structural work is welcome once this causal
handoff is secured.

Exact continuation archive
--------------------------

The base64 block after this preamble is an XZ-compressed deterministic tar. It
contains README.md, index.json, adaptive-snapshot.json,
adaptive-records.ndjson, and content-addressed objects at
objects/sha256/<hex>. index.json maps all 35 checker-accepted packets and their
declared outputs, exact graph records, checker results, and logical paths. It
also identifies the final timed-out observation plus its workspace manifest
and blobs as explicitly unaccepted recovery evidence with no authority effect.

At a node, extract under disposable tmp/, not work/, using Python's standard
library. This recipe locates the exact marker and verifies both payload hashes:

python3 - <<'PY'
from pathlib import Path
import base64, hashlib, io, lzma, re, tarfile
source = Path('inputs/target.bin').read_bytes()
match = re.search(rb'^===== BEGIN V8 CONTINUATION ARCHIVE xz-sha256:([0-9a-f]{64}) tar-sha256:([0-9a-f]{64}) =====\n(.*?)\n===== END V8 CONTINUATION ARCHIVE =====$', source, re.M | re.S)
assert match is not None
packed = base64.b64decode(match.group(3), validate=False)
assert hashlib.sha256(packed).hexdigest().encode() == match.group(1)
raw = lzma.decompress(packed)
assert hashlib.sha256(raw).hexdigest().encode() == match.group(2)
destination = Path('tmp/v8-continuation')
destination.mkdir(parents=True, exist_ok=True)
with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as archive:
    archive.extractall(destination, filter='data')
print(destination / 'README.md')
PY

Read README.md, index.json, and the snapshot first. Reconstruct only relevant
objects. Unaccepted recovery objects may guide and accelerate work but cannot
be cited as checked V8 results; verify them and create a fresh V9 packet.
"""


def _digest(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _canonical(value: object) -> bytes:
    return canonical_json_bytes(value)


def _read_exact(path: Path, *, expected_digest: str | None = None) -> bytes:
    payload = path.read_bytes()
    actual = _digest(payload)
    if expected_digest is not None and actual != expected_digest:
        raise ValueError(f"{path} has digest {actual}, expected {expected_digest}")
    return payload


def _object_path(run_root: Path, digest: str, *, quarantine: bool = False) -> Path:
    hexadecimal = digest.removeprefix("sha256:")
    area = "quarantine" if quarantine else "objects"
    return run_root / "objects" / "v1" / area / "sha256" / hexadecimal[:2] / hexadecimal[2:]


def _record_inventory(
    ledger_path: Path,
) -> tuple[dict[str, bytes], dict[str, dict[str, Any]]]:
    uri = f"file:{ledger_path.as_posix()}?mode=ro&immutable=1"
    connection = sqlite3.connect(uri, uri=True)
    try:
        rows = connection.execute(
            "SELECT record_id, record_kind, identity_field, canonical_bytes "
            "FROM canonical_records"
        ).fetchall()
    finally:
        connection.close()
    payloads: dict[str, bytes] = {}
    parsed: dict[str, dict[str, Any]] = {}
    for record_id, _record_kind, identity_field, raw in rows:
        payload = bytes(raw)
        value = json.loads(payload)
        if type(value) is not dict:
            raise ValueError(f"canonical record {record_id} is not an object")
        actual_record_id = (
            _digest(payload)
            if identity_field is None
            else record_digest(value, identity_field=identity_field)
        )
        if actual_record_id != record_id:
            raise ValueError(f"canonical record {record_id} has changed")
        payloads[record_id] = payload
        parsed[record_id] = value
    return payloads, parsed


def _replay_snapshot(ledger_path: Path) -> bytes:
    ledger = SQLiteLedger(ledger_path)
    try:
        journal = AdaptiveJournal(ledger)
        # resume performs the strict immutable-chain, graph, dependency, budget,
        # and terminal consistency replay. The observer projects that same state.
        state = journal.resume(EXPECTED_EXPLORATION_DIGEST)
        if (
            len(state.all_nodes) != EXPECTED_RECORD_COUNTS["AdaptiveNodeSpec"]
            or len(state.proposals)
            != EXPECTED_RECORD_COUNTS["AdaptiveSuccessorProposal"]
            or len(state.decisions)
            != EXPECTED_RECORD_COUNTS["AdaptiveExpansionDecision"]
            or len(state.activations)
            != EXPECTED_RECORD_COUNTS["AdaptiveNodeActivation"]
            or len(state.node_terminals)
            != EXPECTED_RECORD_COUNTS["AdaptiveNodeTerminal"]
            or state.active_node_digests
        ):
            raise ValueError("V8 strict replay differs from the frozen final state")
        observation = AdaptiveExplorationObserver(
            journal,
            exploration_digest=EXPECTED_EXPLORATION_DIGEST,
            node_limit=10_000,
        ).snapshot()
        return _canonical(observation.to_dict())
    finally:
        ledger.close()


def _tar_member(name: str, payload: bytes) -> tuple[tarfile.TarInfo, bytes]:
    info = tarfile.TarInfo(name=name)
    info.size = len(payload)
    info.mode = 0o444
    info.mtime = 0
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    return info, payload


def _deterministic_tar(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name in sorted(entries):
            info, payload = _tar_member(name, entries[name])
            archive.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


def _build_archive(run_root: Path) -> tuple[bytes, dict[str, Any]]:
    launch_payload = _read_exact(
        run_root / "launch.json", expected_digest=EXPECTED_LAUNCH_DIGEST
    )
    launch = json.loads(launch_payload)
    expected_launch_fields = {
        "exploration_digest": EXPECTED_EXPLORATION_DIGEST,
        "root_question_digest": EXPECTED_ROOT_QUESTION_DIGEST,
        "root_node_digest": EXPECTED_ROOT_NODE_DIGEST,
        "worker_identity_digest": EXPECTED_WORKER_IDENTITY_DIGEST,
        "checker_identity_digest": EXPECTED_CHECKER_IDENTITY_DIGEST,
    }
    for key, expected in expected_launch_fields.items():
        if launch.get(key) != expected:
            raise ValueError(f"V8 launch {key} differs from the frozen continuation")

    status_payload = _read_exact(
        run_root / "status.json", expected_digest=EXPECTED_STATUS_DIGEST
    )
    status = json.loads(status_payload)
    for key, expected in EXPECTED_STATUS_FIELDS.items():
        if status.get(key) != expected:
            raise ValueError(f"V8 final status {key} differs from the frozen value")
    if status.get("exploration_digest") != EXPECTED_EXPLORATION_DIGEST:
        raise ValueError("V8 final status crosses explorations")
    if status.get("manifest_digest") != EXPECTED_LAUNCH_DIGEST:
        raise ValueError("V8 final status names another launch manifest")

    records_bytes, records = _record_inventory(run_root / "authority.sqlite3")
    counts: dict[str, int] = defaultdict(int)
    for value in records.values():
        for kind, profile in ADAPTIVE_PROFILES.items():
            if value.get("profile") == profile:
                counts[kind] += 1
    if dict(counts) != EXPECTED_RECORD_COUNTS:
        raise ValueError(f"V8 adaptive record counts changed: {dict(counts)}")

    adaptive_records = [
        (record_id, records_bytes[record_id])
        for record_id, value in records.items()
        if value.get("profile") in set(ADAPTIVE_PROFILES.values())
    ]
    adaptive_record_payload = b"".join(
        payload.rstrip(b"\n") + b"\n"
        for _record_id, payload in sorted(adaptive_records)
    )
    adaptive_record_set_digest = _digest(adaptive_record_payload)
    if adaptive_record_set_digest != EXPECTED_ADAPTIVE_RECORD_SET_DIGEST:
        raise ValueError("V8 adaptive record-set digest changed")

    snapshot_payload = _replay_snapshot(run_root / "authority.sqlite3")
    snapshot_digest = _digest(snapshot_payload)
    if snapshot_digest != EXPECTED_SNAPSHOT_DIGEST:
        raise ValueError("V8 adaptive observer snapshot changed")
    snapshot = json.loads(snapshot_payload)
    if snapshot.get("counts") != EXPECTED_SNAPSHOT_COUNTS:
        raise ValueError("V8 adaptive observer frontier counts changed")
    # The immutable adaptive journal remains dependency-ready at cutoff; the
    # separately pinned local status is the authority for wall-budget expiry.
    if snapshot.get("lifecycle_state") != "waiting":
        raise ValueError("V8 observer lifecycle differs from the frozen frontier")

    chains = {
        "proposal": (
            "proofgraph.research.adaptive.successor-proposal/1",
            "proposal_digest",
            EXPECTED_PROPOSAL_HEAD,
        ),
        "decision": (
            "proofgraph.research.adaptive.expansion-decision/1",
            "decision_digest",
            EXPECTED_DECISION_HEAD,
        ),
        "activation": (
            "proofgraph.research.adaptive.node-activation/1",
            "activation_digest",
            EXPECTED_ACTIVATION_HEAD,
        ),
        "terminal": (
            "proofgraph.research.adaptive.node-terminal/1",
            "terminal_digest",
            EXPECTED_TERMINAL_HEAD,
        ),
    }
    for label, (profile, identity_field, expected_head) in chains.items():
        chain = sorted(
            (item for item in records.values() if item.get("profile") == profile),
            key=lambda item: item["ordinal"],
        )
        if [item["ordinal"] for item in chain] != list(range(len(chain))):
            raise ValueError(f"V8 {label} chain has an ordinal gap")
        if not chain or chain[-1][identity_field] != expected_head:
            raise ValueError(f"V8 {label} chain head changed")

    terminals = sorted(
        (
            value
            for value in records.values()
            if value.get("profile")
            == "proofgraph.research.adaptive.node-terminal/1"
        ),
        key=lambda item: item["ordinal"],
    )
    dispositions: dict[str, int] = defaultdict(int)
    for terminal in terminals:
        dispositions[terminal["disposition"]] += 1
    if dict(dispositions) != EXPECTED_TERMINAL_COUNTS:
        raise ValueError(f"V8 terminal disposition counts changed: {dict(dispositions)}")

    objects: dict[str, bytes] = {}
    object_media_types: dict[str, set[str]] = defaultdict(set)
    object_paths: dict[str, set[str]] = defaultdict(set)
    object_ordinals: dict[str, set[int]] = defaultdict(set)
    checked_by: dict[str, set[str]] = defaultdict(set)
    unaccepted_recovery_digests: set[str] = set()

    def add_object(
        digest: str,
        payload: bytes,
        *,
        media_type: str,
        logical_path: str,
        ordinal: int | None = None,
        check_digest: str | None = None,
    ) -> None:
        if _digest(payload) != digest:
            raise ValueError(f"continuation object {digest} has changed")
        previous = objects.setdefault(digest, payload)
        if previous != payload:
            raise ValueError(f"continuation object {digest} collided")
        object_media_types[digest].add(media_type)
        object_paths[digest].add(logical_path)
        if ordinal is not None:
            object_ordinals[digest].add(ordinal)
        if check_digest is not None:
            checked_by[digest].add(check_digest)

    add_object(
        EXPECTED_LAUNCH_DIGEST,
        launch_payload,
        media_type="application/json",
        logical_path="source/launch.json",
    )
    add_object(
        EXPECTED_STATUS_DIGEST,
        status_payload,
        media_type="application/json",
        logical_path="source/status.json",
    )
    root_problem = _read_exact(
        _object_path(run_root, EXPECTED_ROOT_QUESTION_DIGEST),
        expected_digest=EXPECTED_ROOT_QUESTION_DIGEST,
    )
    add_object(
        EXPECTED_ROOT_QUESTION_DIGEST,
        root_problem,
        media_type="text/plain; charset=utf-8",
        logical_path="source/v8-problem.txt",
    )

    accepted_nodes: list[dict[str, Any]] = []
    failed_nodes: list[dict[str, Any]] = []
    for terminal in terminals:
        ordinal = terminal["ordinal"]
        node_digest = terminal["node_digest"]
        node = records[node_digest]
        for record_id, label in (
            (node_digest, "node-spec.json"),
            (terminal["terminal_digest"], "node-terminal.json"),
            (terminal["final_step_terminal_digest"], "step-terminal.json"),
        ):
            record_payload = records_bytes[record_id]
            add_object(
                _digest(record_payload),
                record_payload,
                media_type="application/json",
                logical_path=f"nodes/{ordinal:03d}/{label}",
                ordinal=ordinal,
            )
        for check_digest in terminal["check_result_digests"]:
            check_payload = records_bytes[check_digest]
            add_object(
                _digest(check_payload),
                check_payload,
                media_type="application/json",
                logical_path=f"nodes/{ordinal:03d}/check-result.json",
                ordinal=ordinal,
            )

        packet_digest = terminal.get("checked_packet_digest")
        if packet_digest is None:
            failed_nodes.append(
                {
                    "campaign_digest": terminal["campaign_digest"],
                    "check_result_digests": terminal["check_result_digests"],
                    "disposition": terminal["disposition"],
                    "node": node,
                    "node_digest": node_digest,
                    "ordinal": ordinal,
                    "packet": None,
                    "terminal_digest": terminal["terminal_digest"],
                }
            )
            continue

        packet_payload = _read_exact(
            _object_path(run_root, packet_digest), expected_digest=packet_digest
        )
        packet = json.loads(packet_payload)
        if (
            packet.get("node_digest") != node_digest
            or packet.get("exploration_digest") != EXPECTED_EXPLORATION_DIGEST
        ):
            raise ValueError(f"V8 packet {packet_digest} is cross-wired")

        step = records[terminal["final_step_terminal_digest"]]
        submission_digest = step.get("submission_digest")
        if type(submission_digest) is not str:
            raise ValueError(f"accepted V8 node {ordinal} has no submission")
        submission = records[submission_digest]
        checks = [records[item] for item in terminal["check_result_digests"]]
        expected_verdict = (
            "valid_candidate"
            if terminal["disposition"] == "progress"
            else "inconclusive"
        )
        if len(checks) != 1 or checks[0].get("verdict") != expected_verdict:
            raise ValueError(
                f"V8 node {ordinal} lacks its expected {expected_verdict} check"
            )
        check = checks[0]
        check_digest = terminal["check_result_digests"][0]
        if packet_digest not in check.get("checked_output_digests", []):
            raise ValueError(f"accepted V8 packet {ordinal} was not checked")

        outputs = submission.get("outputs")
        if type(outputs) is not list:
            raise ValueError(f"accepted V8 submission {ordinal} has malformed outputs")
        observed_digests = tuple(sorted({item["payload_digest"] for item in outputs}))
        if observed_digests != tuple(terminal["output_digests"]):
            raise ValueError(f"accepted V8 terminal {ordinal} output inventory changed")

        retained_paths: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for output in outputs:
            if CODEX_OBSERVATION_MEDIA_TYPE not in output["media_type"]:
                continue
            observation = json.loads(
                base64.b64decode(output["payload_base64"], validate=True)
            )
            for artifact in observation.get("retained_artifacts", []):
                retained_paths[artifact["payload_digest"]].append(artifact)

        output_index: list[dict[str, Any]] = []
        for output in outputs:
            digest = output["payload_digest"]
            embedded = base64.b64decode(output["payload_base64"], validate=True)
            if len(embedded) != output["size_bytes"] or _digest(embedded) != digest:
                raise ValueError(f"accepted V8 output {digest} changed in submission")
            stored = _read_exact(_object_path(run_root, digest), expected_digest=digest)
            if stored != embedded:
                raise ValueError(f"accepted V8 output {digest} differs from store")
            aliases = retained_paths.get(digest, [])
            logical_paths = sorted(
                {
                    item["path"]
                    for item in aliases
                    if type(item.get("path")) is str
                }
            )
            if not logical_paths:
                logical_paths = [f"output-{digest[7:23]}.bin"]
            for logical_path in logical_paths:
                add_object(
                    digest,
                    stored,
                    media_type=output["media_type"],
                    logical_path=f"nodes/{ordinal:03d}/{logical_path}",
                    ordinal=ordinal,
                    check_digest=(
                        check_digest
                        if digest in check["checked_output_digests"]
                        else None
                    ),
                )
            output_index.append(
                {
                    "checked": digest in check["checked_output_digests"],
                    "logical_paths": logical_paths,
                    "media_type": output["media_type"],
                    "payload_digest": digest,
                    "size_bytes": output["size_bytes"],
                }
            )

        accepted_nodes.append(
            {
                "campaign_digest": terminal["campaign_digest"],
                "campaign_terminal_digest": terminal["campaign_terminal_digest"],
                "check_reason_codes": check["reason_codes"],
                "check_result_digest": check_digest,
                "check_verdict": check["verdict"],
                "disposition": terminal["disposition"],
                "node": node,
                "node_digest": node_digest,
                "ordinal": ordinal,
                "outputs": output_index,
                "packet": packet,
                "packet_digest": packet_digest,
                "terminal_digest": terminal["terminal_digest"],
            }
        )

    if len(accepted_nodes) != EXPECTED_ACCEPTED_TERMINALS:
        raise ValueError("V8 accepted terminal count changed")
    if len(failed_nodes) != EXPECTED_FAILED_TERMINALS:
        raise ValueError("V8 failed terminal count changed")

    # Compactly preserve all three failed workspaces. We omit event logs,
    # request material, stderr, telemetry, and malformed output manifests. The
    # observation is retained only to bind each quarantined checkpoint and its
    # failure reason. Shared CAS bytes remain accepted wherever they also occur
    # in a checked terminal; recovery provenance never downgrades those bytes.
    recovery_items: list[dict[str, Any]] = []
    for config in RECOVERY_CONFIGS:
        ordinal = config["ordinal"]
        terminal = terminals[ordinal]
        observation_digest = config["observation_digest"]
        if (
            terminal["ordinal"] != ordinal
            or terminal["node_digest"] != config["node_digest"]
            or terminal["campaign_digest"] != config["campaign_digest"]
            or terminal["disposition"] != "failed"
            or terminal.get("checked_packet_digest") is not None
            or terminal["output_digests"] != [observation_digest]
        ):
            raise ValueError(f"V8 recovery terminal {ordinal} changed")
        step = records[terminal["final_step_terminal_digest"]]
        submission = records[step["submission_digest"]]
        check = records[terminal["check_result_digests"][0]]
        if (
            check.get("verdict") != "invalid_candidate"
            or check.get("checked_output_digests") != []
            or step.get("outcome") != "failed"
        ):
            raise ValueError(f"V8 recovery verdict {ordinal} changed")
        outputs = submission.get("outputs")
        if type(outputs) is not list or len(outputs) != 1:
            raise ValueError(f"V8 recovery submission {ordinal} changed")
        output = outputs[0]
        embedded_observation = base64.b64decode(
            output["payload_base64"], validate=True
        )
        if (
            output.get("payload_digest") != observation_digest
            or _digest(embedded_observation) != observation_digest
        ):
            raise ValueError(f"V8 recovery observation {ordinal} changed")
        stored_observation = _read_exact(
            _object_path(run_root, observation_digest, quarantine=True),
            expected_digest=observation_digest,
        )
        if stored_observation != embedded_observation:
            raise ValueError(
                f"V8 recovery observation {ordinal} differs from quarantine"
            )
        observation = json.loads(stored_observation)
        if (
            observation.get("status") != config["status"]
            or observation.get("submission_mode")
            != "observation_only_worker_failure"
            or observation.get("telemetry", {}).get("diagnostic")
            != config["diagnostic"]
            or observation.get("declared_output_digests") != []
        ):
            raise ValueError(f"V8 recovery observation {ordinal} semantics changed")
        prefix = f"unaccepted/node-{ordinal:03d}"
        add_object(
            observation_digest,
            stored_observation,
            media_type=CODEX_OBSERVATION_MEDIA_TYPE,
            logical_path=f"{prefix}/codex-run-observation.json",
            ordinal=ordinal,
        )
        unaccepted_recovery_digests.add(observation_digest)

        recovery_artifacts = [
            item
            for item in observation.get("retained_artifacts", [])
            if item.get("role")
            in {"attempt_workspace_manifest", "attempt_workspace_blob"}
        ]
        manifests = [
            item
            for item in recovery_artifacts
            if item["role"] == "attempt_workspace_manifest"
        ]
        blobs = [
            item
            for item in recovery_artifacts
            if item["role"] == "attempt_workspace_blob"
        ]
        if (
            len(manifests) != 1
            or manifests[0]["payload_digest"] != config["manifest_digest"]
            or len(blobs) != config["file_count"]
        ):
            raise ValueError(f"V8 recovery checkpoint {ordinal} changed")
        for artifact in recovery_artifacts:
            digest = artifact["payload_digest"]
            payload = _read_exact(
                _object_path(run_root, digest, quarantine=True),
                expected_digest=digest,
            )
            if len(payload) != artifact["size_bytes"]:
                raise ValueError(f"V8 recovery artifact {digest} size changed")
            add_object(
                digest,
                payload,
                media_type=artifact["media_type"],
                logical_path=f"{prefix}/{artifact['path']}",
                ordinal=ordinal,
            )
            unaccepted_recovery_digests.add(digest)

        manifest = json.loads(objects[config["manifest_digest"]])
        manifest_blob_digests = {
            item["payload_digest"] for item in manifest["files"]
        }
        retained_blob_digests = {item["payload_digest"] for item in blobs}
        if (
            manifest.get("source_node_digest") != config["node_digest"]
            or manifest.get("source_result_digest") is not None
            or manifest.get("parent_checkpoint_digest")
            != config["parent_checkpoint_digest"]
            or manifest.get("total_size_bytes") != config["total_bytes"]
            or len(manifest.get("files", [])) != config["file_count"]
            or manifest_blob_digests != retained_blob_digests
        ):
            raise ValueError(f"V8 recovery workspace manifest {ordinal} changed")
        recovery_items.append(
            {
                "accepted": False,
                "authority_effect": "none",
                "campaign_digest": config["campaign_digest"],
                "diagnostic": config["diagnostic"],
                "manifest_digest": config["manifest_digest"],
                "node_digest": config["node_digest"],
                "observation_digest": observation_digest,
                "ordinal": ordinal,
                "reason": (
                    "worker produced no checker-accepted packet; workspace is "
                    "recovery evidence only and requires fresh verification"
                ),
                "workspace_blob_digests": sorted(retained_blob_digests),
                "workspace_file_count": config["file_count"],
                "workspace_total_bytes": config["total_bytes"],
            }
        )

    object_index = [
        {
            "checked_by_result_digests": sorted(checked_by[digest]),
            "logical_paths": sorted(object_paths[digest]),
            "media_types": sorted(object_media_types[digest]),
            "payload_digest": digest,
            "source_terminal_ordinals": sorted(object_ordinals[digest]),
            "size_bytes": len(payload),
            "unaccepted_recovery_only": (
                digest in unaccepted_recovery_digests
                and all(
                    path.startswith("unaccepted/") for path in object_paths[digest]
                )
            ),
        }
        for digest, payload in sorted(objects.items())
    ]
    index: dict[str, Any] = {
        "accepted_nodes": accepted_nodes,
        "accepted_terminal_count": len(accepted_nodes),
        "adaptive_record_set_digest": adaptive_record_set_digest,
        "adaptive_snapshot_digest": snapshot_digest,
        "authority_effect": "none",
        "closure_created": False,
        "failed_nodes": failed_nodes,
        "failed_terminal_count": len(failed_nodes),
        "frozen_status_digest": EXPECTED_STATUS_DIGEST,
        "object_count": len(objects),
        "objects": object_index,
        "objects_total_bytes": sum(len(item) for item in objects.values()),
        "profile": "proofgraph.research.adaptive-continuation-bundle/1",
        "schema_version": 1,
        "source_checker_identity_digest": EXPECTED_CHECKER_IDENTITY_DIGEST,
        "source_exploration_digest": EXPECTED_EXPLORATION_DIGEST,
        "source_launch_manifest_digest": EXPECTED_LAUNCH_DIGEST,
        "source_root_node_digest": EXPECTED_ROOT_NODE_DIGEST,
        "source_root_question_digest": EXPECTED_ROOT_QUESTION_DIGEST,
        "source_run_root_label": run_root.name,
        "source_worker_identity_digest": EXPECTED_WORKER_IDENTITY_DIGEST,
        "unaccepted_recovery_items": recovery_items,
        "unterminated_activation_count": 0,
    }

    archive_readme = (
        "# Frozen V8 continuation bundle\n\n"
        "Start with adaptive-snapshot.json and index.json. Exact payloads are "
        "stored by SHA-256 below objects/sha256/. The index maps every accepted "
        "packet and declared output to its V8 node, media type, checker result, "
        "and logical path. Checker acceptance is not mathematical authority.\n\n"
        "The three unaccepted_recovery_items entries preserve compact workspaces "
        "from failed terminals 28, 32, and 37 without raw event logs. Materialize "
        "ordinal 37's manifest and 19 digest-named blobs first; "
        "TerminalBranchPredicates.lean is unfinished deadline "
        "recovery material and must be compiled, repaired, and independently "
        "checked before joining it to ReducedShapeProvenance.lean.\n"
    ).encode("utf-8")
    archive_entries = {
        "README.md": archive_readme,
        "adaptive-records.ndjson": adaptive_record_payload,
        "adaptive-snapshot.json": snapshot_payload,
        "index.json": _canonical(index),
    }
    for digest, payload in objects.items():
        archive_entries[f"objects/sha256/{digest.removeprefix('sha256:')}"] = payload
    raw_tar = _deterministic_tar(archive_entries)
    packed = lzma.compress(
        raw_tar, format=lzma.FORMAT_XZ, preset=9 | lzma.PRESET_EXTREME
    )
    stats = {
        "accepted_terminal_count": len(accepted_nodes),
        "archive_entries": len(archive_entries),
        "objects": len(objects),
        "objects_total_bytes": index["objects_total_bytes"],
        "packed_bytes": len(packed),
        "packed_digest": _digest(packed),
        "recovery_workspace_count": len(recovery_items),
        "recovery_workspace_files": sum(
            int(item["file_count"]) for item in RECOVERY_CONFIGS
        ),
        "tar_bytes": len(raw_tar),
        "tar_digest": _digest(raw_tar),
    }
    return packed, stats


def build(run_root: Path) -> tuple[bytes, dict[str, Any]]:
    packed, stats = _build_archive(run_root)
    encoded = base64.b64encode(packed).decode("ascii")
    block = "\n".join(textwrap.wrap(encoded, width=76))
    payload = (
        PREAMBLE.rstrip()
        + "\n\n"
        + "===== BEGIN V8 CONTINUATION ARCHIVE "
        + f"xz-sha256:{stats['packed_digest'][7:]} "
        + f"tar-sha256:{stats['tar_digest'][7:]} =====\n"
        + block
        + "\n===== END V8 CONTINUATION ARCHIVE =====\n"
    ).encode("utf-8")
    if len(payload) > MAX_PROBLEM_BYTES:
        raise ValueError(
            f"generated V9 problem is {len(payload)} bytes, exceeding {MAX_PROBLEM_BYTES}"
        )
    return payload, stats


def _write_atomic(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    with temporary.open("xb") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--v8-run-root", type=Path, default=DEFAULT_V8_RUN_ROOT)
    parser.add_argument(
        "--output", type=Path, default=Path(__file__).with_name("problem.txt")
    )
    args = parser.parse_args()
    run_root = args.v8_run_root.expanduser().resolve(strict=True)
    payload, stats = build(run_root)
    _write_atomic(args.output, payload)
    print(f"{_digest(payload)}  {args.output}")
    print(json.dumps({"problem_bytes": len(payload), **stats}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
