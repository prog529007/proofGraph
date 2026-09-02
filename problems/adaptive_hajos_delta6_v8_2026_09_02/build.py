#!/usr/bin/env python3
"""Build the exact V8 continuation target from the frozen V7 campaign."""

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


DEFAULT_V7_RUN_ROOT = Path(
    "/root/proofgraph-runs/adaptive-hajos-delta6-v7-20260901"
)
MAX_PROBLEM_BYTES = 8 * 1024 * 1024

EXPECTED_LAUNCH_DIGEST = (
    "sha256:9030ccee19f65c17c733c17f38563dbf54cb7710857c44805d0f75b61a899b61"
)
EXPECTED_EXPLORATION_DIGEST = (
    "sha256:9b4e79f8187754a55802729fa54bab65d55bdd025f83e511bbd0b17ac99d1b1b"
)
EXPECTED_ROOT_QUESTION_DIGEST = (
    "sha256:e9e60293b90779d556efb2a2d882d5592fbfb57122f14289de216f76c7e346ce"
)
EXPECTED_ROOT_NODE_DIGEST = (
    "sha256:ca8c41053e357a0551ab55051303a82a51009d00c5e3de6ef1c48e443dbac85a"
)
EXPECTED_WORKER_IDENTITY_DIGEST = (
    "sha256:c5e64ba7e183d2e773ca56230777665a405c9a9893760bfad49d22e5a7e4bf0b"
)
EXPECTED_CHECKER_IDENTITY_DIGEST = (
    "sha256:1ffe7d11a46dadb8a29817d0e5d64728bc48182c41f81f45d5c7b5cdbd911fd6"
)
EXPECTED_TERMINAL_HEAD = (
    "sha256:9692ded9310cbe00b07f3bde3c2790247073cc80e44afb3bdf4283acf7f08732"
)
EXPECTED_STATUS_DIGEST = (
    "sha256:805d3a16452378396a2243e439979f34c1f470d3398c82ff82ba955be7ada0a6"
)
EXPECTED_SNAPSHOT_DIGEST = (
    "sha256:2ab378511c3c541eedcbeec1b1420d6e3db2c0238364e858bc75e104b3d5122e"
)
EXPECTED_RECORD_COUNTS = {
    "AdaptiveExpansionDecision": 102,
    "AdaptiveExplorationSpec": 1,
    "AdaptiveNodeActivation": 38,
    "AdaptiveNodeSpec": 103,
    "AdaptiveNodeTerminal": 35,
    "AdaptiveSuccessorProposal": 102,
}
EXPECTED_TERMINAL_COUNTS = {"blocked": 8, "failed": 3, "progress": 24}

QUARANTINED_EVENT_DIGEST = (
    "sha256:70999a7799d0cbd2e1d74d887c221277e0b775e354b9fcb5ccdc9ff9b59d3fb7"
)
QUARANTINED_EVENT_NODE_DIGEST = (
    "sha256:03e45c611f83889bb4481776710395992a5d9e083007b3ef3b22bc175b9c1447"
)
QUARANTINED_EVENT_CAMPAIGN_DIGEST = (
    "sha256:905907c7a48a4fa8806ca4acca08d239c919326f7054aeca1afe2e2a8388ccda"
)

ADAPTIVE_RECORD_KINDS = frozenset(EXPECTED_RECORD_COUNTS)
CODEX_OBSERVATION_MEDIA_TYPE = (
    "application/vnd.proofgraph.codex-run-observation+json"
)


PREAMBLE = r"""Adaptive ProofGraph V8: fresh continuation of the V7 Hajos delta-six frontier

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

This is a NEW adaptive campaign. Do not treat it as a resume of V7: V7's
deadline, worker identity, broker, stale leases, and runtime are deliberately
absent. A compressed archive below carries its durable research frontier.

V7 ended with 103 materialized nodes, 319 graph edges, and 35 terminal nodes:
24 progress, 8 blocked, and 3 failed. Thirty-two terminal attempts produced
packets accepted by the static adaptive checker. That checker established
packet shape, exact input/output bindings, and declared telemetry constraints;
it did NOT establish mathematical truth. Everything inherited here remains
authority-inert research material. Verify claims before relying on them.
The three nodes shown as `running` in the frozen snapshot are historical
unterminated activations; no V7 worker or campaign is live.

The archive is a library, not a strategy prescription. Use an inherited result
when it helps, criticize or repair it when needed, and freely pursue genuinely
different routes. Do not mechanically recreate V7 or assume its pending
frontier is optimal.

Old V7 node digests are provenance only. Never place them in a V8 successor's
`existing_dependency_node_digests`: they are not nodes in this fresh
exploration and the coordinator will correctly reject them. Express selected
V7 work as a small set (roughly three to six) of fresh V8 sibling intents, and
use `local_sibling_dependency_ids` for fresh joins. Do not recreate all 45 old
ready nodes. Progress-claim `related_input_digests` should normally cite this
V8 target digest, which transitively binds the archive, rather than treating a
nested V7 object as a separate envelope input.

Strong inherited frontier
-------------------------

* Order 13: two independent generators reproduced exactly 367,860 connected
  6-regular isomorphism classes. A compact rank corpus and a conditional Lean
  assembly exist. The remaining gap is a fully internalized representative-
  coverage/reflection boundary, not another identical enumeration.
* Published baseline through order 12: a Lean translation bridge was built and
  independently audited. The public graph-input boundary was reconstructed;
  the historical optimization certificates were not recovered.
* Order 14: an 88,193-record 4-regular corpus, factor checking, isomorphism
  transport, cycle-API bridge, coverage adapter, and Hamilton-deletion/
  recomposition bridge were developed. Exact replacement Hamilton bridge bytes
  are present here, fixing the causal source omission that blocked V7 children.
  Publication-to-formal witness normalization and a justified representative-
  coverage inhabitant remain explicit boundaries.
* Beyond order 14: Fan--Xu reduction arithmetic and near-regular computations
  removed several local obstructions, but the arbitrary-order theorem remains
  open. Structural progress on even-order no-spare-cycle cases and larger odd
  6-regular cores is still the central goal.

Primary V8 objective
--------------------

Turn the strongest inherited pieces into real, independently replayable
mathematical progress while continuing adaptive exploration toward the full
maximum-degree-six theorem. Prioritize causal joins only when their exact
premises are available. Keep computational evidence, formal declarations,
literature assumptions, and theorem conclusions sharply separated. Generate
critics, repairs, formalizations, alternative structural routes, or broader
generalizations dynamically from the state you actually discover.

Exact continuation archive
--------------------------

The base64 block after this preamble is an XZ-compressed deterministic tar.
It contains README.md, index.json, adaptive-snapshot.json,
adaptive-records.ndjson, and content-addressed objects at
objects/sha256/<hex>. index.json maps accepted nodes, outputs, logical artifact
paths, checker results, and the one unaccepted recovery item.

At a node, extract it under disposable tmp/, not work/, using Python's stdlib.
The following recipe intentionally locates the block by exact marker and
checks both compressed and tar payload digests recorded in its header:

python3 - <<'PY'
from pathlib import Path
import base64, hashlib, io, lzma, re, tarfile
source = Path('inputs/target.bin').read_bytes()
match = re.search(rb'^===== BEGIN V7 CONTINUATION ARCHIVE xz-sha256:([0-9a-f]{64}) tar-sha256:([0-9a-f]{64}) =====\n(.*?)\n===== END V7 CONTINUATION ARCHIVE =====$', source, re.M | re.S)
assert match is not None
packed = base64.b64decode(match.group(3), validate=False)
assert hashlib.sha256(packed).hexdigest().encode() == match.group(1)
raw = lzma.decompress(packed)
assert hashlib.sha256(raw).hexdigest().encode() == match.group(2)
destination = Path('tmp/v7-continuation')
destination.mkdir(parents=True, exist_ok=True)
with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as archive:
    archive.extractall(destination, filter='data')
print(destination / 'README.md')
PY

Read the concise snapshot and index first. Reconstruct only relevant exact
objects, and copy only compact state needed by successors into work/. The
quarantined sequence-24 transcript is explicitly unaccepted: it records useful
unfinished order-13 reflection work, but timed out before any submission and
must never be cited as a checked result.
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
    base = "quarantine" if quarantine else "objects"
    return run_root / "objects" / "v1" / base / "sha256" / hexadecimal[:2] / hexadecimal[2:]


def _record_inventory(ledger_path: Path) -> tuple[dict[str, bytes], dict[str, dict[str, Any]]]:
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


def _snapshot(ledger_path: Path) -> bytes:
    ledger = SQLiteLedger(ledger_path)
    try:
        observation = AdaptiveExplorationObserver(
            AdaptiveJournal(ledger),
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
        run_root / "launch.json",
        expected_digest=EXPECTED_LAUNCH_DIGEST,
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
            raise ValueError(f"V7 launch {key} differs from the frozen continuation")

    status_payload = _read_exact(
        run_root / "status.json",
        expected_digest=EXPECTED_STATUS_DIGEST,
    )
    records_bytes, records = _record_inventory(run_root / "authority.sqlite3")
    counts: dict[str, int] = defaultdict(int)
    for value in records.values():
        profile = value.get("profile")
        for kind in ADAPTIVE_RECORD_KINDS:
            if profile == {
                "AdaptiveExplorationSpec": "proofgraph.research.adaptive.exploration-spec/1",
                "AdaptiveNodeSpec": "proofgraph.research.adaptive.node-spec/1",
                "AdaptiveSuccessorProposal": "proofgraph.research.adaptive.successor-proposal/1",
                "AdaptiveExpansionDecision": "proofgraph.research.adaptive.expansion-decision/1",
                "AdaptiveNodeActivation": "proofgraph.research.adaptive.node-activation/1",
                "AdaptiveNodeTerminal": "proofgraph.research.adaptive.node-terminal/1",
            }[kind]:
                counts[kind] += 1
    if dict(counts) != EXPECTED_RECORD_COUNTS:
        raise ValueError(f"V7 adaptive record counts changed: {dict(counts)}")

    terminals = sorted(
        (
            value
            for value in records.values()
            if value.get("profile") == "proofgraph.research.adaptive.node-terminal/1"
        ),
        key=lambda item: item["ordinal"],
    )
    if [item["ordinal"] for item in terminals] != list(range(35)):
        raise ValueError("V7 terminal ordinals are not the frozen contiguous range")
    if terminals[-1]["terminal_digest"] != EXPECTED_TERMINAL_HEAD:
        raise ValueError("V7 terminal chain head changed")
    dispositions: dict[str, int] = defaultdict(int)
    for terminal in terminals:
        dispositions[terminal["disposition"]] += 1
    if dict(dispositions) != EXPECTED_TERMINAL_COUNTS:
        raise ValueError(f"V7 terminal disposition counts changed: {dict(dispositions)}")

    objects: dict[str, bytes] = {}
    object_media_types: dict[str, set[str]] = defaultdict(set)
    object_paths: dict[str, set[str]] = defaultdict(set)
    object_ordinals: dict[str, set[int]] = defaultdict(set)
    checked_by: dict[str, set[str]] = defaultdict(set)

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
    status_digest = _digest(status_payload)
    add_object(
        status_digest,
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
        logical_path="source/v7-problem.txt",
    )

    adaptive_records = [
        (record_id, records_bytes[record_id])
        for record_id, value in records.items()
        if any(
            value.get("profile") == profile
            for profile in (
                "proofgraph.research.adaptive.exploration-spec/1",
                "proofgraph.research.adaptive.node-spec/1",
                "proofgraph.research.adaptive.successor-proposal/1",
                "proofgraph.research.adaptive.expansion-decision/1",
                "proofgraph.research.adaptive.node-activation/1",
                "proofgraph.research.adaptive.node-terminal/1",
            )
        )
    ]
    adaptive_record_payload = b"".join(
        payload.rstrip(b"\n") + b"\n"
        for _record_id, payload in sorted(adaptive_records)
    )
    adaptive_record_set_digest = _digest(adaptive_record_payload)
    snapshot_payload = _snapshot(run_root / "authority.sqlite3")
    snapshot_digest = _digest(snapshot_payload)
    if snapshot_digest != EXPECTED_SNAPSHOT_DIGEST:
        raise ValueError("V7 adaptive observer snapshot changed")
    snapshot = json.loads(snapshot_payload)
    if (
        snapshot.get("counts", {}).get("materialized_nodes") != 103
        or snapshot.get("counts", {}).get("total_edges") != 319
        or snapshot.get("counts", {}).get("running") != 3
    ):
        raise ValueError("V7 adaptive observer frontier counts changed")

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
            _object_path(run_root, packet_digest),
            expected_digest=packet_digest,
        )
        packet = json.loads(packet_payload)
        if (
            packet.get("node_digest") != node_digest
            or packet.get("exploration_digest") != EXPECTED_EXPLORATION_DIGEST
        ):
            raise ValueError(f"V7 packet {packet_digest} is cross-wired")

        step = records[terminal["final_step_terminal_digest"]]
        submission_digest = step.get("submission_digest")
        if type(submission_digest) is not str:
            raise ValueError(f"accepted V7 node {ordinal} has no submission")
        submission = records[submission_digest]
        checks = [records[item] for item in terminal["check_result_digests"]]
        expected_verdict = (
            "valid_candidate"
            if terminal["disposition"] == "progress"
            else "inconclusive"
        )
        if len(checks) != 1 or checks[0].get("verdict") != expected_verdict:
            raise ValueError(
                f"V7 node {ordinal} does not have its expected {expected_verdict} check"
            )
        check = checks[0]
        check_digest = terminal["check_result_digests"][0]
        if packet_digest not in check.get("checked_output_digests", []):
            raise ValueError(f"accepted V7 packet {ordinal} was not checked")

        outputs = submission.get("outputs")
        if type(outputs) is not list:
            raise ValueError(f"accepted V7 submission {ordinal} has malformed outputs")
        observed_digests = tuple(
            sorted({item["payload_digest"] for item in outputs})
        )
        if observed_digests != tuple(terminal["output_digests"]):
            raise ValueError(f"accepted V7 terminal {ordinal} output inventory changed")

        retained_paths: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for output in outputs:
            if CODEX_OBSERVATION_MEDIA_TYPE not in output["media_type"]:
                continue
            observation = json.loads(base64.b64decode(output["payload_base64"], validate=True))
            for artifact in observation.get("retained_artifacts", []):
                retained_paths[artifact["payload_digest"]].append(artifact)

        output_index: list[dict[str, Any]] = []
        for output in outputs:
            digest = output["payload_digest"]
            embedded = base64.b64decode(output["payload_base64"], validate=True)
            if len(embedded) != output["size_bytes"] or _digest(embedded) != digest:
                raise ValueError(f"accepted V7 output {digest} changed in its submission")
            stored = _read_exact(_object_path(run_root, digest), expected_digest=digest)
            if stored != embedded:
                raise ValueError(f"accepted V7 output {digest} differs from the store")
            aliases = retained_paths.get(digest, [])
            logical_paths = sorted(
                {
                    item["path"]
                    for item in aliases
                    if type(item.get("path")) is str
                }
            )
            if not logical_paths:
                logical_paths = [f"nodes/{ordinal:03d}/output-{digest[7:23]}.bin"]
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

    quarantine_payload = _read_exact(
        _object_path(run_root, QUARANTINED_EVENT_DIGEST, quarantine=True),
        expected_digest=QUARANTINED_EVENT_DIGEST,
    )
    add_object(
        QUARANTINED_EVENT_DIGEST,
        quarantine_payload,
        media_type="application/x-ndjson",
        logical_path="unaccepted/sequence-24-retry-events.jsonl",
        ordinal=23,
    )

    object_index = [
        {
            "checked_by_result_digests": sorted(checked_by[digest]),
            "logical_paths": sorted(object_paths[digest]),
            "media_types": sorted(object_media_types[digest]),
            "payload_digest": digest,
            "source_terminal_ordinals": sorted(object_ordinals[digest]),
            "size_bytes": len(payload),
        }
        for digest, payload in sorted(objects.items())
    ]
    accepted_terminal_count = sum(
        item.get("checked_packet_digest") is not None for item in terminals
    )
    index: dict[str, Any] = {
        "accepted_nodes": accepted_nodes,
        "accepted_terminal_count": accepted_terminal_count,
        "adaptive_record_set_digest": adaptive_record_set_digest,
        "adaptive_snapshot_digest": snapshot_digest,
        "authority_effect": "none",
        "closure_created": False,
        "failed_terminal_count": len(terminals) - accepted_terminal_count,
        "failed_nodes": failed_nodes,
        "frozen_status_digest": status_digest,
        "object_count": len(objects),
        "objects": object_index,
        "objects_total_bytes": sum(len(item) for item in objects.values()),
        "profile": "proofgraph.research.adaptive-continuation-bundle/1",
        "quarantined_recovery_items": [
            {
                "accepted": False,
                "activation_ordinal": 23,
                "authority_effect": "none",
                "campaign_digest": QUARANTINED_EVENT_CAMPAIGN_DIGEST,
                "node_digest": QUARANTINED_EVENT_NODE_DIGEST,
                "payload_digest": QUARANTINED_EVENT_DIGEST,
                "reason": "hard-wall-timeout-before-submission; quarantined forensic transcript only",
                "size_bytes": len(quarantine_payload),
            }
        ],
        "schema_version": 1,
        "source_checker_identity_digest": EXPECTED_CHECKER_IDENTITY_DIGEST,
        "source_exploration_digest": EXPECTED_EXPLORATION_DIGEST,
        "source_launch_manifest_digest": EXPECTED_LAUNCH_DIGEST,
        "source_root_node_digest": EXPECTED_ROOT_NODE_DIGEST,
        "source_root_question_digest": EXPECTED_ROOT_QUESTION_DIGEST,
        "source_run_root_label": run_root.name,
        "source_worker_identity_digest": EXPECTED_WORKER_IDENTITY_DIGEST,
        "unterminated_activation_count": 3,
    }
    if accepted_terminal_count != 32:
        raise ValueError("V7 accepted terminal count changed")
    if len(accepted_nodes) != 32 or len(failed_nodes) != 3:
        raise ValueError("V7 accepted/failed terminal inventories changed")

    archive_readme = (
        "# Frozen V7 continuation bundle\n\n"
        "Start with `adaptive-snapshot.json` and `index.json`. Exact payloads "
        "are stored by SHA-256 below `objects/sha256/`. The index maps each "
        "payload to its V7 nodes, media types, checker results, and logical "
        "paths. Checker acceptance is not mathematical authority. The sole "
        "entry under `quarantined_recovery_items` timed out before submission "
        "and is explicitly unaccepted.\n"
    ).encode("utf-8")
    archive_entries = {
        "README.md": archive_readme,
        "adaptive-records.ndjson": adaptive_record_payload,
        "adaptive-snapshot.json": snapshot_payload,
        "index.json": _canonical(index),
    }
    for digest, payload in objects.items():
        hexadecimal = digest.removeprefix("sha256:")
        archive_entries[f"objects/sha256/{hexadecimal}"] = payload
    raw_tar = _deterministic_tar(archive_entries)
    packed = lzma.compress(raw_tar, format=lzma.FORMAT_XZ, preset=9 | lzma.PRESET_EXTREME)
    stats = {
        "accepted_terminal_count": accepted_terminal_count,
        "archive_entries": len(archive_entries),
        "objects": len(objects),
        "objects_total_bytes": index["objects_total_bytes"],
        "packed_bytes": len(packed),
        "packed_digest": _digest(packed),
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
        + "===== BEGIN V7 CONTINUATION ARCHIVE "
        + f"xz-sha256:{stats['packed_digest'][7:]} "
        + f"tar-sha256:{stats['tar_digest'][7:]} =====\n"
        + block
        + "\n===== END V7 CONTINUATION ARCHIVE =====\n"
    ).encode("utf-8")
    if len(payload) > MAX_PROBLEM_BYTES:
        raise ValueError(
            f"generated V8 problem is {len(payload)} bytes, exceeding {MAX_PROBLEM_BYTES}"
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
    parser.add_argument("--v7-run-root", type=Path, default=DEFAULT_V7_RUN_ROOT)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(__file__).with_name("problem.txt"),
    )
    args = parser.parse_args()
    run_root = args.v7_run_root.expanduser().resolve(strict=True)
    payload, stats = build(run_root)
    _write_atomic(args.output, payload)
    print(f"{_digest(payload)}  {args.output}")
    print(json.dumps({"problem_bytes": len(payload), **stats}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
