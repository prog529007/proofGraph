"""Standalone AdaptiveResearchPacket emitter for live Codex scratch trees.

This file is deliberately stdlib-only.  Its exact source bytes are supplied to
each adaptive node as a digest-bound context payload, so a research worker can
turn a small content-only draft into the causally exact packet expected by the
static checker.  It does not create graph records, claims, closure, or proof
authority; all envelope and execution fields come from immutable worker inputs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any
from urllib.parse import urlsplit


PACKET_PROFILE = "proofgraph.research.adaptive.packet/1"
PACKET_MEDIA_TYPE = (
    "application/vnd.proofgraph.adaptive-research-packet+json;version=1"
)
EXECUTION_BINDING_PROFILE = "proofgraph.research.adaptive.execution-binding/1"
CODEX_WORKER_PROFILE = "proofgraph.research.codex-cli-worker/4"
CODEX_MANIFEST_SCHEMA_VERSION = 2
SCHEMA_VERSION = 1
MAX_PACKET_BYTES = 1024 * 1024
MAX_REQUEST_BYTES = 4 * 1024 * 1024

STATUSES = frozenset(
    {"progress", "candidate", "counterexample", "blocked", "exhausted", "inconclusive"}
)
INTENT_KINDS = frozenset(
    {
        "alternative",
        "assumption_analysis",
        "continuation",
        "counterexample",
        "critic",
        "deepen",
        "formalization",
        "generalize",
        "join",
        "literature",
        "repair",
        "synthesize",
        "verify",
    }
)

DRAFT_FIELDS = frozenset(
    {"blockers", "citations", "progress_claims", "status", "successor_intents", "summary"}
)
PROGRESS_FIELDS = frozenset(
    {"basis", "citation_ids", "claim_id", "related_input_digests", "statement"}
)
BLOCKER_FIELDS = frozenset({"code", "description", "related_input_digests"})
CITATION_FIELDS = frozenset(
    {"citation_id", "locator", "retrieved_payload_digest", "title", "url"}
)
INTENT_FIELDS = frozenset(
    {
        "budget_hint",
        "existing_dependency_node_digests",
        "expected_output",
        "kind",
        "local_id",
        "local_sibling_dependency_ids",
        "objective",
        "priority_hint",
        "rationale",
    }
)
BUDGET_FIELDS = frozenset(
    {"max_output_bytes", "max_search_events", "max_tool_calls", "max_wall_time_ms"}
)
EXECUTION_BINDING_FIELDS = frozenset(
    {
        "allowed_dependency_node_digests",
        "authoritative_status_created",
        "authority",
        "authority_effect",
        "child_campaign_digest",
        "closure_created",
        "exploration_digest",
        "node_digest",
        "profile",
        "schema_version",
    }
)
REQUEST_FIELDS = frozenset(
    {
        "contexts",
        "execution_metadata",
        "execution_metadata_digest",
        "node_envelope_digest",
        "output_directory",
        "profile",
        "schema_version",
        "target",
    }
)

_DIGEST = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
_TOKEN = re.compile(r"\A[a-z][a-z0-9_]{0,63}\Z")


class PacketEmitterError(ValueError):
    """A draft or immutable scratch binding is malformed."""


def source_bytes() -> bytes:
    """Return this exact emitter's source for campaign-bound materialization."""

    payload = Path(__file__).read_bytes()
    if not payload:
        raise PacketEmitterError("adaptive packet emitter source is empty")
    return payload


def _fail(message: str) -> None:
    raise PacketEmitterError(message)


def _sha256(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _canonical_bytes(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise PacketEmitterError("value cannot be encoded as canonical JSON") from exc


def _load_object(
    path: Path,
    *,
    label: str,
    maximum_bytes: int,
    require_canonical: bool,
) -> tuple[dict[str, Any], bytes]:
    try:
        payload = path.read_bytes()
    except OSError as exc:
        raise PacketEmitterError(f"{label} cannot be read") from exc
    if not 0 < len(payload) <= maximum_bytes:
        _fail(f"{label} bytes are outside their cap")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError(f"duplicate key {key!r}")
            result[key] = value
        return result

    def reject_number(value: str) -> Any:
        raise ValueError(f"unsupported numeric token {value!r}")

    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=pairs,
            parse_float=reject_number,
            parse_constant=reject_number,
            parse_int=lambda token: int(token) if len(token) <= 32 else reject_number(token),
        )
    except (UnicodeError, ValueError, json.JSONDecodeError, RecursionError) as exc:
        raise PacketEmitterError(f"{label} is not strict JSON") from exc
    if type(value) is not dict:
        _fail(f"{label} must be a JSON object")
    canonical = _canonical_bytes(value)
    if require_canonical and canonical != payload:
        _fail(f"{label} is not canonical JSON")
    return value, payload


def _exact(value: object, fields: frozenset[str], label: str) -> dict[str, Any]:
    if type(value) is not dict or frozenset(value) != fields:
        _fail(f"{label} has inexact fields")
    return value


def _array(value: object, label: str, maximum: int) -> list[Any]:
    if type(value) is not list or len(value) > maximum:
        _fail(f"{label} must be an array with at most {maximum} entries")
    return value


def _digest(value: object, label: str) -> str:
    if type(value) is not str or _DIGEST.fullmatch(value) is None:
        _fail(f"{label} must be a canonical sha256 digest")
    return value


def _optional_digest(value: object, label: str) -> str | None:
    if value is None:
        return None
    return _digest(value, label)


def _token(value: object, label: str) -> str:
    if type(value) is not str or _TOKEN.fullmatch(value) is None:
        _fail(f"{label} must match [a-z][a-z0-9_]{{0,63}}")
    return value


def _text(value: object, label: str, maximum_bytes: int) -> str:
    if type(value) is not str or not value or value.strip() != value or "\x00" in value:
        _fail(f"{label} must be nonempty trimmed text without NUL")
    try:
        size = len(value.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise PacketEmitterError(f"{label} is not Unicode text") from exc
    if size > maximum_bytes:
        _fail(f"{label} exceeds its byte cap")
    return value


def _integer(value: object, label: str, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        _fail(f"{label} must be an integer in {minimum}..{maximum}")
    return value


def _sorted_unique_digests(value: object, label: str, maximum: int = 256) -> list[str]:
    result = [_digest(item, f"{label}[{index}]") for index, item in enumerate(_array(value, label, maximum))]
    if result != sorted(set(result)):
        _fail(f"{label} must be sorted and duplicate-free")
    return result


def _sorted_unique_tokens(value: object, label: str) -> list[str]:
    result = [_token(item, f"{label}[{index}]") for index, item in enumerate(_array(value, label, 256))]
    if result != sorted(set(result)):
        _fail(f"{label} must be sorted and duplicate-free")
    return result


def _within(workspace: Path, candidate: Path, label: str) -> Path:
    resolved = candidate.resolve()
    try:
        resolved.relative_to(workspace)
    except ValueError as exc:
        raise PacketEmitterError(f"{label} escapes the worker workspace") from exc
    return resolved


def _record_path(workspace: Path, record: object, label: str) -> tuple[Path, str, int]:
    if type(record) is not dict or frozenset(record) != {"digest", "path", "size_bytes"}:
        _fail(f"{label} has inexact fields")
    digest = _digest(record["digest"], f"{label}.digest")
    path_value = record["path"]
    if type(path_value) is not str or not path_value or Path(path_value).is_absolute():
        _fail(f"{label}.path must be a nonempty relative path")
    size = _integer(record["size_bytes"], f"{label}.size_bytes", 0, 1 << 30)
    path = _within(workspace, workspace / path_value, f"{label}.path")
    try:
        payload = path.read_bytes()
    except OSError as exc:
        raise PacketEmitterError(f"{label} payload cannot be read") from exc
    if len(payload) != size or _sha256(payload) != digest:
        _fail(f"{label} payload differs from its digest/size binding")
    return path, digest, size


def _execution_binding(
    workspace: Path,
    context_records: list[Any],
) -> dict[str, Any]:
    candidates: list[dict[str, Any]] = []
    for index, record in enumerate(context_records):
        path, _digest_value, _size = _record_path(
            workspace,
            record,
            f"request.contexts[{index}]",
        )
        try:
            decoded, _payload = _load_object(
                path,
                label=f"request.contexts[{index}]",
                maximum_bytes=128 * 1024,
                require_canonical=True,
            )
        except PacketEmitterError:
            continue
        if decoded.get("profile") == EXECUTION_BINDING_PROFILE:
            candidates.append(decoded)
    if len(candidates) != 1:
        _fail("scratch inputs must contain exactly one adaptive execution binding")
    binding = _exact(candidates[0], EXECUTION_BINDING_FIELDS, "execution binding")
    for field in ("exploration_digest", "node_digest", "child_campaign_digest"):
        _digest(binding[field], f"execution binding {field}")
    allowed = _sorted_unique_digests(
        binding["allowed_dependency_node_digests"],
        "execution binding allowed_dependency_node_digests",
        maximum=1280,
    )
    if (
        binding["schema_version"] != SCHEMA_VERSION
        or binding["profile"] != EXECUTION_BINDING_PROFILE
        or binding["authority_effect"] != "none"
        or binding["authority"] is not False
        or binding["closure_created"] is not False
        or binding["authoritative_status_created"] is not False
    ):
        _fail("execution binding authority/profile constants changed")
    binding["allowed_dependency_node_digests"] = allowed
    return binding


def _delivered_dependencies(workspace: Path, binding: dict[str, Any]) -> set[str]:
    """Read exact live source references; the checker verifies runner receipts."""
    directory = workspace / "campaign-updates"
    path = directory / "manifest.json"
    if not path.exists():
        return set()
    manifest, _ = _load_object(_within(workspace, path, "inbox manifest"),
                              label="inbox manifest", maximum_bytes=128 * 1024, require_canonical=True)
    if (manifest.get("profile") != "proofgraph.discovery-update-receipt/1"
            or any(manifest.get(key) != binding[key] for key in ("node_digest", "exploration_digest"))):
        _fail("inbox manifest belongs to another node/campaign")
    sources = set()
    for item in _array(manifest.get("deliveries"), "inbox deliveries", 64):
        digest = _digest(item.get("index_digest"), "inbox index digest")
        index_path = _within(workspace, directory / (digest[7:] + ".json"), "inbox index")
        index, payload = _load_object(index_path, label="inbox index", maximum_bytes=1024 * 1024,
                                      require_canonical=True)
        if (_sha256(payload) != digest or index.get("profile") != "proofgraph.discovery-update/1"
                or any(index.get(key) != binding[key] for key in ("node_digest", "exploration_digest"))):
            _fail("inbox index identity differs")
        for row in _array(index.get("nodes"), "inbox source nodes", 32):
            sources.add(_digest(row.get("node_digest"), "inbox source node"))
    return sources


def _validate_draft(
    draft: dict[str, Any],
    *,
    exact_inputs: set[str],
    allowed_dependencies: set[str],
) -> None:
    _exact(draft, DRAFT_FIELDS, "adaptive packet draft")
    status = draft["status"]
    if type(status) is not str or status not in STATUSES:
        _fail("draft status is unsupported")
    _text(draft["summary"], "draft summary", 64 * 1024)

    citations = _array(draft["citations"], "draft citations", 256)
    citation_ids: list[str] = []
    for index, value in enumerate(citations):
        item = _exact(value, CITATION_FIELDS, f"draft citations[{index}]")
        citation_ids.append(_token(item["citation_id"], f"draft citations[{index}].citation_id"))
        _text(item["title"], f"draft citations[{index}].title", 32 * 1024)
        _text(item["locator"], f"draft citations[{index}].locator", 32 * 1024)
        url = _text(item["url"], f"draft citations[{index}].url", 8 * 1024)
        try:
            parsed = urlsplit(url)
        except ValueError as exc:
            raise PacketEmitterError("draft citation URL is invalid") from exc
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.netloc
            or parsed.username is not None
            or parsed.password is not None
            or any(character.isspace() for character in url)
        ):
            _fail("draft citation URL must be unauthenticated HTTP(S)")
        _optional_digest(
            item["retrieved_payload_digest"],
            f"draft citations[{index}].retrieved_payload_digest",
        )
    if len(citation_ids) != len(set(citation_ids)):
        _fail("draft citation IDs must be duplicate-free")

    claims = _array(draft["progress_claims"], "draft progress_claims", 128)
    claim_ids: list[str] = []
    for index, value in enumerate(claims):
        item = _exact(value, PROGRESS_FIELDS, f"draft progress_claims[{index}]")
        claim_ids.append(_token(item["claim_id"], f"draft progress_claims[{index}].claim_id"))
        _text(item["statement"], f"draft progress_claims[{index}].statement", 32 * 1024)
        _text(item["basis"], f"draft progress_claims[{index}].basis", 32 * 1024)
        related = set(
            _sorted_unique_digests(
                item["related_input_digests"],
                f"draft progress_claims[{index}].related_input_digests",
            )
        )
        if not related.issubset(exact_inputs):
            _fail("draft progress claim names an unbound input")
        references = set(
            _sorted_unique_tokens(
                item["citation_ids"],
                f"draft progress_claims[{index}].citation_ids",
            )
        )
        if not references.issubset(citation_ids):
            _fail("draft progress claim names an unknown citation")
    if len(claim_ids) != len(set(claim_ids)):
        _fail("draft progress claim IDs must be duplicate-free")

    blockers = _array(draft["blockers"], "draft blockers", 128)
    blocker_codes: list[str] = []
    for index, value in enumerate(blockers):
        item = _exact(value, BLOCKER_FIELDS, f"draft blockers[{index}]")
        blocker_codes.append(_token(item["code"], f"draft blockers[{index}].code"))
        _text(item["description"], f"draft blockers[{index}].description", 32 * 1024)
        related = set(
            _sorted_unique_digests(
                item["related_input_digests"],
                f"draft blockers[{index}].related_input_digests",
            )
        )
        if not related.issubset(exact_inputs):
            _fail("draft blocker names an unbound input")
    if len(blocker_codes) != len(set(blocker_codes)):
        _fail("draft blocker codes must be duplicate-free")

    intents = _array(draft["successor_intents"], "draft successor_intents", 64)
    prior: dict[str, str] = {}
    for index, value in enumerate(intents):
        item = _exact(value, INTENT_FIELDS, f"draft successor_intents[{index}]")
        local_id = _token(item["local_id"], f"draft successor_intents[{index}].local_id")
        if local_id in prior:
            _fail("draft successor local IDs must be duplicate-free")
        kind = item["kind"]
        if type(kind) is not str or kind not in INTENT_KINDS:
            _fail("draft successor kind is unsupported")
        _text(item["objective"], f"draft successor_intents[{index}].objective", 64 * 1024)
        _text(item["expected_output"], f"draft successor_intents[{index}].expected_output", 32 * 1024)
        _text(item["rationale"], f"draft successor_intents[{index}].rationale", 64 * 1024)
        _integer(item["priority_hint"], f"draft successor_intents[{index}].priority_hint", 0, 1000)
        budget = item["budget_hint"]
        if budget is not None:
            budget = _exact(budget, BUDGET_FIELDS, f"draft successor_intents[{index}].budget_hint")
            _integer(budget["max_wall_time_ms"], "intent budget max_wall_time_ms", 1, 7 * 24 * 60 * 60 * 1000)
            _integer(budget["max_tool_calls"], "intent budget max_tool_calls", 0, 100_000)
            _integer(budget["max_search_events"], "intent budget max_search_events", 0, 100_000)
            _integer(budget["max_output_bytes"], "intent budget max_output_bytes", 1, 256 * 1024 * 1024)
        existing = set(
            _sorted_unique_digests(
                item["existing_dependency_node_digests"],
                f"draft successor_intents[{index}].existing_dependency_node_digests",
            )
        )
        if not existing.issubset(allowed_dependencies):
            _fail("draft successor names a dependency not allowed by the execution binding")
        siblings = _sorted_unique_tokens(
            item["local_sibling_dependency_ids"],
            f"draft successor_intents[{index}].local_sibling_dependency_ids",
        )
        if not set(siblings).issubset(prior):
            _fail("draft successor sibling dependencies must point backward")
        if kind == "join" and len(existing) + len(siblings) < 2:
            _fail("draft join successor requires at least two dependencies")
        if kind == "repair" and siblings and not any(prior[item_id] == "critic" for item_id in siblings):
            _fail("draft local repair dependency must include an earlier critic")
        prior[local_id] = kind

    if status in {"blocked", "exhausted", "inconclusive"} and not blockers:
        _fail("blocked/exhausted/inconclusive draft requires a blocker")
    if status in {"candidate", "counterexample"} and not claims:
        _fail("candidate/counterexample draft requires a progress claim")
    if status == "progress" and not (claims or intents):
        _fail("progress draft requires a claim or successor intent")


def validate_output_tree(root: Path, limits: dict[str, Any]) -> None:
    """Preflight every deliverable, using the runner's effective reserved caps.

    This is advisory feedback inside the worker, not an authority boundary.
    The runner still independently captures bytes, hashes and checks the final
    manifest. Count directories/cache files too, as its capture routine does.
    """
    fields = {"max_entries", "max_file_bytes", "max_total_bytes"}
    if (type(limits) is not dict or set(limits) != fields
            or any(type(limits[k]) is not int or limits[k] < 0 for k in fields)):
        _fail("request execution_metadata.output_limits is missing or invalid")
    if root.is_symlink() or not root.is_dir():
        _fail("outputs/ must be a real directory")
    entries = total = 0
    pending = [root]
    try:
        while pending:
            with os.scandir(pending.pop()) as children:
                for child in children:
                    entries += 1
                    if entries > limits["max_entries"]:
                        _fail(f"output tree exceeds {limits['max_entries']} entries (including directories); "
                              "remove disposable files or consolidate deliverables")
                    metadata = child.stat(follow_symlinks=False)
                    path = Path(child.path)
                    relative = path.relative_to(root).as_posix()
                    if stat.S_ISDIR(metadata.st_mode):
                        pending.append(path)
                        continue
                    if not stat.S_ISREG(metadata.st_mode):
                        _fail(f"output is not a regular file: {relative[:96]}")
                    incidental = path.parent.name == "__pycache__" and path.suffix == ".pyc"
                    if (len(relative) > 512 or len(path.relative_to(root).parts) > 16 or any(
                        re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", part) is None
                        and not (incidental and index == len(path.relative_to(root).parts) - 2
                                 and part == "__pycache__")
                        for index, part in enumerate(path.relative_to(root).parts)
                    )):
                        _fail("output path must use canonical ASCII components")
                    if metadata.st_size > limits["max_file_bytes"]:
                        _fail(f"output file {relative[:96]} is {metadata.st_size} bytes; "
                              f"limit {limits['max_file_bytes']}. Split or summarize it, "
                              "or use enabled large-evidence transport outside outputs/")
                    total += metadata.st_size
                    if total > limits["max_total_bytes"]:
                        _fail(f"outputs total {total} bytes exceeds {limits['max_total_bytes']}; "
                              "summarize or move bulk evidence to the enabled evidence channel")
    except OSError as exc:
        raise PacketEmitterError("output tree cannot be inspected") from exc


def build_packet_from_workspace(
    workspace: Path,
    draft_path: Path,
    output_path: Path,
) -> dict[str, Any]:
    """Validate a content draft and emit one fully bound canonical packet."""

    workspace = workspace.resolve(strict=True)
    if not workspace.is_dir():
        _fail("worker workspace is not a directory")
    draft_path = _within(workspace, draft_path if draft_path.is_absolute() else workspace / draft_path, "draft path")
    output_path = _within(workspace, output_path if output_path.is_absolute() else workspace / output_path, "output path")
    output_root = _within(workspace, workspace / "outputs", "output directory")
    try:
        relative_output = output_path.relative_to(output_root)
    except ValueError as exc:
        raise PacketEmitterError("packet output must be below outputs/") from exc
    if not relative_output.parts or any(part in {"", ".", ".."} for part in relative_output.parts):
        _fail("packet output path is not canonical")
    if output_path.exists() and output_path.is_symlink():
        _fail("packet output cannot be a symbolic link")

    request, _request_payload = _load_object(
        workspace / "control" / "request.json",
        label="control/request.json",
        maximum_bytes=MAX_REQUEST_BYTES,
        require_canonical=True,
    )
    _exact(request, REQUEST_FIELDS, "control/request.json")
    if (
        request["profile"] != CODEX_WORKER_PROFILE
        or request["schema_version"] != CODEX_MANIFEST_SCHEMA_VERSION
        or request["output_directory"] != "outputs"
        or type(request["execution_metadata"]) is not dict
        or _sha256(_canonical_bytes(request["execution_metadata"]))
        != _digest(
            request["execution_metadata_digest"],
            "request execution_metadata_digest",
        )
    ):
        _fail("control/request.json profile or execution metadata changed")
    envelope, envelope_payload = _load_object(
        workspace / "control" / "envelope.json",
        label="control/envelope.json",
        maximum_bytes=2 * 1024 * 1024,
        require_canonical=True,
    )
    node_envelope_digest = _digest(
        request.get("node_envelope_digest"),
        "request node_envelope_digest",
    )
    if _sha256(envelope_payload) != node_envelope_digest:
        _fail("control/envelope.json differs from request node_envelope_digest")

    target_record = request.get("target")
    _target_path, target_digest, _target_size = _record_path(
        workspace,
        target_record,
        "request.target",
    )
    contexts = _array(request.get("contexts"), "request.contexts", 256)
    context_digests: list[str] = []
    for index, record in enumerate(contexts):
        _path, digest_value, _size = _record_path(
            workspace,
            record,
            f"request.contexts[{index}]",
        )
        context_digests.append(digest_value)
    if context_digests != sorted(set(context_digests)):
        _fail("request context digests must be sorted and duplicate-free")
    if target_digest in context_digests:
        _fail("request target cannot also be a context")
    if envelope.get("target_digest") != target_digest or envelope.get("context_digests") != context_digests:
        _fail("request target/context inventory differs from control/envelope.json")

    binding = _execution_binding(workspace, contexts)
    draft, _draft_payload = _load_object(
        draft_path,
        label="adaptive packet draft",
        maximum_bytes=MAX_PACKET_BYTES,
        require_canonical=False,
    )
    _validate_draft(
        draft,
        exact_inputs={target_digest, *context_digests},
        allowed_dependencies=set(binding["allowed_dependency_node_digests"]) | _delivered_dependencies(workspace, binding),
    )

    packet = {
        "authoritative_status_created": False,
        "authority": False,
        "authority_effect": "none",
        "blockers": draft["blockers"],
        "child_campaign_digest": binding["child_campaign_digest"],
        "citations": draft["citations"],
        "closure_created": False,
        "context_input_digests": context_digests,
        "exploration_digest": binding["exploration_digest"],
        "node_digest": binding["node_digest"],
        "node_envelope_digest": node_envelope_digest,
        "profile": PACKET_PROFILE,
        "progress_claims": draft["progress_claims"],
        "schema_version": SCHEMA_VERSION,
        "status": draft["status"],
        "successor_intents": draft["successor_intents"],
        "summary": draft["summary"],
        "target_input_digest": target_digest,
        "workspace_checkpoint_output_digest": None,
    }
    packet_payload = _canonical_bytes(packet)
    if not 0 < len(packet_payload) <= MAX_PACKET_BYTES:
        _fail("emitted adaptive packet exceeds its byte cap")
    try:
        output_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        output_path.write_bytes(packet_payload)
    except OSError as exc:
        raise PacketEmitterError("adaptive packet output cannot be written") from exc
    validate_output_tree(output_root, request["execution_metadata"].get("output_limits"))
    return {
        "media_type": PACKET_MEDIA_TYPE,
        "path": relative_output.as_posix(),
        "role": "research_report",
        "sha256": _sha256(packet_payload),
        "size_bytes": len(packet_payload),
    }


def complete_manifest(workspace: Path, packet_entry: dict[str, Any]) -> dict[str, Any]:
    """Build the whole compact manifest from already-emitted bounded outputs.

    This saves model time spent reimplementing hashes/bindings. The trusted
    runner still rechecks every byte and role; this helper grants no authority.
    """
    workspace = workspace.resolve(strict=True)
    request, _ = _load_object(workspace / "control/request.json", label="request",
                             maximum_bytes=MAX_REQUEST_BYTES, require_canonical=True)
    metadata = request["execution_metadata"]
    root = workspace / "outputs"
    validate_output_tree(root, metadata.get("output_limits"))
    specs = {item["role"]: item for item in metadata.get("output_role_specs", [])}
    counts = {role: 0 for role in specs}
    entries = []
    for path in sorted(root.rglob("*")):
        if path.is_dir() or path.parent.name == "__pycache__" and path.suffix == ".pyc":
            continue
        relative = path.relative_to(root).as_posix()
        payload = path.read_bytes()
        if relative == packet_entry["path"]:
            entry = packet_entry
            if entry["sha256"] != _sha256(payload) or entry["size_bytes"] != len(payload):
                _fail("packet changed before manifest emission")
        else:
            role = ("formalization" if path.suffix == ".lean" else "computation"
                    if path.suffix in {".py", ".c", ".cpp", ".cnf", ".lrat", ".csv", ".bin"}
                    else "research_report")
            media = {".json": "application/json", ".md": "text/markdown",
                     ".bin": "application/octet-stream"}.get(path.suffix, "text/plain")
            entry = {"path": relative, "role": role, "media_type": media,
                     "sha256": _sha256(payload), "size_bytes": len(payload)}
        role = entry["role"]
        if role not in specs:
            _fail("automatic manifest role unavailable; use explicit role assignment")
        counts[role] += 1
        allowed_media = specs[role].get("media_types", [])
        if allowed_media and entry["media_type"] not in allowed_media:
            _fail("automatic manifest media type not allowed by role")
        entries.append(entry)
    for role, spec in specs.items():
        if not spec["min_count"] <= counts[role] <= spec["max_count"]:
            _fail(f"automatic manifest exceeds role count for {role}; consolidate outputs or supply a manual manifest")
    return {"schema_version": CODEX_MANIFEST_SCHEMA_VERSION, "status": "completed",
            "execution_metadata_digest": request["execution_metadata_digest"],
            "summary": "Research outputs and checked packet; mathematical verification levels are recorded in the reports.",
            "outputs": entries}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Emit one causally bound canonical AdaptiveResearchPacket",
    )
    parser.add_argument("--workspace", type=Path, default=Path("."))
    parser.add_argument("--complete-manifest", action="store_true",
                        help="print the complete final JSON manifest, including all auxiliary outputs")
    parser.add_argument(
        "--draft",
        type=Path,
        default=Path("work/adaptive-packet-draft.json"),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("outputs/adaptive-packet.json"),
    )
    arguments = parser.parse_args(argv)
    try:
        manifest_entry = build_packet_from_workspace(
            arguments.workspace,
            arguments.draft,
            arguments.output,
        )
        if arguments.complete_manifest:
            manifest_entry = complete_manifest(arguments.workspace, manifest_entry)
    except PacketEmitterError as exc:
        print(f"adaptive packet emitter: {exc}", file=sys.stderr)
        return 2
    print(_canonical_bytes(manifest_entry).decode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "PacketEmitterError",
    "build_packet_from_workspace",
    "complete_manifest",
    "main",
    "source_bytes",
    "validate_output_tree",
]
