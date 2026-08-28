"""Bounded canonical wire bundles for authority-inert research execution.

The records in :mod:`proofgraph_research.distributed_contract` deliberately
contain only identities.  They are sufficient for the in-process rehearsal,
but a remote worker also needs the exact stripped action and a coordinator
needs every component required to reconstruct a checked attempt.  This module
provides those two transport aggregates without creating a second work or
completion identity.

Input payloads are intentionally absent from :class:`WorkBundle`; they may be
downloaded from ordinary CAS by digest and must be checked against the bundled
digest/size manifest.  Worker output payloads remain embedded in the existing
``ResearchSubmission`` schema and are therefore subject to its count, byte,
base64, digest, and size checks.  Neither bundle has mathematical authority.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import json
from typing import Any, ClassVar

from proofgraph.canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from proofgraph.research import (
    MAX_JSON_DEPTH,
    MAX_JSON_NODES,
    NO_AUTHORITY,
    ResearchNodeEnvelope,
    ResearchNodeTelemetry,
    ResearchSubmission,
)

from .distributed_contract import (
    MAX_WORK_INPUTS,
    ResearchWorkCompletion,
    ResearchWorkOrder,
)
from .models import (
    CheckedResearchAttempt,
    ProposedResearchAction,
    ResearchActionBinding,
    ResearchCheckResult,
)


WORK_BUNDLE_PROFILE = "proofgraph.research.distributed-work-bundle/1"
COMPLETION_BUNDLE_PROFILE = "proofgraph.research.distributed-completion-bundle/1"

# A work bundle contains a bounded instruction but no CAS payload bytes.  The
# larger completion boundary accommodates the existing submission cap after
# base64 expansion plus telemetry and checker metadata.
MAX_WORK_BUNDLE_BYTES = 1024 * 1024
MAX_COMPLETION_BUNDLE_BYTES = 8 * 1024 * 1024

# Input objects travel separately, but their declared sizes still need finite
# protocol bounds before workers allocate storage or begin a download.
MAX_INPUT_BLOB_BYTES = 1024 * 1024 * 1024
MAX_TOTAL_INPUT_BYTES = 4 * 1024 * 1024 * 1024


class DistributedWireError(SchemaValidationError):
    """A distributed bundle violates its canonical transport contract."""


def _fail(message: str) -> None:
    raise DistributedWireError(message)


def _exact_object(
    value: object,
    fields: frozenset[str],
    label: str,
) -> dict[str, Any]:
    if type(value) is not dict:
        _fail(f"{label} must be an object")
    result = value
    if frozenset(result) != fields or any(type(key) is not str for key in result):
        _fail(f"{label} has inexact fields")
    return result


def _decode_canonical_object(payload: bytes, *, label: str, maximum: int) -> dict[str, Any]:
    """Decode strict canonical JSON after enforcing its byte cap.

    This intentionally mirrors the core research wire decoder at a separate
    network boundary.  In particular, duplicate keys, floats, overlong integer
    tokens, excessive depth/node counts, and alternate JSON encodings fail
    closed.
    """

    if type(payload) is not bytes or not 0 < len(payload) <= maximum:
        _fail(f"{label} payload is outside its byte cap")

    depth = 0
    in_string = False
    escaped = False
    for byte in payload:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:
                escaped = True
            elif byte == 0x22:
                in_string = False
            continue
        if byte == 0x22:
            in_string = True
        elif byte in (0x7B, 0x5B):
            depth += 1
            if depth > MAX_JSON_DEPTH:
                _fail(f"{label} payload exceeds its nesting-depth cap")
        elif byte in (0x7D, 0x5D):
            depth -= 1

    try:
        text = payload.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise DistributedWireError(f"{label} payload must be UTF-8") from exc

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError(f"duplicate key {key!r}")
            result[key] = value
        return result

    def forbidden_number(value: str) -> Any:
        raise ValueError(f"non-integer number {value!r}")

    def bounded_integer(value: str) -> int:
        if len(value) > 32:
            raise ValueError("integer token is too long")
        return int(value)

    try:
        decoded = json.loads(
            text,
            object_pairs_hook=pairs,
            parse_float=forbidden_number,
            parse_constant=forbidden_number,
            parse_int=bounded_integer,
        )
    except (json.JSONDecodeError, UnicodeError, ValueError, RecursionError) as exc:
        raise DistributedWireError(f"{label} payload is not strict JSON") from exc
    if type(decoded) is not dict:
        _fail(f"{label} top level must be an object")

    nodes = 0

    def visit(item: object, item_depth: int) -> None:
        nonlocal nodes
        nodes += 1
        if nodes > MAX_JSON_NODES or item_depth > MAX_JSON_DEPTH:
            _fail(f"{label} payload exceeds its structural cap")
        if item is None or type(item) in (bool, int, str):
            return
        if type(item) is list:
            for child in item:
                visit(child, item_depth + 1)
            return
        if type(item) is dict:
            for key, child in item.items():
                if type(key) is not str:
                    _fail(f"{label} has a non-string key")
                visit(child, item_depth + 1)
            return
        _fail(f"{label} contains a forbidden JSON type")

    visit(decoded, 1)
    try:
        canonical = canonical_json_bytes(decoded)
    except (TypeError, ValueError, UnicodeError) as exc:
        raise DistributedWireError(f"{label} payload is not canonical JSON") from exc
    if canonical != payload:
        _fail(f"{label} payload bytes are not canonical JSON")
    return decoded


def _encode_canonical_object(value: dict[str, Any], *, label: str, maximum: int) -> bytes:
    try:
        payload = canonical_json_bytes(value)
    except (TypeError, ValueError, UnicodeError) as exc:
        raise DistributedWireError(f"{label} is not canonical JSON") from exc
    if not 0 < len(payload) <= maximum:
        _fail(f"{label} exceeds its byte cap")
    return payload


def _digest(value: object, label: str) -> str:
    if type(value) is not str:
        _fail(f"{label} must be a canonical digest")
    try:
        return validate_digest(value)
    except (TypeError, ValueError) as exc:
        raise DistributedWireError(f"{label} must be a canonical digest") from exc


def _authority_constants(
    *,
    profile: object,
    expected_profile: str,
    authority_effect: object,
    closure_created: object,
    authoritative_status_created: object,
) -> None:
    if profile != expected_profile or authority_effect != NO_AUTHORITY:
        _fail("distributed bundle authority/profile constants changed")
    if type(closure_created) is not bool or closure_created:
        _fail("distributed bundles cannot create closure")
    if type(authoritative_status_created) is not bool or authoritative_status_created:
        _fail("distributed bundles cannot create authoritative status")


@dataclass(frozen=True, slots=True, kw_only=True)
class InputBlobManifestEntry:
    """One separately transferred ordinary-CAS input."""

    payload_digest: str
    size_bytes: int

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"payload_digest", "size_bytes"}
    )

    def __post_init__(self) -> None:
        _digest(self.payload_digest, "InputBlobManifestEntry.payload_digest")
        if (
            type(self.size_bytes) is not int
            or not 0 <= self.size_bytes <= MAX_INPUT_BLOB_BYTES
        ):
            _fail("InputBlobManifestEntry.size_bytes is outside its bound")

    @classmethod
    def from_dict(cls, value: object) -> "InputBlobManifestEntry":
        raw = _exact_object(value, cls._FIELDS, "InputBlobManifestEntry")
        return cls(
            payload_digest=raw["payload_digest"],
            size_bytes=raw["size_bytes"],
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "payload_digest": self.payload_digest,
            "size_bytes": self.size_bytes,
        }

    def require_payload(self, payload: bytes) -> None:
        if type(payload) is not bytes:
            _fail("input payload must be exact bytes")
        if len(payload) != self.size_bytes or sha256_digest(payload) != self.payload_digest:
            _fail("input payload differs from its manifest digest or size")


@dataclass(frozen=True, slots=True, kw_only=True)
class WorkBundle:
    """One exact work order, stripped action, and input reference manifest."""

    work_order: ResearchWorkOrder
    action_binding: ResearchActionBinding
    node_envelope: ResearchNodeEnvelope
    input_manifest: tuple[InputBlobManifestEntry, ...]
    schema_version: int = SCHEMA_VERSION
    profile: str = WORK_BUNDLE_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "action_binding",
            "authority_effect",
            "authoritative_status_created",
            "closure_created",
            "input_manifest",
            "node_envelope",
            "profile",
            "schema_version",
            "work_order",
        }
    )

    def __post_init__(self) -> None:
        if type(self.work_order) is not ResearchWorkOrder:
            _fail("WorkBundle.work_order has wrong type")
        if type(self.action_binding) is not ResearchActionBinding:
            _fail("WorkBundle.action_binding has wrong type")
        if type(self.node_envelope) is not ResearchNodeEnvelope:
            _fail("WorkBundle.node_envelope has wrong type")
        if type(self.input_manifest) is not tuple or not (
            1 <= len(self.input_manifest) <= MAX_WORK_INPUTS
        ):
            _fail("WorkBundle.input_manifest must be a nonempty bounded tuple")
        if any(type(item) is not InputBlobManifestEntry for item in self.input_manifest):
            _fail("WorkBundle.input_manifest has a wrong item type")
        if type(self.schema_version) is not int or self.schema_version != SCHEMA_VERSION:
            _fail(f"WorkBundle.schema_version must be integer {SCHEMA_VERSION}")
        _authority_constants(
            profile=self.profile,
            expected_profile=WORK_BUNDLE_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )

        self.work_order.require_for_action(self.action)
        manifest_digests = tuple(item.payload_digest for item in self.input_manifest)
        if manifest_digests != tuple(sorted(set(manifest_digests))):
            _fail("WorkBundle.input_manifest must be digest-sorted and unique")
        if manifest_digests != self.work_order.input_blob_digests:
            _fail("WorkBundle.input_manifest differs from the work order inputs")
        for item in self.input_manifest:
            item.__post_init__()
        if sum(item.size_bytes for item in self.input_manifest) > MAX_TOTAL_INPUT_BYTES:
            _fail("WorkBundle.input_manifest exceeds its aggregate size bound")

    @property
    def action(self) -> ProposedResearchAction:
        """Return the remotely executable action without coordinator-only blobs."""

        return ProposedResearchAction(self.action_binding, self.node_envelope, ())

    @classmethod
    def bind(
        cls,
        work_order: ResearchWorkOrder,
        action: ProposedResearchAction,
        input_payloads: Mapping[str, bytes],
    ) -> "WorkBundle":
        """Create a reference-only bundle after hashing every coordinator input."""

        if type(work_order) is not ResearchWorkOrder:
            _fail("work bundle order has wrong type")
        if type(action) is not ProposedResearchAction:
            _fail("work bundle action has wrong type")
        work_order.require_for_action(action)
        if not isinstance(input_payloads, Mapping):
            _fail("work bundle inputs must be a digest-to-bytes mapping")
        if set(input_payloads) != set(work_order.input_blob_digests):
            _fail("work bundle inputs differ from the work order manifest")
        manifest: list[InputBlobManifestEntry] = []
        for digest_value in work_order.input_blob_digests:
            _digest(digest_value, "work bundle input digest")
            payload = input_payloads[digest_value]
            if type(payload) is not bytes or sha256_digest(payload) != digest_value:
                _fail("work bundle input bytes differ from their digest")
            manifest.append(
                InputBlobManifestEntry(
                    payload_digest=digest_value,
                    size_bytes=len(payload),
                )
            )
        return cls(
            work_order=work_order,
            action_binding=action.binding,
            node_envelope=action.envelope,
            input_manifest=tuple(manifest),
        )

    def require_input_payloads(
        self,
        input_payloads: Mapping[str, bytes],
    ) -> dict[str, bytes]:
        """Rehash a complete separately downloaded input set."""

        self.__post_init__()
        if not isinstance(input_payloads, Mapping):
            _fail("work bundle inputs must be a digest-to-bytes mapping")
        expected = {item.payload_digest for item in self.input_manifest}
        if set(input_payloads) != expected:
            _fail("downloaded inputs differ from the bundled manifest")
        result: dict[str, bytes] = {}
        for item in self.input_manifest:
            payload = input_payloads[item.payload_digest]
            item.require_payload(payload)
            result[item.payload_digest] = payload
        return result

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "action_binding": self.action_binding.to_dict(),
            "authority_effect": self.authority_effect,
            "authoritative_status_created": self.authoritative_status_created,
            "closure_created": self.closure_created,
            "input_manifest": [item.to_dict() for item in self.input_manifest],
            "node_envelope": self.node_envelope.to_dict(),
            "profile": self.profile,
            "schema_version": self.schema_version,
            "work_order": self.work_order.to_dict(),
        }

    def to_bytes(self) -> bytes:
        return _encode_canonical_object(
            self.to_dict(),
            label="WorkBundle",
            maximum=MAX_WORK_BUNDLE_BYTES,
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "WorkBundle":
        raw = _exact_object(
            _decode_canonical_object(
                payload,
                label="WorkBundle",
                maximum=MAX_WORK_BUNDLE_BYTES,
            ),
            cls._FIELDS,
            "WorkBundle",
        )
        manifest = raw["input_manifest"]
        if type(manifest) is not list or not 1 <= len(manifest) <= MAX_WORK_INPUTS:
            _fail("WorkBundle.input_manifest must be a nonempty bounded array")
        try:
            return cls(
                work_order=ResearchWorkOrder.from_dict(raw["work_order"]),
                action_binding=ResearchActionBinding.from_dict(raw["action_binding"]),
                node_envelope=ResearchNodeEnvelope.from_dict(raw["node_envelope"]),
                input_manifest=tuple(
                    InputBlobManifestEntry.from_dict(item) for item in manifest
                ),
                schema_version=raw["schema_version"],
                profile=raw["profile"],
                authority_effect=raw["authority_effect"],
                closure_created=raw["closure_created"],
                authoritative_status_created=raw["authoritative_status_created"],
            )
        except DistributedWireError:
            raise
        except (TypeError, ValueError) as exc:
            raise DistributedWireError("WorkBundle has invalid nested material") from exc


@dataclass(frozen=True, slots=True, kw_only=True)
class CompletionBundle:
    """All returned bytes needed to reconstruct one checked research attempt."""

    completion: ResearchWorkCompletion
    submission: ResearchSubmission | None
    telemetry: ResearchNodeTelemetry
    check_result: ResearchCheckResult | None
    schema_version: int = SCHEMA_VERSION
    profile: str = COMPLETION_BUNDLE_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority_effect",
            "authoritative_status_created",
            "check_result",
            "closure_created",
            "completion",
            "profile",
            "schema_version",
            "submission",
            "telemetry",
        }
    )

    def __post_init__(self) -> None:
        if type(self.completion) is not ResearchWorkCompletion:
            _fail("CompletionBundle.completion has wrong type")
        if self.submission is not None and type(self.submission) is not ResearchSubmission:
            _fail("CompletionBundle.submission has wrong type")
        if type(self.telemetry) is not ResearchNodeTelemetry:
            _fail("CompletionBundle.telemetry has wrong type")
        if self.check_result is not None and type(self.check_result) is not ResearchCheckResult:
            _fail("CompletionBundle.check_result has wrong type")
        if type(self.schema_version) is not int or self.schema_version != SCHEMA_VERSION:
            _fail(f"CompletionBundle.schema_version must be integer {SCHEMA_VERSION}")
        _authority_constants(
            profile=self.profile,
            expected_profile=COMPLETION_BUNDLE_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )

        self.completion.require_valid_digest()
        self.telemetry.__post_init__()
        if self.submission is not None:
            self.submission.__post_init__()
        if self.check_result is not None:
            self.check_result.require_valid_digest()

        submission_digest = (
            None if self.submission is None else self.submission.payload_digest
        )
        check_digest = (
            None if self.check_result is None else self.check_result.check_digest
        )
        if (
            self.completion.submission_digest != submission_digest
            or self.completion.telemetry_digest != self.telemetry.payload_digest
            or self.completion.check_result_digest != check_digest
        ):
            _fail("CompletionBundle components differ from the completion")
        if self.telemetry.node_envelope_digest != self.completion.node_envelope_digest:
            _fail("CompletionBundle telemetry differs from the completion envelope")
        if self.telemetry.submission_digest != submission_digest:
            _fail("CompletionBundle telemetry differs from its submission")
        if self.submission is None:
            if self.check_result is not None:
                _fail("CompletionBundle checker requires a submission")
        else:
            if self.submission.node_envelope_digest != self.completion.node_envelope_digest:
                _fail("CompletionBundle submission differs from the completion envelope")
            if self.telemetry.worker_identity_digest != self.submission.worker_identity_digest:
                _fail("CompletionBundle telemetry and submission workers differ")
        if self.check_result is not None:
            assert self.submission is not None
            if (
                self.check_result.action_digest != self.completion.action_digest
                or self.check_result.node_envelope_digest
                != self.completion.node_envelope_digest
                or self.check_result.submission_digest != submission_digest
            ):
                _fail("CompletionBundle checker differs from the completion")

    @classmethod
    def bind(
        cls,
        work_bundle: WorkBundle,
        attempt: CheckedResearchAttempt,
    ) -> "CompletionBundle":
        if type(work_bundle) is not WorkBundle:
            _fail("completion work bundle has wrong type")
        if type(attempt) is not CheckedResearchAttempt:
            _fail("completion attempt has wrong type")
        work_bundle.__post_init__()
        attempt.__post_init__()
        completion = ResearchWorkCompletion.bind(work_bundle.work_order, attempt)
        result = cls(
            completion=completion,
            submission=attempt.submission,
            telemetry=attempt.telemetry,
            check_result=attempt.check_result,
        )
        result.checked_attempt(work_bundle)
        return result

    def checked_attempt(self, work_bundle: WorkBundle) -> CheckedResearchAttempt:
        """Reconstruct and fully cross-check the authority-inert attempt."""

        if type(work_bundle) is not WorkBundle:
            _fail("completion work bundle has wrong type")
        self.__post_init__()
        work_bundle.__post_init__()
        if self.completion.work_digest != work_bundle.work_order.work_digest:
            _fail("CompletionBundle is for another work bundle")
        try:
            attempt = CheckedResearchAttempt(
                work_bundle.action,
                self.submission,
                self.telemetry,
                self.check_result,
            )
            self.completion.require_for(work_bundle.work_order, attempt)
        except DistributedWireError:
            raise
        except (TypeError, ValueError) as exc:
            raise DistributedWireError(
                "CompletionBundle does not reconstruct its checked attempt"
            ) from exc
        return attempt

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority_effect": self.authority_effect,
            "authoritative_status_created": self.authoritative_status_created,
            "check_result": (
                None if self.check_result is None else self.check_result.to_dict()
            ),
            "closure_created": self.closure_created,
            "completion": self.completion.to_dict(),
            "profile": self.profile,
            "schema_version": self.schema_version,
            "submission": None if self.submission is None else self.submission.to_dict(),
            "telemetry": self.telemetry.to_dict(),
        }

    def to_bytes(self) -> bytes:
        return _encode_canonical_object(
            self.to_dict(),
            label="CompletionBundle",
            maximum=MAX_COMPLETION_BUNDLE_BYTES,
        )

    @classmethod
    def from_bytes(
        cls,
        payload: bytes,
        work_bundle: WorkBundle,
    ) -> "CompletionBundle":
        """Decode only when the originating work is available for full checking."""

        if type(work_bundle) is not WorkBundle:
            _fail("completion work bundle has wrong type")
        raw = _exact_object(
            _decode_canonical_object(
                payload,
                label="CompletionBundle",
                maximum=MAX_COMPLETION_BUNDLE_BYTES,
            ),
            cls._FIELDS,
            "CompletionBundle",
        )
        submission = raw["submission"]
        check_result = raw["check_result"]
        if submission is not None and type(submission) is not dict:
            _fail("CompletionBundle.submission must be an object or null")
        if check_result is not None and type(check_result) is not dict:
            _fail("CompletionBundle.check_result must be an object or null")
        try:
            result = cls(
                completion=ResearchWorkCompletion.from_dict(raw["completion"]),
                submission=(
                    None
                    if submission is None
                    else ResearchSubmission.from_dict(submission)
                ),
                telemetry=ResearchNodeTelemetry.from_dict(raw["telemetry"]),
                check_result=(
                    None
                    if check_result is None
                    else ResearchCheckResult.from_dict(check_result)
                ),
                schema_version=raw["schema_version"],
                profile=raw["profile"],
                authority_effect=raw["authority_effect"],
                closure_created=raw["closure_created"],
                authoritative_status_created=raw["authoritative_status_created"],
            )
            result.checked_attempt(work_bundle)
            return result
        except DistributedWireError:
            raise
        except (TypeError, ValueError) as exc:
            raise DistributedWireError(
                "CompletionBundle has invalid nested material"
            ) from exc


__all__ = [
    "COMPLETION_BUNDLE_PROFILE",
    "MAX_COMPLETION_BUNDLE_BYTES",
    "MAX_INPUT_BLOB_BYTES",
    "MAX_TOTAL_INPUT_BYTES",
    "MAX_WORK_BUNDLE_BYTES",
    "WORK_BUNDLE_PROFILE",
    "CompletionBundle",
    "DistributedWireError",
    "InputBlobManifestEntry",
    "WorkBundle",
]
