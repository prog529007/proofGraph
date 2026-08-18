"""Strict, authority-inert observations for adaptive spider research.

The observation records only what one repository-withheld search attempt
reported and the exact isolation/configuration identities under which it ran.
Construction never establishes a mathematical claim: bounded failures remain
opaque telemetry, and a ``found`` record still requires separate certificate
checking before it may support a research-graph edge.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, ClassVar, Final

from proofgraph_sat.errors import SATError
from proofgraph_sat.wire import (
    SCHEMA_VERSION,
    CanonicalJSONLimits,
    decode_canonical_object,
    encode_canonical_object,
    require_digest,
    require_exact_int,
    require_exact_keys,
    require_schema_version,
    sha256_digest,
)


class SpiderSearchObservationError(ValueError):
    """An adaptive spider-search observation is malformed or unsafe."""


SPIDER_SEARCH_OBSERVATION_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.spider-search-observation+json"
)
SPIDER_SEARCH_OBSERVATION_SCHEMA: Final[str] = (
    "proofgraph.spiders.research/SpiderSearchObservation@1"
)

SPIDER_SEARCH_FOUND: Final[str] = "found"
SPIDER_SEARCH_NODE_LIMIT: Final[str] = "node_limit"
SPIDER_SEARCH_EXHAUSTED: Final[str] = "exhausted"
SPIDER_SEARCH_STATUSES: Final[frozenset[str]] = frozenset(
    {
        SPIDER_SEARCH_EXHAUSTED,
        SPIDER_SEARCH_FOUND,
        SPIDER_SEARCH_NODE_LIMIT,
    }
)

SPIDER_SEARCH_MAX_NODE_LIMIT: Final[int] = 1_000_000
SPIDER_SEARCH_MAX_OBSERVATION_BYTES: Final[int] = 4_096
SPIDER_SEARCH_ISOLATION_BACKEND: Final[str] = "linux-landlock-seccomp/1"

_OBSERVATION_JSON_LIMITS: Final[CanonicalJSONLimits] = CanonicalJSONLimits(
    max_payload_bytes=SPIDER_SEARCH_MAX_OBSERVATION_BYTES,
    max_depth=2,
    max_integer_digits=7,
)


def _fail(message: str) -> None:
    raise SpiderSearchObservationError(message)


def _exact_string(value: object, expected: str, *, label: str) -> str:
    if type(value) is not str or value != expected:
        _fail(f"{label} must equal {expected!r}")
    return value


def _exact_bool(value: object, expected: bool, *, label: str) -> bool:
    if type(value) is not bool or value is not expected:
        _fail(f"{label} must be exact boolean {str(expected).lower()}")
    return value


def _digest(value: object, *, label: str) -> str:
    try:
        return require_digest(value, label=label)
    except SATError as exc:
        raise SpiderSearchObservationError(str(exc)) from exc


def _integer(
    value: object,
    *,
    label: str,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    try:
        return require_exact_int(
            value,
            label=label,
            minimum=minimum,
            maximum=maximum,
        )
    except SATError as exc:
        raise SpiderSearchObservationError(str(exc)) from exc


@dataclass(frozen=True, slots=True, kw_only=True)
class SpiderSearchObservation:
    """One exact bounded-search outcome with permanently zero authority.

    ``certificate_payload_digest`` is omitted from the canonical wire object
    unless ``status == "found"``.  In particular, JSON ``null`` is not an
    alternate spelling for an unsuccessful attempt.
    """

    _BASE_FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "ambient_runtime_content_frozen",
            "authority_effect",
            "execution_policy_digest",
            "executor_authority_digest",
            "instance_payload_digest",
            "isolation_backend",
            "negative_evidence_created",
            "node_limit",
            "nodes_visited",
            "producer_source_digest",
            "production_isolation_receipt_created",
            "python_executable_digest",
            "raw_exit_code",
            "raw_exit_status",
            "repository_contents_withheld",
            "schema_version",
            "status",
            "worker_identity_digest",
        }
    )
    _FOUND_FIELDS: ClassVar[frozenset[str]] = frozenset(
        {*_BASE_FIELDS, "certificate_payload_digest"}
    )

    instance_payload_digest: str
    node_limit: int
    nodes_visited: int
    status: str
    producer_source_digest: str
    python_executable_digest: str
    executor_authority_digest: str
    execution_policy_digest: str
    worker_identity_digest: str
    raw_exit_status: str
    raw_exit_code: int
    certificate_payload_digest: str | None = None
    isolation_backend: str = SPIDER_SEARCH_ISOLATION_BACKEND
    authority_effect: str = "none"
    negative_evidence_created: bool = False
    repository_contents_withheld: bool = True
    ambient_runtime_content_frozen: bool = False
    production_isolation_receipt_created: bool = False
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        try:
            require_schema_version(
                self.schema_version,
                label="SpiderSearchObservation.schema_version",
            )
        except SATError as exc:
            raise SpiderSearchObservationError(str(exc)) from exc

        for field_name in (
            "instance_payload_digest",
            "producer_source_digest",
            "python_executable_digest",
            "executor_authority_digest",
            "execution_policy_digest",
            "worker_identity_digest",
        ):
            _digest(
                getattr(self, field_name),
                label=f"SpiderSearchObservation.{field_name}",
            )

        _integer(
            self.node_limit,
            label="SpiderSearchObservation.node_limit",
            minimum=1,
            maximum=SPIDER_SEARCH_MAX_NODE_LIMIT,
        )
        _integer(
            self.nodes_visited,
            label="SpiderSearchObservation.nodes_visited",
            minimum=0,
            maximum=SPIDER_SEARCH_MAX_NODE_LIMIT,
        )
        if self.nodes_visited > self.node_limit:
            _fail("SpiderSearchObservation.nodes_visited exceeds node_limit")

        if type(self.status) is not str or self.status not in SPIDER_SEARCH_STATUSES:
            _fail("SpiderSearchObservation.status is unsupported")

        _exact_string(
            self.isolation_backend,
            SPIDER_SEARCH_ISOLATION_BACKEND,
            label="SpiderSearchObservation.isolation_backend",
        )
        _exact_string(
            self.authority_effect,
            "none",
            label="SpiderSearchObservation.authority_effect",
        )
        _exact_bool(
            self.negative_evidence_created,
            False,
            label="SpiderSearchObservation.negative_evidence_created",
        )
        _exact_bool(
            self.repository_contents_withheld,
            True,
            label="SpiderSearchObservation.repository_contents_withheld",
        )
        _exact_bool(
            self.ambient_runtime_content_frozen,
            False,
            label="SpiderSearchObservation.ambient_runtime_content_frozen",
        )
        _exact_bool(
            self.production_isolation_receipt_created,
            False,
            label=(
                "SpiderSearchObservation.production_isolation_receipt_created"
            ),
        )

        if self.status == SPIDER_SEARCH_FOUND:
            if self.certificate_payload_digest is None:
                _fail("found observation must bind a certificate payload digest")
            _digest(
                self.certificate_payload_digest,
                label="SpiderSearchObservation.certificate_payload_digest",
            )
            _exact_string(
                self.raw_exit_status,
                "succeeded",
                label="SpiderSearchObservation.raw_exit_status",
            )
            if type(self.raw_exit_code) is not int or self.raw_exit_code != 0:
                _fail("found observation raw_exit_code must be exact integer 0")
        else:
            if self.certificate_payload_digest is not None:
                _fail("unsuccessful observation must not bind certificate evidence")
            _exact_string(
                self.raw_exit_status,
                "failed",
                label="SpiderSearchObservation.raw_exit_status",
            )
            if type(self.raw_exit_code) is not int or self.raw_exit_code != 2:
                _fail(
                    "unsuccessful observation raw_exit_code must be exact integer 2"
                )
            if (
                self.status == SPIDER_SEARCH_NODE_LIMIT
                and self.nodes_visited != self.node_limit
            ):
                _fail("node_limit observation must visit exactly node_limit nodes")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SpiderSearchObservation":
        if type(value) is not dict:
            _fail("SpiderSearchObservation must be exactly an object")
        raw_status = value.get("status")
        expected_fields = (
            cls._FOUND_FIELDS
            if raw_status == SPIDER_SEARCH_FOUND
            else cls._BASE_FIELDS
        )
        try:
            require_exact_keys(value, expected_fields, label="SpiderSearchObservation")
        except SATError as exc:
            raise SpiderSearchObservationError(str(exc)) from exc

        certificate_digest: str | None = None
        if "certificate_payload_digest" in value:
            certificate_digest = _digest(
                value["certificate_payload_digest"],
                label="SpiderSearchObservation.certificate_payload_digest",
            )

        try:
            return cls(
                schema_version=value["schema_version"],
                instance_payload_digest=value["instance_payload_digest"],
                node_limit=value["node_limit"],
                nodes_visited=value["nodes_visited"],
                status=value["status"],
                certificate_payload_digest=certificate_digest,
                producer_source_digest=value["producer_source_digest"],
                python_executable_digest=value["python_executable_digest"],
                executor_authority_digest=value["executor_authority_digest"],
                execution_policy_digest=value["execution_policy_digest"],
                worker_identity_digest=value["worker_identity_digest"],
                raw_exit_status=value["raw_exit_status"],
                raw_exit_code=value["raw_exit_code"],
                isolation_backend=value["isolation_backend"],
                authority_effect=value["authority_effect"],
                negative_evidence_created=value["negative_evidence_created"],
                repository_contents_withheld=value[
                    "repository_contents_withheld"
                ],
                ambient_runtime_content_frozen=value[
                    "ambient_runtime_content_frozen"
                ],
                production_isolation_receipt_created=value[
                    "production_isolation_receipt_created"
                ],
            )
        except KeyError as exc:  # Defensive if a forged Mapping bypasses exact keys.
            raise SpiderSearchObservationError(
                "SpiderSearchObservation is missing a required field"
            ) from exc

    @classmethod
    def from_bytes(cls, payload: bytes) -> "SpiderSearchObservation":
        try:
            value = decode_canonical_object(
                payload,
                label="SpiderSearchObservation",
                limits=_OBSERVATION_JSON_LIMITS,
            )
        except SATError as exc:
            raise SpiderSearchObservationError(str(exc)) from exc
        return cls.from_dict(value)

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        result: dict[str, Any] = {
            "ambient_runtime_content_frozen": self.ambient_runtime_content_frozen,
            "authority_effect": self.authority_effect,
            "execution_policy_digest": self.execution_policy_digest,
            "executor_authority_digest": self.executor_authority_digest,
            "instance_payload_digest": self.instance_payload_digest,
            "isolation_backend": self.isolation_backend,
            "negative_evidence_created": self.negative_evidence_created,
            "node_limit": self.node_limit,
            "nodes_visited": self.nodes_visited,
            "producer_source_digest": self.producer_source_digest,
            "production_isolation_receipt_created": (
                self.production_isolation_receipt_created
            ),
            "python_executable_digest": self.python_executable_digest,
            "raw_exit_code": self.raw_exit_code,
            "raw_exit_status": self.raw_exit_status,
            "repository_contents_withheld": self.repository_contents_withheld,
            "schema_version": self.schema_version,
            "status": self.status,
            "worker_identity_digest": self.worker_identity_digest,
        }
        if self.certificate_payload_digest is not None:
            result["certificate_payload_digest"] = self.certificate_payload_digest
        return result

    def to_bytes(self) -> bytes:
        try:
            return encode_canonical_object(
                self.to_dict(),
                label="SpiderSearchObservation",
                limits=_OBSERVATION_JSON_LIMITS,
            )
        except SATError as exc:
            raise SpiderSearchObservationError(str(exc)) from exc

    @property
    def payload_digest(self) -> str:
        try:
            return sha256_digest(self.to_bytes())
        except SATError as exc:  # Defensive: ``to_bytes`` normally wraps first.
            raise SpiderSearchObservationError(str(exc)) from exc


__all__ = [
    "SPIDER_SEARCH_EXHAUSTED",
    "SPIDER_SEARCH_FOUND",
    "SPIDER_SEARCH_ISOLATION_BACKEND",
    "SPIDER_SEARCH_MAX_NODE_LIMIT",
    "SPIDER_SEARCH_MAX_OBSERVATION_BYTES",
    "SPIDER_SEARCH_NODE_LIMIT",
    "SPIDER_SEARCH_OBSERVATION_MEDIA_TYPE",
    "SPIDER_SEARCH_OBSERVATION_SCHEMA",
    "SPIDER_SEARCH_STATUSES",
    "SpiderSearchObservation",
    "SpiderSearchObservationError",
]
