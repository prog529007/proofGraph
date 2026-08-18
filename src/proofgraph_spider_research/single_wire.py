"""Strict observations for one in-process graceful-spider search.

The wire object records only the direct output of the existing bounded DFS:
the input identity, budget, visited-node count, termination status, and an
optional positive certificate identity.  In particular, it does not assert
sandboxing, repository withholding, authority, negative evidence, or runtime
provenance.  Those properties either do not hold for this proof-of-concept
boundary or belong to the surrounding research campaign record.

An ``exhausted`` observation remains producer telemetry.  Only a separately
checked certificate can become positive research evidence.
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

from .adaptive_wire import (
    SPIDER_SEARCH_EXHAUSTED,
    SPIDER_SEARCH_FOUND,
    SPIDER_SEARCH_MAX_NODE_LIMIT,
    SPIDER_SEARCH_NODE_LIMIT,
    SPIDER_SEARCH_STATUSES,
)


class InProcessSpiderSearchObservationError(ValueError):
    """An in-process spider-search observation is malformed or unsafe."""


IN_PROCESS_SPIDER_SEARCH_OBSERVATION_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.in-process-spider-search-observation+json"
)
IN_PROCESS_SPIDER_SEARCH_OBSERVATION_SCHEMA: Final[str] = (
    "proofgraph.spiders.research/InProcessSpiderSearchObservation@1"
)
IN_PROCESS_SPIDER_SEARCH_MAX_OBSERVATION_BYTES: Final[int] = 1_024

_OBSERVATION_JSON_LIMITS: Final[CanonicalJSONLimits] = CanonicalJSONLimits(
    max_payload_bytes=IN_PROCESS_SPIDER_SEARCH_MAX_OBSERVATION_BYTES,
    max_depth=2,
    max_integer_digits=7,
)


def _fail(message: str) -> None:
    raise InProcessSpiderSearchObservationError(message)


def _digest(value: object, *, label: str) -> str:
    try:
        return require_digest(value, label=label)
    except SATError as exc:
        raise InProcessSpiderSearchObservationError(str(exc)) from exc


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
        raise InProcessSpiderSearchObservationError(str(exc)) from exc


@dataclass(frozen=True, slots=True, kw_only=True)
class InProcessSpiderSearchObservation:
    """One canonical, bounded DFS outcome with no implied authority.

    ``certificate_payload_digest`` has no JSON ``null`` spelling: the field is
    present exactly for ``status == "found"`` and absent for both inconclusive
    statuses.
    """

    _BASE_FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "instance_payload_digest",
            "node_limit",
            "nodes_visited",
            "schema_version",
            "status",
        }
    )
    _FOUND_FIELDS: ClassVar[frozenset[str]] = frozenset(
        {*_BASE_FIELDS, "certificate_payload_digest"}
    )

    instance_payload_digest: str
    node_limit: int
    nodes_visited: int
    status: str
    certificate_payload_digest: str | None = None
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        try:
            require_schema_version(
                self.schema_version,
                label="InProcessSpiderSearchObservation.schema_version",
            )
        except SATError as exc:
            raise InProcessSpiderSearchObservationError(str(exc)) from exc

        _digest(
            self.instance_payload_digest,
            label="InProcessSpiderSearchObservation.instance_payload_digest",
        )
        _integer(
            self.node_limit,
            label="InProcessSpiderSearchObservation.node_limit",
            minimum=0,
            maximum=SPIDER_SEARCH_MAX_NODE_LIMIT,
        )
        _integer(
            self.nodes_visited,
            label="InProcessSpiderSearchObservation.nodes_visited",
            minimum=0,
            maximum=SPIDER_SEARCH_MAX_NODE_LIMIT,
        )
        if self.nodes_visited > self.node_limit:
            _fail(
                "InProcessSpiderSearchObservation.nodes_visited exceeds "
                "node_limit"
            )
        if type(self.status) is not str or self.status not in SPIDER_SEARCH_STATUSES:
            _fail("InProcessSpiderSearchObservation.status is unsupported")

        if self.status == SPIDER_SEARCH_FOUND:
            if self.nodes_visited == 0:
                _fail("found observation must visit at least one search node")
            if self.certificate_payload_digest is None:
                _fail("found observation must bind a certificate payload digest")
            _digest(
                self.certificate_payload_digest,
                label=(
                    "InProcessSpiderSearchObservation."
                    "certificate_payload_digest"
                ),
            )
            return

        if self.certificate_payload_digest is not None:
            _fail("unsuccessful observation must not bind certificate evidence")
        if (
            self.status == SPIDER_SEARCH_NODE_LIMIT
            and self.nodes_visited != self.node_limit
        ):
            _fail("node_limit observation must visit exactly node_limit nodes")
        if self.status == SPIDER_SEARCH_EXHAUSTED and self.nodes_visited == 0:
            _fail("exhausted observation must visit at least one search node")

    @classmethod
    def from_dict(
        cls,
        value: Mapping[str, Any],
    ) -> "InProcessSpiderSearchObservation":
        if type(value) is not dict:
            _fail("InProcessSpiderSearchObservation must be exactly an object")
        expected_fields = (
            cls._FOUND_FIELDS
            if value.get("status") == SPIDER_SEARCH_FOUND
            else cls._BASE_FIELDS
        )
        try:
            require_exact_keys(
                value,
                expected_fields,
                label="InProcessSpiderSearchObservation",
            )
        except SATError as exc:
            raise InProcessSpiderSearchObservationError(str(exc)) from exc

        certificate_digest: str | None = None
        if "certificate_payload_digest" in value:
            certificate_digest = _digest(
                value["certificate_payload_digest"],
                label=(
                    "InProcessSpiderSearchObservation."
                    "certificate_payload_digest"
                ),
            )
        try:
            return cls(
                schema_version=value["schema_version"],
                instance_payload_digest=value["instance_payload_digest"],
                node_limit=value["node_limit"],
                nodes_visited=value["nodes_visited"],
                status=value["status"],
                certificate_payload_digest=certificate_digest,
            )
        except KeyError as exc:  # Defensive if a forged Mapping bypasses keys.
            raise InProcessSpiderSearchObservationError(
                "InProcessSpiderSearchObservation is missing a required field"
            ) from exc

    @classmethod
    def from_bytes(cls, payload: bytes) -> "InProcessSpiderSearchObservation":
        try:
            value = decode_canonical_object(
                payload,
                label="InProcessSpiderSearchObservation",
                limits=_OBSERVATION_JSON_LIMITS,
            )
        except SATError as exc:
            raise InProcessSpiderSearchObservationError(str(exc)) from exc
        return cls.from_dict(value)

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        result: dict[str, Any] = {
            "instance_payload_digest": self.instance_payload_digest,
            "node_limit": self.node_limit,
            "nodes_visited": self.nodes_visited,
            "schema_version": self.schema_version,
            "status": self.status,
        }
        if self.certificate_payload_digest is not None:
            result["certificate_payload_digest"] = self.certificate_payload_digest
        return result

    def to_bytes(self) -> bytes:
        try:
            return encode_canonical_object(
                self.to_dict(),
                label="InProcessSpiderSearchObservation",
                limits=_OBSERVATION_JSON_LIMITS,
            )
        except SATError as exc:
            raise InProcessSpiderSearchObservationError(str(exc)) from exc

    @property
    def payload_digest(self) -> str:
        try:
            return sha256_digest(self.to_bytes())
        except SATError as exc:  # Defensive: ``to_bytes`` normally wraps first.
            raise InProcessSpiderSearchObservationError(str(exc)) from exc


__all__ = [
    "IN_PROCESS_SPIDER_SEARCH_MAX_OBSERVATION_BYTES",
    "IN_PROCESS_SPIDER_SEARCH_OBSERVATION_MEDIA_TYPE",
    "IN_PROCESS_SPIDER_SEARCH_OBSERVATION_SCHEMA",
    "InProcessSpiderSearchObservation",
    "InProcessSpiderSearchObservationError",
]
