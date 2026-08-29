"""Canonical configuration identities for a private static worker fleet.

This module is intentionally deployment-mechanism agnostic.  It records the
public, immutable material that an operator must pin before a private
multi-host canary: one HTTPS coordinator endpoint, one coordinator build/
authority identity, explicit broker and object-service configuration
identities, an exact campaign scope, and a fixed set of certificate-bound
worker enrollments.  Bearer tokens and private keys are deliberately absent.

The records do not enroll workers dynamically and do not grant mathematical
authority.  They are suitable inputs to an operator-specific launcher or
secret distributor while the research journal remains single-writer.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, ClassVar
import urllib.parse

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest

from .distributed_wire import _decode_canonical_object


STATIC_COORDINATOR_ENDPOINT_PROFILE = (
    "proofgraph.research.static-coordinator-endpoint/1"
)
STATIC_WORKER_ENROLLMENT_PROFILE = (
    "proofgraph.research.static-worker-enrollment/1"
)
STATIC_DISTRIBUTED_TOPOLOGY_PROFILE = (
    "proofgraph.research.static-distributed-topology/1"
)

DISTRIBUTED_PRINCIPAL_PATTERN = (
    r"\A[a-zA-Z0-9][a-zA-Z0-9_.@+-]{0,62}\Z"
)
_IDENTIFIER = re.compile(DISTRIBUTED_PRINCIPAL_PATTERN)
_MAX_ORIGIN_BYTES = 2048
_MAX_WORKERS = 256
_MAX_CAMPAIGNS = 256
_MAX_CAPABILITIES_PER_WORKER = 4096
MAX_STATIC_DISTRIBUTED_TOPOLOGY_BYTES = 1024 * 1024


class StaticDistributedConfigurationError(ValueError):
    """A secret-free private-fleet configuration is ambiguous or unsafe."""


def _identifier(value: object, label: str) -> str:
    if type(value) is not str or _IDENTIFIER.fullmatch(value) is None:
        raise StaticDistributedConfigurationError(f"{label} is not a bounded ID")
    return value


def _digest(value: object, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise StaticDistributedConfigurationError(
            f"{label} is not a canonical digest"
        ) from exc


def _https_origin(value: object) -> str:
    if (
        type(value) is not str
        or not value
        or value.strip() != value
        or len(value.encode("utf-8")) > _MAX_ORIGIN_BYTES
    ):
        raise StaticDistributedConfigurationError(
            "coordinator endpoint origin is invalid"
        )
    try:
        parsed = urllib.parse.urlsplit(value)
        port = parsed.port
        hostname = parsed.hostname
        if hostname is None:
            raise ValueError("origin has no hostname")
        hostname.encode("ascii")
    except (UnicodeError, ValueError) as exc:
        raise StaticDistributedConfigurationError(
            "coordinator endpoint origin is invalid"
        ) from exc
    if (
        parsed.scheme != "https"
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path != ""
        or parsed.query
        or parsed.fragment
        or parsed.netloc != parsed.netloc.lower()
        or (port is not None and not 1 <= port <= 65535)
    ):
        raise StaticDistributedConfigurationError(
            "static remote coordinator endpoint must be one canonical HTTPS origin"
        )
    return value


def _capabilities(value: object) -> tuple[tuple[str, str], ...]:
    if (
        type(value) is not tuple
        or not 1 <= len(value) <= _MAX_CAPABILITIES_PER_WORKER
    ):
        raise StaticDistributedConfigurationError(
            "worker capabilities are empty or unbounded"
        )
    normalized: list[tuple[str, str]] = []
    for item in value:
        if type(item) is not tuple or len(item) != 2:
            raise StaticDistributedConfigurationError(
                "worker capability has wrong shape"
            )
        normalized.append(
            (
                _digest(item[0], "worker identity"),
                _digest(item[1], "checker identity"),
            )
        )
    result = tuple(normalized)
    if result != tuple(sorted(set(result))):
        raise StaticDistributedConfigurationError(
            "worker capabilities must be sorted and unique"
        )
    return result


def _exact(
    value: object,
    fields: frozenset[str],
    label: str,
) -> dict[str, Any]:
    if (
        type(value) is not dict
        or frozenset(value) != fields
        or any(type(key) is not str for key in value)
    ):
        raise StaticDistributedConfigurationError(f"{label} has inexact fields")
    return value


@dataclass(frozen=True, slots=True, kw_only=True)
class StaticCoordinatorEndpoint:
    """One pinned HTTPS origin and its public service identity."""

    coordinator_id: str
    base_url: str
    coordinator_identity_digest: str
    server_certificate_digest: str
    profile: str = STATIC_COORDINATOR_ENDPOINT_PROFILE

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "base_url",
            "coordinator_id",
            "coordinator_identity_digest",
            "profile",
            "server_certificate_digest",
        }
    )

    def __post_init__(self) -> None:
        _identifier(self.coordinator_id, "coordinator ID")
        _https_origin(self.base_url)
        _digest(self.coordinator_identity_digest, "coordinator identity")
        _digest(self.server_certificate_digest, "server certificate")
        if self.profile != STATIC_COORDINATOR_ENDPOINT_PROFILE:
            raise StaticDistributedConfigurationError(
                "coordinator endpoint profile is invalid"
            )

    def to_dict(self) -> dict[str, str]:
        self.__post_init__()
        return {
            "base_url": self.base_url,
            "coordinator_id": self.coordinator_id,
            "coordinator_identity_digest": self.coordinator_identity_digest,
            "profile": self.profile,
            "server_certificate_digest": self.server_certificate_digest,
        }

    @property
    def endpoint_digest(self) -> str:
        return sha256_digest(canonical_json_bytes(self.to_dict()))

    @classmethod
    def from_dict(cls, value: object) -> "StaticCoordinatorEndpoint":
        raw = _exact(value, cls._FIELDS, "coordinator endpoint")
        return cls(
            coordinator_id=raw["coordinator_id"],  # type: ignore[arg-type]
            base_url=raw["base_url"],  # type: ignore[arg-type]
            coordinator_identity_digest=raw[  # type: ignore[arg-type]
                "coordinator_identity_digest"
            ],
            server_certificate_digest=raw[  # type: ignore[arg-type]
                "server_certificate_digest"
            ],
            profile=raw["profile"],  # type: ignore[arg-type]
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class StaticWorkerEnrollment:
    """Public allowlist material for one pre-enrolled managed worker."""

    principal_id: str
    bootstrap_manifest_digest: str
    client_certificate_digest: str
    capabilities: tuple[tuple[str, str], ...]
    profile: str = STATIC_WORKER_ENROLLMENT_PROFILE

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "bootstrap_manifest_digest",
            "capabilities",
            "client_certificate_digest",
            "principal_id",
            "profile",
        }
    )

    def __post_init__(self) -> None:
        _identifier(self.principal_id, "principal ID")
        _digest(self.bootstrap_manifest_digest, "bootstrap manifest")
        _digest(self.client_certificate_digest, "client certificate")
        _capabilities(self.capabilities)
        if self.profile != STATIC_WORKER_ENROLLMENT_PROFILE:
            raise StaticDistributedConfigurationError(
                "worker enrollment profile is invalid"
            )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "bootstrap_manifest_digest": self.bootstrap_manifest_digest,
            "capabilities": [
                {
                    "checker_identity_digest": checker,
                    "worker_identity_digest": worker,
                }
                for worker, checker in self.capabilities
            ],
            "client_certificate_digest": self.client_certificate_digest,
            "principal_id": self.principal_id,
            "profile": self.profile,
        }

    @property
    def enrollment_digest(self) -> str:
        return sha256_digest(canonical_json_bytes(self.to_dict()))

    @classmethod
    def from_dict(cls, value: object) -> "StaticWorkerEnrollment":
        raw = _exact(value, cls._FIELDS, "worker enrollment")
        capabilities = raw["capabilities"]
        if type(capabilities) is not list:
            raise StaticDistributedConfigurationError(
                "worker enrollment capabilities are not an array"
            )
        pairs: list[tuple[str, str]] = []
        for item in capabilities:
            pair = _exact(
                item,
                frozenset(
                    {
                        "checker_identity_digest",
                        "worker_identity_digest",
                    }
                ),
                "worker enrollment capability",
            )
            pairs.append(
                (
                    pair["worker_identity_digest"],  # type: ignore[arg-type]
                    pair["checker_identity_digest"],  # type: ignore[arg-type]
                )
            )
        return cls(
            principal_id=raw["principal_id"],  # type: ignore[arg-type]
            bootstrap_manifest_digest=raw[  # type: ignore[arg-type]
                "bootstrap_manifest_digest"
            ],
            client_certificate_digest=raw[  # type: ignore[arg-type]
                "client_certificate_digest"
            ],
            capabilities=tuple(pairs),
            profile=raw["profile"],  # type: ignore[arg-type]
        )

    def authorize(self, bearer_token: str):  # type: ignore[no-untyped-def]
        """Bind separately supplied secret material to this public enrollment."""

        self.__post_init__()
        # Import lazily so distributed_http can consume the enrollment type
        # without creating a module import cycle.
        from .distributed_http import DistributedWorkerPrincipal

        return DistributedWorkerPrincipal(
            principal_id=self.principal_id,
            bearer_token=bearer_token,
            bootstrap_manifest_digest=self.bootstrap_manifest_digest,
            capabilities=self.capabilities,
            client_certificate_digest=self.client_certificate_digest,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class StaticDistributedTopology:
    """Secret-free identity of one single-coordinator private canary."""

    coordinator: StaticCoordinatorEndpoint
    broker_backend_identity_digest: str
    object_service_identity_digest: str
    campaign_digests: tuple[str, ...]
    workers: tuple[StaticWorkerEnrollment, ...]
    profile: str = STATIC_DISTRIBUTED_TOPOLOGY_PROFILE
    authority_effect: str = "none"

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority_effect",
            "broker_backend_identity_digest",
            "campaign_digests",
            "coordinator",
            "object_service_identity_digest",
            "profile",
            "workers",
        }
    )

    def __post_init__(self) -> None:
        if type(self.coordinator) is not StaticCoordinatorEndpoint:
            raise StaticDistributedConfigurationError(
                "topology coordinator has wrong type"
            )
        self.coordinator.__post_init__()
        _digest(self.broker_backend_identity_digest, "broker backend identity")
        _digest(self.object_service_identity_digest, "object service identity")
        if (
            type(self.campaign_digests) is not tuple
            or not 1 <= len(self.campaign_digests) <= _MAX_CAMPAIGNS
        ):
            raise StaticDistributedConfigurationError(
                "topology campaign scope is empty or unbounded"
            )
        campaigns = tuple(
            _digest(item, "campaign scope") for item in self.campaign_digests
        )
        if campaigns != tuple(sorted(set(campaigns))):
            raise StaticDistributedConfigurationError(
                "topology campaign scope must be sorted and unique"
            )
        if (
            type(self.workers) is not tuple
            or not 1 <= len(self.workers) <= _MAX_WORKERS
            or any(type(item) is not StaticWorkerEnrollment for item in self.workers)
        ):
            raise StaticDistributedConfigurationError(
                "topology workers are empty, unbounded, or malformed"
            )
        for worker in self.workers:
            worker.__post_init__()
        principals = tuple(item.principal_id for item in self.workers)
        certificates = tuple(item.client_certificate_digest for item in self.workers)
        if principals != tuple(sorted(principals)) or len(set(principals)) != len(
            principals
        ):
            raise StaticDistributedConfigurationError(
                "topology workers must be principal-sorted and unique"
            )
        if len(set(certificates)) != len(certificates):
            raise StaticDistributedConfigurationError(
                "one client certificate cannot identify multiple workers"
            )
        if (
            self.profile != STATIC_DISTRIBUTED_TOPOLOGY_PROFILE
            or self.authority_effect != "none"
        ):
            raise StaticDistributedConfigurationError(
                "topology operational constants are invalid"
            )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority_effect": self.authority_effect,
            "broker_backend_identity_digest": self.broker_backend_identity_digest,
            "campaign_digests": list(self.campaign_digests),
            "coordinator": self.coordinator.to_dict(),
            "object_service_identity_digest": self.object_service_identity_digest,
            "profile": self.profile,
            "workers": [item.to_dict() for item in self.workers],
        }

    def to_bytes(self) -> bytes:
        payload = canonical_json_bytes(self.to_dict())
        if len(payload) > MAX_STATIC_DISTRIBUTED_TOPOLOGY_BYTES:
            raise StaticDistributedConfigurationError(
                "static distributed topology exceeds its byte cap"
            )
        return payload

    @classmethod
    def from_bytes(cls, payload: bytes) -> "StaticDistributedTopology":
        try:
            raw = _exact(
                _decode_canonical_object(
                    payload,
                    label="static distributed topology",
                    maximum=MAX_STATIC_DISTRIBUTED_TOPOLOGY_BYTES,
                ),
                cls._FIELDS,
                "static distributed topology",
            )
        except (TypeError, ValueError) as exc:
            if type(exc) is StaticDistributedConfigurationError:
                raise
            raise StaticDistributedConfigurationError(
                "static distributed topology is not canonical"
            ) from exc
        campaigns = raw["campaign_digests"]
        workers = raw["workers"]
        if type(campaigns) is not list or type(workers) is not list:
            raise StaticDistributedConfigurationError(
                "static distributed topology arrays are malformed"
            )
        result = cls(
            coordinator=StaticCoordinatorEndpoint.from_dict(raw["coordinator"]),
            broker_backend_identity_digest=raw[  # type: ignore[arg-type]
                "broker_backend_identity_digest"
            ],
            object_service_identity_digest=raw[  # type: ignore[arg-type]
                "object_service_identity_digest"
            ],
            campaign_digests=tuple(campaigns),  # type: ignore[arg-type]
            workers=tuple(StaticWorkerEnrollment.from_dict(item) for item in workers),
            profile=raw["profile"],  # type: ignore[arg-type]
            authority_effect=raw["authority_effect"],  # type: ignore[arg-type]
        )
        if result.to_bytes() != payload:
            raise StaticDistributedConfigurationError(
                "static distributed topology canonical bytes changed"
            )
        return result

    @property
    def topology_digest(self) -> str:
        return sha256_digest(self.to_bytes())


__all__ = [
    "DISTRIBUTED_PRINCIPAL_PATTERN",
    "STATIC_COORDINATOR_ENDPOINT_PROFILE",
    "STATIC_DISTRIBUTED_TOPOLOGY_PROFILE",
    "STATIC_WORKER_ENROLLMENT_PROFILE",
    "MAX_STATIC_DISTRIBUTED_TOPOLOGY_BYTES",
    "StaticCoordinatorEndpoint",
    "StaticDistributedConfigurationError",
    "StaticDistributedTopology",
    "StaticWorkerEnrollment",
]
