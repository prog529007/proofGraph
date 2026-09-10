"""Secret-free deployment identities and external adaptive-worker assembly.

Adaptive child campaigns are created while an exploration runs, so a network
deployment cannot freeze a campaign inventory.  These records instead pin the
one HTTPS coordinator, the exploration and coordinator policy, the approved
worker/checker routes, the absolute run window, and public backend identities.
Per-host and per-worker records extend that digest chain without serializing
filesystem paths, bearer credentials, private keys, or journal handles.

The runtime factory is deliberately worker-only.  An owner injects installed
host/runtime identity assertions, TLS files, a bearer credential, an already
constructed attempt executor and cache, and a private spool root.  The result
uses the existing certificate-pinned HTTP client and activation/drain-aware
worker agent; it never receives a coordinator, broker, journal, or authority
object.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
import re
import ssl
import stat
import time
from typing import Any, ClassVar

from proofgraph.canonical import (
    SCHEMA_VERSION,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from proofgraph.research import NO_AUTHORITY
from proofgraph.storage import ContentAddressedStore

from .campaign import ResearchAttemptExecutor
from .distributed_control import JoinWorkerCommand
from .distributed_http import DistributedHTTPClient, create_mtls_client_context
from .distributed_static import (
    DISTRIBUTED_PRINCIPAL_PATTERN,
    StaticCoordinatorEndpoint,
)
from .distributed_wire import DistributedWireError, _decode_canonical_object
from .distributed_worker import (
    DistributedWorkerAgent,
    DistributedWorkerRun,
)
from .network_routing import MAX_NETWORK_EXECUTION_PROFILES


ADAPTIVE_NETWORK_DEPLOYMENT_PROFILE = (
    "proofgraph.research.adaptive-network-deployment/1"
)
ADAPTIVE_NETWORK_MULTI_DEPLOYMENT_PROFILE = (
    "proofgraph.research.adaptive-network-deployment/2"
)
ADAPTIVE_NETWORK_HOST_PROFILE = "proofgraph.research.adaptive-network-host/1"
ADAPTIVE_NETWORK_WORKER_BOOTSTRAP_PROFILE = (
    "proofgraph.research.adaptive-network-worker-bootstrap/1"
)

MAX_ADAPTIVE_NETWORK_RECORD_BYTES = 256 * 1024
MAX_ADAPTIVE_NETWORK_WINDOW_MS = 30 * 24 * 60 * 60 * 1_000
MAX_ADAPTIVE_NETWORK_TLS_FILE_BYTES = 4 * 1024 * 1024

_MAX_TIMESTAMP = (1 << 63) - 1
_IDENTIFIER = re.compile(DISTRIBUTED_PRINCIPAL_PATTERN)


class AdaptiveNetworkConfigurationError(ValueError):
    """An adaptive network identity or worker binding is unsafe."""


def _digest(value: object, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise AdaptiveNetworkConfigurationError(
            f"{label} is not a canonical digest"
        ) from exc


def _identifier(value: object, label: str) -> str:
    if type(value) is not str or _IDENTIFIER.fullmatch(value) is None:
        raise AdaptiveNetworkConfigurationError(f"{label} is not a bounded ID")
    return value


def _timestamp(value: object, label: str) -> int:
    if type(value) is not int or not 0 <= value <= _MAX_TIMESTAMP:
        raise AdaptiveNetworkConfigurationError(f"{label} is outside its bound")
    return value


def _authority_constants(
    *,
    schema_version: object,
    profile: object,
    expected_profile: str,
    authority_effect: object,
    closure_created: object,
    authoritative_status_created: object,
    operational_only: object,
) -> None:
    if type(schema_version) is not int or schema_version != SCHEMA_VERSION:
        raise AdaptiveNetworkConfigurationError(
            "adaptive network schema version changed"
        )
    if profile != expected_profile:
        raise AdaptiveNetworkConfigurationError("adaptive network profile changed")
    if (
        authority_effect != NO_AUTHORITY
        or type(closure_created) is not bool
        or closure_created
        or type(authoritative_status_created) is not bool
        or authoritative_status_created
        or type(operational_only) is not bool
        or not operational_only
    ):
        raise AdaptiveNetworkConfigurationError(
            "adaptive network records cannot create mathematical authority"
        )


def _exact_record(
    payload: bytes,
    *,
    fields: frozenset[str],
    label: str,
) -> dict[str, Any]:
    try:
        raw = _decode_canonical_object(
            payload,
            label=label,
            maximum=MAX_ADAPTIVE_NETWORK_RECORD_BYTES,
        )
    except (DistributedWireError, TypeError, ValueError) as exc:
        raise AdaptiveNetworkConfigurationError(
            f"{label} is not strict canonical JSON"
        ) from exc
    if frozenset(raw) != fields or any(type(key) is not str for key in raw):
        raise AdaptiveNetworkConfigurationError(f"{label} has inexact fields")
    return raw


def _record_bytes(value: dict[str, object], label: str) -> bytes:
    payload = canonical_json_bytes(value)
    if not 0 < len(payload) <= MAX_ADAPTIVE_NETWORK_RECORD_BYTES:
        raise AdaptiveNetworkConfigurationError(f"{label} exceeds its byte cap")
    return payload


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveNetworkDeployment:
    """One adaptive exploration's fixed network and backend identity.

    Campaign digests are intentionally absent: child campaigns are discovered
    and registered during the exploration under the pinned coordinator policy.
    """

    coordinator: StaticCoordinatorEndpoint
    exploration_digest: str
    coordinator_policy_digest: str
    worker_identity_digest: str
    checker_identity_digest: str
    broker_backend_identity_digest: str
    object_service_identity_digest: str
    created_at_unix_ms: int
    deadline_unix_ms: int
    schema_version: int = SCHEMA_VERSION
    profile: str = ADAPTIVE_NETWORK_DEPLOYMENT_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    operational_only: bool = True
    additional_routes: tuple[tuple[str, str], ...] = ()

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority_effect",
            "authoritative_status_created",
            "broker_backend_identity_digest",
            "checker_identity_digest",
            "closure_created",
            "coordinator",
            "coordinator_policy_digest",
            "created_at_unix_ms",
            "deadline_unix_ms",
            "exploration_digest",
            "object_service_identity_digest",
            "operational_only",
            "profile",
            "schema_version",
            "worker_identity_digest",
        }
    )

    def __post_init__(self) -> None:
        if type(self.coordinator) is not StaticCoordinatorEndpoint:
            raise AdaptiveNetworkConfigurationError(
                "adaptive network coordinator has the wrong type"
            )
        try:
            self.coordinator.__post_init__()
        except (TypeError, ValueError) as exc:
            raise AdaptiveNetworkConfigurationError(
                "adaptive network coordinator is invalid"
            ) from exc
        _digest(self.exploration_digest, "adaptive exploration")
        _digest(self.coordinator_policy_digest, "adaptive coordinator policy")
        _digest(self.worker_identity_digest, "adaptive worker identity")
        _digest(self.checker_identity_digest, "adaptive checker identity")
        if type(self.additional_routes) is not tuple or len(self.additional_routes) >= MAX_NETWORK_EXECUTION_PROFILES:
            raise AdaptiveNetworkConfigurationError("deployment execution routes exceed their bound")
        for route in self.additional_routes:
            if type(route) is not tuple or len(route) != 2:
                raise AdaptiveNetworkConfigurationError("deployment execution route is malformed")
            _digest(route[0], "additional worker identity")
            _digest(route[1], "additional checker identity")
        if self.additional_routes != tuple(sorted(set(self.additional_routes))):
            raise AdaptiveNetworkConfigurationError("additional routes must be sorted and unique")
        if (len({item[0] for item in self.routes}) != len(self.routes)
            or len({item[1] for item in self.routes}) != len(self.routes)):
            raise AdaptiveNetworkConfigurationError("deployment routes must have distinct worker and checker identities")
        _digest(self.broker_backend_identity_digest, "broker backend identity")
        _digest(self.object_service_identity_digest, "object service identity")
        created = _timestamp(self.created_at_unix_ms, "deployment creation time")
        deadline = _timestamp(self.deadline_unix_ms, "deployment deadline")
        if deadline <= created:
            raise AdaptiveNetworkConfigurationError(
                "adaptive network deadline must follow deployment creation"
            )
        if deadline - created > MAX_ADAPTIVE_NETWORK_WINDOW_MS:
            raise AdaptiveNetworkConfigurationError(
                "adaptive network window exceeds its bound"
            )
        _authority_constants(
            schema_version=self.schema_version,
            profile=self.profile,
            expected_profile=(ADAPTIVE_NETWORK_MULTI_DEPLOYMENT_PROFILE if self.additional_routes
                              else ADAPTIVE_NETWORK_DEPLOYMENT_PROFILE),
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
            operational_only=self.operational_only,
        )

    @property
    def route(self) -> tuple[str, str]:
        return (self.worker_identity_digest, self.checker_identity_digest)

    @property
    def routes(self) -> tuple[tuple[str, str], ...]:
        return (self.route, *self.additional_routes)

    def to_dict(self) -> dict[str, object]:
        self.__post_init__()
        result = {
            "authority_effect": self.authority_effect,
            "authoritative_status_created": self.authoritative_status_created,
            "broker_backend_identity_digest": self.broker_backend_identity_digest,
            "checker_identity_digest": self.checker_identity_digest,
            "closure_created": self.closure_created,
            "coordinator": self.coordinator.to_dict(),
            "coordinator_policy_digest": self.coordinator_policy_digest,
            "created_at_unix_ms": self.created_at_unix_ms,
            "deadline_unix_ms": self.deadline_unix_ms,
            "exploration_digest": self.exploration_digest,
            "object_service_identity_digest": self.object_service_identity_digest,
            "operational_only": self.operational_only,
            "profile": self.profile,
            "schema_version": self.schema_version,
            "worker_identity_digest": self.worker_identity_digest,
        }
        if self.additional_routes:
            result["additional_routes"] = [list(item) for item in self.additional_routes]
        return result

    def to_bytes(self) -> bytes:
        return _record_bytes(self.to_dict(), "adaptive network deployment")

    @property
    def deployment_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "AdaptiveNetworkDeployment":
        try:
            raw = _decode_canonical_object(
                payload, label="adaptive network deployment", maximum=MAX_ADAPTIVE_NETWORK_RECORD_BYTES)
        except (DistributedWireError, TypeError, ValueError) as exc:
            raise AdaptiveNetworkConfigurationError(
                "adaptive network deployment is not strict canonical JSON") from exc
        multiple = raw.get("profile") == ADAPTIVE_NETWORK_MULTI_DEPLOYMENT_PROFILE
        fields = cls._FIELDS | {"additional_routes"} if multiple else cls._FIELDS
        if frozenset(raw) != fields:
            raise AdaptiveNetworkConfigurationError("adaptive network deployment has inexact fields")
        if multiple and (type(raw["additional_routes"]) is not list
                         or any(type(item) is not list for item in raw["additional_routes"])):
            raise AdaptiveNetworkConfigurationError("additional routes must be arrays")
        try:
            result = cls(
                coordinator=StaticCoordinatorEndpoint.from_dict(raw["coordinator"]),
                exploration_digest=raw["exploration_digest"],  # type: ignore[arg-type]
                coordinator_policy_digest=raw[  # type: ignore[arg-type]
                    "coordinator_policy_digest"
                ],
                worker_identity_digest=raw[  # type: ignore[arg-type]
                    "worker_identity_digest"
                ],
                checker_identity_digest=raw[  # type: ignore[arg-type]
                    "checker_identity_digest"
                ],
                broker_backend_identity_digest=raw[  # type: ignore[arg-type]
                    "broker_backend_identity_digest"
                ],
                object_service_identity_digest=raw[  # type: ignore[arg-type]
                    "object_service_identity_digest"
                ],
                created_at_unix_ms=raw["created_at_unix_ms"],  # type: ignore[arg-type]
                deadline_unix_ms=raw["deadline_unix_ms"],  # type: ignore[arg-type]
                schema_version=raw["schema_version"],  # type: ignore[arg-type]
                profile=raw["profile"],  # type: ignore[arg-type]
                authority_effect=raw["authority_effect"],  # type: ignore[arg-type]
                closure_created=raw["closure_created"],  # type: ignore[arg-type]
                authoritative_status_created=raw[  # type: ignore[arg-type]
                    "authoritative_status_created"
                ],
                operational_only=raw["operational_only"],  # type: ignore[arg-type]
                additional_routes=tuple(tuple(item) for item in raw["additional_routes"]) if multiple else (),
            )
        except (TypeError, ValueError) as exc:
            if type(exc) is AdaptiveNetworkConfigurationError:
                raise
            raise AdaptiveNetworkConfigurationError(
                "adaptive network deployment is invalid"
            ) from exc
        if result.to_bytes() != payload:
            raise AdaptiveNetworkConfigurationError(
                "adaptive network deployment canonical bytes changed"
            )
        return result


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveNetworkHost:
    """One public managed-host/runtime identity bound to a deployment."""

    deployment_digest: str
    host_id: str
    host_identity_digest: str
    runtime_identity_digest: str
    schema_version: int = SCHEMA_VERSION
    profile: str = ADAPTIVE_NETWORK_HOST_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    operational_only: bool = True

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority_effect",
            "authoritative_status_created",
            "closure_created",
            "deployment_digest",
            "host_id",
            "host_identity_digest",
            "operational_only",
            "profile",
            "runtime_identity_digest",
            "schema_version",
        }
    )

    def __post_init__(self) -> None:
        _digest(self.deployment_digest, "adaptive network deployment")
        _identifier(self.host_id, "adaptive worker host")
        _digest(self.host_identity_digest, "adaptive worker host identity")
        _digest(self.runtime_identity_digest, "adaptive worker runtime identity")
        _authority_constants(
            schema_version=self.schema_version,
            profile=self.profile,
            expected_profile=ADAPTIVE_NETWORK_HOST_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
            operational_only=self.operational_only,
        )

    def to_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            "authority_effect": self.authority_effect,
            "authoritative_status_created": self.authoritative_status_created,
            "closure_created": self.closure_created,
            "deployment_digest": self.deployment_digest,
            "host_id": self.host_id,
            "host_identity_digest": self.host_identity_digest,
            "operational_only": self.operational_only,
            "profile": self.profile,
            "runtime_identity_digest": self.runtime_identity_digest,
            "schema_version": self.schema_version,
        }

    def to_bytes(self) -> bytes:
        return _record_bytes(self.to_dict(), "adaptive network host")

    @property
    def host_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "AdaptiveNetworkHost":
        raw = _exact_record(
            payload,
            fields=cls._FIELDS,
            label="adaptive network host",
        )
        try:
            result = cls(
                deployment_digest=raw["deployment_digest"],  # type: ignore[arg-type]
                host_id=raw["host_id"],  # type: ignore[arg-type]
                host_identity_digest=raw[  # type: ignore[arg-type]
                    "host_identity_digest"
                ],
                runtime_identity_digest=raw[  # type: ignore[arg-type]
                    "runtime_identity_digest"
                ],
                schema_version=raw["schema_version"],  # type: ignore[arg-type]
                profile=raw["profile"],  # type: ignore[arg-type]
                authority_effect=raw["authority_effect"],  # type: ignore[arg-type]
                closure_created=raw["closure_created"],  # type: ignore[arg-type]
                authoritative_status_created=raw[  # type: ignore[arg-type]
                    "authoritative_status_created"
                ],
                operational_only=raw["operational_only"],  # type: ignore[arg-type]
            )
        except (TypeError, ValueError) as exc:
            if type(exc) is AdaptiveNetworkConfigurationError:
                raise
            raise AdaptiveNetworkConfigurationError(
                "adaptive network host is invalid"
            ) from exc
        if result.to_bytes() != payload:
            raise AdaptiveNetworkConfigurationError(
                "adaptive network host canonical bytes changed"
            )
        return result


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveNetworkWorkerBootstrap:
    """Pre-enrollment manifest for one external authority-inert worker."""

    deployment_digest: str
    host_digest: str
    host_id: str
    worker_principal_id: str
    consumer_id: str
    worker_identity_digest: str
    checker_identity_digest: str
    schema_version: int = SCHEMA_VERSION
    profile: str = ADAPTIVE_NETWORK_WORKER_BOOTSTRAP_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    operational_only: bool = True

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority_effect",
            "authoritative_status_created",
            "checker_identity_digest",
            "closure_created",
            "consumer_id",
            "deployment_digest",
            "host_digest",
            "host_id",
            "operational_only",
            "profile",
            "schema_version",
            "worker_identity_digest",
            "worker_principal_id",
        }
    )

    def __post_init__(self) -> None:
        _digest(self.deployment_digest, "adaptive network deployment")
        _digest(self.host_digest, "adaptive network host")
        _identifier(self.host_id, "adaptive worker host")
        _identifier(self.worker_principal_id, "adaptive worker principal")
        _identifier(self.consumer_id, "adaptive worker consumer")
        _digest(self.worker_identity_digest, "adaptive worker identity")
        _digest(self.checker_identity_digest, "adaptive checker identity")
        _authority_constants(
            schema_version=self.schema_version,
            profile=self.profile,
            expected_profile=ADAPTIVE_NETWORK_WORKER_BOOTSTRAP_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
            operational_only=self.operational_only,
        )

    @property
    def route(self) -> tuple[str, str]:
        return (self.worker_identity_digest, self.checker_identity_digest)

    @property
    def capabilities(self) -> tuple[tuple[str, str], ...]:
        return (self.route,)

    def to_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            "authority_effect": self.authority_effect,
            "authoritative_status_created": self.authoritative_status_created,
            "checker_identity_digest": self.checker_identity_digest,
            "closure_created": self.closure_created,
            "consumer_id": self.consumer_id,
            "deployment_digest": self.deployment_digest,
            "host_digest": self.host_digest,
            "host_id": self.host_id,
            "operational_only": self.operational_only,
            "profile": self.profile,
            "schema_version": self.schema_version,
            "worker_identity_digest": self.worker_identity_digest,
            "worker_principal_id": self.worker_principal_id,
        }

    def to_bytes(self) -> bytes:
        return _record_bytes(self.to_dict(), "adaptive network worker bootstrap")

    @property
    def bootstrap_manifest_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "AdaptiveNetworkWorkerBootstrap":
        raw = _exact_record(
            payload,
            fields=cls._FIELDS,
            label="adaptive network worker bootstrap",
        )
        try:
            result = cls(
                deployment_digest=raw["deployment_digest"],  # type: ignore[arg-type]
                host_digest=raw["host_digest"],  # type: ignore[arg-type]
                host_id=raw["host_id"],  # type: ignore[arg-type]
                worker_principal_id=raw[  # type: ignore[arg-type]
                    "worker_principal_id"
                ],
                consumer_id=raw["consumer_id"],  # type: ignore[arg-type]
                worker_identity_digest=raw[  # type: ignore[arg-type]
                    "worker_identity_digest"
                ],
                checker_identity_digest=raw[  # type: ignore[arg-type]
                    "checker_identity_digest"
                ],
                schema_version=raw["schema_version"],  # type: ignore[arg-type]
                profile=raw["profile"],  # type: ignore[arg-type]
                authority_effect=raw["authority_effect"],  # type: ignore[arg-type]
                closure_created=raw["closure_created"],  # type: ignore[arg-type]
                authoritative_status_created=raw[  # type: ignore[arg-type]
                    "authoritative_status_created"
                ],
                operational_only=raw["operational_only"],  # type: ignore[arg-type]
            )
        except (TypeError, ValueError) as exc:
            if type(exc) is AdaptiveNetworkConfigurationError:
                raise
            raise AdaptiveNetworkConfigurationError(
                "adaptive network worker bootstrap is invalid"
            ) from exc
        if result.to_bytes() != payload:
            raise AdaptiveNetworkConfigurationError(
                "adaptive network worker bootstrap canonical bytes changed"
            )
        return result


def validate_adaptive_network_worker_binding(
    deployment: AdaptiveNetworkDeployment,
    host: AdaptiveNetworkHost,
    bootstrap: AdaptiveNetworkWorkerBootstrap,
    enrollment: JoinWorkerCommand,
    *,
    installed_host_identity_digest: str,
    installed_runtime_identity_digest: str,
) -> str:
    """Revalidate the complete public binding and return its enrollment ID."""

    if type(deployment) is not AdaptiveNetworkDeployment:
        raise TypeError("worker factory requires an exact network deployment")
    if type(host) is not AdaptiveNetworkHost:
        raise TypeError("worker factory requires an exact network host")
    if type(bootstrap) is not AdaptiveNetworkWorkerBootstrap:
        raise TypeError("worker factory requires an exact worker bootstrap")
    if type(enrollment) is not JoinWorkerCommand:
        raise TypeError("worker factory requires an exact join command")
    deployment.__post_init__()
    host.__post_init__()
    bootstrap.__post_init__()
    try:
        enrollment.__post_init__()
    except (TypeError, ValueError) as exc:
        raise AdaptiveNetworkConfigurationError(
            "worker control enrollment is invalid"
        ) from exc

    installed_host = _digest(
        installed_host_identity_digest,
        "installed host identity",
    )
    installed_runtime = _digest(
        installed_runtime_identity_digest,
        "installed runtime identity",
    )
    if host.deployment_digest != deployment.deployment_digest:
        raise AdaptiveNetworkConfigurationError(
            "adaptive host names another deployment"
        )
    if bootstrap.deployment_digest != deployment.deployment_digest:
        raise AdaptiveNetworkConfigurationError(
            "worker bootstrap names another deployment"
        )
    if (
        bootstrap.host_digest != host.host_digest
        or bootstrap.host_id != host.host_id
    ):
        raise AdaptiveNetworkConfigurationError(
            "worker bootstrap names another host"
        )
    if (
        installed_host != host.host_identity_digest
        or installed_runtime != host.runtime_identity_digest
    ):
        raise AdaptiveNetworkConfigurationError(
            "installed host/runtime identity differs from the host manifest"
        )
    if bootstrap.route not in deployment.routes:
        raise AdaptiveNetworkConfigurationError(
            "worker bootstrap route differs from the approved deployment routes"
        )
    enrolled_routes = tuple(
        (item.worker_identity_digest, item.checker_identity_digest)
        for item in enrollment.capabilities
    )
    if enrolled_routes != bootstrap.capabilities:
        raise AdaptiveNetworkConfigurationError(
            "worker enrollment route differs from its bootstrap"
        )
    if enrollment.principal_id != bootstrap.worker_principal_id:
        raise AdaptiveNetworkConfigurationError(
            "worker enrollment principal differs from its bootstrap"
        )
    if enrollment.bootstrap_manifest_digest != bootstrap.bootstrap_manifest_digest:
        raise AdaptiveNetworkConfigurationError(
            "worker enrollment names another bootstrap manifest"
        )
    return enrollment.enrollment_digest


def _regular_file(path: str | Path, label: str) -> Path:
    configured = Path(path)
    try:
        metadata = configured.stat(follow_symlinks=False)
    except OSError as exc:
        raise AdaptiveNetworkConfigurationError(f"{label} is unavailable") from exc
    if configured.is_symlink() or not stat.S_ISREG(metadata.st_mode):
        raise AdaptiveNetworkConfigurationError(
            f"{label} must be a regular non-symlink file"
        )
    return configured.resolve(strict=True)


def _certificate_digest(path: Path) -> str:
    try:
        payload = path.read_bytes()
    except OSError as exc:
        raise AdaptiveNetworkConfigurationError(
            "worker certificate cannot be read"
        ) from exc
    if not 0 < len(payload) <= MAX_ADAPTIVE_NETWORK_TLS_FILE_BYTES:
        raise AdaptiveNetworkConfigurationError(
            "worker certificate is outside its byte bound"
        )
    try:
        der = ssl.PEM_cert_to_DER_cert(payload.decode("ascii", errors="strict"))
    except (UnicodeError, ValueError, ssl.SSLError) as exc:
        raise AdaptiveNetworkConfigurationError(
            "worker certificate is not a PEM certificate"
        ) from exc
    if type(der) is str:  # pragma: no cover - compatibility with older Python
        der = der.encode("latin1")
    if type(der) is not bytes or not der:
        raise AdaptiveNetworkConfigurationError(
            "worker certificate has no DER leaf identity"
        )
    return sha256_digest(der)


class _AdaptiveNetworkDeadline:
    """Absolute wall deadline that cannot be extended by a clock correction."""

    def __init__(
        self,
        deadline_unix_ms: int,
        *,
        wall_clock_ms: Callable[[], int],
        monotonic_ns: Callable[[], int],
    ) -> None:
        self.deadline_unix_ms = _timestamp(
            deadline_unix_ms,
            "adaptive network deadline",
        )
        if not callable(wall_clock_ms) or not callable(monotonic_ns):
            raise AdaptiveNetworkConfigurationError(
                "adaptive network deadline clocks are invalid"
            )
        observed_wall = wall_clock_ms()
        observed_monotonic = monotonic_ns()
        if (
            type(observed_wall) is not int
            or type(observed_monotonic) is not int
            or observed_wall < 0
            or observed_monotonic < 0
        ):
            raise AdaptiveNetworkConfigurationError(
                "adaptive network deadline clocks are invalid"
            )
        remaining_ms = max(0, self.deadline_unix_ms - observed_wall)
        self._wall_clock_ms = wall_clock_ms
        self._monotonic_ns = monotonic_ns
        self._deadline_monotonic_ns = (
            observed_monotonic + remaining_ms * 1_000_000
        )

    @property
    def wall_clock_ms(self) -> int:
        value = self._wall_clock_ms()
        if type(value) is not int or value < 0:
            raise AdaptiveNetworkConfigurationError(
                "adaptive network deadline clocks are invalid"
            )
        return value

    @property
    def remaining_ms(self) -> int:
        observed_wall = self.wall_clock_ms
        observed_monotonic = self._monotonic_ns()
        if (
            type(observed_monotonic) is not int
            or observed_monotonic < 0
        ):
            raise AdaptiveNetworkConfigurationError(
                "adaptive network deadline clocks are invalid"
            )
        wall_remaining = self.deadline_unix_ms - observed_wall
        monotonic_remaining = self._deadline_monotonic_ns - observed_monotonic
        if wall_remaining <= 0 or monotonic_remaining <= 0:
            return 0
        return min(
            wall_remaining,
            (monotonic_remaining + 999_999) // 1_000_000,
        )


class AdaptiveNetworkWorker:
    """Runtime-only external worker with deadline and lifecycle governance."""

    def __init__(
        self,
        *,
        deployment: AdaptiveNetworkDeployment,
        host: AdaptiveNetworkHost,
        bootstrap: AdaptiveNetworkWorkerBootstrap,
        client: DistributedHTTPClient,
        agent: DistributedWorkerAgent,
        wall_clock_ms: Callable[[], int],
        monotonic_ns: Callable[[], int],
    ) -> None:
        if type(deployment) is not AdaptiveNetworkDeployment:
            raise TypeError("adaptive network worker has another deployment type")
        if type(host) is not AdaptiveNetworkHost:
            raise TypeError("adaptive network worker has another host type")
        if type(bootstrap) is not AdaptiveNetworkWorkerBootstrap:
            raise TypeError("adaptive network worker has another bootstrap type")
        if type(client) is not DistributedHTTPClient:
            raise TypeError("adaptive network worker requires an exact HTTP client")
        if type(agent) is not DistributedWorkerAgent or agent.client is not client:
            raise TypeError("adaptive network worker requires its exact worker agent")
        deployment.__post_init__()
        host.__post_init__()
        bootstrap.__post_init__()
        if (
            host.deployment_digest != deployment.deployment_digest
            or bootstrap.deployment_digest != deployment.deployment_digest
            or bootstrap.host_digest != host.host_digest
            or bootstrap.host_id != host.host_id
            or bootstrap.route != deployment.route
            or agent.consumer_id != bootstrap.consumer_id
            or agent.capabilities != bootstrap.capabilities
            or agent.control_principal_id != bootstrap.worker_principal_id
            or client.endpoint != deployment.coordinator
        ):
            raise AdaptiveNetworkConfigurationError(
                "adaptive network worker components are cross-wired"
            )
        self.deployment = deployment
        self.host = host
        self.bootstrap = bootstrap
        self.client = client
        self.agent = agent
        self._deadline = _AdaptiveNetworkDeadline(
            deployment.deadline_unix_ms,
            wall_clock_ms=wall_clock_ms,
            monotonic_ns=monotonic_ns,
        )

    @property
    def remaining_ms(self) -> int:
        return self._deadline.remaining_ms

    @property
    def deadline_expired(self) -> bool:
        return self.remaining_ms == 0

    @property
    def deployment_window_open(self) -> bool:
        return (
            self._deadline.wall_clock_ms >= self.deployment.created_at_unix_ms
            and not self.deadline_expired
        )

    def run_once(
        self,
        *,
        admission_open: Callable[[], bool] | None = None,
    ) -> DistributedWorkerRun:
        """Replay durable completions, but never claim beyond the deployment."""

        if admission_open is not None and not callable(admission_open):
            raise AdaptiveNetworkConfigurationError(
                "external admission predicate is invalid"
            )

        def governed_admission() -> bool:
            if not self.deployment_window_open:
                return False
            if admission_open is None:
                return True
            value = admission_open()
            if type(value) is not bool:
                raise AdaptiveNetworkConfigurationError(
                    "external admission predicate returned another type"
                )
            return value

        return self.agent.run_once(admission_open=governed_admission)

    def run_until_idle(self, *, max_completed: int) -> tuple[DistributedWorkerRun, ...]:
        if type(max_completed) is not int or not 1 <= max_completed <= 100_000:
            raise AdaptiveNetworkConfigurationError(
                "worker completion bound is invalid"
            )
        completed: list[DistributedWorkerRun] = []
        for _ in range(max_completed):
            result = self.run_once()
            if result.status == "idle":
                return tuple(completed)
            completed.append(result)
        return tuple(completed)


class AdaptiveNetworkWorkerFactory:
    """Validated public bindings from which an owner assembles one worker."""

    def __init__(
        self,
        deployment: AdaptiveNetworkDeployment,
        host: AdaptiveNetworkHost,
        bootstrap: AdaptiveNetworkWorkerBootstrap,
        enrollment: JoinWorkerCommand,
        *,
        installed_host_identity_digest: str,
        installed_runtime_identity_digest: str,
    ) -> None:
        self.enrollment_digest = validate_adaptive_network_worker_binding(
            deployment,
            host,
            bootstrap,
            enrollment,
            installed_host_identity_digest=installed_host_identity_digest,
            installed_runtime_identity_digest=installed_runtime_identity_digest,
        )
        self.deployment = deployment
        self.host = host
        self.bootstrap = bootstrap
        self.enrollment = enrollment
        self._installed_host_identity_digest = _digest(
            installed_host_identity_digest,
            "installed host identity",
        )
        self._installed_runtime_identity_digest = _digest(
            installed_runtime_identity_digest,
            "installed runtime identity",
        )

    def build(
        self,
        *,
        bearer_token: str,
        server_ca_file: str | Path,
        certificate_file: str | Path,
        private_key_file: str | Path,
        attempt_executor: ResearchAttemptExecutor,
        cache: ContentAddressedStore,
        spool_directory: str | Path,
        timeout_seconds: float = 30.0,
        alternate_endpoints: tuple[StaticCoordinatorEndpoint, ...] = (),
        heartbeat_interval_seconds: float = 10.0,
        runtime_activity_path: str | Path | None = None,
        activity_report_interval_seconds: float = 1.0,
        completion_attempts: int = 3,
        retry_delay_seconds: float = 0.25,
        sleep: Callable[[float], None] = time.sleep,
        wall_clock_ms: Callable[[], int] | None = None,
        monotonic_ns: Callable[[], int] = time.monotonic_ns,
    ) -> AdaptiveNetworkWorker:
        """Bind owner-held runtime material without serializing any of it."""

        enrollment_digest = validate_adaptive_network_worker_binding(
            self.deployment,
            self.host,
            self.bootstrap,
            self.enrollment,
            installed_host_identity_digest=self._installed_host_identity_digest,
            installed_runtime_identity_digest=self._installed_runtime_identity_digest,
        )
        if enrollment_digest != self.enrollment_digest:
            raise AdaptiveNetworkConfigurationError(
                "worker enrollment identity changed after factory construction"
            )
        server_ca = _regular_file(server_ca_file, "server CA file")
        certificate = _regular_file(certificate_file, "worker certificate")
        private_key = _regular_file(private_key_file, "worker private key")
        if _certificate_digest(certificate) != self.enrollment.client_certificate_digest:
            raise AdaptiveNetworkConfigurationError(
                "installed worker certificate differs from its enrollment"
            )
        tls_context = create_mtls_client_context(
            server_ca_file=str(server_ca),
            certificate_file=str(certificate),
            private_key_file=str(private_key),
        )
        client = DistributedHTTPClient(
            self.deployment.coordinator,
            bearer_token,
            timeout_seconds=timeout_seconds,
            tls_context=tls_context,
            alternate_endpoints=alternate_endpoints,
        )
        agent = DistributedWorkerAgent(
            client,
            consumer_id=self.bootstrap.consumer_id,
            capabilities=self.bootstrap.capabilities,
            attempt_executor=attempt_executor,
            cache=cache,
            spool_directory=spool_directory,
            heartbeat_interval_seconds=heartbeat_interval_seconds,
            runtime_activity_path=runtime_activity_path,
            activity_report_interval_seconds=activity_report_interval_seconds,
            control_principal_id=self.bootstrap.worker_principal_id,
            control_enrollment_digest=enrollment_digest,
            completion_attempts=completion_attempts,
            retry_delay_seconds=retry_delay_seconds,
            sleep=sleep,
        )
        wall = (
            (lambda: time.time_ns() // 1_000_000)
            if wall_clock_ms is None
            else wall_clock_ms
        )
        return AdaptiveNetworkWorker(
            deployment=self.deployment,
            host=self.host,
            bootstrap=self.bootstrap,
            client=client,
            agent=agent,
            wall_clock_ms=wall,
            monotonic_ns=monotonic_ns,
        )


def build_adaptive_network_worker(
    deployment: AdaptiveNetworkDeployment,
    host: AdaptiveNetworkHost,
    bootstrap: AdaptiveNetworkWorkerBootstrap,
    enrollment: JoinWorkerCommand,
    *,
    installed_host_identity_digest: str,
    installed_runtime_identity_digest: str,
    bearer_token: str,
    server_ca_file: str | Path,
    certificate_file: str | Path,
    private_key_file: str | Path,
    attempt_executor: ResearchAttemptExecutor,
    cache: ContentAddressedStore,
    spool_directory: str | Path,
    timeout_seconds: float = 30.0,
    heartbeat_interval_seconds: float = 10.0,
    runtime_activity_path: str | Path | None = None,
    activity_report_interval_seconds: float = 1.0,
    completion_attempts: int = 3,
    retry_delay_seconds: float = 0.25,
    sleep: Callable[[float], None] = time.sleep,
    wall_clock_ms: Callable[[], int] | None = None,
    monotonic_ns: Callable[[], int] = time.monotonic_ns,
) -> AdaptiveNetworkWorker:
    """Convenience composition for one externally supervised worker process."""

    factory = AdaptiveNetworkWorkerFactory(
        deployment,
        host,
        bootstrap,
        enrollment,
        installed_host_identity_digest=installed_host_identity_digest,
        installed_runtime_identity_digest=installed_runtime_identity_digest,
    )
    return factory.build(
        bearer_token=bearer_token,
        server_ca_file=server_ca_file,
        certificate_file=certificate_file,
        private_key_file=private_key_file,
        attempt_executor=attempt_executor,
        cache=cache,
        spool_directory=spool_directory,
        timeout_seconds=timeout_seconds,
        heartbeat_interval_seconds=heartbeat_interval_seconds,
        runtime_activity_path=runtime_activity_path,
        activity_report_interval_seconds=activity_report_interval_seconds,
        completion_attempts=completion_attempts,
        retry_delay_seconds=retry_delay_seconds,
        sleep=sleep,
        wall_clock_ms=wall_clock_ms,
        monotonic_ns=monotonic_ns,
    )


__all__ = [
    "ADAPTIVE_NETWORK_DEPLOYMENT_PROFILE",
    "ADAPTIVE_NETWORK_MULTI_DEPLOYMENT_PROFILE",
    "ADAPTIVE_NETWORK_HOST_PROFILE",
    "ADAPTIVE_NETWORK_WORKER_BOOTSTRAP_PROFILE",
    "AdaptiveNetworkConfigurationError",
    "AdaptiveNetworkDeployment",
    "AdaptiveNetworkHost",
    "AdaptiveNetworkWorker",
    "AdaptiveNetworkWorkerBootstrap",
    "AdaptiveNetworkWorkerFactory",
    "MAX_ADAPTIVE_NETWORK_RECORD_BYTES",
    "MAX_ADAPTIVE_NETWORK_TLS_FILE_BYTES",
    "MAX_ADAPTIVE_NETWORK_WINDOW_MS",
    "build_adaptive_network_worker",
    "validate_adaptive_network_worker_binding",
]
