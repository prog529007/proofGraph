"""Durable, authority-inert bootstrap for elastic research workers.

The normal distributed worker API authenticates a worker with both mTLS and a
bearer credential.  This module owns the deliberately narrower operation that
must happen before mTLS is possible: an operator records a one-use invitation,
a worker proves possession of its high-entropy invitation secret, and an
injected certificate authority signs the worker's public CSR.

Invitation secrets are method arguments only.  Canonical records and SQLite
retain only their SHA-256 digests.  CSRs, certificates, public-key digests,
host identities, and implementation capabilities are public enrollment
material; private keys never cross this interface.

The SQLite transaction serializes consumption across threads and processes.
It also commits the request, certificate, and exact replay receipt together.
Certificate signing is an external side effect, however, so an issuer *must*
be exactly idempotent by ``request.request_digest``.  A crash after signing but
before SQLite commit may invoke it again with that same request.  This module
does not automatically call :class:`ExperimentalDistributedControlPlane`:
that plane also needs a private worker bearer credential and cannot share an
atomic commit with an arbitrary enrollment database.  A receipt exposes the
secret-free :class:`JoinWorkerCommand` projection for a later, explicitly
coordinated handoff without pretending that the two commits are atomic.
"""

from __future__ import annotations

from dataclasses import dataclass
import hmac
from pathlib import Path
import re
import sqlite3
import threading
import time
from typing import Any, Callable, ClassVar, Protocol, runtime_checkable

from proofgraph.canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from proofgraph.models import StrictModel
from proofgraph.research import NO_AUTHORITY

from .distributed_control import (
    OPERATIONAL_CONTROL_AUTHORITY,
    ControlWorkerCapability,
    JoinWorkerCommand,
)
from .distributed_static import DISTRIBUTED_PRINCIPAL_PATTERN
from .distributed_wire import _decode_canonical_object


EXPERIMENTAL_DISTRIBUTED_ENROLLMENT_INTERFACE = (
    "proofgraph.research.experimental-distributed-enrollment/1"
)
ENROLLMENT_INVITATION_PROFILE = (
    "proofgraph.research.worker-enrollment-invitation/1"
)
ENROLLMENT_REQUEST_PROFILE = "proofgraph.research.worker-enrollment-request/1"
ENROLLMENT_RECEIPT_PROFILE = "proofgraph.research.worker-enrollment-receipt/1"

ENROLLMENT_INVITATION_TYPE = "DistributedWorkerEnrollmentInvitation@1"
ENROLLMENT_REQUEST_TYPE = "DistributedWorkerEnrollmentRequest@1"
ENROLLMENT_RECEIPT_TYPE = "DistributedWorkerEnrollmentReceipt@1"

ENROLLMENT_AUTHORITY = OPERATIONAL_CONTROL_AUTHORITY
MAX_ENROLLMENT_RECORD_BYTES = 256 * 1024
MAX_ENROLLMENT_CSR_BYTES = 64 * 1024
MAX_ENROLLMENT_CERTIFICATE_BYTES = 256 * 1024
MAX_ENROLLMENT_INVITATIONS = 65_536
MAX_ENROLLMENT_INVITATION_TTL_MS = 7 * 24 * 60 * 60 * 1_000
MAX_ENROLLMENT_REQUEST_TTL_MS = 10 * 60 * 1_000
MAX_ENROLLMENT_CAPABILITIES = 4_096
_MAX_TIMESTAMP = (1 << 63) - 1

_IDENTIFIER = re.compile(DISTRIBUTED_PRINCIPAL_PATTERN)
_IDEMPOTENCY_KEY = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_.:@+-]{0,127}\Z")
_INVITATION_SECRET = re.compile(r"\A[A-Za-z0-9_.~+-]{32,256}\Z")
_CERTIFICATE_SERIAL = re.compile(r"\A[0-9a-f]{1,128}\Z")


class DistributedEnrollmentError(ValueError):
    """An enrollment record or durable operation is invalid."""


class DistributedEnrollmentUnauthorized(DistributedEnrollmentError):
    """An invitation secret did not authenticate its invitation."""


class DistributedEnrollmentConflict(DistributedEnrollmentError):
    """An invitation, idempotency key, or immutable binding conflicts."""


class DistributedEnrollmentReplayRejected(DistributedEnrollmentError):
    """An invitation or request is not currently valid."""


class DistributedEnrollmentCertificateError(DistributedEnrollmentError):
    """The certificate issuer failed or returned mismatched public material."""


def _identifier(value: object, label: str) -> str:
    if type(value) is not str or _IDENTIFIER.fullmatch(value) is None:
        raise SchemaValidationError(f"{label} is not a bounded identity")
    return value


def _idempotency_key(value: object) -> str:
    if type(value) is not str or _IDEMPOTENCY_KEY.fullmatch(value) is None:
        raise SchemaValidationError("idempotency_key is not a bounded token")
    return value


def _timestamp(value: object, label: str) -> int:
    if type(value) is not int or not 0 <= value <= _MAX_TIMESTAMP:
        raise SchemaValidationError(f"{label} is outside its bound")
    return value


def _window(
    *,
    issued_at_unix_ms: int,
    expires_at_unix_ms: int,
    maximum_ttl_ms: int,
    label: str,
) -> None:
    _timestamp(issued_at_unix_ms, f"{label} issue time")
    _timestamp(expires_at_unix_ms, f"{label} expiration time")
    if expires_at_unix_ms < issued_at_unix_ms:
        raise SchemaValidationError(f"{label} expiration predates issuance")
    if expires_at_unix_ms - issued_at_unix_ms > maximum_ttl_ms:
        raise SchemaValidationError(f"{label} lifetime exceeds its bound")


def _require_current_window(
    *,
    issued_at_unix_ms: int,
    expires_at_unix_ms: int,
    now_unix_ms: int,
    label: str,
) -> None:
    if now_unix_ms < issued_at_unix_ms:
        raise DistributedEnrollmentReplayRejected(f"{label} is not yet valid")
    if now_unix_ms > expires_at_unix_ms:
        raise DistributedEnrollmentReplayRejected(f"{label} has expired")


def _secret_digest(secret: object) -> str:
    if type(secret) is not str or _INVITATION_SECRET.fullmatch(secret) is None:
        raise DistributedEnrollmentUnauthorized("invitation credential is invalid")
    return sha256_digest(secret.encode("ascii"))


def _capabilities(
    value: tuple[ControlWorkerCapability, ...],
    *,
    label: str,
) -> tuple[ControlWorkerCapability, ...]:
    if type(value) is not tuple or not 1 <= len(value) <= MAX_ENROLLMENT_CAPABILITIES:
        raise SchemaValidationError(f"{label} are empty or unbounded")
    keys = tuple(
        (item.worker_identity_digest, item.checker_identity_digest) for item in value
    )
    if keys != tuple(sorted(set(keys))):
        raise SchemaValidationError(f"{label} must be sorted and duplicate-free")
    return value


def _authority_constants(
    *,
    authority: object,
    authority_effect: object,
    closure_created: object,
    authoritative_status_created: object,
    operational_only: object,
) -> None:
    if (
        authority != ENROLLMENT_AUTHORITY
        or authority_effect != NO_AUTHORITY
        or closure_created is not False
        or authoritative_status_created is not False
        or operational_only is not True
    ):
        raise SchemaValidationError(
            "distributed enrollment records cannot create mathematical authority"
        )


def _record_bytes(record: StrictModel) -> bytes:
    payload = canonical_json_bytes(record.to_dict())
    if not 0 < len(payload) <= MAX_ENROLLMENT_RECORD_BYTES:
        raise DistributedEnrollmentError("enrollment record exceeds its byte cap")
    return payload


def _record_object(payload: bytes, label: str) -> dict[str, Any]:
    try:
        return _decode_canonical_object(
            payload,
            label=label,
            maximum=MAX_ENROLLMENT_RECORD_BYTES,
        )
    except (TypeError, ValueError) as exc:
        raise DistributedEnrollmentError(
            f"{label} is not strict canonical JSON"
        ) from exc


def _clock_ms(clock_ns: Callable[[], int]) -> int:
    value = clock_ns()
    if type(value) is not int or not 0 <= value <= _MAX_TIMESTAMP:
        raise DistributedEnrollmentError(
            "enrollment clock returned an invalid timestamp"
        )
    return value // 1_000_000


def _csr_bytes(value: object) -> bytes:
    if type(value) is not bytes or not 0 < len(value) <= MAX_ENROLLMENT_CSR_BYTES:
        raise DistributedEnrollmentConflict(
            "certificate signing request is empty or unbounded"
        )
    return value


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributedWorkerEnrollmentInvitation(StrictModel):
    """Public, secret-digest-bound permission to enroll one worker host."""

    IDENTITY_FIELD: ClassVar[str] = "invitation_digest"

    schema_version: int = SCHEMA_VERSION
    type: str = ENROLLMENT_INVITATION_TYPE
    invitation_digest: str = ""
    profile: str = ENROLLMENT_INVITATION_PROFILE
    authority: str = ENROLLMENT_AUTHORITY
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    operational_only: bool = True
    coordinator_id: str
    invitation_id: str
    issuer_principal_id: str
    worker_principal_id: str
    host_id: str
    bootstrap_manifest_digest: str
    capability_ceiling: tuple[ControlWorkerCapability, ...]
    invitation_secret_digest: str
    issued_at_unix_ms: int
    expires_at_unix_ms: int

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if (
            self.type != ENROLLMENT_INVITATION_TYPE
            or self.profile != ENROLLMENT_INVITATION_PROFILE
        ):
            raise SchemaValidationError("enrollment invitation type/profile changed")
        if self.invitation_digest != "":
            validate_digest(self.invitation_digest)
        _authority_constants(
            authority=self.authority,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
            operational_only=self.operational_only,
        )
        _identifier(self.coordinator_id, "coordinator ID")
        _idempotency_key(self.invitation_id)
        _identifier(self.issuer_principal_id, "invitation issuer")
        _identifier(self.worker_principal_id, "worker principal")
        _identifier(self.host_id, "worker host")
        validate_digest(self.bootstrap_manifest_digest)
        _capabilities(self.capability_ceiling, label="capability ceiling")
        validate_digest(self.invitation_secret_digest)
        _window(
            issued_at_unix_ms=self.issued_at_unix_ms,
            expires_at_unix_ms=self.expires_at_unix_ms,
            maximum_ttl_ms=MAX_ENROLLMENT_INVITATION_TTL_MS,
            label="enrollment invitation",
        )

    @classmethod
    def bind(
        cls,
        *,
        coordinator_id: str,
        invitation_id: str,
        issuer_principal_id: str,
        worker_principal_id: str,
        host_id: str,
        bootstrap_manifest_digest: str,
        capability_ceiling: tuple[ControlWorkerCapability, ...],
        invitation_secret: str,
        issued_at_unix_ms: int,
        expires_at_unix_ms: int,
    ) -> "DistributedWorkerEnrollmentInvitation":
        return cls(
            coordinator_id=coordinator_id,
            invitation_id=invitation_id,
            issuer_principal_id=issuer_principal_id,
            worker_principal_id=worker_principal_id,
            host_id=host_id,
            bootstrap_manifest_digest=bootstrap_manifest_digest,
            capability_ceiling=capability_ceiling,
            invitation_secret_digest=_secret_digest(invitation_secret),
            issued_at_unix_ms=issued_at_unix_ms,
            expires_at_unix_ms=expires_at_unix_ms,
        ).with_digest()

    def to_bytes(self) -> bytes:
        self.require_valid_digest()
        return _record_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "DistributedWorkerEnrollmentInvitation":
        return cls.from_dict(  # type: ignore[return-value]
            _record_object(payload, "enrollment invitation")
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributedWorkerEnrollmentRequest(StrictModel):
    """Authenticated public request bound to one CSR and invitation."""

    IDENTITY_FIELD: ClassVar[str] = "request_digest"

    schema_version: int = SCHEMA_VERSION
    type: str = ENROLLMENT_REQUEST_TYPE
    request_digest: str = ""
    profile: str = ENROLLMENT_REQUEST_PROFILE
    authority: str = ENROLLMENT_AUTHORITY
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    operational_only: bool = True
    coordinator_id: str
    invitation_id: str
    invitation_digest: str
    worker_principal_id: str
    host_id: str
    bootstrap_manifest_digest: str
    requested_capabilities: tuple[ControlWorkerCapability, ...]
    certificate_signing_request_digest: str
    subject_public_key_digest: str
    idempotency_key: str
    issued_at_unix_ms: int
    expires_at_unix_ms: int

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if (
            self.type != ENROLLMENT_REQUEST_TYPE
            or self.profile != ENROLLMENT_REQUEST_PROFILE
        ):
            raise SchemaValidationError("enrollment request type/profile changed")
        if self.request_digest != "":
            validate_digest(self.request_digest)
        _authority_constants(
            authority=self.authority,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
            operational_only=self.operational_only,
        )
        _identifier(self.coordinator_id, "coordinator ID")
        _idempotency_key(self.invitation_id)
        validate_digest(self.invitation_digest)
        _identifier(self.worker_principal_id, "worker principal")
        _identifier(self.host_id, "worker host")
        validate_digest(self.bootstrap_manifest_digest)
        _capabilities(self.requested_capabilities, label="requested capabilities")
        validate_digest(self.certificate_signing_request_digest)
        validate_digest(self.subject_public_key_digest)
        _idempotency_key(self.idempotency_key)
        _window(
            issued_at_unix_ms=self.issued_at_unix_ms,
            expires_at_unix_ms=self.expires_at_unix_ms,
            maximum_ttl_ms=MAX_ENROLLMENT_REQUEST_TTL_MS,
            label="enrollment request",
        )

    @classmethod
    def bind(
        cls,
        *,
        coordinator_id: str,
        invitation_id: str,
        invitation_digest: str,
        worker_principal_id: str,
        host_id: str,
        bootstrap_manifest_digest: str,
        requested_capabilities: tuple[ControlWorkerCapability, ...],
        certificate_signing_request_der: bytes,
        subject_public_key_digest: str,
        idempotency_key: str,
        issued_at_unix_ms: int,
        expires_at_unix_ms: int,
    ) -> "DistributedWorkerEnrollmentRequest":
        csr = _csr_bytes(certificate_signing_request_der)
        return cls(
            coordinator_id=coordinator_id,
            invitation_id=invitation_id,
            invitation_digest=invitation_digest,
            worker_principal_id=worker_principal_id,
            host_id=host_id,
            bootstrap_manifest_digest=bootstrap_manifest_digest,
            requested_capabilities=requested_capabilities,
            certificate_signing_request_digest=sha256_digest(csr),
            subject_public_key_digest=subject_public_key_digest,
            idempotency_key=idempotency_key,
            issued_at_unix_ms=issued_at_unix_ms,
            expires_at_unix_ms=expires_at_unix_ms,
        ).with_digest()

    def to_bytes(self) -> bytes:
        self.require_valid_digest()
        return _record_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "DistributedWorkerEnrollmentRequest":
        return cls.from_dict(  # type: ignore[return-value]
            _record_object(payload, "enrollment request")
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributedWorkerEnrollmentReceipt(StrictModel):
    """Public exact-replay result for one consumed invitation."""

    IDENTITY_FIELD: ClassVar[str] = "receipt_digest"

    schema_version: int = SCHEMA_VERSION
    type: str = ENROLLMENT_RECEIPT_TYPE
    receipt_digest: str = ""
    profile: str = ENROLLMENT_RECEIPT_PROFILE
    authority: str = ENROLLMENT_AUTHORITY
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    operational_only: bool = True
    coordinator_id: str
    invitation_id: str
    invitation_digest: str
    request_digest: str
    idempotency_key: str
    worker_principal_id: str
    host_id: str
    bootstrap_manifest_digest: str
    capabilities: tuple[ControlWorkerCapability, ...]
    certificate_signing_request_digest: str
    subject_public_key_digest: str
    client_certificate_digest: str
    certificate_serial_number: str
    certificate_not_before_unix_ms: int
    certificate_not_after_unix_ms: int
    control_enrollment_digest: str
    accepted_at_unix_ms: int

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if (
            self.type != ENROLLMENT_RECEIPT_TYPE
            or self.profile != ENROLLMENT_RECEIPT_PROFILE
        ):
            raise SchemaValidationError("enrollment receipt type/profile changed")
        if self.receipt_digest != "":
            validate_digest(self.receipt_digest)
        _authority_constants(
            authority=self.authority,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
            operational_only=self.operational_only,
        )
        _identifier(self.coordinator_id, "coordinator ID")
        _idempotency_key(self.invitation_id)
        validate_digest(self.invitation_digest)
        validate_digest(self.request_digest)
        _idempotency_key(self.idempotency_key)
        _identifier(self.worker_principal_id, "worker principal")
        _identifier(self.host_id, "worker host")
        validate_digest(self.bootstrap_manifest_digest)
        _capabilities(self.capabilities, label="enrolled capabilities")
        validate_digest(self.certificate_signing_request_digest)
        validate_digest(self.subject_public_key_digest)
        validate_digest(self.client_certificate_digest)
        if (
            type(self.certificate_serial_number) is not str
            or _CERTIFICATE_SERIAL.fullmatch(self.certificate_serial_number) is None
        ):
            raise SchemaValidationError("certificate serial number is not canonical")
        _timestamp(self.certificate_not_before_unix_ms, "certificate not-before")
        _timestamp(self.certificate_not_after_unix_ms, "certificate not-after")
        if self.certificate_not_after_unix_ms < self.certificate_not_before_unix_ms:
            raise SchemaValidationError("certificate validity interval is reversed")
        validate_digest(self.control_enrollment_digest)
        _timestamp(self.accepted_at_unix_ms, "enrollment acceptance time")
        if not (
            self.certificate_not_before_unix_ms
            <= self.accepted_at_unix_ms
            <= self.certificate_not_after_unix_ms
        ):
            raise SchemaValidationError(
                "certificate is not valid at enrollment acceptance"
            )
        if (
            self.control_enrollment_digest
            != self.control_join_command.enrollment_digest
        ):
            raise SchemaValidationError(
                "control enrollment digest differs from receipt bindings"
            )

    @property
    def control_join_command(self) -> JoinWorkerCommand:
        """Return the public projection for a separately committed join.

        Applying this command still requires an operator credential and a new
        private worker bearer token.  Callers must not interpret this projection
        as proof that control-plane membership has already been committed.
        """

        return JoinWorkerCommand(
            principal_id=self.worker_principal_id,
            bootstrap_manifest_digest=self.bootstrap_manifest_digest,
            client_certificate_digest=self.client_certificate_digest,
            capabilities=self.capabilities,
        )

    def to_bytes(self) -> bytes:
        self.require_valid_digest()
        return _record_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "DistributedWorkerEnrollmentReceipt":
        return cls.from_dict(  # type: ignore[return-value]
            _record_object(payload, "enrollment receipt")
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class IssuedWorkerCertificate:
    """Public certificate material returned by an injected issuer."""

    certificate_der: bytes
    subject_public_key_digest: str
    serial_number: str
    not_before_unix_ms: int
    not_after_unix_ms: int

    def __post_init__(self) -> None:
        if (
            type(self.certificate_der) is not bytes
            or not 0 < len(self.certificate_der) <= MAX_ENROLLMENT_CERTIFICATE_BYTES
        ):
            raise DistributedEnrollmentCertificateError(
                "issued certificate is empty or unbounded"
            )
        validate_digest(self.subject_public_key_digest)
        if (
            type(self.serial_number) is not str
            or _CERTIFICATE_SERIAL.fullmatch(self.serial_number) is None
        ):
            raise DistributedEnrollmentCertificateError(
                "issued certificate serial number is not canonical"
            )
        _timestamp(self.not_before_unix_ms, "issued certificate not-before")
        _timestamp(self.not_after_unix_ms, "issued certificate not-after")
        if self.not_after_unix_ms < self.not_before_unix_ms:
            raise DistributedEnrollmentCertificateError(
                "issued certificate validity interval is reversed"
            )

    @property
    def certificate_digest(self) -> str:
        return sha256_digest(self.certificate_der)


@runtime_checkable
class WorkerCertificateIssuer(Protocol):
    """Certificate-authority seam containing public inputs only.

    Implementations must parse and verify the CSR proof of possession, verify
    its public-key digest against ``request.subject_public_key_digest``, and be
    exactly idempotent by ``request.request_digest``.  They receive neither the
    invitation secret nor any worker private key.
    """

    def issue_worker_certificate(
        self,
        *,
        request: DistributedWorkerEnrollmentRequest,
        certificate_signing_request_der: bytes,
    ) -> IssuedWorkerCertificate:
        """Sign or exactly replay one request-digest-keyed public CSR."""


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributedWorkerEnrollmentApplication:
    """Receipt plus replayable public certificate bytes returned to a worker."""

    receipt: DistributedWorkerEnrollmentReceipt
    certificate_der: bytes
    replayed: bool

    def __post_init__(self) -> None:
        if type(self.receipt) is not DistributedWorkerEnrollmentReceipt:
            raise TypeError("enrollment application receipt has wrong type")
        self.receipt.require_valid_digest()
        if type(self.certificate_der) is not bytes:
            raise TypeError("enrollment application certificate must be exact bytes")
        if (
            sha256_digest(self.certificate_der)
            != self.receipt.client_certificate_digest
        ):
            raise DistributedEnrollmentError(
                "enrollment application certificate differs from its receipt"
            )
        if type(self.replayed) is not bool:
            raise TypeError("enrollment application replay flag must be boolean")


_ENROLLMENT_REGISTRY_SCHEMA_VERSION = 2
_ENROLLMENT_REGISTRY_SCHEMA = """
CREATE TABLE distributed_enrollment_metadata (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    schema_version INTEGER NOT NULL,
    interface_version TEXT NOT NULL,
    invitation_count INTEGER NOT NULL CHECK (invitation_count >= 0),
    consumed_count INTEGER NOT NULL CHECK (
        consumed_count >= 0 AND consumed_count <= invitation_count
    )
);

CREATE TABLE distributed_enrollment_invitations (
    invitation_id TEXT PRIMARY KEY,
    invitation_digest TEXT NOT NULL UNIQUE,
    invitation_secret_digest TEXT NOT NULL UNIQUE,
    state TEXT NOT NULL CHECK (state IN ('available', 'consumed')),
    invitation_payload BLOB NOT NULL,
    accepted_request_digest TEXT UNIQUE,
    accepted_request_payload BLOB,
    receipt_digest TEXT UNIQUE,
    receipt_payload BLOB,
    client_certificate_digest TEXT UNIQUE,
    certificate_serial_number TEXT UNIQUE,
    certificate_der BLOB,
    CHECK (
        (state = 'available'
            AND accepted_request_digest IS NULL
            AND accepted_request_payload IS NULL
            AND receipt_digest IS NULL
            AND receipt_payload IS NULL
            AND client_certificate_digest IS NULL
            AND certificate_serial_number IS NULL
            AND certificate_der IS NULL)
        OR
        (state = 'consumed'
            AND accepted_request_digest IS NOT NULL
            AND accepted_request_payload IS NOT NULL
            AND receipt_digest IS NOT NULL
            AND receipt_payload IS NOT NULL
            AND client_certificate_digest IS NOT NULL
            AND certificate_serial_number IS NOT NULL
            AND certificate_der IS NOT NULL)
    )
);
"""


def _normalized_sql(value: str) -> str:
    return " ".join(value.split())


_ENROLLMENT_SCHEMA_OBJECTS: dict[str, tuple[str, str]] = {}
for _statement in _ENROLLMENT_REGISTRY_SCHEMA.split(";"):
    _statement = _statement.strip()
    if not _statement:
        continue
    _match = re.match(
        r"\ACREATE\s+(TABLE|INDEX)\s+([a-z_][a-z0-9_]*)\b",
        _statement,
        flags=re.IGNORECASE,
    )
    if _match is None:  # pragma: no cover - fixed module-owned schema.
        raise RuntimeError("enrollment registry schema statement is unrecognized")
    _kind, _name = _match.groups()
    _ENROLLMENT_SCHEMA_OBJECTS[_name] = (
        _kind.lower(),
        _normalized_sql(_statement),
    )
_ENROLLMENT_SCHEMA_OBJECT_NAMES = frozenset(_ENROLLMENT_SCHEMA_OBJECTS)


class SQLiteDistributedEnrollmentRegistry:
    """Thread/process-safe one-use invitation registry backed by SQLite."""

    interface_version = EXPERIMENTAL_DISTRIBUTED_ENROLLMENT_INTERFACE

    def __init__(
        self,
        database_path: str | Path,
        *,
        certificate_issuer: WorkerCertificateIssuer,
        clock_ns: Callable[[], int] = time.time_ns,
        busy_timeout_ms: int = 5_000,
    ) -> None:
        if not isinstance(certificate_issuer, WorkerCertificateIssuer):
            raise TypeError("certificate_issuer does not implement its protocol")
        if not callable(clock_ns):
            raise TypeError("enrollment clock must be callable")
        if type(busy_timeout_ms) is not int or not 0 <= busy_timeout_ms <= 300_000:
            raise DistributedEnrollmentError(
                "enrollment registry busy timeout is outside its bound"
            )
        path = Path(database_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self.database_path = path.resolve()
        self._issuer = certificate_issuer
        self._clock_ns = clock_ns
        self._lock = threading.RLock()
        self._closed = False
        try:
            self._connection = sqlite3.connect(
                self.database_path,
                timeout=busy_timeout_ms / 1_000,
                isolation_level=None,
                check_same_thread=False,
            )
            self._connection.row_factory = sqlite3.Row
            self._connection.execute(f"PRAGMA busy_timeout = {busy_timeout_ms}")
            self._connection.execute("PRAGMA foreign_keys = ON")
            self._connection.execute("PRAGMA synchronous = FULL")
            self._connection.execute("PRAGMA journal_mode = WAL")
            self._initialize_schema()
        except BaseException:
            connection = getattr(self, "_connection", None)
            if connection is not None:
                connection.close()
            self._closed = True
            raise

    def __enter__(self) -> "SQLiteDistributedEnrollmentRegistry":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._connection.close()
                self._closed = True

    def _begin(self, *, immediate: bool = True) -> sqlite3.Connection:
        if self._closed:
            raise DistributedEnrollmentError("enrollment registry is closed")
        self._connection.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
        return self._connection

    def _finish(self, *, failed: bool) -> None:
        if failed:
            if self._connection.in_transaction:
                self._connection.rollback()
        else:
            self._connection.commit()

    def _initialize_schema(self) -> None:
        with self._lock:
            connection = self._begin()
            failed = True
            try:
                present = {
                    row[0]
                    for row in connection.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'table' "
                        "AND name NOT LIKE 'sqlite_%'"
                    )
                }
                if "distributed_enrollment_metadata" not in present:
                    partial = present & _ENROLLMENT_SCHEMA_OBJECT_NAMES
                    if partial:
                        raise DistributedEnrollmentError(
                            "enrollment registry schema is partial"
                        )
                    for statement in _ENROLLMENT_REGISTRY_SCHEMA.split(";"):
                        if statement.strip():
                            connection.execute(statement)
                    connection.execute(
                        "INSERT INTO distributed_enrollment_metadata "
                        "(singleton, schema_version, interface_version, "
                        "invitation_count, consumed_count) "
                        "VALUES (1, ?, ?, 0, 0)",
                        (
                            _ENROLLMENT_REGISTRY_SCHEMA_VERSION,
                            EXPERIMENTAL_DISTRIBUTED_ENROLLMENT_INTERFACE,
                        ),
                    )
                self._require_schema(connection)
                self._require_metadata(connection)
                failed = False
            finally:
                self._finish(failed=failed)

    @staticmethod
    def _require_schema(connection: sqlite3.Connection) -> None:
        actual = {
            row["name"]: (row["type"], _normalized_sql(row["sql"]))
            for row in connection.execute(
                "SELECT type, name, sql FROM sqlite_master "
                "WHERE name NOT LIKE 'sqlite_%'"
            )
            if type(row["sql"]) is str
        }
        if actual != _ENROLLMENT_SCHEMA_OBJECTS:
            raise DistributedEnrollmentError("enrollment registry schema differs")

    @staticmethod
    def _require_metadata(connection: sqlite3.Connection) -> None:
        rows = connection.execute(
            "SELECT * FROM distributed_enrollment_metadata"
        ).fetchall()
        counts = connection.execute(
            "SELECT COUNT(*) AS invitation_count, "
            "COALESCE(SUM(CASE WHEN state = 'consumed' THEN 1 ELSE 0 END), 0) "
            "AS consumed_count FROM distributed_enrollment_invitations"
        ).fetchone()
        if (
            len(rows) != 1
            or rows[0]["singleton"] != 1
            or rows[0]["schema_version"] != _ENROLLMENT_REGISTRY_SCHEMA_VERSION
            or rows[0]["interface_version"]
            != EXPERIMENTAL_DISTRIBUTED_ENROLLMENT_INTERFACE
            or counts is None
            or type(counts["invitation_count"]) is not int
            or type(counts["consumed_count"]) is not int
            or rows[0]["invitation_count"] != counts["invitation_count"]
            or rows[0]["consumed_count"] != counts["consumed_count"]
        ):
            raise DistributedEnrollmentError(
                "enrollment registry metadata is invalid"
            )

    @staticmethod
    def _decode_invitation(row: sqlite3.Row) -> DistributedWorkerEnrollmentInvitation:
        payload = row["invitation_payload"]
        if type(payload) is not bytes:
            raise DistributedEnrollmentError(
                "durable enrollment invitation is not exact bytes"
            )
        try:
            invitation = DistributedWorkerEnrollmentInvitation.from_bytes(payload)
        except (TypeError, ValueError) as exc:
            raise DistributedEnrollmentError(
                "durable enrollment invitation is invalid"
            ) from exc
        if (
            invitation.invitation_id != row["invitation_id"]
            or invitation.invitation_digest != row["invitation_digest"]
            or invitation.invitation_secret_digest
            != row["invitation_secret_digest"]
        ):
            raise DistributedEnrollmentError(
                "durable enrollment invitation projection differs"
            )
        return invitation

    @staticmethod
    def _require_available_row(row: sqlite3.Row) -> None:
        if row["state"] != "available" or any(
            row[name] is not None
            for name in (
                "accepted_request_digest",
                "accepted_request_payload",
                "receipt_digest",
                "receipt_payload",
                "client_certificate_digest",
                "certificate_serial_number",
                "certificate_der",
            )
        ):
            raise DistributedEnrollmentError(
                "available invitation retains an enrollment result"
            )

    @staticmethod
    def _require_request_bindings(
        invitation: DistributedWorkerEnrollmentInvitation,
        request: DistributedWorkerEnrollmentRequest,
    ) -> None:
        if request.coordinator_id != invitation.coordinator_id:
            raise DistributedEnrollmentConflict(
                "request coordinator differs from invitation"
            )
        if (
            request.invitation_id != invitation.invitation_id
            or request.invitation_digest != invitation.invitation_digest
        ):
            raise DistributedEnrollmentConflict(
                "request invitation binding differs"
            )
        if request.worker_principal_id != invitation.worker_principal_id:
            raise DistributedEnrollmentConflict(
                "request worker principal differs from invitation"
            )
        if request.host_id != invitation.host_id:
            raise DistributedEnrollmentConflict(
                "request host differs from invitation"
            )
        if request.bootstrap_manifest_digest != invitation.bootstrap_manifest_digest:
            raise DistributedEnrollmentConflict(
                "request bootstrap manifest differs from invitation"
            )
        ceiling = {
            (capability.worker_identity_digest, capability.checker_identity_digest)
            for capability in invitation.capability_ceiling
        }
        requested = {
            (capability.worker_identity_digest, capability.checker_identity_digest)
            for capability in request.requested_capabilities
        }
        if not requested.issubset(ceiling):
            raise DistributedEnrollmentConflict(
                "requested capabilities exceed invitation ceiling"
            )

    @classmethod
    def _application_from_consumed_row(
        cls,
        row: sqlite3.Row,
        *,
        replayed: bool,
    ) -> tuple[
        DistributedWorkerEnrollmentRequest,
        DistributedWorkerEnrollmentApplication,
    ]:
        if row["state"] != "consumed":
            raise DistributedEnrollmentError(
                "durable enrollment invitation is not consumed"
            )
        request_payload = row["accepted_request_payload"]
        receipt_payload = row["receipt_payload"]
        certificate_der = row["certificate_der"]
        if (
            type(request_payload) is not bytes
            or type(receipt_payload) is not bytes
            or type(certificate_der) is not bytes
        ):
            raise DistributedEnrollmentError(
                "durable enrollment result is not exact bytes"
            )
        try:
            request = DistributedWorkerEnrollmentRequest.from_bytes(request_payload)
            receipt = DistributedWorkerEnrollmentReceipt.from_bytes(receipt_payload)
        except (TypeError, ValueError) as exc:
            raise DistributedEnrollmentError(
                "durable enrollment result is invalid"
            ) from exc
        if (
            request.request_digest != row["accepted_request_digest"]
            or receipt.receipt_digest != row["receipt_digest"]
            or receipt.request_digest != request.request_digest
            or receipt.coordinator_id != request.coordinator_id
            or receipt.invitation_id != request.invitation_id
            or receipt.invitation_digest != request.invitation_digest
            or receipt.idempotency_key != request.idempotency_key
            or receipt.worker_principal_id != request.worker_principal_id
            or receipt.host_id != request.host_id
            or receipt.bootstrap_manifest_digest != request.bootstrap_manifest_digest
            or receipt.capabilities != request.requested_capabilities
            or receipt.certificate_signing_request_digest
            != request.certificate_signing_request_digest
            or receipt.subject_public_key_digest != request.subject_public_key_digest
            or receipt.client_certificate_digest != row["client_certificate_digest"]
            or receipt.certificate_serial_number != row["certificate_serial_number"]
            or sha256_digest(certificate_der) != receipt.client_certificate_digest
        ):
            raise DistributedEnrollmentError(
                "durable enrollment result projection differs"
            )
        return request, DistributedWorkerEnrollmentApplication(
            receipt=receipt,
            certificate_der=certificate_der,
            replayed=replayed,
        )

    @classmethod
    def _require_consumed_bindings(
        cls,
        invitation: DistributedWorkerEnrollmentInvitation,
        request: DistributedWorkerEnrollmentRequest,
        application: DistributedWorkerEnrollmentApplication,
    ) -> None:
        cls._require_request_bindings(invitation, request)
        receipt = application.receipt
        if receipt.coordinator_id != invitation.coordinator_id:
            raise DistributedEnrollmentError(
                "durable receipt coordinator differs from invitation"
            )
        if not (
            invitation.issued_at_unix_ms
            <= receipt.accepted_at_unix_ms
            <= invitation.expires_at_unix_ms
        ):
            raise DistributedEnrollmentError(
                "durable receipt acceptance is outside its invitation window"
            )
        if not (
            request.issued_at_unix_ms
            <= receipt.accepted_at_unix_ms
            <= request.expires_at_unix_ms
        ):
            raise DistributedEnrollmentError(
                "durable receipt acceptance is outside its request window"
            )

    @classmethod
    def _require_rows_integrity(
        cls,
        connection: sqlite3.Connection,
    ) -> tuple[sqlite3.Row, ...]:
        """Validate every bounded durable invitation in the current transaction."""

        rows = connection.execute(
            "SELECT * FROM distributed_enrollment_invitations "
            "ORDER BY invitation_id LIMIT ?",
            (MAX_ENROLLMENT_INVITATIONS + 1,),
        ).fetchall()
        if len(rows) > MAX_ENROLLMENT_INVITATIONS:
            raise DistributedEnrollmentError(
                "durable enrollment invitation set exceeds its bound"
            )
        for row in rows:
            invitation = cls._decode_invitation(row)
            if row["state"] == "available":
                cls._require_available_row(row)
            elif row["state"] == "consumed":
                request, application = cls._application_from_consumed_row(
                    row,
                    replayed=True,
                )
                cls._require_consumed_bindings(
                    invitation,
                    request,
                    application,
                )
            else:
                raise DistributedEnrollmentError(
                    "durable enrollment invitation state is invalid"
                )
        return tuple(rows)

    def register_invitation(
        self,
        invitation: DistributedWorkerEnrollmentInvitation,
    ) -> bool:
        """Durably register an invitation; return ``False`` on exact replay.

        This is a trusted operator seam.  The raw secret used by ``bind`` is
        intentionally absent from this signature and from every SQL binding.
        """

        if type(invitation) is not DistributedWorkerEnrollmentInvitation:
            raise TypeError("enrollment invitation has wrong type")
        invitation.require_valid_digest()
        payload = invitation.to_bytes()
        with self._lock:
            connection = self._begin()
            failed = True
            try:
                # Schema and durable cardinality are checked in the same write
                # transaction that follows.  A registry opened before an
                # injected trigger or row deletion must not bless that change.
                self._require_schema(connection)
                self._require_metadata(connection)
                self._require_rows_integrity(connection)
                existing = connection.execute(
                    "SELECT * FROM distributed_enrollment_invitations "
                    "WHERE invitation_id = ?",
                    (invitation.invitation_id,),
                ).fetchone()
                if existing is not None:
                    retained = self._decode_invitation(existing)
                    if (
                        retained != invitation
                        or existing["invitation_payload"] != payload
                    ):
                        raise DistributedEnrollmentConflict(
                            "invitation ID is already bound to another invitation"
                        )
                    if existing["state"] == "available":
                        self._require_available_row(existing)
                    elif existing["state"] == "consumed":
                        retained_request, application = (
                            self._application_from_consumed_row(
                                existing,
                                replayed=True,
                            )
                        )
                        self._require_consumed_bindings(
                            retained,
                            retained_request,
                            application,
                        )
                    else:
                        raise DistributedEnrollmentError(
                            "durable enrollment invitation state is invalid"
                        )
                    failed = False
                    return False
                now_unix_ms = _clock_ms(self._clock_ns)
                _require_current_window(
                    issued_at_unix_ms=invitation.issued_at_unix_ms,
                    expires_at_unix_ms=invitation.expires_at_unix_ms,
                    now_unix_ms=now_unix_ms,
                    label="enrollment invitation",
                )
                count = connection.execute(
                    "SELECT COUNT(*) FROM distributed_enrollment_invitations"
                ).fetchone()[0]
                if count >= MAX_ENROLLMENT_INVITATIONS:
                    raise DistributedEnrollmentError(
                        "enrollment invitation registry reached its bound"
                    )
                connection.execute(
                    "INSERT INTO distributed_enrollment_invitations "
                    "(invitation_id, invitation_digest, invitation_secret_digest, "
                    "state, invitation_payload) VALUES (?, ?, ?, 'available', ?)",
                    (
                        invitation.invitation_id,
                        invitation.invitation_digest,
                        invitation.invitation_secret_digest,
                        payload,
                    ),
                )
                if connection.execute(
                    "UPDATE distributed_enrollment_metadata SET "
                    "invitation_count = invitation_count + 1 "
                    "WHERE singleton = 1"
                ).rowcount != 1:
                    raise DistributedEnrollmentError(
                        "enrollment registry metadata update failed"
                    )
                self._require_metadata(connection)
                failed = False
                return True
            except sqlite3.IntegrityError as exc:
                raise DistributedEnrollmentConflict(
                    "invitation identity or credential is already registered"
                ) from exc
            finally:
                self._finish(failed=failed)

    def enroll(
        self,
        request: DistributedWorkerEnrollmentRequest,
        *,
        invitation_secret: str,
        certificate_signing_request_der: bytes,
    ) -> DistributedWorkerEnrollmentApplication:
        """Authenticate, consume, sign, and durably receipt one invitation."""

        if type(request) is not DistributedWorkerEnrollmentRequest:
            raise TypeError("enrollment request has wrong type")
        request.require_valid_digest()
        csr = _csr_bytes(certificate_signing_request_der)
        if sha256_digest(csr) != request.certificate_signing_request_digest:
            raise DistributedEnrollmentConflict(
                "certificate signing request differs from request digest"
            )
        supplied_secret_digest = _secret_digest(invitation_secret)

        with self._lock:
            connection = self._begin()
            failed = True
            try:
                self._require_schema(connection)
                self._require_metadata(connection)
                row = connection.execute(
                    "SELECT * FROM distributed_enrollment_invitations "
                    "WHERE invitation_id = ?",
                    (request.invitation_id,),
                ).fetchone()
                if row is None:
                    raise DistributedEnrollmentUnauthorized(
                        "invitation credential is invalid"
                    )
                invitation = self._decode_invitation(row)
                if not hmac.compare_digest(
                    supplied_secret_digest,
                    invitation.invitation_secret_digest,
                ):
                    raise DistributedEnrollmentUnauthorized(
                        "invitation credential is invalid"
                    )
                # Authenticate the selected invitation before doing the bounded
                # global scan so an unauthenticated caller cannot turn a bogus
                # invitation ID or secret into an O(registry-size) request.
                # The scan still precedes certificate issuance and mutation in
                # this same write transaction.
                self._require_rows_integrity(connection)
                if row["state"] == "consumed":
                    retained_request, application = self._application_from_consumed_row(
                        row,
                        replayed=True,
                    )
                    self._require_consumed_bindings(
                        invitation,
                        retained_request,
                        application,
                    )
                    if retained_request.request_digest == request.request_digest:
                        if retained_request.to_bytes() != request.to_bytes():
                            raise DistributedEnrollmentError(
                                "equal enrollment request digests have unequal bytes"
                            )
                        failed = False
                        return application
                    if retained_request.idempotency_key == request.idempotency_key:
                        raise DistributedEnrollmentConflict(
                            "enrollment idempotency key was reused"
                        )
                    raise DistributedEnrollmentConflict(
                        "enrollment invitation was already consumed"
                    )
                if row["state"] != "available":
                    raise DistributedEnrollmentError(
                        "durable enrollment invitation state is invalid"
                    )
                self._require_available_row(row)

                self._require_request_bindings(invitation, request)
                now_unix_ms = _clock_ms(self._clock_ns)
                _require_current_window(
                    issued_at_unix_ms=invitation.issued_at_unix_ms,
                    expires_at_unix_ms=invitation.expires_at_unix_ms,
                    now_unix_ms=now_unix_ms,
                    label="enrollment invitation",
                )
                _require_current_window(
                    issued_at_unix_ms=request.issued_at_unix_ms,
                    expires_at_unix_ms=request.expires_at_unix_ms,
                    now_unix_ms=now_unix_ms,
                    label="enrollment request",
                )
                try:
                    issued = self._issuer.issue_worker_certificate(
                        request=request,
                        certificate_signing_request_der=csr,
                    )
                except DistributedEnrollmentError:
                    raise
                except Exception as exc:
                    raise DistributedEnrollmentCertificateError(
                        "certificate issuer failed"
                    ) from exc
                if type(issued) is not IssuedWorkerCertificate:
                    raise DistributedEnrollmentCertificateError(
                        "certificate issuer returned the wrong result type"
                    )
                issued.__post_init__()
                if (
                    issued.subject_public_key_digest
                    != request.subject_public_key_digest
                ):
                    raise DistributedEnrollmentCertificateError(
                        "issued certificate public key differs from request"
                    )
                # Certificate issuance is an injected external operation.  It
                # may outlive either public enrollment window, so the time
                # sampled before invoking it cannot authorize the durable
                # consume below.
                now_unix_ms = _clock_ms(self._clock_ns)
                _require_current_window(
                    issued_at_unix_ms=invitation.issued_at_unix_ms,
                    expires_at_unix_ms=invitation.expires_at_unix_ms,
                    now_unix_ms=now_unix_ms,
                    label="enrollment invitation",
                )
                _require_current_window(
                    issued_at_unix_ms=request.issued_at_unix_ms,
                    expires_at_unix_ms=request.expires_at_unix_ms,
                    now_unix_ms=now_unix_ms,
                    label="enrollment request",
                )
                if not (
                    issued.not_before_unix_ms
                    <= now_unix_ms
                    <= issued.not_after_unix_ms
                ):
                    raise DistributedEnrollmentCertificateError(
                        "issued certificate is not currently valid"
                    )
                if invitation_secret.encode("ascii") in issued.certificate_der:
                    raise DistributedEnrollmentCertificateError(
                        "issued certificate contains private enrollment material"
                    )

                join = JoinWorkerCommand(
                    principal_id=request.worker_principal_id,
                    bootstrap_manifest_digest=request.bootstrap_manifest_digest,
                    client_certificate_digest=issued.certificate_digest,
                    capabilities=request.requested_capabilities,
                )
                receipt = DistributedWorkerEnrollmentReceipt(
                    coordinator_id=request.coordinator_id,
                    invitation_id=request.invitation_id,
                    invitation_digest=request.invitation_digest,
                    request_digest=request.request_digest,
                    idempotency_key=request.idempotency_key,
                    worker_principal_id=request.worker_principal_id,
                    host_id=request.host_id,
                    bootstrap_manifest_digest=request.bootstrap_manifest_digest,
                    capabilities=request.requested_capabilities,
                    certificate_signing_request_digest=(
                        request.certificate_signing_request_digest
                    ),
                    subject_public_key_digest=request.subject_public_key_digest,
                    client_certificate_digest=issued.certificate_digest,
                    certificate_serial_number=issued.serial_number,
                    certificate_not_before_unix_ms=issued.not_before_unix_ms,
                    certificate_not_after_unix_ms=issued.not_after_unix_ms,
                    control_enrollment_digest=join.enrollment_digest,
                    accepted_at_unix_ms=now_unix_ms,
                ).with_digest()
                request_payload = request.to_bytes()
                receipt_payload = receipt.to_bytes()
                changed = connection.execute(
                    "UPDATE distributed_enrollment_invitations SET "
                    "state = 'consumed', accepted_request_digest = ?, "
                    "accepted_request_payload = ?, receipt_digest = ?, "
                    "receipt_payload = ?, client_certificate_digest = ?, "
                    "certificate_serial_number = ?, certificate_der = ? "
                    "WHERE invitation_id = ? AND state = 'available'",
                    (
                        request.request_digest,
                        request_payload,
                        receipt.receipt_digest,
                        receipt_payload,
                        issued.certificate_digest,
                        issued.serial_number,
                        issued.certificate_der,
                        invitation.invitation_id,
                    ),
                ).rowcount
                if changed != 1:
                    raise DistributedEnrollmentConflict(
                        "enrollment invitation changed concurrently"
                    )
                if connection.execute(
                    "UPDATE distributed_enrollment_metadata SET "
                    "consumed_count = consumed_count + 1 WHERE singleton = 1"
                ).rowcount != 1:
                    raise DistributedEnrollmentError(
                        "enrollment registry metadata update failed"
                    )
                self._require_metadata(connection)
                failed = False
                return DistributedWorkerEnrollmentApplication(
                    receipt=receipt,
                    certificate_der=issued.certificate_der,
                    replayed=False,
                )
            except sqlite3.IntegrityError as exc:
                raise DistributedEnrollmentConflict(
                    "issued certificate or enrollment identity is already registered"
                ) from exc
            finally:
                self._finish(failed=failed)

    def check_integrity(self) -> int:
        """Strictly verify schema, canonical rows, and public result bindings."""

        with self._lock:
            connection = self._begin(immediate=False)
            failed = True
            try:
                self._require_schema(connection)
                self._require_metadata(connection)
                detail = connection.execute("PRAGMA integrity_check").fetchone()[0]
                if detail != "ok":
                    raise DistributedEnrollmentError(
                        f"enrollment registry SQLite integrity failed: {detail}"
                    )
                if (
                    connection.execute("PRAGMA foreign_key_check").fetchone()
                    is not None
                ):
                    raise DistributedEnrollmentError(
                        "enrollment registry foreign-key check failed"
                    )
                rows = self._require_rows_integrity(connection)
                failed = False
                return len(rows)
            finally:
                self._finish(failed=failed)


__all__ = [
    "ENROLLMENT_AUTHORITY",
    "ENROLLMENT_INVITATION_PROFILE",
    "ENROLLMENT_INVITATION_TYPE",
    "ENROLLMENT_RECEIPT_PROFILE",
    "ENROLLMENT_RECEIPT_TYPE",
    "ENROLLMENT_REQUEST_PROFILE",
    "ENROLLMENT_REQUEST_TYPE",
    "EXPERIMENTAL_DISTRIBUTED_ENROLLMENT_INTERFACE",
    "DistributedEnrollmentCertificateError",
    "DistributedEnrollmentConflict",
    "DistributedEnrollmentError",
    "DistributedEnrollmentReplayRejected",
    "DistributedEnrollmentUnauthorized",
    "DistributedWorkerEnrollmentApplication",
    "DistributedWorkerEnrollmentInvitation",
    "DistributedWorkerEnrollmentReceipt",
    "DistributedWorkerEnrollmentRequest",
    "IssuedWorkerCertificate",
    "SQLiteDistributedEnrollmentRegistry",
    "WorkerCertificateIssuer",
]
