"""Pinned authority-inert worker loop for distributed research leases.

The optional control binding lets a dynamically enrolled worker activate,
observe a drain request, finish its current lease, and acknowledge the drain
before taking more work.  It does not give the worker mathematical authority.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
import os
from pathlib import Path
import secrets
import stat
import threading
import time
from typing import Callable, ClassVar

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.storage import ContentAddressedStore

from .campaign import ResearchAttemptExecutor
from .distributed_http import (
    DistributedHTTPClient,
    DistributedHTTPError,
    DistributedLeaseCredential,
    DistributedLeaseGrant,
)
from .distributed_control import (
    DistributedWorkerActivationRequest,
    DistributedWorkerDrainAcknowledgement,
)
from .distributed_wire import (
    MAX_COMPLETION_BUNDLE_BYTES,
    MAX_WORK_BUNDLE_BYTES,
    CompletionBundle,
    DistributedWireError,
    WorkBundle,
    _decode_canonical_object,
)
from .runtime_activity import (
    ResearchRuntimeActivityError,
    ResearchRuntimeActivitySource,
)


COMPLETION_OUTBOX_PROFILE = "proofgraph.research.worker-completion-outbox/1"
MAX_PENDING_OUTBOX_ENTRIES = 256
MAX_COMPLETION_OUTBOX_BYTES = (
    4 * ((MAX_WORK_BUNDLE_BYTES + 2) // 3)
    + 4 * ((MAX_COMPLETION_BUNDLE_BYTES + 2) // 3)
    + 64 * 1024
)
_OUTBOX_SUFFIX = ".completion-outbox.json"
_MAX_COORDINATOR_ORIGIN_BYTES = 4096
_MAX_SQLITE_INTEGER = (1 << 63) - 1
_MAX_CONTROL_RECONCILIATIONS = 4

# These are protocol/integrity failures surfaced with a 5xx status by the
# small HTTP client. Retrying them could hide coordinator drift. Other 5xx
# responses are transport/service ambiguity and are safe to retry: no
# mathematical authority is granted by a failed request, while completion
# bytes have already been fsynced before their first submission.
_FATAL_5XX_REASON_CODES = frozenset(
    {
        "activity_receipt_mismatch",
        "claim_response_profile_mismatch",
        "completion_receipt_mismatch",
        "input_digest_mismatch",
        "invalid_response_cap",
        "invalid_response_length",
        "missing_activity_response",
        "missing_completion_response",
        "missing_heartbeat_response",
        "missing_input_response",
        "no_content_response_body",
        "object_integrity_failure",
        "response_length_mismatch",
        "response_too_large",
        "unexpected_response_status",
        "worker_control_receipt_mismatch",
        "worker_control_response_missing",
        "worker_control_status_mismatch",
        "worker_control_status_missing",
    }
)


class DistributedWorkerError(RuntimeError):
    """A remote worker cannot safely finish its authority-inert attempt."""


class DistributedWorkerRetryableError(DistributedWorkerError):
    """An authority-inert worker turn should retry after transport ambiguity."""


class _DistributedWorkerLeaseYield(RuntimeError):
    """The exact lease was definitively stale before execution began."""


def _decode_outbox_payload(value: object, *, maximum: int, label: str) -> bytes:
    if type(value) is not str or len(value) > 4 * ((maximum + 2) // 3):
        raise DistributedWorkerError(f"worker outbox {label} is invalid")
    try:
        payload = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise DistributedWorkerError(f"worker outbox {label} is invalid") from exc
    if (
        not payload
        or len(payload) > maximum
        or base64.b64encode(payload).decode("ascii") != value
    ):
        raise DistributedWorkerError(f"worker outbox {label} is invalid")
    return payload


@dataclass(frozen=True, slots=True)
class _CompletionOutboxRecord:
    """One exact completion plus the lease grant needed to replay it."""

    coordinator_origin: str
    credential: DistributedLeaseCredential
    lease_expires_ns: int
    work_bundle_payload: bytes
    completion_bundle_payload: bytes
    profile: str = COMPLETION_OUTBOX_PROFILE

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "completion_bundle_base64",
            "coordinator_origin",
            "credential",
            "lease_expires_ns",
            "profile",
            "work_bundle_base64",
        }
    )

    def __post_init__(self) -> None:
        if (
            type(self.coordinator_origin) is not str
            or not self.coordinator_origin
            or self.coordinator_origin.strip() != self.coordinator_origin
            or len(self.coordinator_origin.encode("utf-8"))
            > _MAX_COORDINATOR_ORIGIN_BYTES
        ):
            raise DistributedWorkerError("worker outbox coordinator origin is invalid")
        if type(self.credential) is not DistributedLeaseCredential:
            raise DistributedWorkerError("worker outbox credential has wrong type")
        self.credential.__post_init__()
        if (
            type(self.lease_expires_ns) is not int
            or not 1 <= self.lease_expires_ns <= _MAX_SQLITE_INTEGER
        ):
            raise DistributedWorkerError("worker outbox lease expiry is invalid")
        if type(self.work_bundle_payload) is not bytes or not self.work_bundle_payload:
            raise DistributedWorkerError("worker outbox work bundle is invalid")
        if (
            type(self.completion_bundle_payload) is not bytes
            or not self.completion_bundle_payload
        ):
            raise DistributedWorkerError("worker outbox completion bundle is invalid")
        if self.profile != COMPLETION_OUTBOX_PROFILE:
            raise DistributedWorkerError("worker outbox profile is invalid")
        try:
            work_bundle = WorkBundle.from_bytes(self.work_bundle_payload)
            grant = DistributedLeaseGrant(
                self.credential,
                self.lease_expires_ns,
                work_bundle,
            )
            completion = CompletionBundle.from_bytes(
                self.completion_bundle_payload,
                work_bundle,
            )
            completion.checked_attempt(work_bundle)
        except (DistributedHTTPError, DistributedWireError, TypeError, ValueError) as exc:
            raise DistributedWorkerError(
                "worker outbox components are not exactly cross-bound"
            ) from exc
        if grant.credential.work_digest != completion.completion.work_digest:
            raise DistributedWorkerError("worker outbox completion names another work")

    @classmethod
    def bind(
        cls,
        coordinator_origin: str,
        grant: DistributedLeaseGrant,
        completion_bundle_payload: bytes,
    ) -> "_CompletionOutboxRecord":
        if type(grant) is not DistributedLeaseGrant:
            raise DistributedWorkerError("worker outbox grant has wrong type")
        grant.__post_init__()
        result = cls(
            coordinator_origin,
            grant.credential,
            grant.lease_expires_ns,
            grant.work_bundle.to_bytes(),
            completion_bundle_payload,
        )
        result.__post_init__()
        return result

    @property
    def grant(self) -> DistributedLeaseGrant:
        return DistributedLeaseGrant(
            self.credential,
            self.lease_expires_ns,
            WorkBundle.from_bytes(self.work_bundle_payload),
        )

    @property
    def completion(self) -> CompletionBundle:
        grant = self.grant
        return CompletionBundle.from_bytes(
            self.completion_bundle_payload,
            grant.work_bundle,
        )

    @property
    def expected_filename(self) -> str:
        work_hexadecimal = self.credential.work_digest.removeprefix("sha256:")
        return (
            f"{work_hexadecimal}.generation-{self.credential.generation}"
            f"{_OUTBOX_SUFFIX}"
        )

    def to_bytes(self) -> bytes:
        self.__post_init__()
        payload = canonical_json_bytes(
            {
                "completion_bundle_base64": base64.b64encode(
                    self.completion_bundle_payload
                ).decode("ascii"),
                "coordinator_origin": self.coordinator_origin,
                "credential": self.credential.to_dict(),
                "lease_expires_ns": self.lease_expires_ns,
                "profile": self.profile,
                "work_bundle_base64": base64.b64encode(
                    self.work_bundle_payload
                ).decode("ascii"),
            }
        )
        if len(payload) > MAX_COMPLETION_OUTBOX_BYTES:
            raise DistributedWorkerError("worker outbox record exceeds its byte cap")
        return payload

    @classmethod
    def from_bytes(cls, payload: bytes) -> "_CompletionOutboxRecord":
        try:
            raw = _decode_canonical_object(
                payload,
                label="worker completion outbox",
                maximum=MAX_COMPLETION_OUTBOX_BYTES,
            )
        except DistributedWireError as exc:
            raise DistributedWorkerError("worker outbox is not canonical") from exc
        if frozenset(raw) != cls._FIELDS or any(type(key) is not str for key in raw):
            raise DistributedWorkerError("worker outbox has inexact fields")
        if raw["profile"] != COMPLETION_OUTBOX_PROFILE:
            raise DistributedWorkerError("worker outbox profile is invalid")
        try:
            result = cls(
                coordinator_origin=raw["coordinator_origin"],  # type: ignore[arg-type]
                credential=DistributedLeaseCredential.from_dict(raw["credential"]),
                lease_expires_ns=raw["lease_expires_ns"],  # type: ignore[arg-type]
                work_bundle_payload=_decode_outbox_payload(
                    raw["work_bundle_base64"],
                    maximum=MAX_WORK_BUNDLE_BYTES,
                    label="work bundle",
                ),
                completion_bundle_payload=_decode_outbox_payload(
                    raw["completion_bundle_base64"],
                    maximum=MAX_COMPLETION_BUNDLE_BYTES,
                    label="completion bundle",
                ),
            )
        except DistributedHTTPError as exc:
            raise DistributedWorkerError("worker outbox credential is invalid") from exc
        if result.to_bytes() != payload:
            raise DistributedWorkerError("worker outbox canonical bytes changed")
        return result


@dataclass(frozen=True, slots=True)
class DistributedWorkerRun:
    status: str
    work_digest: str | None = None
    completion_digest: str | None = None
    worker_identity_digest: str | None = None
    checker_identity_digest: str | None = None

    def __post_init__(self) -> None:
        if self.status not in ("idle", "completed"):
            raise DistributedWorkerError("worker run status is invalid")
        values = (
            self.work_digest,
            self.completion_digest,
            self.worker_identity_digest,
            self.checker_identity_digest,
        )
        if self.status == "idle":
            if any(value is not None for value in values):
                raise DistributedWorkerError("idle worker run cannot name work")
        else:
            if any(value is None for value in values):
                raise DistributedWorkerError("completed worker run is incomplete")
            for value in values:
                try:
                    validate_digest(value)  # type: ignore[arg-type]
                except (TypeError, ValueError) as exc:
                    raise DistributedWorkerError(
                        "completed worker run has an invalid digest"
                    ) from exc


class DistributedWorkerAgent:
    """Claim, download, execute/check, spool, and durably complete one order.

    The agent receives no journal, coordinator CAS path, broker handle, or
    adapter.  Its runtime-only attempt executor is pinned by the advertised
    worker/checker route.  Every cached input is rehashed before use, and exact
    completion bytes are fsynced to the worker spool before network submission.
    """

    def __init__(
        self,
        client: DistributedHTTPClient,
        *,
        consumer_id: str,
        capabilities: tuple[tuple[str, str], ...],
        attempt_executor: ResearchAttemptExecutor,
        cache: ContentAddressedStore,
        spool_directory: str | Path,
        heartbeat_interval_seconds: float = 10.0,
        runtime_activity_path: str | Path | None = None,
        activity_report_interval_seconds: float = 1.0,
        control_principal_id: str | None = None,
        control_enrollment_digest: str | None = None,
        completion_attempts: int = 3,
        retry_delay_seconds: float = 0.25,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if type(client) is not DistributedHTTPClient:
            raise TypeError("distributed worker requires an exact HTTP client")
        if type(consumer_id) is not str or not consumer_id:
            raise DistributedWorkerError("worker consumer ID is empty")
        if type(capabilities) is not tuple or not capabilities:
            raise DistributedWorkerError("worker capabilities are empty")
        normalized: list[tuple[str, str]] = []
        for pair in capabilities:
            if type(pair) is not tuple or len(pair) != 2:
                raise DistributedWorkerError("worker capability has wrong shape")
            try:
                normalized.append(
                    (validate_digest(pair[0]), validate_digest(pair[1]))
                )
            except (TypeError, ValueError) as exc:
                raise DistributedWorkerError(
                    "worker capability has an invalid digest"
                ) from exc
        if tuple(normalized) != tuple(sorted(set(normalized))):
            raise DistributedWorkerError(
                "worker capabilities must be sorted and unique"
            )
        if not isinstance(attempt_executor, ResearchAttemptExecutor):
            raise DistributedWorkerError("worker attempt executor is invalid")
        if not isinstance(cache, ContentAddressedStore):
            raise DistributedWorkerError("worker cache is invalid")
        if (
            type(heartbeat_interval_seconds) not in (int, float)
            or heartbeat_interval_seconds <= 0
        ):
            raise DistributedWorkerError("heartbeat interval must be positive")
        if (
            type(activity_report_interval_seconds) not in (int, float)
            or activity_report_interval_seconds <= 0
        ):
            raise DistributedWorkerError("activity report interval must be positive")
        if type(completion_attempts) is not int or not 1 <= completion_attempts <= 100:
            raise DistributedWorkerError("completion attempt count is invalid")
        if (
            type(retry_delay_seconds) not in (int, float)
            or retry_delay_seconds < 0
            or not callable(sleep)
        ):
            raise DistributedWorkerError("worker retry configuration is invalid")
        if (control_principal_id is None) != (control_enrollment_digest is None):
            raise DistributedWorkerError(
                "worker control principal and enrollment must be configured together"
            )
        if control_principal_id is not None:
            if type(control_principal_id) is not str or not control_principal_id:
                raise DistributedWorkerError("worker control principal is invalid")
            try:
                validate_digest(control_enrollment_digest)  # type: ignore[arg-type]
            except (TypeError, ValueError) as exc:
                raise DistributedWorkerError(
                    "worker control enrollment is invalid"
                ) from exc
        spool = Path(spool_directory)
        if spool.is_symlink():
            raise DistributedWorkerError("worker spool cannot be a symlink")
        spool.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not spool.is_dir() or spool.is_symlink():
            raise DistributedWorkerError("worker spool is not a directory")
        try:
            spool.chmod(0o700)
        except OSError as exc:
            raise DistributedWorkerError("worker spool cannot be made private") from exc
        pending_spool = self._ensure_directory(spool / "pending")
        acknowledged_spool = self._ensure_directory(spool / "acknowledged")
        quarantine_spool = self._ensure_directory(spool / "quarantine")

        self.client = client
        self.consumer_id = consumer_id
        self.capabilities = tuple(normalized)
        self.attempt_executor = attempt_executor
        self.cache = cache
        self.spool_directory = spool
        self.pending_spool_directory = pending_spool
        self.acknowledged_spool_directory = acknowledged_spool
        self.quarantine_spool_directory = quarantine_spool
        self.heartbeat_interval_seconds = float(heartbeat_interval_seconds)
        self.runtime_activity_source = (
            None
            if runtime_activity_path is None
            else ResearchRuntimeActivitySource(runtime_activity_path)
        )
        self.activity_report_interval_seconds = float(
            activity_report_interval_seconds
        )
        self.control_principal_id = control_principal_id
        self.control_enrollment_digest = control_enrollment_digest
        self.completion_attempts = completion_attempts
        self.retry_delay_seconds = float(retry_delay_seconds)
        self._sleep = sleep

    def run_once(
        self,
        *,
        admission_open: Callable[[], bool] | None = None,
    ) -> DistributedWorkerRun:
        """Replay a completion, then execute at most one admitted order.

        ``admission_open`` is deliberately consulted only after the durable
        completion outbox has been replayed.  A supervisor can therefore close
        new-work admission at a campaign deadline while still giving an exact,
        already-produced completion its bounded submission turn.  The predicate
        is rechecked immediately before each broker claim so time spent in
        control reconciliation cannot reopen the check-to-claim race.
        """

        if admission_open is not None and not callable(admission_open):
            raise DistributedWorkerError("worker admission predicate is invalid")

        replayed = self._replay_pending_outbox()
        if replayed is not None:
            return replayed
        if not self._control_may_claim():
            return DistributedWorkerRun(status="idle")

        grant: DistributedLeaseGrant | None = None
        selected_route: tuple[str, str] | None = None
        for worker_identity, checker_identity in self.capabilities:
            if admission_open is not None:
                try:
                    admitted = admission_open()
                except Exception as exc:
                    raise DistributedWorkerError(
                        "worker admission predicate failed"
                    ) from exc
                if type(admitted) is not bool:
                    raise DistributedWorkerError(
                        "worker admission predicate returned another type"
                    )
                if not admitted:
                    return DistributedWorkerRun(status="idle")
            try:
                grant = self.client.claim(
                    self.consumer_id,
                    worker_identity,
                    checker_identity,
                )
            except DistributedHTTPError as exc:
                if self._is_definitive_lease_loss(exc):
                    # Claim carries no lease credential. This response can
                    # only mean the serving coordinator lifetime was fenced
                    # while the request was in flight; yield until the
                    # supervisor stops us or a current coordinator responds.
                    return DistributedWorkerRun(status="idle")
                if self._claim_rejected_by_control_transition(exc):
                    return DistributedWorkerRun(status="idle")
                self._raise_if_retryable_transport(exc, stage="claim")
                raise
            except OSError as exc:
                raise DistributedWorkerRetryableError(
                    "worker claim is pending after a retryable transport failure"
                ) from exc
            if grant is not None:
                selected_route = (worker_identity, checker_identity)
                break
        if grant is None or selected_route is None:
            return DistributedWorkerRun("idle")

        work = grant.work_bundle.work_order
        if selected_route != (
            work.worker_identity_digest,
            work.checker_identity_digest,
        ):
            raise DistributedWorkerError("claimed work differs from selected route")

        stop_heartbeat = threading.Event()
        heartbeat_errors: list[BaseException] = []
        stop_activity = threading.Event()

        def heartbeat_loop() -> None:
            while not stop_heartbeat.wait(self.heartbeat_interval_seconds):
                try:
                    self.client.heartbeat(grant)
                except DistributedHTTPError as exc:
                    if self._is_retryable_transport(exc):
                        # A missing heartbeat response is not proof that the
                        # renewal failed. Keep renewing until a definitive
                        # rejection or the exact attempt settles.
                        continue
                    heartbeat_errors.append(exc)
                    stop_heartbeat.set()
                except OSError:
                    # An alternate/injected client may expose a socket or read
                    # failure directly instead of canonicalizing it.
                    continue
                except BaseException as exc:
                    heartbeat_errors.append(exc)
                    stop_heartbeat.set()

        def report_activity_once() -> None:
            source = self.runtime_activity_source
            if source is None:
                return
            try:
                activity = source.read()
                if activity is None or (
                    activity.campaign_digest != work.campaign_digest
                    or activity.action_digest != work.action_digest
                    or activity.node_envelope_digest
                    != work.node_envelope_digest
                ):
                    return
                self.client.report_activity(grant, activity)
            except (
                DistributedHTTPError,
                OSError,
                ValueError,
                ResearchRuntimeActivityError,
            ):
                # Activity is disposable and authority-inert.  A malformed,
                # racing, or temporarily unavailable sidecar must never abort
                # the exact worker/completion path.
                return

        def activity_loop() -> None:
            report_activity_once()
            while not stop_activity.wait(self.activity_report_interval_seconds):
                report_activity_once()

        heartbeat = threading.Thread(target=heartbeat_loop, daemon=True)
        activity_thread = (
            None
            if self.runtime_activity_source is None
            else threading.Thread(target=activity_loop, daemon=True)
        )
        heartbeat.start()
        if activity_thread is not None:
            activity_thread.start()
        try:
            try:
                inputs = self._resolve_inputs(grant)
            except _DistributedWorkerLeaseYield:
                return DistributedWorkerRun(status="idle")
            # Execution-local binding: concurrent workers never exchange leases.
            # Only an adaptive boundary with a pinned memory input uses it.
            from .discovery_updates import UPDATE_PROVIDER
            update_token = UPDATE_PROVIDER.set(lambda after: self.client.discovery_updates(grant, after))
            try:
                attempt = self.attempt_executor.execute(grant.work_bundle.action, inputs)
            finally:
                UPDATE_PROVIDER.reset(update_token)
            completion = CompletionBundle.bind(grant.work_bundle, attempt)
            completion_payload = completion.to_bytes()
            outbox_record = _CompletionOutboxRecord.bind(
                self.client.coordinator_origin,
                grant,
                completion_payload,
            )
            outbox_path = self._spool(outbox_record)
            if heartbeat_errors:
                heartbeat_error = heartbeat_errors[0]
                if self._is_definitive_lease_loss(heartbeat_error):
                    self._quarantine_entry(outbox_path, "stale_lease")
                    return DistributedWorkerRun(status="idle")
                raise DistributedWorkerError(
                    "worker lost its lease before completion submission"
                ) from heartbeat_error
            return self._submit_outbox(outbox_path, outbox_record)
        finally:
            stop_heartbeat.set()
            stop_activity.set()
            heartbeat.join(timeout=max(1.0, self.heartbeat_interval_seconds * 2))
            if activity_thread is not None:
                activity_thread.join(
                    timeout=max(1.0, self.activity_report_interval_seconds * 2)
                )
                report_activity_once()

    def run_until_idle(self, *, max_completed: int) -> tuple[DistributedWorkerRun, ...]:
        if type(max_completed) is not int or not 1 <= max_completed <= 100_000:
            raise DistributedWorkerError("worker completion bound is invalid")
        completed: list[DistributedWorkerRun] = []
        for _ in range(max_completed):
            result = self.run_once()
            if result.status == "idle":
                return tuple(completed)
            completed.append(result)
        return tuple(completed)

    def _control_may_claim(self) -> bool:
        """Activate on entry and acknowledge a settled drain between leases."""

        principal_id = self.control_principal_id
        enrollment_digest = self.control_enrollment_digest
        if principal_id is None or enrollment_digest is None:
            return True
        for _attempt in range(_MAX_CONTROL_RECONCILIATIONS):
            try:
                status = self.client.worker_control_status(
                    worker_principal_id=principal_id,
                    enrollment_digest=enrollment_digest,
                )
            except DistributedHTTPError as exc:
                if self._is_definitive_lease_loss(exc):
                    # The HTTP boundary also uses lease_lost for a coordinator
                    # fence that closes during a lease-free control read.
                    return False
                self._raise_if_retryable_transport(exc, stage="control status")
                raise
            except OSError as exc:
                raise DistributedWorkerRetryableError(
                    "worker control status is pending after a retryable "
                    "transport failure"
                ) from exc
            worker_state = status.worker.state
            if worker_state == "active":
                return True
            now = status.observed_at_unix_ms
            if worker_state == "pending":
                request = DistributedWorkerActivationRequest.bind(
                    coordinator_id=status.coordinator_id,
                    coordinator_epoch=status.coordinator_epoch,
                    worker_principal_id=principal_id,
                    enrollment_digest=enrollment_digest,
                    idempotency_key=f"worker-activate-{secrets.token_hex(16)}",
                    expected_revision=status.revision,
                    issued_at_unix_ms=now,
                    expires_at_unix_ms=now + 60_000,
                )
                try:
                    self.client.activate_worker(request)
                except DistributedHTTPError as exc:
                    if exc.status == 409 and exc.reason_code in {
                        "control_conflict",
                        "worker_control_conflict",
                    }:
                        continue
                    if self._is_definitive_lease_loss(exc):
                        return False
                    self._raise_if_retryable_transport(
                        exc,
                        stage="control activation",
                    )
                    raise
                except OSError as exc:
                    raise DistributedWorkerRetryableError(
                        "worker control activation is pending after a retryable "
                        "transport failure"
                    ) from exc
                return True
            if worker_state == "drain_requested":
                acknowledgement = DistributedWorkerDrainAcknowledgement.bind(
                    coordinator_id=status.coordinator_id,
                    coordinator_epoch=status.coordinator_epoch,
                    worker_principal_id=principal_id,
                    enrollment_digest=enrollment_digest,
                    idempotency_key=f"worker-drain-{secrets.token_hex(16)}",
                    expected_revision=status.revision,
                    issued_at_unix_ms=now,
                    expires_at_unix_ms=now + 60_000,
                )
                try:
                    self.client.acknowledge_drained(acknowledgement)
                except DistributedHTTPError as exc:
                    if (
                        exc.status == 409
                        and exc.reason_code == "worker_has_active_lease"
                    ):
                        return False
                    if exc.status == 409 and exc.reason_code in {
                        "control_conflict",
                        "worker_control_conflict",
                    }:
                        continue
                    if self._is_definitive_lease_loss(exc):
                        return False
                    self._raise_if_retryable_transport(
                        exc,
                        stage="control drain acknowledgement",
                    )
                    raise
                except OSError as exc:
                    raise DistributedWorkerRetryableError(
                        "worker drain acknowledgement is pending after a "
                        "retryable transport failure"
                    ) from exc
                return False
            if worker_state == "drained":
                return False
            raise DistributedWorkerError("worker control state is unsupported")
        # Unrelated operator updates may repeatedly invalidate a snapshot.  A
        # bounded worker turn yields idle and lets the next poll reconcile; it
        # must not turn normal control contention into a process failure.
        return False

    def _claim_rejected_by_control_transition(
        self,
        error: DistributedHTTPError,
    ) -> bool:
        """Reconcile a lifecycle change between status and atomic claim."""

        if error.status == 409 and error.reason_code == "claim_admission_closed":
            return True
        if self.control_principal_id is None:
            return False
        transitioned = (
            error.status == 403 and error.reason_code == "worker_not_active"
        )
        if not transitioned:
            return False
        self._control_may_claim()
        return True

    @staticmethod
    def _is_retryable_transport(error: DistributedHTTPError) -> bool:
        """Separate service ambiguity from malformed/fail-closed responses."""

        if not 500 <= error.status <= 599:
            return False
        reason = error.reason_code
        if reason in _FATAL_5XX_REASON_CODES:
            return False
        if (
            reason.startswith("invalid_")
            or reason.startswith("missing_")
            or reason.endswith("_missing")
            or reason.endswith("_mismatch")
            or reason.endswith("_required")
            or "integrity" in reason
            or "too_large" in reason
        ):
            return False
        return True

    @classmethod
    def _raise_if_retryable_transport(
        cls,
        error: DistributedHTTPError,
        *,
        stage: str,
    ) -> None:
        if cls._is_retryable_transport(error):
            raise DistributedWorkerRetryableError(
                f"worker {stage} is pending after a retryable transport failure"
            ) from error

    @staticmethod
    def _is_definitive_lease_loss(error: BaseException) -> bool:
        return (
            isinstance(error, DistributedHTTPError)
            and (error.status, error.reason_code) == (409, "lease_lost")
        )

    def _resolve_inputs(self, grant: DistributedLeaseGrant) -> dict[str, bytes]:
        resolved: dict[str, bytes] = {}
        for item in grant.work_bundle.input_manifest:
            payload: bytes | None = None
            try:
                candidate = self.cache.get(item.payload_digest)
                item.require_payload(candidate)
                payload = candidate
            except (KeyError, OSError, TypeError, ValueError, DistributedWireError):
                try:
                    payload = self.client.input_blob(grant, item.payload_digest)
                except DistributedHTTPError as exc:
                    if self._is_definitive_lease_loss(exc):
                        raise _DistributedWorkerLeaseYield(
                            "worker input lease is stale"
                        ) from exc
                    self._raise_if_retryable_transport(exc, stage="input fetch")
                    raise
                except OSError as exc:
                    raise DistributedWorkerRetryableError(
                        "worker input fetch is pending after a retryable "
                        "transport failure"
                    ) from exc
                item.require_payload(payload)
                try:
                    stored = self.cache.put(payload, expected_id=item.payload_digest)
                except Exception as exc:
                    raise DistributedWorkerError(
                        "worker input cache rejected downloaded bytes"
                    ) from exc
                if stored != item.payload_digest:
                    raise DistributedWorkerError(
                        "worker input cache returned another digest"
                    )
                cached = self.cache.get(item.payload_digest)
                item.require_payload(cached)
                payload = cached
            if payload is None:  # pragma: no cover - both branches assign it
                raise DistributedWorkerError("worker input resolution returned no bytes")
            if sha256_digest(payload) != item.payload_digest:
                raise DistributedWorkerError("worker cached input digest changed")
            resolved[item.payload_digest] = payload
        try:
            return grant.work_bundle.require_input_payloads(resolved)
        except DistributedWireError as exc:
            raise DistributedWorkerError("worker input set failed manifest check") from exc

    @staticmethod
    def _ensure_directory(path: Path) -> Path:
        if path.is_symlink():
            raise DistributedWorkerError("worker outbox directory cannot be a symlink")
        existed = path.exists()
        path.mkdir(mode=0o700, exist_ok=True)
        if not path.is_dir() or path.is_symlink():
            raise DistributedWorkerError("worker outbox path is not a directory")
        try:
            path.chmod(0o700)
        except OSError as exc:
            raise DistributedWorkerError(
                "worker outbox directory cannot be made private"
            ) from exc
        if not existed:
            DistributedWorkerAgent._fsync_directory(path.parent)
        return path

    @staticmethod
    def _fsync_directory(path: Path) -> None:
        flags = os.O_RDONLY | os.O_CLOEXEC
        descriptor = os.open(path, flags)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    @staticmethod
    def _bounded_entries(directory: Path) -> tuple[Path, ...]:
        entries: list[Path] = []
        try:
            with os.scandir(directory) as iterator:
                for item in iterator:
                    entries.append(Path(item.path))
                    if len(entries) > MAX_PENDING_OUTBOX_ENTRIES:
                        raise DistributedWorkerError(
                            "worker pending outbox exceeds its entry bound"
                        )
        except OSError as exc:
            raise DistributedWorkerError("worker outbox cannot be scanned") from exc
        return tuple(sorted(entries, key=lambda item: item.name))

    @staticmethod
    def _read_entry(path: Path) -> bytes:
        flags = os.O_RDONLY | os.O_CLOEXEC
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(path, flags)
        except OSError as exc:
            raise DistributedWorkerError("worker outbox entry cannot be opened") from exc
        try:
            before = os.fstat(descriptor)
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_size <= 0
                or before.st_size > MAX_COMPLETION_OUTBOX_BYTES
            ):
                raise DistributedWorkerError(
                    "worker outbox entry is not a bounded regular file"
                )
            chunks: list[bytes] = []
            remaining = before.st_size
            while remaining:
                chunk = os.read(descriptor, min(remaining, 1024 * 1024))
                if not chunk:
                    raise DistributedWorkerError("worker outbox entry was truncated")
                chunks.append(chunk)
                remaining -= len(chunk)
            if os.read(descriptor, 1):
                raise DistributedWorkerError("worker outbox entry grew while reading")
            after = os.fstat(descriptor)
            if (
                before.st_dev,
                before.st_ino,
                before.st_size,
                before.st_mtime_ns,
            ) != (
                after.st_dev,
                after.st_ino,
                after.st_size,
                after.st_mtime_ns,
            ):
                raise DistributedWorkerError("worker outbox entry changed while reading")
            return b"".join(chunks)
        finally:
            os.close(descriptor)

    def _write_atomic(self, directory: Path, filename: str, payload: bytes) -> Path:
        final = directory / filename
        temporary = directory / (
            f".{filename}.{os.getpid()}.{threading.get_ident()}.tmp"
        )
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
        try:
            descriptor = os.open(temporary, flags, 0o600)
            try:
                view = memoryview(payload)
                while view:
                    written = os.write(descriptor, view)
                    if written <= 0:
                        raise OSError("short completion outbox write")
                    view = view[written:]
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            os.replace(temporary, final)
            self._fsync_directory(directory)
        except OSError as exc:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
            raise DistributedWorkerError(
                "worker completion could not be durably spooled"
            ) from exc
        return final

    def _move_entry(self, path: Path, destination_root: Path, reason: str) -> Path:
        destination = self._ensure_directory(destination_root / reason)
        candidate = destination / path.name
        for suffix in range(MAX_PENDING_OUTBOX_ENTRIES + 1):
            if not candidate.exists() and not candidate.is_symlink():
                break
            candidate = destination / f"{path.name}.duplicate-{suffix + 1}"
        else:  # pragma: no cover - bounded defensive collision path
            raise DistributedWorkerError("worker outbox retention directory is full")
        source_directory = path.parent
        try:
            os.rename(path, candidate)
            self._fsync_directory(source_directory)
            if destination != source_directory:
                self._fsync_directory(destination)
        except OSError as exc:
            raise DistributedWorkerError("worker outbox entry could not be retained") from exc
        return candidate

    def _quarantine_entry(self, path: Path, reason: str) -> Path:
        return self._move_entry(path, self.quarantine_spool_directory, reason)

    def _acknowledge_entry(self, path: Path) -> Path:
        return self._move_entry(
            path,
            self.acknowledged_spool_directory,
            "durably_completed",
        )

    def _spool(self, record: _CompletionOutboxRecord) -> Path:
        if type(record) is not _CompletionOutboxRecord:
            raise DistributedWorkerError("worker outbox record has wrong type")
        payload = record.to_bytes()
        final = self.pending_spool_directory / record.expected_filename
        if final.exists() or final.is_symlink():
            try:
                existing = self._read_entry(final)
            except DistributedWorkerError:
                self._quarantine_entry(final, "malformed_existing")
            else:
                if existing == payload:
                    return final
                conflict_name = (
                    f"{record.expected_filename}.candidate-"
                    f"{sha256_digest(payload).removeprefix('sha256:')}"
                )
                conflict = self._write_atomic(
                    self.pending_spool_directory,
                    conflict_name,
                    payload,
                )
                self._quarantine_entry(conflict, "same_generation_conflict")
                raise DistributedWorkerError(
                    "worker completion conflicts within one lease generation"
                )
        return self._write_atomic(
            self.pending_spool_directory,
            record.expected_filename,
            payload,
        )

    def _run_for_receipt(
        self,
        record: _CompletionOutboxRecord,
        receipt: str,
    ) -> DistributedWorkerRun:
        completion = record.completion
        expected = completion.completion.completion_digest
        if receipt != expected:
            raise DistributedWorkerError("worker completion receipt has another digest")
        work = record.grant.work_bundle.work_order
        return DistributedWorkerRun(
            "completed",
            work.work_digest,
            receipt,
            work.worker_identity_digest,
            work.checker_identity_digest,
        )

    @staticmethod
    def _definitive_rejection(error: DistributedHTTPError) -> str | None:
        if (error.status, error.reason_code) == (409, "lease_lost"):
            return "stale_lease"
        if (error.status, error.reason_code) == (409, "completion_conflict"):
            return "completion_conflict"
        if error.status in (401, 403):
            return "authorization_rejected"
        if error.status in (400, 404, 410, 422):
            return "request_rejected"
        return None

    def _submit_outbox(
        self,
        path: Path,
        record: _CompletionOutboxRecord,
    ) -> DistributedWorkerRun:
        receipt: str | None = None
        last_error: DistributedHTTPError | OSError | None = None
        for index in range(self.completion_attempts):
            try:
                receipt = self.client.complete(
                    record.grant,
                    record.completion_bundle_payload,
                )
                break
            except DistributedHTTPError as exc:
                last_error = exc
                if (
                    not self._is_retryable_transport(exc)
                    or index + 1 == self.completion_attempts
                ):
                    break
                self._sleep(self.retry_delay_seconds)
            except OSError as exc:
                last_error = exc
                if index + 1 == self.completion_attempts:
                    break
                self._sleep(self.retry_delay_seconds)
            except Exception as exc:
                raise DistributedWorkerError(
                    "worker completion replay failed before a durable receipt"
                ) from exc
        if receipt is not None:
            # A mismatched receipt is fatal protocol drift, not evidence that
            # this completion may be skipped. Leave the valid exact outbox in
            # pending so a restart cannot execute the live lease again.
            result = self._run_for_receipt(record, receipt)
            self._acknowledge_entry(path)
            return result
        if last_error is None:  # pragma: no cover - attempts are validated positive
            raise DistributedWorkerError(
                "worker completion stopped without a receipt or transport error"
            )
        if isinstance(last_error, OSError):
            raise DistributedWorkerRetryableError(
                "worker completion is durably pending after a retryable "
                "transport failure"
            ) from last_error
        rejection = self._definitive_rejection(last_error)
        if rejection == "stale_lease":
            # The exact attempt remains retained as evidence, but this lease
            # can no longer accept it. Yield one turn so a later poll can claim
            # a fresh generation without killing the worker process.
            self._quarantine_entry(path, rejection)
            return DistributedWorkerRun(status="idle")
        if rejection == "completion_conflict":
            self._quarantine_entry(path, rejection)
            raise DistributedWorkerError(
                f"worker completion was definitively rejected: {rejection}"
            ) from last_error
        if rejection is not None:
            # Authentication or request rejection is fatal, but it does not
            # prove that the exact lease/completion can be discarded. Keep it
            # pending to fence any restart from re-executing the same lease.
            raise DistributedWorkerError(
                f"worker completion was definitively rejected: {rejection}"
            ) from last_error
        if self._is_retryable_transport(last_error):
            # The exact completion remains fsynced in the pending outbox.  A
            # persistent worker must survive response loss (including the
            # coordinator's final quiesce race) and replay these same bytes on
            # its next turn instead of exiting and re-executing the attempt.
            raise DistributedWorkerRetryableError(
                "worker completion is durably pending after a retryable response"
            ) from last_error
        raise DistributedWorkerError(
            "worker completion did not receive a durable receipt"
        ) from last_error

    def _replay_pending_outbox(self) -> DistributedWorkerRun | None:
        # Previous POC versions wrote unbound completion bytes directly in the
        # spool root.  They cannot be safely replayed because they lack the
        # exact lease credential, so retain them explicitly instead.
        for legacy in self._bounded_entries(self.spool_directory):
            if legacy in {
                self.pending_spool_directory,
                self.acknowledged_spool_directory,
                self.quarantine_spool_directory,
            }:
                continue
            self._quarantine_entry(legacy, "legacy_unbound")

        for path in self._bounded_entries(self.pending_spool_directory):
            try:
                payload = self._read_entry(path)
                record = _CompletionOutboxRecord.from_bytes(payload)
            except (DistributedWorkerError, OSError, ValueError):
                self._quarantine_entry(path, "malformed")
                continue
            if path.name != record.expected_filename:
                self._quarantine_entry(path, "filename_mismatch")
                continue
            if record.coordinator_origin != self.client.coordinator_origin:
                self._quarantine_entry(path, "coordinator_mismatch")
                continue
            consumer = record.credential.consumer_id.rsplit(":", 1)
            if len(consumer) != 2 or consumer[1] != self.consumer_id:
                self._quarantine_entry(path, "consumer_mismatch")
                continue
            work = record.grant.work_bundle.work_order
            if (
                work.worker_identity_digest,
                work.checker_identity_digest,
            ) not in self.capabilities:
                self._quarantine_entry(path, "capability_mismatch")
                continue
            submitted = self._submit_outbox(path, record)
            if submitted is not None:
                return submitted
        return None


__all__ = [
    "DistributedWorkerAgent",
    "DistributedWorkerError",
    "DistributedWorkerRetryableError",
    "DistributedWorkerRun",
]
