"""Pinned authority-inert worker loop for distributed research leases."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import threading
import time
from typing import Callable

from proofgraph.canonical import sha256_digest, validate_digest
from proofgraph.storage import ContentAddressedStore

from .campaign import ResearchAttemptExecutor
from .distributed_http import (
    DistributedHTTPClient,
    DistributedHTTPError,
    DistributedLeaseGrant,
)
from .distributed_wire import CompletionBundle, DistributedWireError


class DistributedWorkerError(RuntimeError):
    """A remote worker cannot safely finish its authority-inert attempt."""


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
        if type(completion_attempts) is not int or not 1 <= completion_attempts <= 100:
            raise DistributedWorkerError("completion attempt count is invalid")
        if (
            type(retry_delay_seconds) not in (int, float)
            or retry_delay_seconds < 0
            or not callable(sleep)
        ):
            raise DistributedWorkerError("worker retry configuration is invalid")
        spool = Path(spool_directory)
        spool.mkdir(parents=True, exist_ok=True)
        if not spool.is_dir():
            raise DistributedWorkerError("worker spool is not a directory")

        self.client = client
        self.consumer_id = consumer_id
        self.capabilities = tuple(normalized)
        self.attempt_executor = attempt_executor
        self.cache = cache
        self.spool_directory = spool
        self.heartbeat_interval_seconds = float(heartbeat_interval_seconds)
        self.completion_attempts = completion_attempts
        self.retry_delay_seconds = float(retry_delay_seconds)
        self._sleep = sleep

    def run_once(self) -> DistributedWorkerRun:
        """Execute at most one matching order, deterministically by route."""

        grant: DistributedLeaseGrant | None = None
        selected_route: tuple[str, str] | None = None
        for worker_identity, checker_identity in self.capabilities:
            grant = self.client.claim(
                self.consumer_id,
                worker_identity,
                checker_identity,
            )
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

        def heartbeat_loop() -> None:
            while not stop_heartbeat.wait(self.heartbeat_interval_seconds):
                try:
                    self.client.heartbeat(grant)
                except BaseException as exc:
                    heartbeat_errors.append(exc)
                    stop_heartbeat.set()

        heartbeat = threading.Thread(target=heartbeat_loop, daemon=True)
        heartbeat.start()
        try:
            inputs = self._resolve_inputs(grant)
            attempt = self.attempt_executor.execute(
                grant.work_bundle.action,
                inputs,
            )
            completion = CompletionBundle.bind(grant.work_bundle, attempt)
            completion_payload = completion.to_bytes()
            self._spool(
                work.work_digest,
                grant.credential.generation,
                completion_payload,
            )
            if heartbeat_errors:
                raise DistributedWorkerError(
                    "worker lost its lease before completion submission"
                ) from heartbeat_errors[0]
            receipt: str | None = None
            last_error: DistributedHTTPError | None = None
            for index in range(self.completion_attempts):
                try:
                    receipt = self.client.complete(grant, completion_payload)
                    break
                except DistributedHTTPError as exc:
                    last_error = exc
                    if exc.status < 500 or index + 1 == self.completion_attempts:
                        break
                    self._sleep(self.retry_delay_seconds)
            if receipt is None:
                raise DistributedWorkerError(
                    "worker completion did not receive a durable receipt"
                ) from last_error
            if receipt != completion.completion.completion_digest:
                raise DistributedWorkerError(
                    "worker completion receipt has another digest"
                )
            return DistributedWorkerRun(
                "completed",
                work.work_digest,
                receipt,
                selected_route[0],
                selected_route[1],
            )
        finally:
            stop_heartbeat.set()
            heartbeat.join(timeout=max(1.0, self.heartbeat_interval_seconds * 2))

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

    def _resolve_inputs(self, grant: DistributedLeaseGrant) -> dict[str, bytes]:
        resolved: dict[str, bytes] = {}
        for item in grant.work_bundle.input_manifest:
            payload: bytes | None = None
            try:
                candidate = self.cache.get(item.payload_digest)
                item.require_payload(candidate)
                payload = candidate
            except (KeyError, OSError, TypeError, ValueError, DistributedWireError):
                payload = self.client.input_blob(grant, item.payload_digest)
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
            assert payload is not None
            if sha256_digest(payload) != item.payload_digest:
                raise DistributedWorkerError("worker cached input digest changed")
            resolved[item.payload_digest] = payload
        try:
            return grant.work_bundle.require_input_payloads(resolved)
        except DistributedWireError as exc:
            raise DistributedWorkerError("worker input set failed manifest check") from exc

    def _spool(
        self,
        work_digest: str,
        generation: int,
        payload: bytes,
    ) -> Path:
        hexadecimal = validate_digest(work_digest).removeprefix("sha256:")
        if type(generation) is not int or not 1 <= generation <= (1 << 63) - 1:
            raise DistributedWorkerError("worker lease generation is invalid")
        final = self.spool_directory / (
            f"{hexadecimal}.generation-{generation}.completion.json"
        )
        if final.exists():
            try:
                existing = final.read_bytes()
            except OSError as exc:
                raise DistributedWorkerError("worker completion spool is unreadable") from exc
            if existing != payload:
                raise DistributedWorkerError(
                    "worker completion spool conflicts with the new attempt"
                )
            return final
        temporary = self.spool_directory / (
            f".{hexadecimal}.generation-{generation}."
            f"{os.getpid()}.{threading.get_ident()}.tmp"
        )
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
        try:
            descriptor = os.open(temporary, flags, 0o600)
            try:
                view = memoryview(payload)
                while view:
                    written = os.write(descriptor, view)
                    if written <= 0:
                        raise OSError("short completion spool write")
                    view = view[written:]
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            os.replace(temporary, final)
            directory_fd = os.open(self.spool_directory, os.O_RDONLY | os.O_CLOEXEC)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except OSError as exc:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
            raise DistributedWorkerError(
                "worker completion could not be durably spooled"
            ) from exc
        return final


__all__ = [
    "DistributedWorkerAgent",
    "DistributedWorkerError",
    "DistributedWorkerRun",
]
