"""Bounded concurrent live-model readiness evidence for a theorem campaign.

The ordinary deployment probes prove that the Codex process can be initialized
inside the frozen sandbox.  They intentionally do not spend a model turn, so
they cannot detect an expired model credential or a provider/network failure.
This module supplies that last, operator-invoked gate:

* two real ``CodexCliResearchWorker`` actions start concurrently;
* both use the same internet-enabled production boundary;
* one action must produce a hosted-web-search event and a source URL; and
* all returned bytes remain authority-inert readiness evidence.

It is a canary, not a mathematical evaluator and not a recurring health-check
service.  A theorem launch records its canonical report once, immediately
before workers are admitted.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
import json
import os
from pathlib import Path
import threading
import time
from typing import Any, Final
from urllib.parse import urlsplit

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchResourceBudget,
    ResearchToolPolicy,
)

from .codex_worker import (
    CODEX_COMMAND_TOOL,
    CODEX_FILE_CHANGE_TOOL,
    CODEX_WEB_SEARCH_TOOL,
    CODEX_WORKER_PROFILE,
    CodexCliResearchWorker,
    CodexOutputRoleSpec,
    CodexWorkerConfig,
    CodexWorkerResult,
)


LIVE_READINESS_CANARY_PROFILE: Final[str] = (
    "proofgraph.research/concurrent-live-readiness-canary/1"
)
LIVE_READINESS_OUTPUT_ROLE: Final[str] = "readiness_evidence"
LIVE_READINESS_OUTPUT_MEDIA_TYPE: Final[str] = "application/json"
LIVE_READINESS_SOURCE_MARKER: Final[str] = "proofgraph-live-source-canary"
LIVE_READINESS_CAPACITY_MARKER: Final[str] = "proofgraph-live-capacity-canary"
LIVE_READINESS_MAX_REPORT_BYTES: Final[int] = 1024 * 1024

_FRONTIER_DIGEST = sha256_digest(b"proofgraph-live-readiness-frontier/1")
_SANDBOX_POLICY_DIGEST = sha256_digest(
    b"proofgraph-live-readiness-production-sandbox/1"
)
_ALLOWED_TOOLS = tuple(
    sorted((CODEX_COMMAND_TOOL, CODEX_FILE_CHANGE_TOOL, CODEX_WEB_SEARCH_TOOL))
)
_SOURCE_TARGET = canonical_json_bytes(
    {
        "purpose": "prove live hosted-source retrieval before theorem launch",
        "profile": LIVE_READINESS_CANARY_PROFILE,
    }
)
_CAPACITY_TARGET = canonical_json_bytes(
    {
        "purpose": "prove a second concurrent model action can complete",
        "profile": LIVE_READINESS_CANARY_PROFILE,
    }
)


class LiveReadinessCanaryError(RuntimeError):
    """The live model/auth/network gate did not complete exactly."""


def _fail(message: str) -> None:
    raise LiveReadinessCanaryError(message)


def _digest(value: object, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise LiveReadinessCanaryError(f"{label} is not a canonical digest") from exc


def _nonnegative(value: object, label: str) -> int:
    if type(value) is not int or value < 0:
        _fail(f"{label} must be a nonnegative integer")
    return value


@dataclass(frozen=True, slots=True, kw_only=True)
class LiveReadinessActionEvidence:
    """Secret-free measured result for one of the two fixed canary actions."""

    node_id: str
    envelope_digest: str
    target_digest: str
    output_digest: str
    started_offset_ms: int
    finished_offset_ms: int
    wall_time_ms: int
    event_count: int
    tool_calls: int
    network_requests: int
    source_url: str | None

    def __post_init__(self) -> None:
        if self.node_id not in {
            "live-readiness-capacity",
            "live-readiness-source",
        }:
            _fail("live readiness evidence names another action")
        _digest(self.envelope_digest, "canary envelope")
        _digest(self.target_digest, "canary target")
        _digest(self.output_digest, "canary output")
        for name in (
            "started_offset_ms",
            "finished_offset_ms",
            "wall_time_ms",
            "event_count",
            "tool_calls",
            "network_requests",
        ):
            _nonnegative(getattr(self, name), name)
        if self.finished_offset_ms < self.started_offset_ms:
            _fail("canary action finished before it started")
        if self.node_id == "live-readiness-source":
            if self.network_requests < 1 or self.source_url is None:
                _fail("source canary has no measured source retrieval")
            parsed = urlsplit(self.source_url)
            if parsed.scheme != "https" or not parsed.netloc or parsed.username:
                _fail("source canary URL is not a public HTTPS URL")
        elif self.source_url is not None:
            _fail("capacity canary unexpectedly carries source evidence")

    def to_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            "envelope_digest": self.envelope_digest,
            "event_count": self.event_count,
            "finished_offset_ms": self.finished_offset_ms,
            "network_requests": self.network_requests,
            "node_id": self.node_id,
            "output_digest": self.output_digest,
            "source_url": self.source_url,
            "started_offset_ms": self.started_offset_ms,
            "target_digest": self.target_digest,
            "tool_calls": self.tool_calls,
            "wall_time_ms": self.wall_time_ms,
        }


@dataclass(frozen=True, slots=True, kw_only=True)
class ConcurrentLiveReadinessReport:
    """Canonical proof that model/auth/network capacity passed immediately."""

    model: str
    actions: tuple[LiveReadinessActionEvidence, ...]
    overlap_ms: int
    profile: str = LIVE_READINESS_CANARY_PROFILE
    worker_profile: str = CODEX_WORKER_PROFILE
    authority_effect: str = "none"
    authority: bool = False

    def __post_init__(self) -> None:
        if type(self.model) is not str or not self.model or len(self.model) > 128:
            _fail("live readiness model is malformed")
        if (
            type(self.actions) is not tuple
            or tuple(item.node_id for item in self.actions)
            != ("live-readiness-capacity", "live-readiness-source")
            or any(type(item) is not LiveReadinessActionEvidence for item in self.actions)
        ):
            _fail("live readiness report does not contain the two fixed actions")
        for item in self.actions:
            item.__post_init__()
        if type(self.overlap_ms) is not int or self.overlap_ms < 1:
            _fail("live readiness actions did not measurably overlap")
        if (
            self.profile != LIVE_READINESS_CANARY_PROFILE
            or self.worker_profile != CODEX_WORKER_PROFILE
            or self.authority_effect != "none"
            or self.authority is not False
        ):
            _fail("live readiness authority/profile constants changed")

    def to_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            "actions": [item.to_dict() for item in self.actions],
            "authority": self.authority,
            "authority_effect": self.authority_effect,
            "model": self.model,
            "overlap_ms": self.overlap_ms,
            "profile": self.profile,
            "worker_profile": self.worker_profile,
        }

    def to_bytes(self) -> bytes:
        payload = canonical_json_bytes(self.to_dict())
        if len(payload) > LIVE_READINESS_MAX_REPORT_BYTES:
            _fail("live readiness report exceeds its byte cap")
        return payload

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


def live_readiness_worker_config(base: CodexWorkerConfig) -> CodexWorkerConfig:
    """Narrow a production worker config to the fixed readiness output."""

    if type(base) is not CodexWorkerConfig:
        raise TypeError("live readiness requires an exact CodexWorkerConfig")
    base.__post_init__()
    if not base.internet_access:
        _fail("live readiness requires the internet-enabled production boundary")
    return replace(
        base,
        output_role_specs=(
            CodexOutputRoleSpec(
                role=LIVE_READINESS_OUTPUT_ROLE,
                min_count=1,
                max_count=1,
                media_types=(LIVE_READINESS_OUTPUT_MEDIA_TYPE,),
            ),
        ),
        max_wall_time_ms=min(base.max_wall_time_ms, 10 * 60 * 1000),
        max_output_file_bytes=min(base.max_output_file_bytes, 64 * 1024),
        max_total_output_bytes=min(base.max_total_output_bytes, 64 * 1024),
        max_output_entries=1,
        retain_scratch=False,
    )


def _envelope(node_id: str, target: bytes, instruction: str) -> ResearchNodeEnvelope:
    return ResearchNodeEnvelope(
        node_id=node_id,
        frontier_digest=_FRONTIER_DIGEST,
        target_digest=sha256_digest(target),
        context_digests=(),
        instruction=instruction,
        budget=ResearchResourceBudget(
            max_output_blobs=1,
            max_output_blob_bytes=64 * 1024,
            max_total_output_bytes=64 * 1024,
            max_wall_time_ms=10 * 60 * 1000,
            max_peak_memory_bytes=4 * 1024**3,
            max_tool_calls=16,
            max_network_requests=8,
        ),
        tool_policy=ResearchToolPolicy(
            sandbox_policy_digest=_SANDBOX_POLICY_DIGEST,
            allowed_tool_ids=_ALLOWED_TOOLS,
        ),
        network_policy=ResearchNetworkPolicy(mode="unrestricted"),
    )


def build_live_readiness_requests() -> tuple[
    tuple[ResearchNodeEnvelope, dict[str, bytes]],
    tuple[ResearchNodeEnvelope, dict[str, bytes]],
]:
    """Return the two exact, authority-inert requests in stable node order."""

    capacity = _envelope(
        "live-readiness-capacity",
        _CAPACITY_TARGET,
        (
            "This is a provider/auth concurrency canary. Do not browse. Read the "
            "target and write exactly outputs/readiness.json as a JSON object "
            f'with exactly {{"marker":"{LIVE_READINESS_CAPACITY_MARKER}",'
            '"observation":"second concurrent model action completed"}}.'
        ),
    )
    source = _envelope(
        "live-readiness-source",
        _SOURCE_TARGET,
        (
            "Use hosted live web search now, not memory, to retrieve the official "
            "arXiv abstract page for arXiv:2507.12737. Write exactly "
            "outputs/readiness.json as a JSON object with exactly the keys marker, "
            f'source_url, and retrieved_fact. marker must be "{LIVE_READINESS_SOURCE_MARKER}"; '
            "source_url must be the public HTTPS abstract URL; retrieved_fact must "
            "briefly identify the graph-coloring result stated by that source."
        ),
    )
    return (
        (capacity, {capacity.target_digest: _CAPACITY_TARGET}),
        (source, {source.target_digest: _SOURCE_TARGET}),
    )


def _decode_output(result: CodexWorkerResult, *, marker: str) -> dict[str, Any]:
    if type(result) is not CodexWorkerResult or not result.succeeded:
        diagnostic = (
            "wrong-result-type"
            if type(result) is not CodexWorkerResult
            else f"{result.telemetry.status}:{result.telemetry.diagnostic}"
        )
        _fail(f"live readiness action failed: {diagnostic}")
    if len(result.outputs) != 1 or result.outputs[0][0] != LIVE_READINESS_OUTPUT_MEDIA_TYPE:
        _fail("live readiness action returned another output inventory")
    retained_paths = tuple(
        item.path for item in result.retained_artifacts if item.path.startswith("outputs/")
    )
    if retained_paths != ("outputs/readiness.json",):
        _fail("live readiness output path differs from the fixed path")
    payload = result.outputs[0][1]
    try:
        value = json.loads(payload.decode("utf-8", errors="strict"))
    except (UnicodeError, json.JSONDecodeError, ValueError) as exc:
        raise LiveReadinessCanaryError(
            "live readiness output is not a JSON object"
        ) from exc
    if type(value) is not dict or value.get("marker") != marker:
        _fail("live readiness output marker differs")
    return value


def _run_one(
    worker: CodexCliResearchWorker,
    request: tuple[ResearchNodeEnvelope, dict[str, bytes]],
    *,
    marker: str,
    source: bool,
    barrier: threading.Barrier,
    origin_ns: int,
) -> LiveReadinessActionEvidence:
    envelope, inputs = request
    barrier.wait(timeout=30)
    started_ns = time.monotonic_ns()
    result = worker.run(envelope, inputs)
    finished_ns = time.monotonic_ns()
    document = _decode_output(result, marker=marker)
    expected_keys = (
        {"marker", "retrieved_fact", "source_url"}
        if source
        else {"marker", "observation"}
    )
    if set(document) != expected_keys or any(
        type(document[key]) is not str or not document[key].strip()
        for key in expected_keys
    ):
        _fail("live readiness output fields differ from the fixed schema")
    source_url = document["source_url"] if source else None
    telemetry = result.telemetry
    if source and telemetry.network_requests < 1:
        _fail("source canary completed without a hosted web-search event")
    return LiveReadinessActionEvidence(
        node_id=envelope.node_id,
        envelope_digest=envelope.payload_digest,
        target_digest=envelope.target_digest,
        output_digest=sha256_digest(result.outputs[0][1]),
        started_offset_ms=max(0, (started_ns - origin_ns) // 1_000_000),
        finished_offset_ms=max(0, (finished_ns - origin_ns) // 1_000_000),
        wall_time_ms=telemetry.wall_time_ms,
        event_count=telemetry.event_count,
        tool_calls=telemetry.tool_calls,
        network_requests=telemetry.network_requests,
        source_url=source_url,
    )


def run_concurrent_live_readiness_canary(
    base_config: CodexWorkerConfig,
) -> ConcurrentLiveReadinessReport:
    """Spend two overlapping model turns and return secret-free launch evidence."""

    config = live_readiness_worker_config(base_config)
    requests = build_live_readiness_requests()
    barrier = threading.Barrier(3)
    origin_ns = time.monotonic_ns()
    with ThreadPoolExecutor(max_workers=2, thread_name_prefix="proofgraph-live-canary") as pool:
        capacity = pool.submit(
            _run_one,
            CodexCliResearchWorker(config),
            requests[0],
            marker=LIVE_READINESS_CAPACITY_MARKER,
            source=False,
            barrier=barrier,
            origin_ns=origin_ns,
        )
        source = pool.submit(
            _run_one,
            CodexCliResearchWorker(config),
            requests[1],
            marker=LIVE_READINESS_SOURCE_MARKER,
            source=True,
            barrier=barrier,
            origin_ns=origin_ns,
        )
        barrier.wait(timeout=30)
        evidence = tuple(sorted((capacity.result(), source.result()), key=lambda item: item.node_id))
    overlap = min(item.finished_offset_ms for item in evidence) - max(
        item.started_offset_ms for item in evidence
    )
    return ConcurrentLiveReadinessReport(
        model=config.model,
        actions=evidence,
        overlap_ms=overlap,
    )


def write_live_readiness_report(
    report: ConcurrentLiveReadinessReport,
    destination: Path,
) -> str:
    """Create (never replace) one owner-only canonical canary report."""

    if type(report) is not ConcurrentLiveReadinessReport:
        raise TypeError("report has another type")
    if type(destination) is not type(Path()) or not destination.is_absolute():
        raise TypeError("destination must be an absolute Path")
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    descriptor = os.open(destination, flags, 0o600)
    try:
        payload = report.to_bytes()
        with os.fdopen(descriptor, "wb", closefd=True) as output:
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        try:
            destination.unlink()
        except OSError:
            pass
        raise
    return report.payload_digest


__all__ = [
    "ConcurrentLiveReadinessReport",
    "LIVE_READINESS_CANARY_PROFILE",
    "LiveReadinessActionEvidence",
    "LiveReadinessCanaryError",
    "build_live_readiness_requests",
    "live_readiness_worker_config",
    "run_concurrent_live_readiness_canary",
    "write_live_readiness_report",
]
