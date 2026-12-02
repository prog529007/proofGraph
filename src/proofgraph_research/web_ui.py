"""Local web UI for observing one or a bounded portfolio of campaigns.

The HTTP surface is deliberately small.  It serves a packaged single-page UI
and delegates every campaign read to :class:`ResearchObserver`; it never
queries the canonical ledger database itself.  The default CLI is read-only.
An explicitly attached experimental control plane adds authenticated,
operational-only coordinator commands without granting proof authority.  The
observer's disposable cursor sidecar remains the only UI-owned writable state.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
from pathlib import Path
import re
import sys
import threading
import time
from typing import Any, Mapping, Sequence
from urllib.parse import parse_qs, urlsplit

from proofgraph.canonical import (
    DigestValidationError,
    SCHEMA_VERSION,
    canonical_json_bytes,
    validate_digest,
)
from proofgraph.errors import ProofGraphError
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import BlobNotFound, FilesystemContentAddressedStore

from ._experimental_fleet_projection import (
    ExperimentalFleetProjectionError,
    ExperimentalSQLiteFleetObserver,
)
from .adaptive import AdaptiveJournal
from .adaptive_observer import (
    AdaptiveExplorationObserver,
    AdaptiveObservationError,
)
from .adaptive_steering import (
    MAX_STEERING_AUDIT_LIMIT,
    AdaptiveSteeringAction,
    AdaptiveSteeringApplication,
    AdaptiveSteeringConflict,
    AdaptiveSteeringError,
    AdaptiveSteeringReplayRejected,
    AdaptiveSteeringService,
    AdaptiveSteeringUnauthorized,
)
from .distributed_activity import (
    DistributedActivityError,
    ExperimentalSQLiteDistributedActivityObserver,
)
from .distributed_control import (
    OPERATIONAL_CONTROL_AUTHORITY,
    ControlWorkerCapability,
    DistributedControlApplication,
    DistributedControlConflict,
    DistributedControlError,
    DistributedControlReplayRejected,
    DistributedControlRequest,
    DistributedControlUnauthorized,
    DrainWorkerCommand,
    ExperimentalDistributedControlPlane,
    JoinWorkerCommand,
    PauseCampaignCommand,
    PrioritizeCampaignCommand,
    ResumeCampaignCommand,
)
from .distributed_collaboration import (
    DistributedCollaborationError,
    DistributedCollaborationProjector,
    DistributedHostBinding,
)
from .distributed_wire import _decode_canonical_object
from .distributed_runtime import CoordinatorFenceLost
from .journal import ResearchJournal
from .observer import (
    MAX_RESEARCH_PAYLOAD_PREVIEW_BYTES,
    RESEARCH_OBSERVATION_AUTHORITY,
    ResearchObservationError,
    ResearchObservationSnapshot,
    ResearchObserver,
)
from .runtime_activity import (
    DEFAULT_RUNTIME_ACTIVITY_STALE_AFTER_MS,
    ResearchRuntimeActivityError,
    ResearchRuntimeActivityReader,
)


WEB_UI_SERVICE = "proofgraph-research-web-ui"
WEB_UI_VERSION = "1"
DEFAULT_WEB_UI_HOST = "127.0.0.1"
DEFAULT_WEB_UI_PORT = 8765
MAX_EVENT_PAGE_SIZE = 500
DEFAULT_EVENT_PAGE_SIZE = 100
MAX_EVENT_CURSOR = (1 << 63) - 1
MAX_REQUEST_TARGET_BYTES = 4096
MAX_STATIC_ASSET_BYTES = 4 * 1024 * 1024
MAX_WEB_UI_CONTROL_REQUEST_BYTES = 64 * 1024
WEB_UI_CONTROL_REQUEST_PROFILE = "proofgraph.research.web-ui-control-request/1"
WEB_UI_CONTROL_RECEIPT_PROFILE = "proofgraph.research.web-ui-control-receipt/1"
MAX_WEB_UI_STEERING_REQUEST_BYTES = 64 * 1024
WEB_UI_STEERING_REQUEST_PROFILE = "proofgraph.research.web-ui-steering-request/1"
WEB_UI_STEERING_RECEIPT_PROFILE = "proofgraph.research.web-ui-steering-receipt/1"

_DECIMAL_RE = re.compile(r"\A(?:0|[1-9][0-9]*)\Z")
_PREVIEW_PATH_RE = re.compile(r"\A/api/v1/preview/(sha256:[0-9a-f]{64})\Z")
_STATIC_ROUTES: Mapping[str, tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
}
_SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
    (
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "connect-src 'self'; img-src 'self' data:; object-src 'none'; "
        "base-uri 'none'; frame-ancestors 'none'",
    ),
)


class ResearchWebUIError(ValueError):
    """The web UI configuration or request is invalid."""


@dataclass(frozen=True, slots=True)
class AdaptiveRunWindow:
    """Operational wall-clock window for one adaptive launcher lifetime.

    This is deliberately separate from the adaptive journal observation.  The
    absolute timestamps come from the launch manifest, create no mathematical
    authority, and may be omitted by standalone read-only UI deployments.
    """

    created_at_unix_ms: int
    deadline_unix_ms: int

    def __post_init__(self) -> None:
        if (
            type(self.created_at_unix_ms) is not int
            or type(self.deadline_unix_ms) is not int
            or self.created_at_unix_ms < 0
            or self.deadline_unix_ms <= self.created_at_unix_ms
            or self.deadline_unix_ms > MAX_EVENT_CURSOR
        ):
            raise ResearchWebUIError("adaptive run window is invalid")

    def observe(self, *, observed_at_unix_ms: int | None = None) -> dict[str, Any]:
        """Return one bounded operational projection at server wall time."""

        observed = (
            time.time_ns() // 1_000_000
            if observed_at_unix_ms is None
            else observed_at_unix_ms
        )
        if type(observed) is not int or not 0 <= observed <= MAX_EVENT_CURSOR:
            raise ResearchWebUIError("adaptive run observation time is invalid")
        total = self.deadline_unix_ms - self.created_at_unix_ms
        elapsed = min(total, max(0, observed - self.created_at_unix_ms))
        remaining = max(
            0,
            self.deadline_unix_ms - max(observed, self.created_at_unix_ms),
        )
        state = (
            "pending"
            if observed < self.created_at_unix_ms
            else "open"
            if observed < self.deadline_unix_ms
            else "expired"
        )
        return {
            "authority": RESEARCH_OBSERVATION_AUTHORITY,
            "authority_effect": "none",
            "authoritative_status_created": False,
            "closure_created": False,
            "configured": True,
            "created_at_unix_ms": self.created_at_unix_ms,
            "deadline_unix_ms": self.deadline_unix_ms,
            "elapsed_wall_time_ms": elapsed,
            "observed_at_unix_ms": observed,
            "operational_only": True,
            "remaining_wall_time_ms": remaining,
            "schema_version": SCHEMA_VERSION,
            "state": state,
            "total_wall_time_ms": total,
        }


class _HTTPError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


class ResearchWebUIApplication:
    """Observer-backed application with optional operational-only control."""

    def __init__(
        self,
        observer: ResearchObserver,
        *,
        portfolio_observers: tuple[ResearchObserver, ...] = (),
        portfolio_campaign_labels: tuple[tuple[str, str], ...] = (),
        static_root: str | Path | None = None,
        runtime_activity_path: str | Path | None = None,
        runtime_activity_stale_after_ms: int = DEFAULT_RUNTIME_ACTIVITY_STALE_AFTER_MS,
        fleet_observer: ExperimentalSQLiteFleetObserver | None = None,
        distributed_activity_observer: (
            ExperimentalSQLiteDistributedActivityObserver | None
        ) = None,
        adaptive_observer: AdaptiveExplorationObserver | None = None,
        adaptive_run_window: AdaptiveRunWindow | None = None,
        control_plane: ExperimentalDistributedControlPlane | None = None,
        collaboration_projector: DistributedCollaborationProjector | None = None,
        adaptive_steering_service: AdaptiveSteeringService | None = None,
    ) -> None:
        if type(observer) is not ResearchObserver:
            raise TypeError("observer must be an exact ResearchObserver")
        if (
            type(portfolio_observers) is not tuple
            or len(portfolio_observers) > 255
            or any(type(item) is not ResearchObserver for item in portfolio_observers)
        ):
            raise TypeError("portfolio observers must be a bounded exact tuple")
        observers: dict[str, ResearchObserver] = {observer.campaign_digest: observer}
        for item in portfolio_observers:
            previous = observers.get(item.campaign_digest)
            if previous is not None and previous is not item:
                raise ResearchWebUIError("portfolio campaign is duplicated")
            observers[item.campaign_digest] = item
        configured_static = (
            Path(__file__).with_name("web_ui_static")
            if static_root is None
            else Path(static_root)
        )
        if configured_static.is_symlink():
            raise ResearchWebUIError("static asset root must not be a symlink")
        if configured_static.exists() and not configured_static.is_dir():
            raise ResearchWebUIError("static asset root must be a directory")
        self.observer = observer
        self.portfolio_observers = {
            campaign_digest: observers[campaign_digest]
            for campaign_digest in sorted(observers)
        }
        if (
            type(portfolio_campaign_labels) is not tuple
            or len(portfolio_campaign_labels) > 255
            or any(
                type(item) is not tuple
                or len(item) != 2
                or type(item[0]) is not str
                or type(item[1]) is not str
                for item in portfolio_campaign_labels
            )
        ):
            raise ResearchWebUIError(
                "portfolio campaign labels must be a bounded exact tuple"
            )
        labels: list[tuple[str, str]] = []
        for digest, label in portfolio_campaign_labels:
            try:
                validated_digest = validate_digest(digest)
            except (TypeError, ValueError) as exc:
                raise ResearchWebUIError(
                    "portfolio campaign label has an invalid digest"
                ) from exc
            if (
                validated_digest not in self.portfolio_observers
                or not label
                or label.strip() != label
                or "\x00" in label
                or len(label.encode("utf-8")) > 160
            ):
                raise ResearchWebUIError(
                    "portfolio campaign label is invalid or not configured"
                )
            labels.append((validated_digest, label))
        label_digests = tuple(item[0] for item in labels)
        if label_digests != tuple(sorted(set(label_digests))):
            raise ResearchWebUIError(
                "portfolio campaign labels must be digest-sorted and unique"
            )
        self.portfolio_campaign_labels = dict(labels)
        self.static_root = configured_static.resolve(strict=False)
        self.runtime_activity = ResearchRuntimeActivityReader(
            runtime_activity_path,
            campaign_digest=observer.campaign_digest,
            stale_after_ms=runtime_activity_stale_after_ms,
        )
        self._runtime_activity_readers = {
            campaign_digest: (
                self.runtime_activity
                if campaign_digest == observer.campaign_digest
                else ResearchRuntimeActivityReader(
                    None,
                    campaign_digest=campaign_digest,
                    stale_after_ms=runtime_activity_stale_after_ms,
                )
            )
            for campaign_digest in self.portfolio_observers
        }
        if fleet_observer is not None and type(
            fleet_observer
        ) is not ExperimentalSQLiteFleetObserver:
            raise TypeError("fleet observer has wrong type")
        self.fleet_observer = fleet_observer
        if distributed_activity_observer is not None and type(
            distributed_activity_observer
        ) is not ExperimentalSQLiteDistributedActivityObserver:
            raise TypeError("distributed activity observer has wrong type")
        self.distributed_activity_observer = distributed_activity_observer
        if adaptive_observer is not None and type(
            adaptive_observer
        ) is not AdaptiveExplorationObserver:
            raise TypeError("adaptive observer has wrong type")
        self.adaptive_observer = adaptive_observer
        if adaptive_run_window is not None and type(
            adaptive_run_window
        ) is not AdaptiveRunWindow:
            raise TypeError("adaptive run window has wrong type")
        if adaptive_run_window is not None and adaptive_observer is None:
            raise ResearchWebUIError(
                "adaptive run window requires an adaptive exploration"
            )
        self.adaptive_run_window = adaptive_run_window
        if control_plane is not None and type(
            control_plane
        ) is not ExperimentalDistributedControlPlane:
            raise TypeError("distributed control plane has wrong type")
        self.control_plane = control_plane
        if collaboration_projector is not None and type(
            collaboration_projector
        ) is not DistributedCollaborationProjector:
            raise TypeError("distributed collaboration projector has wrong type")
        self.collaboration_projector = collaboration_projector
        if adaptive_steering_service is not None and type(
            adaptive_steering_service
        ) is not AdaptiveSteeringService:
            raise TypeError("adaptive steering service has wrong type")
        if adaptive_steering_service is not None and adaptive_observer is None:
            raise ResearchWebUIError(
                "adaptive steering requires an adaptive exploration observer"
            )
        if adaptive_steering_service is not None:
            if adaptive_observer is None:  # Defensive for optimized interpreters.
                raise ResearchWebUIError(
                    "adaptive steering requires an adaptive exploration observer"
                )
            steering_ledger = adaptive_steering_service.journal.ledger
            observer_ledger = adaptive_observer.journal.ledger
            if steering_ledger.path != observer_ledger.path:
                raise ResearchWebUIError(
                    "adaptive steering and observation ledgers differ"
                )
            if control_plane is not None and (
                adaptive_steering_service.fence is not control_plane.fence
                or adaptive_steering_service.coordinator_id
                != control_plane.coordinator_id
            ):
                raise ResearchWebUIError(
                    "adaptive steering and control coordinator bindings differ"
                )
        self.adaptive_steering_service = adaptive_steering_service

    def _observer_for(self, campaign_digest: str | None) -> ResearchObserver:
        if campaign_digest is None:
            return self.observer
        try:
            requested = validate_digest(campaign_digest)
        except (TypeError, ValueError) as exc:
            raise _HTTPError(400, "invalid_campaign", "campaign digest is invalid") from exc
        selected = self.portfolio_observers.get(requested)
        if selected is None:
            raise _HTTPError(
                404,
                "campaign_not_configured",
                "campaign is not configured in this portfolio view",
            )
        return selected

    def health(self, campaign_digest: str | None = None) -> dict[str, Any]:
        observer = self._observer_for(campaign_digest)
        return {
            "authority": RESEARCH_OBSERVATION_AUTHORITY,
            "authority_effect": "none",
            "campaign_digest": observer.campaign_digest,
            "portfolio_campaign_count": len(self.portfolio_observers),
            "ok": True,
            "runtime_activity_configured": self.runtime_activity.path is not None,
            "distributed_fleet_configured": self.fleet_observer is not None,
            "distributed_activity_configured": (
                self.distributed_activity_observer is not None
            ),
            "adaptive_exploration_configured": self.adaptive_observer is not None,
            "adaptive_run_window_configured": self.adaptive_run_window is not None,
            "distributed_control_configured": self.control_plane is not None,
            "distributed_collaboration_configured": (
                self.collaboration_projector is not None
            ),
            "adaptive_steering_configured": (
                self.adaptive_steering_service is not None
            ),
            "schema_version": SCHEMA_VERSION,
            "service": WEB_UI_SERVICE,
            "version": WEB_UI_VERSION,
        }

    def snapshot(self, campaign_digest: str | None = None) -> dict[str, Any]:
        return self._observer_for(campaign_digest).snapshot().to_dict()

    def portfolio(
        self, *, selected_snapshot: ResearchObservationSnapshot | None = None
    ) -> dict[str, Any]:
        """Summarize campaigns from independently captured journal prefixes."""

        rows: list[dict[str, Any]] = []
        for campaign_digest, observer in self.portfolio_observers.items():
            if selected_snapshot is not None and campaign_digest == selected_snapshot.campaign_digest:
                snapshot = selected_snapshot
            else:
                snapshot = observer.snapshot()
            terminal = snapshot.terminal_dossier
            rows.append(
                {
                    "adapter_id": snapshot.adapter_id,
                    "campaign_digest": campaign_digest,
                    "campaign_label": self.portfolio_campaign_labels.get(
                        campaign_digest
                    ),
                    "completed_steps": snapshot.resources.completed_steps,
                    "failed_steps": snapshot.resources.failed_steps,
                    "frontier_digest": snapshot.frontier_digest,
                    "lifecycle_status": snapshot.lifecycle_status,
                    "open_decision": snapshot.open_decision_digest is not None,
                    "root_question_digest": snapshot.root_question_digest,
                    "stop_reason": (
                        None if terminal is None else terminal.stop_reason
                    ),
                }
            )
        return {
            "authority": RESEARCH_OBSERVATION_AUTHORITY,
            "authority_effect": "none",
            "authoritative_status_created": False,
            "campaign_count": len(rows),
            "campaigns": rows,
            "closure_created": False,
            "cross_campaign_atomic": False,
            "schema_version": SCHEMA_VERSION,
        }

    def live_view(self, campaign_digest: str | None = None) -> dict[str, Any]:
        """Return one exact ledger projection plus its disposable activity view."""

        # Broker acknowledgement follows journal import. Reading fleet first
        # avoids pairing a newly acknowledged delivery with an older open
        # journal snapshot. The two stores remain explicitly non-atomic.
        observer = self._observer_for(campaign_digest)
        fleet = self.fleet(observer.campaign_digest)
        snapshot = observer.snapshot()
        return {
            "authority": RESEARCH_OBSERVATION_AUTHORITY,
            "authority_effect": "none",
            "authoritative_status_created": False,
            "campaign_digest": observer.campaign_digest,
            "closure_created": False,
            "schema_version": SCHEMA_VERSION,
            "snapshot": snapshot.to_dict(),
            "activity": self._runtime_activity_readers[
                observer.campaign_digest
            ].view(snapshot).to_dict(),
            "adaptive": self.adaptive_exploration(),
            "run_window": self.run_window(),
            "fleet": fleet,
            "control": self.control_snapshot(),
            "collaboration": self.collaboration(observer.campaign_digest),
            "steering": self.steering_status(),
            "portfolio": self.portfolio(selected_snapshot=snapshot),
        }

    def adaptive_exploration(self) -> dict[str, Any]:
        """Return the immutable adaptive replay projection, if configured."""

        observer = self.adaptive_observer
        common: dict[str, Any] = {
            "authority": RESEARCH_OBSERVATION_AUTHORITY,
            "authority_effect": "none",
            "authoritative_status_created": False,
            "closure_created": False,
            "schema_version": SCHEMA_VERSION,
        }
        if observer is None:
            return {
                **common,
                "configured": False,
                "polling_complete": True,
                "reason_code": "adaptive_exploration_not_configured",
                "state": "unconfigured",
            }
        try:
            snapshot = observer.snapshot()
        except (AdaptiveObservationError, OSError):
            return {
                **common,
                "configured": True,
                "exploration_digest": observer.exploration_digest,
                "polling_complete": False,
                "reason_code": "adaptive_exploration_unavailable",
                "state": "unavailable",
            }
        return {
            **snapshot.to_dict(),
            "reason_code": "",
        }

    def steering_status(self) -> dict[str, Any]:
        """Describe the locked steering surface without exposing its audit."""

        observer = self.adaptive_observer
        configured = self.adaptive_steering_service is not None
        return {
            "authority": OPERATIONAL_CONTROL_AUTHORITY,
            "authority_effect": "none",
            "authoritative_status_created": False,
            "closure_created": False,
            "configured": configured,
            "exploration_digest": (
                None if observer is None else observer.exploration_digest
            ),
            "operational_only": True,
            "reason_code": (
                "adaptive_steering_authentication_required"
                if configured
                else "adaptive_steering_not_configured"
            ),
            "schema_version": SCHEMA_VERSION,
            "state": "authentication_required" if configured else "unconfigured",
        }

    def steering_snapshot(
        self,
        *,
        operator_principal_id: str,
        bearer_token: str,
        audit_limit: int,
    ) -> dict[str, Any]:
        """Return a bounded steering audit only after core authentication."""

        service = self.adaptive_steering_service
        observer = self.adaptive_observer
        if service is None or observer is None:
            raise _HTTPError(
                405,
                "method_not_allowed",
                "adaptive node steering is disabled",
            )
        try:
            snapshot = service.snapshot_authenticated(
                observer.exploration_digest,
                operator_principal_id=operator_principal_id,
                bearer_token=bearer_token,
                audit_limit=audit_limit,
            )
        except AdaptiveSteeringUnauthorized:
            raise
        except (CoordinatorFenceLost, AdaptiveSteeringError, OSError):
            return {
                **self.steering_status(),
                "configured": True,
                "reason_code": "adaptive_steering_unavailable",
                "state": "unavailable",
            }
        return {
            **snapshot.to_dict(),
            "configured": True,
            "reason_code": "",
            "state": "available",
        }

    def apply_steering(
        self,
        value: object,
        *,
        bearer_token: str,
    ) -> tuple[AdaptiveSteeringApplication, dict[str, Any]]:
        """Validate a strict UI envelope and submit through the core service."""

        service = self.adaptive_steering_service
        observer = self.adaptive_observer
        if service is None or observer is None:
            raise _HTTPError(
                405,
                "method_not_allowed",
                "adaptive node steering is disabled",
            )
        raw = _exact_steering_mapping(
            value,
            frozenset(
                {
                    "action",
                    "expected_revision",
                    "expires_at_unix_ms",
                    "idempotency_key",
                    "issued_at_unix_ms",
                    "node_digest",
                    "operator_principal_id",
                    "priority",
                    "profile",
                    "rationale",
                    "schema_version",
                }
            ),
            "adaptive steering request",
        )
        if (
            raw["profile"] != WEB_UI_STEERING_REQUEST_PROFILE
            or raw["schema_version"] != SCHEMA_VERSION
            or type(raw["action"]) is not str
        ):
            raise _HTTPError(
                400,
                "steering_profile_mismatch",
                "adaptive steering request profile changed",
            )
        try:
            action = AdaptiveSteeringAction(raw["action"])
        except ValueError as exc:
            raise _HTTPError(
                400,
                "invalid_steering_request",
                "adaptive steering action is unsupported",
            ) from exc
        application = service.submit(
            exploration_digest=observer.exploration_digest,
            node_digest=raw["node_digest"],  # type: ignore[arg-type]
            operator_principal_id=raw["operator_principal_id"],  # type: ignore[arg-type]
            bearer_token=bearer_token,
            idempotency_key=raw["idempotency_key"],  # type: ignore[arg-type]
            expected_revision=raw["expected_revision"],  # type: ignore[arg-type]
            issued_at_unix_ms=raw["issued_at_unix_ms"],  # type: ignore[arg-type]
            expires_at_unix_ms=raw["expires_at_unix_ms"],  # type: ignore[arg-type]
            action=action,
            priority=raw["priority"],  # type: ignore[arg-type]
            rationale=raw["rationale"],  # type: ignore[arg-type]
        )
        snapshot = service.snapshot(observer.exploration_digest)
        return application, {
            **snapshot.to_dict(),
            "configured": True,
            "reason_code": "",
            "state": "available",
        }

    def run_window(self) -> dict[str, Any]:
        """Return launcher time remaining without changing adaptive replay."""

        window = self.adaptive_run_window
        if window is not None:
            return window.observe()
        return {
            "authority": RESEARCH_OBSERVATION_AUTHORITY,
            "authority_effect": "none",
            "authoritative_status_created": False,
            "closure_created": False,
            "configured": False,
            "operational_only": True,
            "reason_code": "adaptive_run_window_not_configured",
            "schema_version": SCHEMA_VERSION,
            "state": "unconfigured",
        }

    def control_snapshot(self) -> dict[str, Any]:
        """Return coordinator-owned operational state, never proof authority."""

        control = self.control_plane
        if control is None:
            return {
                "authority_effect": "none",
                "authoritative_status_created": False,
                "closure_created": False,
                "configured": False,
                "operational_only": True,
                "reason_code": "distributed_control_not_configured",
                "schema_version": SCHEMA_VERSION,
                "state": "unconfigured",
            }
        try:
            snapshot = control.snapshot()
        except (CoordinatorFenceLost, DistributedControlError, OSError):
            return {
                "authority_effect": "none",
                "authoritative_status_created": False,
                "closure_created": False,
                "configured": True,
                "operational_only": True,
                "reason_code": "distributed_control_unavailable",
                "schema_version": SCHEMA_VERSION,
                "state": "unavailable",
            }
        return {
            **snapshot.to_dict(),
            "configured": True,
            "reason_code": "",
            "state": "available",
        }

    def apply_control(
        self,
        value: object,
        *,
        bearer_token: str,
        worker_credential_token: str | None = None,
    ) -> tuple[DistributedControlApplication, dict[str, Any]]:
        """Bind one strict UI envelope into the canonical control protocol."""

        control = self.control_plane
        if control is None:
            raise _HTTPError(405, "method_not_allowed", "operator control is disabled")
        raw = _exact_control_mapping(
            value,
            frozenset(
                {
                    "command",
                    "coordinator_epoch",
                    "coordinator_id",
                    "expected_revision",
                    "expires_at_unix_ms",
                    "idempotency_key",
                    "issued_at_unix_ms",
                    "operator_principal_id",
                    "profile",
                    "schema_version",
                }
            ),
            "control request",
        )
        if (
            raw["profile"] != WEB_UI_CONTROL_REQUEST_PROFILE
            or raw["schema_version"] != SCHEMA_VERSION
        ):
            raise _HTTPError(400, "control_profile_mismatch", "control profile changed")
        command = _control_command(raw["command"])
        request = DistributedControlRequest.bind(
            coordinator_id=raw["coordinator_id"],  # type: ignore[arg-type]
            coordinator_epoch=raw["coordinator_epoch"],  # type: ignore[arg-type]
            operator_principal_id=raw["operator_principal_id"],  # type: ignore[arg-type]
            idempotency_key=raw["idempotency_key"],  # type: ignore[arg-type]
            expected_revision=raw["expected_revision"],  # type: ignore[arg-type]
            issued_at_unix_ms=raw["issued_at_unix_ms"],  # type: ignore[arg-type]
            expires_at_unix_ms=raw["expires_at_unix_ms"],  # type: ignore[arg-type]
            command=command,
        )
        application = control.apply_operator_request(
            request,
            bearer_token=bearer_token,
            worker_credential_token=worker_credential_token,
        )
        return application, self.control_snapshot()

    def fleet(self, campaign_digest: str | None = None) -> dict[str, Any]:
        """Return bounded delivery state without changing broker lifecycle."""

        observer = self._observer_for(campaign_digest)
        activity = self.distributed_worker_activity(observer.campaign_digest)
        common: dict[str, Any] = {
            "activity": activity,
            "authority": RESEARCH_OBSERVATION_AUTHORITY,
            "authority_effect": "none",
            "authoritative_status_created": False,
            "campaign_digest": observer.campaign_digest,
            "closure_created": False,
            "configured": self.fleet_observer is not None,
            "cross_store_atomic": False,
            "schema_version": SCHEMA_VERSION,
        }
        if self.fleet_observer is None:
            return {
                **common,
                "polling_complete": True,
                "reason_code": "distributed_fleet_not_configured",
                "state": "unconfigured",
            }
        try:
            snapshot = self.fleet_observer.observe(
                campaign_digest=observer.campaign_digest
            )
        except (ExperimentalFleetProjectionError, OSError):
            return {
                **common,
                # A configured source may be transiently unavailable while a
                # broker transaction, restart, or path remount is in flight.
                # Keep a terminal page polling until the operator can observe
                # an actual settled queue rather than freezing on uncertainty.
                "polling_complete": False,
                "reason_code": "distributed_fleet_unavailable",
                "state": "unavailable",
            }
        counts = snapshot.counts
        return {
            **common,
            **snapshot.to_dict(),
            "campaign_digest": observer.campaign_digest,
            "configured": True,
            "cross_store_atomic": False,
            "polling_complete": (
                counts.pending == 0 and counts.leased == 0 and counts.completed == 0
            ),
            "reason_code": "",
            "state": "available",
        }

    def collaboration(self, campaign_digest: str | None = None) -> dict[str, Any]:
        """Return an explicit host/worker join over non-atomic public sources."""

        observer = self._observer_for(campaign_digest)
        common: dict[str, Any] = {
            "authority": RESEARCH_OBSERVATION_AUTHORITY,
            "authority_effect": "none",
            "authoritative_status_created": False,
            "campaign_digest": observer.campaign_digest,
            "closure_created": False,
            "configured": self.collaboration_projector is not None,
            "cross_store_atomic": False,
            "operational_only": True,
            "schema_version": SCHEMA_VERSION,
        }
        projector = self.collaboration_projector
        if projector is None:
            return {
                **common,
                "polling_complete": True,
                "reason_code": "distributed_collaboration_not_configured",
                "state": "unconfigured",
            }
        if (
            self.control_plane is None
            or self.fleet_observer is None
            or self.distributed_activity_observer is None
        ):
            return {
                **common,
                "configured": True,
                "polling_complete": False,
                "reason_code": "distributed_collaboration_source_not_configured",
                "state": "unavailable",
            }
        try:
            # Each component is a detached snapshot.  Host attribution remains
            # exact, but the combined view intentionally makes no atomicity
            # claim across the control, broker, and activity stores.
            control = self.control_plane.snapshot()
            fleet = self.fleet_observer.observe(
                campaign_digest=observer.campaign_digest
            )
            activity = self.distributed_activity_observer.observe(
                campaign_digest=observer.campaign_digest
            )
            snapshot = projector.project(
                campaign_digest=observer.campaign_digest,
                control=control,
                fleet=fleet,
                activity=activity,
            )
        except (
            CoordinatorFenceLost,
            DistributedCollaborationError,
            DistributedControlError,
            DistributedActivityError,
            ExperimentalFleetProjectionError,
            OSError,
        ):
            return {
                **common,
                "configured": True,
                "polling_complete": False,
                "reason_code": "distributed_collaboration_unavailable",
                "state": "unavailable",
            }
        counts = snapshot.delivery_counts
        return {
            **common,
            **snapshot.to_dict(),
            "configured": True,
            "cross_store_atomic": False,
            "polling_complete": (
                counts.pending == 0
                and counts.leased == 0
                and counts.completed == 0
            ),
            "reason_code": "",
            "state": "available",
        }

    def distributed_worker_activity(
        self,
        campaign_digest: str | None = None,
    ) -> dict[str, Any]:
        """Return authenticated remote progress with no campaign authority."""

        observer = self._observer_for(campaign_digest)
        common: dict[str, Any] = {
            "authority": RESEARCH_OBSERVATION_AUTHORITY,
            "authority_effect": "none",
            "authoritative_status_created": False,
            "campaign_digest": observer.campaign_digest,
            "closure_created": False,
            "configured": self.distributed_activity_observer is not None,
            "schema_version": SCHEMA_VERSION,
        }
        if self.distributed_activity_observer is None:
            return {
                **common,
                "activity_rows": [],
                "counts": {"active": 0, "finishing": 0, "stale": 0, "total": 0},
                "reason_code": "distributed_activity_not_configured",
                "state": "unconfigured",
            }
        try:
            snapshot = self.distributed_activity_observer.observe(
                campaign_digest=observer.campaign_digest
            )
        except (DistributedActivityError, OSError):
            return {
                **common,
                "activity_rows": [],
                "counts": {"active": 0, "finishing": 0, "stale": 0, "total": 0},
                "reason_code": "distributed_activity_unavailable",
                "state": "unavailable",
            }
        return {
            **common,
            **snapshot.to_dict(),
            "campaign_digest": observer.campaign_digest,
            "configured": True,
            "reason_code": "",
            "state": "available",
        }

    def events(
        self,
        query: str,
        campaign_digest: str | None = None,
    ) -> dict[str, Any]:
        after_cursor, limit, query_campaign = _event_query(query)
        selected = campaign_digest if campaign_digest is not None else query_campaign
        return self._observer_for(selected).event_page(
            after_cursor=after_cursor,
            limit=limit,
        ).to_dict()

    def activity(self, campaign_digest: str | None = None) -> dict[str, Any]:
        """Return disposable progress correlated to the current open action."""

        observer = self._observer_for(campaign_digest)
        return self._runtime_activity_readers[
            observer.campaign_digest
        ].view(observer.snapshot()).to_dict()

    def preview(
        self,
        payload_digest: str,
        campaign_digest: str | None = None,
    ) -> dict[str, Any]:
        # Internet-enabled workers intentionally share the host network
        # namespace.  The loopback UI must therefore not become an out-of-band
        # CAS oracle while any selected worker may be running.  Graph structure,
        # events, and bounded runtime activity remain available throughout.
        observer = self._observer_for(campaign_digest)
        snapshot = observer.snapshot()
        if snapshot.open_decision_digest is not None:
            raise _HTTPError(
                423,
                "payload_preview_locked_during_execution",
                "payload previews are locked while a research decision is open",
            )
        return observer.preview_payload(
            payload_digest,
            max_bytes=MAX_RESEARCH_PAYLOAD_PREVIEW_BYTES,
        ).to_dict()

    def static_asset(self, path: str) -> tuple[bytes, str, str]:
        route = _STATIC_ROUTES.get(path)
        if route is None:
            raise _HTTPError(404, "not_found", "resource not found")
        filename, media_type = route
        candidate = self.static_root / filename
        if candidate.is_symlink() or not candidate.is_file():
            raise _HTTPError(404, "not_found", "resource not found")
        try:
            resolved = candidate.resolve(strict=True)
        except (FileNotFoundError, OSError) as exc:
            raise _HTTPError(404, "not_found", "resource not found") from exc
        if resolved.parent != self.static_root:
            raise _HTTPError(404, "not_found", "resource not found")
        metadata = resolved.stat()
        if metadata.st_size > MAX_STATIC_ASSET_BYTES:
            raise _HTTPError(413, "asset_too_large", "static asset exceeds size cap")
        payload = resolved.read_bytes()
        if len(payload) != metadata.st_size or len(payload) > MAX_STATIC_ASSET_BYTES:
            raise _HTTPError(409, "asset_changed", "static asset changed while reading")
        etag = f'"sha256-{hashlib.sha256(payload).hexdigest()}"'
        return payload, media_type, etag


class ResearchWebUIServer(ThreadingHTTPServer):
    """Threaded local HTTP server owning one observer ledger connection."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        application: ResearchWebUIApplication,
        ledger: SQLiteLedger,
    ) -> None:
        self.application = application
        self._owned_ledger = ledger
        self._close_lock = threading.Lock()
        self._resources_closed = False
        try:
            super().__init__(server_address, ResearchWebUIRequestHandler)
        except BaseException:
            ledger.close()
            raise

    @property
    def local_url(self) -> str:
        host, port = self.server_address[:2]
        return f"http://{host}:{port}/"

    def server_close(self) -> None:
        try:
            super().server_close()
        finally:
            with self._close_lock:
                if not self._resources_closed:
                    self._owned_ledger.close()
                    self._resources_closed = True


class ResearchWebUIRequestHandler(BaseHTTPRequestHandler):
    """Bounded observation API plus optional authenticated control endpoint."""

    server: ResearchWebUIServer
    server_version = "ProofGraphResearchUI/1"
    sys_version = ""

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler API
        self._dispatch(head_only=False)

    def do_HEAD(self) -> None:  # noqa: N802 - stdlib handler API
        self._dispatch(head_only=True)

    def do_POST(self) -> None:  # noqa: N802 - stdlib handler API
        path = urlsplit(self.path).path
        if path == "/api/v1/steering":
            if self.server.application.adaptive_steering_service is None:
                self._method_not_allowed()
                return
            self._dispatch_steering()
            return
        if self.server.application.control_plane is None:
            self._method_not_allowed()
            return
        self._dispatch_control()

    def do_PUT(self) -> None:  # noqa: N802 - stdlib handler API
        self._method_not_allowed()

    def do_PATCH(self) -> None:  # noqa: N802 - stdlib handler API
        self._method_not_allowed()

    def do_DELETE(self) -> None:  # noqa: N802 - stdlib handler API
        self._method_not_allowed()

    def do_OPTIONS(self) -> None:  # noqa: N802 - stdlib handler API
        self._method_not_allowed()

    def do_TRACE(self) -> None:  # noqa: N802 - stdlib handler API
        self._method_not_allowed()

    def do_CONNECT(self) -> None:  # noqa: N802 - stdlib handler API
        self._method_not_allowed()

    def _method_not_allowed(self) -> None:
        control_enabled = (
            self.server.application.control_plane is not None
            or self.server.application.adaptive_steering_service is not None
        )
        allowed = "GET, HEAD, POST" if control_enabled else "GET, HEAD"
        self._json_error(
            _HTTPError(
                405,
                "method_not_allowed",
                f"only {allowed} are allowed",
            ),
            head_only=self.command == "HEAD",
            extra_headers=(("Allow", allowed),),
        )

    def _control_bearer(self) -> str:
        authorization = self.headers.get("Authorization", "")
        if not authorization.startswith("Bearer ") or not authorization[7:]:
            raise _HTTPError(
                401,
                "control_authentication_required",
                "operator bearer authentication is required",
            )
        return authorization[7:]

    def _steering_bearer(self) -> str:
        authorization = self.headers.get("Authorization", "")
        if not authorization.startswith("Bearer ") or not authorization[7:]:
            raise _HTTPError(
                401,
                "steering_authentication_required",
                "operator bearer authentication is required",
            )
        return authorization[7:]

    def _steering_principal(self) -> str:
        principal = self.headers.get("X-ProofGraph-Operator", "")
        if not principal:
            raise _HTTPError(
                401,
                "steering_authentication_required",
                "operator principal authentication is required",
            )
        if len(principal.encode("utf-8")) > 128:
            raise _HTTPError(
                400,
                "invalid_steering_request",
                "operator principal exceeds its bound",
            )
        return principal

    def _control_body(self) -> object:
        if self.headers.get("Transfer-Encoding") is not None:
            raise _HTTPError(400, "bad_request", "transfer encoding is unsupported")
        if self.headers.get("Content-Type", "").split(";", 1)[0].strip() != (
            "application/json"
        ):
            raise _HTTPError(415, "unsupported_media_type", "control body must be JSON")
        raw_length = self.headers.get("Content-Length")
        try:
            length = int(raw_length) if raw_length is not None else -1
        except ValueError as exc:
            raise _HTTPError(400, "bad_request", "content length is invalid") from exc
        if length < 0:
            raise _HTTPError(411, "length_required", "content length is required")
        if length > MAX_WEB_UI_CONTROL_REQUEST_BYTES:
            raise _HTTPError(413, "request_too_large", "control request exceeds its cap")
        payload = self.rfile.read(length)
        if len(payload) != length:
            raise _HTTPError(400, "bad_request", "control request is truncated")
        try:
            return _decode_canonical_object(
                payload,
                label="web UI control request",
                maximum=MAX_WEB_UI_CONTROL_REQUEST_BYTES,
            )
        except (TypeError, ValueError) as exc:
            raise _HTTPError(
                400,
                "invalid_control_request",
                "control request must be canonical JSON",
            ) from exc

    def _steering_body(self) -> object:
        if self.headers.get("Transfer-Encoding") is not None:
            raise _HTTPError(400, "bad_request", "transfer encoding is unsupported")
        if self.headers.get("Content-Type", "").split(";", 1)[0].strip() != (
            "application/json"
        ):
            raise _HTTPError(
                415,
                "unsupported_media_type",
                "adaptive steering body must be JSON",
            )
        raw_length = self.headers.get("Content-Length")
        try:
            length = int(raw_length) if raw_length is not None else -1
        except ValueError as exc:
            raise _HTTPError(400, "bad_request", "content length is invalid") from exc
        if length < 0:
            raise _HTTPError(411, "length_required", "content length is required")
        if length > MAX_WEB_UI_STEERING_REQUEST_BYTES:
            raise _HTTPError(
                413,
                "request_too_large",
                "adaptive steering request exceeds its cap",
            )
        payload = self.rfile.read(length)
        if len(payload) != length:
            raise _HTTPError(400, "bad_request", "adaptive steering request is truncated")
        try:
            return _decode_canonical_object(
                payload,
                label="web UI adaptive steering request",
                maximum=MAX_WEB_UI_STEERING_REQUEST_BYTES,
            )
        except (TypeError, ValueError) as exc:
            raise _HTTPError(
                400,
                "invalid_steering_request",
                "adaptive steering request must be canonical JSON",
            ) from exc

    def _dispatch_control(self) -> None:
        try:
            try:
                target_bytes = self.path.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise _HTTPError(
                    400,
                    "bad_request",
                    "request target must be UTF-8",
                ) from exc
            if len(target_bytes) > MAX_REQUEST_TARGET_BYTES:
                raise _HTTPError(
                    414,
                    "uri_too_long",
                    "request target exceeds size cap",
                )
            target = urlsplit(self.path)
            if (
                target.scheme
                or target.netloc
                or target.fragment
                or target.path != "/api/v1/control"
            ):
                self._method_not_allowed()
                return
            _require_no_query(target.query)
            worker_credential = self.headers.get("X-ProofGraph-Worker-Credential")
            application, snapshot = self.server.application.apply_control(
                self._control_body(),
                bearer_token=self._control_bearer(),
                worker_credential_token=worker_credential,
            )
            self._send_json(
                200,
                {
                    "application": {
                        "receipt": application.receipt.to_dict(),
                        "replayed": application.replayed,
                    },
                    "authority_effect": "none",
                    "authoritative_status_created": False,
                    "closure_created": False,
                    "control": snapshot,
                    "operational_only": True,
                    "profile": WEB_UI_CONTROL_RECEIPT_PROFILE,
                    "schema_version": SCHEMA_VERSION,
                },
                head_only=False,
            )
        except _HTTPError as exc:
            self._json_error(exc, head_only=False)
        except DistributedControlUnauthorized:
            self._json_error(
                _HTTPError(
                    401,
                    "control_authentication_failed",
                    "operator control authentication failed",
                ),
                head_only=False,
            )
        except (DistributedControlConflict, DistributedControlReplayRejected):
            self._json_error(
                _HTTPError(
                    409,
                    "control_conflict",
                    "control revision, replay window, or transition conflicted",
                ),
                head_only=False,
            )
        except (DistributedControlError, DigestValidationError, TypeError, ValueError):
            self._json_error(
                _HTTPError(
                    400,
                    "invalid_control_request",
                    "control request was rejected",
                ),
                head_only=False,
            )
        except Exception:
            self.log_error("unhandled web UI control failure")
            self._json_error(
                _HTTPError(500, "internal_error", "control request failed"),
                head_only=False,
            )

    def _dispatch_steering(self) -> None:
        try:
            try:
                target_bytes = self.path.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise _HTTPError(
                    400,
                    "bad_request",
                    "request target must be UTF-8",
                ) from exc
            if len(target_bytes) > MAX_REQUEST_TARGET_BYTES:
                raise _HTTPError(
                    414,
                    "uri_too_long",
                    "request target exceeds size cap",
                )
            target = urlsplit(self.path)
            if (
                target.scheme
                or target.netloc
                or target.fragment
                or target.path != "/api/v1/steering"
            ):
                self._method_not_allowed()
                return
            _require_no_query(target.query)
            application, snapshot = self.server.application.apply_steering(
                self._steering_body(),
                bearer_token=self._steering_bearer(),
            )
            self._send_json(
                200,
                {
                    "application": {
                        "decision": application.decision.to_dict(),
                        "replayed": application.replayed,
                    },
                    "authority_effect": "none",
                    "authoritative_status_created": False,
                    "closure_created": False,
                    "operational_only": True,
                    "profile": WEB_UI_STEERING_RECEIPT_PROFILE,
                    "schema_version": SCHEMA_VERSION,
                    "steering": snapshot,
                },
                head_only=False,
            )
        except _HTTPError as exc:
            self._json_error(exc, head_only=False)
        except AdaptiveSteeringUnauthorized:
            self._json_error(
                _HTTPError(
                    401,
                    "steering_authentication_failed",
                    "adaptive steering authentication failed",
                ),
                head_only=False,
            )
        except (
            AdaptiveSteeringConflict,
            AdaptiveSteeringReplayRejected,
            CoordinatorFenceLost,
        ):
            self._json_error(
                _HTTPError(
                    409,
                    "steering_conflict",
                    "steering revision, replay window, or transition conflicted",
                ),
                head_only=False,
            )
        except (AdaptiveSteeringError, DigestValidationError, TypeError, ValueError):
            self._json_error(
                _HTTPError(
                    400,
                    "invalid_steering_request",
                    "adaptive steering request was rejected",
                ),
                head_only=False,
            )
        except Exception:
            self.log_error("unhandled web UI steering failure")
            self._json_error(
                _HTTPError(500, "internal_error", "adaptive steering request failed"),
                head_only=False,
            )

    def _dispatch(self, *, head_only: bool) -> None:
        try:
            target_bytes = self.path.encode("utf-8")
        except UnicodeEncodeError:
            self._json_error(
                _HTTPError(400, "bad_request", "request target must be UTF-8"),
                head_only=head_only,
            )
            return
        if len(target_bytes) > MAX_REQUEST_TARGET_BYTES:
            self._json_error(
                _HTTPError(414, "uri_too_long", "request target exceeds size cap"),
                head_only=head_only,
            )
            return

        try:
            target = urlsplit(self.path)
            if target.scheme or target.netloc or target.fragment:
                raise _HTTPError(400, "bad_request", "request target form is unsupported")
            path = target.path
            if path == "/api/v1/health":
                campaign = _selection_query(target.query)
                self._send_json(
                    200,
                    self.server.application.health(campaign),
                    head_only=head_only,
                )
                return
            if path == "/api/v1/snapshot":
                campaign = _selection_query(target.query)
                self._send_json(
                    200,
                    self.server.application.snapshot(campaign),
                    head_only=head_only,
                )
                return
            if path == "/api/v1/live-view":
                campaign = _selection_query(target.query)
                self._send_json(
                    200,
                    self.server.application.live_view(campaign),
                    head_only=head_only,
                )
                return
            if path == "/api/v1/exploration":
                _require_no_query(target.query)
                self._send_json(
                    200,
                    self.server.application.adaptive_exploration(),
                    head_only=head_only,
                )
                return
            if path == "/api/v1/steering":
                if self.server.application.adaptive_steering_service is None:
                    self._method_not_allowed()
                    return
                audit_limit = _steering_query(target.query)
                self._send_json(
                    200,
                    self.server.application.steering_snapshot(
                        operator_principal_id=self._steering_principal(),
                        bearer_token=self._steering_bearer(),
                        audit_limit=audit_limit,
                    ),
                    head_only=head_only,
                )
                return
            if path == "/api/v1/portfolio":
                _require_no_query(target.query)
                self._send_json(
                    200,
                    self.server.application.portfolio(),
                    head_only=head_only,
                )
                return
            if path == "/api/v1/fleet":
                campaign = _selection_query(target.query)
                self._send_json(
                    200,
                    self.server.application.fleet(campaign),
                    head_only=head_only,
                )
                return
            if path == "/api/v1/collaboration":
                campaign = _selection_query(target.query)
                self._send_json(
                    200,
                    self.server.application.collaboration(campaign),
                    head_only=head_only,
                )
                return
            if path == "/api/v1/events":
                _after, _limit, campaign = _event_query(target.query)
                self._send_json(
                    200,
                    self.server.application.events(target.query, campaign),
                    head_only=head_only,
                )
                return
            if path == "/api/v1/activity":
                campaign = _selection_query(target.query)
                self._send_json(
                    200,
                    self.server.application.activity(campaign),
                    head_only=head_only,
                )
                return
            preview_match = _PREVIEW_PATH_RE.fullmatch(path)
            if preview_match is not None:
                campaign = _selection_query(target.query)
                self._send_json(
                    200,
                    self.server.application.preview(
                        preview_match.group(1),
                        campaign,
                    ),
                    head_only=head_only,
                )
                return
            if path.startswith("/api/v1/preview/"):
                raise _HTTPError(
                    400,
                    "invalid_digest",
                    "preview digest must be canonical sha256 text",
                )
            if path.startswith("/api/"):
                raise _HTTPError(404, "not_found", "API route not found")
            if path in {"/", "/index.html"}:
                _selection_query(target.query)
            else:
                _require_no_query(target.query)
            payload, media_type, etag = self.server.application.static_asset(path)
            self._send_bytes(
                200,
                payload,
                content_type=media_type,
                # The observer commonly stays up while its local UI is being
                # refined. Revalidate every asset so a normal refresh cannot
                # retain stale graph controls; the content ETag keeps this cheap.
                cache_control="no-cache",
                head_only=head_only,
                extra_headers=(("ETag", etag),),
            )
        except _HTTPError as exc:
            self._json_error(exc, head_only=head_only)
        except KeyError:
            self._json_error(
                _HTTPError(
                    404,
                    "payload_not_referenced",
                    "payload is not referenced by the selected campaign",
                ),
                head_only=head_only,
            )
        except BlobNotFound:
            self._json_error(
                _HTTPError(
                    409,
                    "referenced_payload_unavailable",
                    "campaign-referenced payload is unavailable",
                ),
                head_only=head_only,
            )
        except AdaptiveSteeringUnauthorized:
            self._json_error(
                _HTTPError(
                    401,
                    "steering_authentication_failed",
                    "adaptive steering authentication failed",
                ),
                head_only=head_only,
            )
        except (DigestValidationError, TypeError, ValueError) as exc:
            self._json_error(
                _HTTPError(400, "bad_request", str(exc)),
                head_only=head_only,
            )
        except ResearchObservationError:
            self._json_error(
                _HTTPError(
                    409,
                    "observation_integrity_error",
                    "campaign observation could not be projected",
                ),
                head_only=head_only,
            )
        except Exception:
            self.log_error("unhandled web UI request failure")
            self._json_error(
                _HTTPError(500, "internal_error", "request failed"),
                head_only=head_only,
            )

    def _send_json(
        self,
        status: int,
        value: Mapping[str, Any],
        *,
        head_only: bool,
        extra_headers: tuple[tuple[str, str], ...] = (),
    ) -> None:
        payload = canonical_json_bytes(value)
        self._send_bytes(
            status,
            payload,
            content_type="application/json; charset=utf-8",
            cache_control="no-store",
            head_only=head_only,
            extra_headers=(("Pragma", "no-cache"), *extra_headers),
        )

    def _json_error(
        self,
        error: _HTTPError,
        *,
        head_only: bool,
        extra_headers: tuple[tuple[str, str], ...] = (),
    ) -> None:
        self._send_json(
            error.status,
            {"error": {"code": error.code, "message": error.message}},
            head_only=head_only,
            extra_headers=extra_headers,
        )

    def _send_bytes(
        self,
        status: int,
        payload: bytes,
        *,
        content_type: str,
        cache_control: str,
        head_only: bool,
        extra_headers: tuple[tuple[str, str], ...] = (),
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", cache_control)
        for name, value in _SECURITY_HEADERS:
            self.send_header(name, value)
        for name, value in extra_headers:
            self.send_header(name, value)
        self.end_headers()
        if not head_only:
            try:
                self.wfile.write(payload)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def log_message(self, format: str, *args: object) -> None:
        # Keep the CLI useful without recording request paths (which can hold
        # immutable campaign identities) into an uncontrolled access log.
        return


def _require_no_query(query: str) -> None:
    if query:
        raise _HTTPError(400, "bad_request", "this route accepts no query parameters")


def _selection_query(query: str) -> str | None:
    """Parse the sole optional portfolio selector on a read route."""

    if not query:
        return None
    if len(query.encode("utf-8")) > 128:
        raise _HTTPError(400, "bad_request", "campaign query exceeds size cap")
    try:
        parsed = parse_qs(
            query,
            keep_blank_values=True,
            strict_parsing=True,
            max_num_fields=1,
        )
    except ValueError as exc:
        raise _HTTPError(400, "bad_request", "campaign query is invalid") from exc
    values = parsed.get("campaign")
    if set(parsed) != {"campaign"} or values is None or len(values) != 1:
        raise _HTTPError(
            400,
            "bad_request",
            "campaign query must contain one campaign selector",
        )
    try:
        return validate_digest(values[0])
    except (TypeError, ValueError) as exc:
        raise _HTTPError(400, "invalid_campaign", "campaign digest is invalid") from exc


def _steering_query(query: str) -> int:
    """Parse the sole bounded audit-window selector for authenticated reads."""

    if not query:
        return 100
    if len(query.encode("utf-8")) > 64:
        raise _HTTPError(400, "bad_request", "steering query exceeds size cap")
    try:
        parsed = parse_qs(
            query,
            keep_blank_values=True,
            strict_parsing=True,
            max_num_fields=1,
        )
    except ValueError as exc:
        raise _HTTPError(400, "bad_request", "steering query is invalid") from exc
    values = parsed.get("audit_limit")
    if set(parsed) != {"audit_limit"} or values is None or len(values) != 1:
        raise _HTTPError(
            400,
            "bad_request",
            "steering query must contain one audit_limit selector",
        )
    return _parse_decimal(
        values[0],
        "audit_limit",
        MAX_STEERING_AUDIT_LIMIT,
    )


def _exact_control_mapping(
    value: object,
    fields: frozenset[str],
    label: str,
) -> dict[str, object]:
    if (
        type(value) is not dict
        or frozenset(value) != fields
        or any(type(key) is not str for key in value)
    ):
        raise _HTTPError(400, "invalid_control_request", f"{label} fields differ")
    return value


def _exact_steering_mapping(
    value: object,
    fields: frozenset[str],
    label: str,
) -> dict[str, object]:
    if (
        type(value) is not dict
        or frozenset(value) != fields
        or any(type(key) is not str for key in value)
    ):
        raise _HTTPError(400, "invalid_steering_request", f"{label} fields differ")
    return value


def _control_command(value: object):  # type: ignore[no-untyped-def]
    if type(value) is not dict or type(value.get("command_kind")) is not str:
        raise _HTTPError(400, "invalid_control_request", "control command is invalid")
    kind = value["command_kind"]
    common = frozenset({"command_kind", "schema_version"})
    if value.get("schema_version") != SCHEMA_VERSION:
        raise _HTTPError(400, "invalid_control_request", "command schema changed")
    if kind in {"pause", "resume"}:
        raw = _exact_control_mapping(
            value,
            common | {"campaign_digest"},
            f"{kind} command",
        )
        command_type = PauseCampaignCommand if kind == "pause" else ResumeCampaignCommand
        return command_type(campaign_digest=raw["campaign_digest"])  # type: ignore[arg-type]
    if kind == "prioritize":
        raw = _exact_control_mapping(
            value,
            common | {"campaign_digest", "priority"},
            "prioritize command",
        )
        return PrioritizeCampaignCommand(
            campaign_digest=raw["campaign_digest"],  # type: ignore[arg-type]
            priority=raw["priority"],  # type: ignore[arg-type]
        )
    if kind == "drain":
        raw = _exact_control_mapping(
            value,
            common | {"principal_id"},
            "drain command",
        )
        return DrainWorkerCommand(principal_id=raw["principal_id"])  # type: ignore[arg-type]
    if kind == "join":
        raw = _exact_control_mapping(
            value,
            common
            | {
                "bootstrap_manifest_digest",
                "capabilities",
                "client_certificate_digest",
                "principal_id",
            },
            "join command",
        )
        capabilities = raw["capabilities"]
        if type(capabilities) is not list:
            raise _HTTPError(
                400,
                "invalid_control_request",
                "join capabilities must be an array",
            )
        pairs = []
        for item in capabilities:
            pair = _exact_control_mapping(
                item,
                frozenset(
                    {
                        "checker_identity_digest",
                        "schema_version",
                        "worker_identity_digest",
                    }
                ),
                "join capability",
            )
            if pair["schema_version"] != SCHEMA_VERSION:
                raise _HTTPError(
                    400,
                    "invalid_control_request",
                    "capability schema changed",
                )
            pairs.append(
                ControlWorkerCapability(
                    worker_identity_digest=pair["worker_identity_digest"],  # type: ignore[arg-type]
                    checker_identity_digest=pair["checker_identity_digest"],  # type: ignore[arg-type]
                )
            )
        return JoinWorkerCommand(
            principal_id=raw["principal_id"],  # type: ignore[arg-type]
            bootstrap_manifest_digest=raw["bootstrap_manifest_digest"],  # type: ignore[arg-type]
            client_certificate_digest=raw["client_certificate_digest"],  # type: ignore[arg-type]
            capabilities=tuple(pairs),
        )
    raise _HTTPError(400, "invalid_control_request", "control command is unsupported")


def _parse_decimal(value: str, label: str, maximum: int) -> int:
    if _DECIMAL_RE.fullmatch(value) is None:
        raise _HTTPError(400, "bad_request", f"{label} must be a canonical decimal")
    parsed = int(value)
    if parsed > maximum:
        raise _HTTPError(400, "bad_request", f"{label} exceeds its bound")
    return parsed


def _event_query(query: str) -> tuple[int, int, str | None]:
    if len(query.encode("utf-8")) > 384:
        raise _HTTPError(400, "bad_request", "event query exceeds size cap")
    try:
        parsed = parse_qs(
            query,
            keep_blank_values=True,
            strict_parsing=True,
            max_num_fields=3,
        )
    except ValueError as exc:
        raise _HTTPError(400, "bad_request", "event query is invalid") from exc
    unknown = set(parsed) - {"after", "campaign", "limit"}
    if unknown or any(len(values) != 1 for values in parsed.values()):
        raise _HTTPError(400, "bad_request", "event query keys must be unique and known")
    after = _parse_decimal(parsed.get("after", ["0"])[0], "after", MAX_EVENT_CURSOR)
    limit = _parse_decimal(
        parsed.get("limit", [str(DEFAULT_EVENT_PAGE_SIZE)])[0],
        "limit",
        MAX_EVENT_PAGE_SIZE,
    )
    if limit == 0:
        raise _HTTPError(400, "bad_request", "limit must be positive")
    campaign_values = parsed.get("campaign")
    campaign: str | None = None
    if campaign_values is not None:
        try:
            campaign = validate_digest(campaign_values[0])
        except (TypeError, ValueError) as exc:
            raise _HTTPError(
                400,
                "invalid_campaign",
                "campaign digest is invalid",
            ) from exc
    return after, limit, campaign


def _validate_loopback_host(host: str) -> str:
    if not isinstance(host, str) or not host:
        raise ResearchWebUIError("host must be a numeric IPv4 loopback address")
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ResearchWebUIError(
            "host must be a numeric IPv4 loopback address"
        ) from exc
    if address.version != 4 or not address.is_loopback:
        raise ResearchWebUIError("web UI host must be an IPv4 loopback address")
    return str(address)


def _validate_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
        raise ResearchWebUIError("port must be an integer between 0 and 65535")
    return port


def _existing_ledger_path(path: str | Path) -> Path:
    configured = Path(path)
    if configured.is_symlink() or not configured.is_file():
        raise ResearchWebUIError("ledger must be an existing regular file, not a symlink")
    return configured.resolve(strict=True)


def _existing_store_path(path: str | Path) -> Path:
    configured = Path(path)
    if configured.is_symlink() or not configured.is_dir():
        raise ResearchWebUIError("store must be an existing directory, not a symlink")
    return configured.resolve(strict=True)


def create_server(
    *,
    ledger_path: str | Path,
    store_path: str | Path,
    campaign_digest: str,
    portfolio_campaign_digests: tuple[str, ...] = (),
    portfolio_campaign_labels: tuple[tuple[str, str], ...] = (),
    observation_index_path: str | Path | None = None,
    runtime_activity_path: str | Path | None = None,
    runtime_activity_stale_after_ms: int = DEFAULT_RUNTIME_ACTIVITY_STALE_AFTER_MS,
    distributed_state_path: str | Path | None = None,
    distributed_activity_path: str | Path | None = None,
    adaptive_exploration_digest: str | None = None,
    adaptive_run_window: AdaptiveRunWindow | None = None,
    control_plane: ExperimentalDistributedControlPlane | None = None,
    distributed_host_bindings: tuple[DistributedHostBinding, ...] = (),
    adaptive_steering_service: AdaptiveSteeringService | None = None,
    static_root: str | Path | None = None,
    host: str = DEFAULT_WEB_UI_HOST,
    port: int = 0,
) -> ResearchWebUIServer:
    """Construct a localhost server for one campaign or a shared portfolio."""

    validated_host = _validate_loopback_host(host)
    validated_port = _validate_port(port)
    validated_campaign = validate_digest(campaign_digest)
    if type(distributed_host_bindings) is not tuple:
        raise ResearchWebUIError("distributed host bindings must be an exact tuple")
    if (
        type(portfolio_campaign_digests) is not tuple
        or len(portfolio_campaign_digests) > 255
    ):
        raise ResearchWebUIError("portfolio campaign inventory is malformed or unbounded")
    try:
        portfolio_campaigns = tuple(
            validate_digest(item) for item in portfolio_campaign_digests
        )
    except (TypeError, ValueError) as exc:
        raise ResearchWebUIError("portfolio campaign inventory is invalid") from exc
    if portfolio_campaigns != tuple(sorted(set(portfolio_campaigns))):
        raise ResearchWebUIError(
            "portfolio campaigns must be digest-sorted and duplicate-free"
        )
    additional_campaigns = tuple(
        item for item in portfolio_campaigns if item != validated_campaign
    )
    ledger = SQLiteLedger(_existing_ledger_path(ledger_path))
    try:
        store = FilesystemContentAddressedStore(_existing_store_path(store_path))
        journal = ResearchJournal(ledger, store)
        observer = ResearchObserver(
            journal,
            campaign_digest=validated_campaign,
            observation_index_path=observation_index_path,
        )
        application = ResearchWebUIApplication(
            observer,
            portfolio_observers=tuple(
                ResearchObserver(
                    journal,
                    campaign_digest=item,
                    observation_index_path=observation_index_path,
                )
                for item in additional_campaigns
            ),
            portfolio_campaign_labels=portfolio_campaign_labels,
            static_root=static_root,
            runtime_activity_path=runtime_activity_path,
            runtime_activity_stale_after_ms=runtime_activity_stale_after_ms,
            fleet_observer=(
                None
                if distributed_state_path is None
                else ExperimentalSQLiteFleetObserver(distributed_state_path)
            ),
            distributed_activity_observer=(
                None
                if distributed_activity_path is None
                else ExperimentalSQLiteDistributedActivityObserver(
                    distributed_activity_path
                )
            ),
            adaptive_observer=(
                None
                if adaptive_exploration_digest is None
                else AdaptiveExplorationObserver(
                    AdaptiveJournal(ledger),
                    exploration_digest=adaptive_exploration_digest,
                )
            ),
            adaptive_run_window=adaptive_run_window,
            control_plane=control_plane,
            collaboration_projector=(
                None
                if not distributed_host_bindings
                else DistributedCollaborationProjector(
                    distributed_host_bindings
                )
            ),
            adaptive_steering_service=adaptive_steering_service,
        )
        return ResearchWebUIServer(
            (validated_host, validated_port),
            application,
            ledger,
        )
    except BaseException:
        ledger.close()
        raise


def serve(
    *,
    ledger_path: str | Path,
    store_path: str | Path,
    campaign_digest: str,
    portfolio_campaign_digests: tuple[str, ...] = (),
    portfolio_campaign_labels: tuple[tuple[str, str], ...] = (),
    observation_index_path: str | Path | None = None,
    runtime_activity_path: str | Path | None = None,
    runtime_activity_stale_after_ms: int = DEFAULT_RUNTIME_ACTIVITY_STALE_AFTER_MS,
    distributed_state_path: str | Path | None = None,
    distributed_activity_path: str | Path | None = None,
    adaptive_exploration_digest: str | None = None,
    adaptive_run_window: AdaptiveRunWindow | None = None,
    host: str = DEFAULT_WEB_UI_HOST,
    port: int = DEFAULT_WEB_UI_PORT,
) -> None:
    """Serve until interrupted, printing the exact local URL once bound."""

    server = create_server(
        ledger_path=ledger_path,
        store_path=store_path,
        campaign_digest=campaign_digest,
        portfolio_campaign_digests=portfolio_campaign_digests,
        portfolio_campaign_labels=portfolio_campaign_labels,
        observation_index_path=observation_index_path,
        runtime_activity_path=runtime_activity_path,
        runtime_activity_stale_after_ms=runtime_activity_stale_after_ms,
        distributed_state_path=distributed_state_path,
        distributed_activity_path=distributed_activity_path,
        adaptive_exploration_digest=adaptive_exploration_digest,
        adaptive_run_window=adaptive_run_window,
        host=host,
        port=port,
    )
    try:
        print(server.local_url, flush=True)
        server.serve_forever(poll_interval=0.25)
    finally:
        server.server_close()


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Serve the read-only local ProofGraph research UI."
    )
    parser.add_argument("--ledger", required=True, type=Path)
    parser.add_argument("--store", required=True, type=Path)
    parser.add_argument("--campaign", required=True)
    parser.add_argument(
        "--portfolio-campaign",
        action="append",
        default=[],
        help="additional campaign digest exposed through the same UI",
    )
    parser.add_argument("--observation-index", type=Path)
    parser.add_argument("--runtime-activity", type=Path)
    parser.add_argument("--distributed-state", type=Path)
    parser.add_argument("--distributed-activity", type=Path)
    parser.add_argument("--adaptive-exploration")
    parser.add_argument(
        "--runtime-activity-stale-after-ms",
        default=DEFAULT_RUNTIME_ACTIVITY_STALE_AFTER_MS,
        type=int,
    )
    parser.add_argument("--host", default=DEFAULT_WEB_UI_HOST)
    parser.add_argument("--port", default=DEFAULT_WEB_UI_PORT, type=int)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        serve(
            ledger_path=args.ledger,
            store_path=args.store,
            campaign_digest=args.campaign,
            portfolio_campaign_digests=tuple(sorted(args.portfolio_campaign)),
            observation_index_path=args.observation_index,
            runtime_activity_path=args.runtime_activity,
            runtime_activity_stale_after_ms=args.runtime_activity_stale_after_ms,
            distributed_state_path=args.distributed_state,
            distributed_activity_path=args.distributed_activity,
            adaptive_exploration_digest=args.adaptive_exploration,
            host=args.host,
            port=args.port,
        )
    except KeyboardInterrupt:
        return 0
    except (
        DigestValidationError,
        AdaptiveObservationError,
        DistributedActivityError,
        ResearchRuntimeActivityError,
        ResearchWebUIError,
        ProofGraphError,
        OSError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "AdaptiveRunWindow",
    "DEFAULT_EVENT_PAGE_SIZE",
    "DEFAULT_WEB_UI_HOST",
    "DEFAULT_WEB_UI_PORT",
    "MAX_EVENT_PAGE_SIZE",
    "MAX_WEB_UI_CONTROL_REQUEST_BYTES",
    "MAX_WEB_UI_STEERING_REQUEST_BYTES",
    "ResearchWebUIApplication",
    "ResearchWebUIError",
    "ResearchWebUIServer",
    "WEB_UI_CONTROL_RECEIPT_PROFILE",
    "WEB_UI_CONTROL_REQUEST_PROFILE",
    "WEB_UI_STEERING_RECEIPT_PROFILE",
    "WEB_UI_STEERING_REQUEST_PROFILE",
    "create_server",
    "main",
    "serve",
]
