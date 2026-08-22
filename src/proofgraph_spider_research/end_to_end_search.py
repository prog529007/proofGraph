"""Pure retained-source and search-result composition for the spider PoC.

This module is deliberately narrower than a worker or a campaign runner.  It
does not invoke graceful-labeling search and it does not open a nested research
campaign.  It only:

* reopens the six retained exact16-through-retry20 plan/report pairs from
  canonical bytes;
* projects already-produced typed search observations into the existing
  frontier report schema; and
* delegates corpus aggregation and pattern synthesis to their retained APIs.

An absent observation is never interpreted as negative evidence.  Explicit
failed targets become ``failed`` rows, and every other absent target remains
``not_attempted``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
import re
from typing import Any, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph_graphs.wire import decode_canonical_object, require_exact_keys
from proofgraph_research.journal import ResearchStopReason
from proofgraph.storage import ContentAddressedStore, StorageError

from .adaptive_wire import (
    SPIDER_SEARCH_EXHAUSTED,
    SPIDER_SEARCH_FOUND,
    SPIDER_SEARCH_NODE_LIMIT,
)
from .frontier_workbench import (
    SINGLE_EXPERIMENT_HELPER_PROFILE,
    SINGLE_EXPERIMENT_SOURCE_DIGEST,
    SPIDER_FRONTIER_REPORT_TYPE,
    SPIDER_FRONTIER_SELECTION_PROFILE,
    SpiderFrontierPlan,
)
from .patterns import SpiderPatternSynthesis, synthesize_spider_patterns
from .single_wire import InProcessSpiderSearchObservation
from .sweep import SpiderSweepCorpus, SpiderSweepError, SpiderSweepSource


class SpiderEndToEndSearchError(ValueError):
    """Retained search material cannot be composed without reinterpretation."""


RETAINED_SOURCE_MANIFEST_TYPE: Final[str] = (
    "proofgraph.spiders.research/RetainedSweepSourceManifest@1"
)
RETAINED_SOURCE_NORMALIZATION_PROFILE: Final[str] = (
    "canonical-json-strip-at-most-one-presentation-lf-v1"
)
RETAINED_SOURCE_MANIFEST_MAX_BYTES: Final[int] = 32 * 1024
RETAINED_SOURCE_PLAN_MAX_BYTES: Final[int] = 4 << 20
RETAINED_SOURCE_REPORT_MAX_BYTES: Final[int] = 16 << 20

_ENTRY_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "edge_count",
        "plan_path",
        "plan_payload_digest",
        "report_path",
        "report_payload_digest",
        "source_id",
    }
)
_MANIFEST_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "authoritative_status_created",
        "authority_effect",
        "normalization_profile",
        "repository_relative_paths",
        "schema_version",
        "source_count",
        "sources",
        "type",
    }
)
_SAFE_REPOSITORY_PATH = re.compile(r"\A[A-Za-z0-9._/-]{1,512}\Z")

# Digests cover the exact canonical bytes consumed by SpiderFrontierPlan and
# SpiderSweepSource.  The presentation LF in the repository files is omitted.
_CANONICAL_SOURCE_SPECS: Final[
    tuple[tuple[str, int, str, str, str, str], ...]
] = (
    (
        "exact16",
        16,
        "benchmarks/poc/spider_pattern_challenge_exact19/sources/exact16-plan.json",
        "sha256:2f4ddebe1309de95f9e76a2da08a2b41e934e47e86b5b991c653ccd623ae12f6",
        "benchmarks/poc/spider_pattern_challenge_exact19/sources/exact16-result.json",
        "sha256:b968e155e65ab0c6171955666ab3fe61caaabed3bacbf3e27f5242ceb1b0e77a",
    ),
    (
        "exact17",
        17,
        "benchmarks/poc/spider_pattern_challenge_exact19/sources/exact17-plan.json",
        "sha256:4bb167d54dd788cd24ce2b3d58d3cf83ba47402f7536e588f31ec19176741643",
        "benchmarks/poc/spider_pattern_challenge_exact19/sources/exact17-result.json",
        "sha256:ef2426ae51e543dae35b0d0128f5986738a2d2722d147f9be59b93e327c49380",
    ),
    (
        "exact18",
        18,
        "benchmarks/poc/spider_frontier_exact18/plan.json",
        "sha256:7bfcad20b45dc3a54a83e152c35bdf771b31a36217202919792cfdeea1fbeca6",
        "benchmarks/poc/spider_frontier_exact18/result.json",
        "sha256:d98db141dfdff44e2bdb7693acc34df089bc786aa2583c69310458c83ec2b51a",
    ),
    (
        "exact19",
        19,
        "benchmarks/poc/spider_pattern_challenge_exact19/plan.json",
        "sha256:975b66c389c416785ad3768e4c5de68d5299f4dd08ca8af12042266c54f1bb89",
        "benchmarks/poc/spider_pattern_challenge_exact19/result.json",
        "sha256:56dbe77e385077accf869b0fd71391e7db2023356d1c500aff74de69e19faf78",
    ),
    (
        "exact20",
        20,
        "benchmarks/poc/spider_discovery_iteration_exact20/plan.json",
        "sha256:5fa8b4140b631d023105f9ea13e4465fdd6e8438b78a591e95c4e3977ecd8eb4",
        "benchmarks/poc/spider_discovery_iteration_exact20/result.json",
        "sha256:f455584b20f5cc37ae2bb61bbf0592279f98c2866053ea5271f7c240a3631e94",
    ),
    (
        "retry20",
        20,
        "benchmarks/poc/spider_discovery_retry_exact20/plan.json",
        "sha256:fdc64221b8db5077633ffd56ee7ec969419afedea7796fc0173d42fea68bd192",
        "benchmarks/poc/spider_discovery_retry_exact20/result.json",
        "sha256:73b4c23be176938edc30418e67f1806f7c05227978af4466978880a750f71710",
    ),
)
_CANONICAL_SOURCE_IDS: Final[tuple[str, ...]] = tuple(
    item[0] for item in _CANONICAL_SOURCE_SPECS
)


def _fail(message: str) -> None:
    raise SpiderEndToEndSearchError(message)


def _exact_keys(
    value: object,
    fields: frozenset[str],
    *,
    label: str,
) -> dict[str, Any]:
    try:
        require_exact_keys(value, fields, label=label)  # type: ignore[arg-type]
    except ValueError as exc:
        raise SpiderEndToEndSearchError(str(exc)) from exc
    assert type(value) is dict
    return value


def _digest(value: object, *, label: str) -> str:
    if type(value) is not str:
        _fail(f"{label} must be a canonical digest")
    try:
        return validate_digest(value)
    except (TypeError, ValueError) as exc:
        raise SpiderEndToEndSearchError(
            f"{label} must be a canonical digest"
        ) from exc


def _safe_relative_path(value: object, *, label: str) -> str:
    if type(value) is not str or _SAFE_REPOSITORY_PATH.fullmatch(value) is None:
        _fail(f"{label} must be a bounded safe repository-relative path")
    if "\\" in value or "\x00" in value:
        _fail(f"{label} must use safe POSIX path syntax")
    path = PurePosixPath(value)
    if (
        path.is_absolute()
        or path.as_posix() != value
        or any(part in {"", ".", ".."} for part in path.parts)
        or path.parts[:2] != ("benchmarks", "poc")
    ):
        _fail(f"{label} must be canonical and beneath benchmarks/poc")
    return value


def _repository_root(value: str | Path) -> Path:
    if not isinstance(value, (str, Path)) or (type(value) is str and not value):
        _fail("repository root must be a nonempty path")
    try:
        root = Path(value).resolve(strict=True)
    except (OSError, RuntimeError, ValueError) as exc:
        raise SpiderEndToEndSearchError(
            "repository root cannot be resolved"
        ) from exc
    if not root.is_dir():
        _fail("repository root must resolve to a directory")
    return root


def _canonical_file_body(
    repository_root: Path,
    relative_path: str,
    *,
    maximum_bytes: int,
    label: str,
) -> bytes:
    relative = PurePosixPath(_safe_relative_path(relative_path, label=label))
    candidate = repository_root.joinpath(*relative.parts)
    try:
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(repository_root)
    except (OSError, RuntimeError, ValueError) as exc:
        raise SpiderEndToEndSearchError(
            f"{label} does not resolve to a file inside the repository"
        ) from exc
    if resolved != candidate or not resolved.is_file():
        _fail(f"{label} must be a regular nonsymlink repository file")
    try:
        raw_size = resolved.stat().st_size
        if raw_size < 1 or raw_size > maximum_bytes + 1:
            _fail(f"{label} is outside its byte bound")
        payload = resolved.read_bytes()
    except OSError as exc:
        raise SpiderEndToEndSearchError(f"{label} cannot be read") from exc
    if len(payload) != raw_size:
        _fail(f"{label} changed while it was being read")
    if payload.endswith(b"\n\n"):
        _fail(f"{label} has more than one final presentation LF")
    body = payload[:-1] if payload.endswith(b"\n") else payload
    if not body or len(body) > maximum_bytes:
        _fail(f"{label} is outside its normalized byte bound")
    try:
        decode_canonical_object(body, label=label)
    except ValueError as exc:
        raise SpiderEndToEndSearchError(str(exc)) from exc
    return body


def _canonical_store_body(
    store: ContentAddressedStore,
    payload_digest: str,
    *,
    maximum_bytes: int,
    label: str,
) -> bytes:
    """Read one exact canonical payload from CAS without reinterpretation."""

    if not isinstance(store, ContentAddressedStore):
        _fail("retained source store does not implement ContentAddressedStore")
    digest = _digest(payload_digest, label=f"{label} payload")
    try:
        payload = store.get(digest)
    except (StorageError, OSError, KeyError) as exc:
        raise SpiderEndToEndSearchError(
            f"{label} is unavailable from the content-addressed store"
        ) from exc
    if (
        type(payload) is not bytes
        or not payload
        or len(payload) > maximum_bytes
    ):
        _fail(f"{label} is outside its stored byte bound")
    if sha256_digest(payload) != digest:
        _fail(f"{label} content-addressed payload digest changed")
    try:
        decode_canonical_object(payload, label=label)
    except ValueError as exc:
        raise SpiderEndToEndSearchError(str(exc)) from exc
    return payload


@dataclass(frozen=True, slots=True)
class RetainedSpiderSourceEntry:
    """One exact plan/report pair named by normalized payload digests."""

    source_id: str
    edge_count: int
    plan_path: str
    plan_payload_digest: str
    report_path: str
    report_payload_digest: str

    def __post_init__(self) -> None:
        if (
            type(self.source_id) is not str
            or self.source_id not in _CANONICAL_SOURCE_IDS
        ):
            _fail("retained source id is unsupported")
        if type(self.edge_count) is not int or self.edge_count < 1:
            _fail("retained source edge count must be a positive integer")
        _safe_relative_path(self.plan_path, label="retained plan path")
        _safe_relative_path(self.report_path, label="retained report path")
        if self.plan_path == self.report_path:
            _fail("retained plan and report paths must differ")
        _digest(self.plan_payload_digest, label="retained plan payload")
        _digest(self.report_payload_digest, label="retained report payload")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "edge_count": self.edge_count,
            "plan_path": self.plan_path,
            "plan_payload_digest": self.plan_payload_digest,
            "report_path": self.report_path,
            "report_payload_digest": self.report_payload_digest,
            "source_id": self.source_id,
        }

    @classmethod
    def from_dict(cls, value: object) -> "RetainedSpiderSourceEntry":
        item = _exact_keys(value, _ENTRY_FIELDS, label="retained source entry")
        try:
            return cls(
                source_id=item["source_id"],
                edge_count=item["edge_count"],
                plan_path=item["plan_path"],
                plan_payload_digest=item["plan_payload_digest"],
                report_path=item["report_path"],
                report_payload_digest=item["report_payload_digest"],
            )
        except KeyError as exc:  # Defensive if a forged mapping bypasses keys.
            raise SpiderEndToEndSearchError(
                "retained source entry is missing a required field"
            ) from exc

    def _identity(self) -> tuple[str, int, str, str, str, str]:
        return (
            self.source_id,
            self.edge_count,
            self.plan_path,
            self.plan_payload_digest,
            self.report_path,
            self.report_payload_digest,
        )

    def load(self, repository_root: str | Path) -> SpiderSweepSource:
        """Reopen and cross-check this entry from its repository files."""

        self.__post_init__()
        root = _repository_root(repository_root)
        plan_payload = _canonical_file_body(
            root,
            self.plan_path,
            maximum_bytes=RETAINED_SOURCE_PLAN_MAX_BYTES,
            label=f"retained {self.source_id} plan",
        )
        if sha256_digest(plan_payload) != self.plan_payload_digest:
            _fail(f"retained {self.source_id} plan payload digest changed")
        return self._reopen_payloads(plan_payload, report_payload=None, root=root)

    def _reopen_payloads(
        self,
        plan_payload: bytes,
        *,
        report_payload: bytes | None,
        root: Path | None,
    ) -> SpiderSweepSource:
        """Validate and bind exact plan/report bytes from one trusted transport."""

        try:
            plan = SpiderFrontierPlan.from_bytes(plan_payload)
        except (TypeError, ValueError) as exc:
            raise SpiderEndToEndSearchError(
                f"retained {self.source_id} plan cannot be reopened"
            ) from exc
        if (
            plan.payload_digest != self.plan_payload_digest
            or {target.edge_count for target in plan.targets} != {self.edge_count}
        ):
            _fail(f"retained {self.source_id} plan identity changed")

        if report_payload is None:
            assert root is not None
            report_payload = _canonical_file_body(
                root,
                self.report_path,
                maximum_bytes=RETAINED_SOURCE_REPORT_MAX_BYTES,
                label=f"retained {self.source_id} report",
            )
        if sha256_digest(report_payload) != self.report_payload_digest:
            _fail(f"retained {self.source_id} report payload digest changed")
        try:
            source = SpiderSweepSource.from_report_bytes(plan, report_payload)
        except (TypeError, ValueError) as exc:
            raise SpiderEndToEndSearchError(
                f"retained {self.source_id} report cannot be reopened"
            ) from exc
        if (
            source.plan.to_bytes() != plan_payload
            or source.report_payload != report_payload
            or source.report_payload_digest != self.report_payload_digest
        ):
            _fail(f"retained {self.source_id} source identity changed on reopen")
        return source

    def load_from_store(
        self, store: ContentAddressedStore
    ) -> SpiderSweepSource:
        """Reopen this exact pair from immutable content-addressed bytes."""

        self.__post_init__()
        plan_payload = _canonical_store_body(
            store,
            self.plan_payload_digest,
            maximum_bytes=RETAINED_SOURCE_PLAN_MAX_BYTES,
            label=f"retained {self.source_id} plan",
        )
        report_payload = _canonical_store_body(
            store,
            self.report_payload_digest,
            maximum_bytes=RETAINED_SOURCE_REPORT_MAX_BYTES,
            label=f"retained {self.source_id} report",
        )
        return self._reopen_payloads(
            plan_payload,
            report_payload=report_payload,
            root=None,
        )


@dataclass(frozen=True, slots=True)
class RetainedSpiderSourceManifest:
    """The fixed exact16--retry20 source inventory for this experiment."""

    sources: tuple[RetainedSpiderSourceEntry, ...]
    schema_version: int = 1

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int or self.schema_version != 1:
            _fail("retained source manifest schema version is unsupported")
        if type(self.sources) is not tuple or any(
            type(item) is not RetainedSpiderSourceEntry for item in self.sources
        ):
            _fail("retained source manifest requires exact source entries")
        for item in self.sources:
            item.__post_init__()
        identities = tuple(item._identity() for item in self.sources)
        if identities != _CANONICAL_SOURCE_SPECS:
            _fail(
                "retained source manifest must be the exact canonical "
                "exact16, exact17, exact18, exact19, exact20, retry20 inventory"
            )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authoritative_status_created": False,
            "authority_effect": "none",
            "normalization_profile": RETAINED_SOURCE_NORMALIZATION_PROFILE,
            "repository_relative_paths": True,
            "schema_version": self.schema_version,
            "source_count": len(self.sources),
            "sources": [item.to_dict() for item in self.sources],
            "type": RETAINED_SOURCE_MANIFEST_TYPE,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_dict(cls, value: object) -> "RetainedSpiderSourceManifest":
        item = _exact_keys(value, _MANIFEST_FIELDS, label="retained source manifest")
        fixed: dict[str, object] = {
            "authoritative_status_created": False,
            "authority_effect": "none",
            "normalization_profile": RETAINED_SOURCE_NORMALIZATION_PROFILE,
            "repository_relative_paths": True,
            "schema_version": 1,
            "source_count": len(_CANONICAL_SOURCE_SPECS),
            "type": RETAINED_SOURCE_MANIFEST_TYPE,
        }
        if any(
            type(item.get(key)) is not type(expected)
            or item.get(key) != expected
            for key, expected in fixed.items()
        ):
            _fail("retained source manifest constants changed")
        raw_sources = item.get("sources")
        if type(raw_sources) is not list:
            _fail("retained source manifest sources must be an array")
        try:
            return cls(
                sources=tuple(
                    RetainedSpiderSourceEntry.from_dict(source)
                    for source in raw_sources
                ),
                schema_version=item["schema_version"],
            )
        except KeyError as exc:  # Defensive if a forged mapping bypasses keys.
            raise SpiderEndToEndSearchError(
                "retained source manifest is missing a required field"
            ) from exc

    @classmethod
    def from_bytes(cls, payload: bytes) -> "RetainedSpiderSourceManifest":
        if (
            type(payload) is not bytes
            or not payload
            or len(payload) > RETAINED_SOURCE_MANIFEST_MAX_BYTES
        ):
            _fail("retained source manifest bytes are outside their bound")
        try:
            value = decode_canonical_object(payload, label="retained source manifest")
        except ValueError as exc:
            raise SpiderEndToEndSearchError(str(exc)) from exc
        result = cls.from_dict(value)
        if result.to_bytes() != payload:
            _fail("retained source manifest is not canonical")
        return result

    def load(self, repository_root: str | Path) -> tuple[SpiderSweepSource, ...]:
        """Load every retained pair and revalidate all exact wire identities."""

        self.__post_init__()
        root = _repository_root(repository_root)
        sources = tuple(item.load(root) for item in self.sources)
        identities = tuple(
            (source.plan.payload_digest, source.report_payload_digest)
            for source in sources
        )
        if len(set(identities)) != len(identities):
            _fail("retained source manifest reopens duplicate source identities")
        return sources

    def load_from_store(
        self, store: ContentAddressedStore
    ) -> tuple[SpiderSweepSource, ...]:
        """Load the manifest and every retained pair solely from exact CAS bytes."""

        self.__post_init__()
        manifest_payload = _canonical_store_body(
            store,
            self.payload_digest,
            maximum_bytes=RETAINED_SOURCE_MANIFEST_MAX_BYTES,
            label="retained source manifest",
        )
        reopened_manifest = RetainedSpiderSourceManifest.from_bytes(
            manifest_payload
        )
        if (
            reopened_manifest != self
            or reopened_manifest.payload_digest != self.payload_digest
        ):
            _fail("retained source manifest identity changed on CAS reopen")
        sources = tuple(
            item.load_from_store(store) for item in reopened_manifest.sources
        )
        identities = tuple(
            (source.plan.payload_digest, source.report_payload_digest)
            for source in sources
        )
        manifest_identities = tuple(
            (item.plan_payload_digest, item.report_payload_digest)
            for item in reopened_manifest.sources
        )
        if identities != manifest_identities or len(set(identities)) != len(
            identities
        ):
            _fail("retained source identities changed on CAS reopen")
        return sources


CANONICAL_RETAINED_SOURCE_MANIFEST: Final[RetainedSpiderSourceManifest] = (
    RetainedSpiderSourceManifest(
        sources=tuple(
            RetainedSpiderSourceEntry(
                source_id=source_id,
                edge_count=edge_count,
                plan_path=plan_path,
                plan_payload_digest=plan_digest,
                report_path=report_path,
                report_payload_digest=report_digest,
            )
            for (
                source_id,
                edge_count,
                plan_path,
                plan_digest,
                report_path,
                report_digest,
            ) in _CANONICAL_SOURCE_SPECS
        )
    )
)


def load_retained_spider_sources(
    repository_root: str | Path,
    manifest: RetainedSpiderSourceManifest = CANONICAL_RETAINED_SOURCE_MANIFEST,
) -> tuple[SpiderSweepSource, ...]:
    """Load the fixed retained inventory through its canonical manifest."""

    if type(manifest) is not RetainedSpiderSourceManifest:
        _fail("retained source manifest has the wrong type")
    return manifest.load(repository_root)


def load_retained_spider_sources_from_store(
    store: ContentAddressedStore,
    manifest: RetainedSpiderSourceManifest = CANONICAL_RETAINED_SOURCE_MANIFEST,
) -> tuple[SpiderSweepSource, ...]:
    """Reopen the fixed retained inventory without reading repository paths."""

    if not isinstance(store, ContentAddressedStore):
        _fail("retained source store does not implement ContentAddressedStore")
    if type(manifest) is not RetainedSpiderSourceManifest:
        _fail("retained source manifest has the wrong type")
    return manifest.load_from_store(store)


@dataclass(frozen=True, slots=True, kw_only=True)
class SpiderFoundEvidenceMetadata:
    """Checked positive evidence identities associated with one observation."""

    artifact_digest: str
    certificate_payload_digest: str
    edge_digest: str

    def __post_init__(self) -> None:
        _digest(self.artifact_digest, label="found evidence artifact")
        _digest(
            self.certificate_payload_digest,
            label="found evidence certificate payload",
        )
        _digest(self.edge_digest, label="found evidence edge")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "artifact_digest": self.artifact_digest,
            "certificate_payload_digest": self.certificate_payload_digest,
            "edge_digest": self.edge_digest,
            "verification_paths": ["independent", "primary"],
        }


def _stop_reason_value(value: str | ResearchStopReason) -> str:
    if type(value) is ResearchStopReason:
        return value.value
    allowed = {item.value for item in ResearchStopReason}
    if type(value) is not str or value not in allowed:
        _fail("frontier stop reason is unsupported")
    return value


def build_spider_frontier_report(
    plan: SpiderFrontierPlan,
    *,
    root_question_digest: str,
    target_claim_digests: Mapping[str, str],
    observations: tuple[InProcessSpiderSearchObservation, ...],
    found_evidence: Mapping[str, SpiderFoundEvidenceMetadata],
    stop_reason: str | ResearchStopReason,
    failed_target_digests: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Project exact search outputs into a validated workbench report.

    ``observations`` may contain only the three typed producer outcomes:
    ``found``, ``node_limit``, and ``exhausted``.  A target named in
    ``failed_target_digests`` has an attempted action but no trusted producer
    observation.  Every remaining plan target is represented as
    ``not_attempted``.  Positive evidence is required exactly for ``found``.
    """

    if type(plan) is not SpiderFrontierPlan:
        _fail("frontier report plan has the wrong type")
    plan.__post_init__()
    root_digest = _digest(root_question_digest, label="root question")
    stop_value = _stop_reason_value(stop_reason)
    target_ids = {target.payload_digest for target in plan.targets}

    if not isinstance(target_claim_digests, Mapping):
        _fail("target claim digests must be a mapping")
    claims = dict(target_claim_digests)
    if set(claims) != target_ids or any(
        type(key) is not str or type(value) is not str
        for key, value in claims.items()
    ):
        _fail("target claim digests must cover the plan exactly")
    for target_digest, claim_digest in claims.items():
        _digest(target_digest, label="target claim key")
        _digest(claim_digest, label="target claim")

    if type(observations) is not tuple or any(
        type(item) is not InProcessSpiderSearchObservation
        for item in observations
    ):
        _fail("frontier observations must be an exact tuple of typed observations")
    observed: dict[str, InProcessSpiderSearchObservation] = {}
    for observation in observations:
        observation.__post_init__()
        target_digest = observation.instance_payload_digest
        if target_digest not in target_ids:
            _fail("frontier observation target is outside the plan")
        if target_digest in observed:
            _fail("frontier observations contain a duplicate target")
        if observation.node_limit != plan.node_limit:
            _fail("frontier observation node limit differs from its plan")
        if observation.status not in {
            SPIDER_SEARCH_FOUND,
            SPIDER_SEARCH_NODE_LIMIT,
            SPIDER_SEARCH_EXHAUSTED,
        }:
            _fail("frontier observation status is unsupported")
        try:
            reopened = InProcessSpiderSearchObservation.from_bytes(
                observation.to_bytes()
            )
        except (TypeError, ValueError) as exc:
            raise SpiderEndToEndSearchError(
                "frontier observation cannot be reopened canonically"
            ) from exc
        if reopened != observation:
            _fail("frontier observation identity changed on reopen")
        observed[target_digest] = observation

    if (
        type(failed_target_digests) is not tuple
        or any(type(item) is not str for item in failed_target_digests)
        or failed_target_digests != tuple(sorted(set(failed_target_digests)))
    ):
        _fail("failed target digests must be a sorted unique exact tuple")
    failed = set(failed_target_digests)
    for target_digest in failed_target_digests:
        _digest(target_digest, label="failed target")
    if not failed.issubset(target_ids):
        _fail("failed target is outside the frontier plan")
    if failed & set(observed):
        _fail("a frontier target cannot be both observed and failed")

    if not isinstance(found_evidence, Mapping):
        _fail("found evidence must be a target mapping")
    evidence_by_target = dict(found_evidence)
    found_ids = {
        target_digest
        for target_digest, observation in observed.items()
        if observation.status == SPIDER_SEARCH_FOUND
    }
    if set(evidence_by_target) != found_ids or any(
        type(key) is not str or type(value) is not SpiderFoundEvidenceMetadata
        for key, value in evidence_by_target.items()
    ):
        _fail("found evidence must cover exactly the found observations")
    for target_digest, evidence in evidence_by_target.items():
        evidence.__post_init__()
        observation = observed[target_digest]
        if (
            evidence.certificate_payload_digest
            != observation.certificate_payload_digest
        ):
            _fail("found evidence certificate differs from its typed observation")

    profiles: list[dict[str, Any]] = []
    found_count = 0
    inconclusive_count = 0
    attempted_count = 0
    for ordinal, target in enumerate(plan.ordered_targets):
        target_digest = target.payload_digest
        observation = observed.get(target_digest)
        evidence_summary: dict[str, Any] | None = None
        nodes_visited: int | None = None
        if observation is not None:
            outcome = observation.status
            nodes_visited = observation.nodes_visited
            attempted_count += 1
            if outcome == SPIDER_SEARCH_FOUND:
                found_count += 1
                evidence_summary = evidence_by_target[target_digest].to_dict()
            else:
                inconclusive_count += 1
        elif target_digest in failed:
            outcome = "failed"
            attempted_count += 1
        else:
            outcome = "not_attempted"
        profiles.append(
            {
                "arm_lengths": list(target.arm_lengths),
                "claim_digest": claims[target_digest],
                "edge_count": target.edge_count,
                "evidence": evidence_summary,
                "imbalance": target.arm_lengths[-1] - target.arm_lengths[0],
                "instance_payload_digest": target_digest,
                "nodes_visited": nodes_visited,
                "outcome": outcome,
                "selection_ordinal": ordinal,
                "was_attempted": outcome != "not_attempted",
            }
        )

    report: dict[str, Any] = {
        "authoritative_status_created": False,
        "authority_effect": "none",
        "checked_instance_count": found_count,
        "classification": plan.classification,
        "closure_created": False,
        "completed_steps": attempted_count,
        "experiment_id": plan.experiment_id,
        "failed_steps": attempted_count - found_count,
        "inconclusive_count": inconclusive_count,
        "mathematical_novelty_claimed": False,
        "measured_solver_hardness_used": False,
        "negative_evidence_created": False,
        "node_limit": plan.node_limit,
        "originality_claimed": False,
        "plan_payload_digest": plan.payload_digest,
        "profiles": profiles,
        "protocol_completed": (
            stop_value == ResearchStopReason.NO_ACTIONS.value
            and len(observed) == len(plan.targets)
        ),
        "repository_contents_withheld": False,
        "root_claim_kind": "research_question",
        "root_question_digest": root_digest,
        "schema_version": 1,
        "selection_profile": SPIDER_FRONTIER_SELECTION_PROFILE,
        "selection_role": "deterministic-structural-proxy-not-measured-hardness",
        "single_experiment_helper_profile": SINGLE_EXPERIMENT_HELPER_PROFILE,
        "single_experiment_source_digest": SINGLE_EXPERIMENT_SOURCE_DIGEST,
        "stop_reason": stop_value,
        "target_count": len(plan.targets),
        "type": SPIDER_FRONTIER_REPORT_TYPE,
        "universal_claim_created": False,
    }
    try:
        # This is the existing downstream trust boundary.  Returning its
        # decoded report proves that no locally invented schema was accepted.
        return SpiderSweepSource.from_report(plan, report).report()
    except SpiderSweepError as exc:
        raise SpiderEndToEndSearchError(
            "constructed frontier report was rejected by SpiderSweepSource"
        ) from exc


@dataclass(frozen=True, slots=True)
class SpiderEndToEndSearchComposition:
    """Canonical source inventory and its existing corpus/synthesis products."""

    sources: tuple[SpiderSweepSource, ...]
    corpus: SpiderSweepCorpus
    synthesis: SpiderPatternSynthesis

    def __post_init__(self) -> None:
        if type(self.sources) is not tuple or not self.sources or any(
            type(source) is not SpiderSweepSource for source in self.sources
        ):
            _fail("search composition requires exact sweep sources")
        if type(self.corpus) is not SpiderSweepCorpus:
            _fail("search composition corpus has the wrong type")
        if type(self.synthesis) is not SpiderPatternSynthesis:
            _fail("search composition synthesis has the wrong type")
        expected_order = tuple(
            sorted(
                self.sources,
                key=lambda source: (
                    source.plan.payload_digest,
                    source.report_payload_digest,
                ),
            )
        )
        identities = tuple(
            (source.plan.payload_digest, source.report_payload_digest)
            for source in self.sources
        )
        if self.sources != expected_order or len(set(identities)) != len(identities):
            _fail("search composition sources are not sorted and unique")
        try:
            expected_corpus = SpiderSweepCorpus.from_sources(self.sources)
            expected_synthesis = synthesize_spider_patterns(expected_corpus)
        except (TypeError, ValueError) as exc:
            raise SpiderEndToEndSearchError(
                "search composition cannot be recomputed"
            ) from exc
        if self.corpus.payload != expected_corpus.payload:
            _fail("search composition corpus bytes changed")
        if self.synthesis.to_bytes() != expected_synthesis.to_bytes():
            _fail("search composition synthesis bytes changed")


def compose_spider_sweep_and_patterns(
    retained_sources: tuple[SpiderSweepSource, ...],
    fresh_source: SpiderSweepSource,
) -> SpiderEndToEndSearchComposition:
    """Compose retained plus fresh source via the existing canonical APIs."""

    if type(retained_sources) is not tuple or not retained_sources or any(
        type(source) is not SpiderSweepSource for source in retained_sources
    ):
        _fail("retained sweep sources must be a nonempty exact tuple")
    if type(fresh_source) is not SpiderSweepSource:
        _fail("fresh sweep source has the wrong type")
    sources = tuple(
        sorted(
            (*retained_sources, fresh_source),
            key=lambda source: (
                source.plan.payload_digest,
                source.report_payload_digest,
            ),
        )
    )
    try:
        corpus = SpiderSweepCorpus.from_sources(sources)
        synthesis = synthesize_spider_patterns(corpus)
    except (TypeError, ValueError) as exc:
        raise SpiderEndToEndSearchError(
            "retained and fresh search sources cannot be composed"
        ) from exc
    return SpiderEndToEndSearchComposition(sources, corpus, synthesis)


__all__ = [
    "CANONICAL_RETAINED_SOURCE_MANIFEST",
    "RETAINED_SOURCE_MANIFEST_MAX_BYTES",
    "RETAINED_SOURCE_MANIFEST_TYPE",
    "RETAINED_SOURCE_NORMALIZATION_PROFILE",
    "RetainedSpiderSourceEntry",
    "RetainedSpiderSourceManifest",
    "SpiderEndToEndSearchComposition",
    "SpiderEndToEndSearchError",
    "SpiderFoundEvidenceMetadata",
    "build_spider_frontier_report",
    "compose_spider_sweep_and_patterns",
    "load_retained_spider_sources",
    "load_retained_spider_sources_from_store",
]
