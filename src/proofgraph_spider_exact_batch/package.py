"""Result-free identities for an ordered batch of three exact spiders.

The compact pool record commits to a deterministic complete generator rather
than embedding a large list of instances.  Replay regenerates the exact edge
layer, verifies its count and newline-delimited canonical-byte stream digest,
then applies the public prospective hash rule.  No graceful-labeling finder,
measured hardness, certificate, or previous outcome participates in selection.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
from typing import Any, ClassVar, Final

from proofgraph.canonical import SCHEMA_VERSION, canonical_json_bytes, sha256_digest
from proofgraph_graphs.errors import GraphSchemaError
from proofgraph_graphs.wire import decode_canonical_object, require_exact_keys
from proofgraph_spiders.models import SixArmSpiderInstance


class ExactSpiderBatchPackageError(ValueError):
    """An exact-spider-batch package identity is malformed or inconsistent."""


EXACT_SPIDER_BATCH_SIZE: Final[int] = 3
EXACT_SPIDER_ARM_COUNT: Final[int] = 6
EXACT_SPIDER_MINIMUM_ARM_LENGTH: Final[int] = 2
EXACT_SPIDER_MAX_POOL_SIZE: Final[int] = 100_000
EXACT_SPIDER_MAX_EDGE_COUNT: Final[int] = 256
EXACT_SPIDER_MAX_PACKAGE_BYTES: Final[int] = 1024 * 1024

EXACT_SPIDER_SELECTION_POOL_TYPE: Final[str] = (
    "proofgraph.spiders.exact-batch/SelectionPool@1"
)
EXACT_SPIDER_HASH_SELECTION_TYPE: Final[str] = (
    "proofgraph.spiders.exact-batch/HashSelection@1"
)
EXACT_SPIDER_BATCH_MANIFEST_TYPE: Final[str] = (
    "proofgraph.spiders.exact-batch/Manifest@1"
)
EXACT_SPIDER_POOL_GENERATOR_PROFILE: Final[str] = (
    "sorted-six-arms-exact-edge-count-combinations-with-replacement-v1"
)
EXACT_SPIDER_POOL_ORDERING: Final[str] = "canonical-instance-bytes-lexicographic"
EXACT_SPIDER_HASH_SELECTION_PROFILE: Final[str] = (
    "sha256-domain-nul-source-commit-nul-canonical-instance-first-three-v1"
)
EXACT_SPIDER_FINITE_CONJUNCTION_PROFILE: Final[str] = (
    "ordered-three-exact-six-arm-graceful-conjunction-v1"
)
EXACT_SPIDER_BATCH_WORKFLOW_PROFILE: Final[str] = (
    "live-promote-or-bounded-dfs-lean-assembly-skeptic-audit-v1"
)

EXACT_SPIDER_SELECTION_POOL_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.exact-spider-selection-pool+json"
)
EXACT_SPIDER_HASH_SELECTION_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.exact-spider-hash-selection+json"
)
EXACT_SPIDER_BATCH_MANIFEST_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.exact-spider-batch-manifest+json"
)

_PROBLEM_ID = re.compile(r"\A[a-z][a-z0-9-]{0,127}\Z")
_SELECTION_DOMAIN = re.compile(r"\A[a-z][a-z0-9-]{0,127}\Z")
_SOURCE_COMMIT = re.compile(r"\A[0-9a-f]{40}\Z")
_INERT_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "authoritative_status_created",
        "authority_effect",
        "closure_created",
        "universal_claim_created",
    }
)


def _fail(message: str) -> None:
    raise ExactSpiderBatchPackageError(message)


def _digest(value: object, *, label: str) -> str:
    if (
        type(value) is not str
        or len(value) != 71
        or not value.startswith("sha256:")
        or any(character not in "0123456789abcdef" for character in value[7:])
    ):
        _fail(f"{label} must be a canonical digest")
    return value


def _integer(
    value: object,
    *,
    label: str,
    minimum: int = 0,
    maximum: int = 1_000_000,
) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        _fail(f"{label} must be an integer in {minimum}..{maximum}")
    return value


def _selection_domain(value: object, *, label: str) -> str:
    if type(value) is not str or _SELECTION_DOMAIN.fullmatch(value) is None:
        _fail(f"{label} must be a bounded lowercase selection domain")
    return value


def _source_commit(value: object, *, label: str) -> str:
    if type(value) is not str or _SOURCE_COMMIT.fullmatch(value) is None:
        _fail(f"{label} must be the full 20-byte commit encoded as lowercase hex")
    return value


def _require_constants(
    value: Mapping[str, Any],
    *,
    label: str,
    expected_type: str,
) -> None:
    expected: dict[str, object] = {
        "authoritative_status_created": False,
        "authority_effect": "none",
        "closure_created": False,
        "schema_version": SCHEMA_VERSION,
        "type": expected_type,
        "universal_claim_created": False,
    }
    if any(
        type(value.get(name)) is not type(expected_value)
        or value.get(name) != expected_value
        for name, expected_value in expected.items()
    ):
        _fail(f"{label} constants changed")


def _inert_dict() -> dict[str, object]:
    return {
        "authoritative_status_created": False,
        "authority_effect": "none",
        "closure_created": False,
        "universal_claim_created": False,
    }


def _decode(payload: bytes, *, fields: frozenset[str], label: str) -> dict[str, Any]:
    if type(payload) is not bytes or not 0 < len(payload) <= EXACT_SPIDER_MAX_PACKAGE_BYTES:
        _fail(f"{label} bytes are outside their bound")
    try:
        value = decode_canonical_object(payload, label=label)
        require_exact_keys(value, fields, label=label)
    except (GraphSchemaError, TypeError, ValueError) as exc:
        raise ExactSpiderBatchPackageError(str(exc)) from exc
    return value


def _encode(value: Mapping[str, Any], *, label: str) -> bytes:
    try:
        payload = canonical_json_bytes(value)
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ExactSpiderBatchPackageError(f"{label} is not canonical JSON") from exc
    if not 0 < len(payload) <= EXACT_SPIDER_MAX_PACKAGE_BYTES:
        _fail(f"{label} bytes are outside their bound")
    return payload


def exact_spider_edge_layer(edge_count: int) -> tuple[SixArmSpiderInstance, ...]:
    """Regenerate the complete exact layer in canonical-instance-byte order.

    This is finite input enumeration, not graceful-labeling search.  It is kept
    here instead of using the older workbench helper because that helper has a
    historical edge-32 guard while this POC is intended for an exact-41 layer.
    """

    selected_edge_count = _integer(
        edge_count,
        label="exact spider edge count",
        minimum=EXACT_SPIDER_ARM_COUNT * EXACT_SPIDER_MINIMUM_ARM_LENGTH,
        maximum=EXACT_SPIDER_MAX_EDGE_COUNT,
    )
    profiles: list[tuple[int, ...]] = []

    def extend(
        prefix: tuple[int, ...],
        *,
        minimum: int,
        remaining_sum: int,
        remaining_arms: int,
    ) -> None:
        if len(profiles) > EXACT_SPIDER_MAX_POOL_SIZE:
            _fail("exact spider edge layer exceeds its count bound")
        if remaining_arms == 1:
            if remaining_sum >= minimum:
                profiles.append((*prefix, remaining_sum))
            return
        for length in range(minimum, remaining_sum // remaining_arms + 1):
            extend(
                (*prefix, length),
                minimum=length,
                remaining_sum=remaining_sum - length,
                remaining_arms=remaining_arms - 1,
            )

    extend(
        (),
        minimum=EXACT_SPIDER_MINIMUM_ARM_LENGTH,
        remaining_sum=selected_edge_count,
        remaining_arms=EXACT_SPIDER_ARM_COUNT,
    )
    generated = tuple(SixArmSpiderInstance(profile) for profile in profiles)
    if not generated or len(generated) > EXACT_SPIDER_MAX_POOL_SIZE:
        _fail("exact spider edge layer is empty or exceeds its count bound")
    return tuple(sorted(generated, key=lambda instance: instance.to_bytes()))


def exact_spider_candidate_stream_digest(
    instances: tuple[SixArmSpiderInstance, ...],
) -> str:
    """Hash ``canonical instance bytes + LF`` in supplied order."""

    if type(instances) is not tuple or not instances:
        _fail("candidate stream requires a nonempty exact tuple")
    hasher = hashlib.sha256()
    encoded_instances: list[bytes] = []
    for instance in instances:
        if type(instance) is not SixArmSpiderInstance:
            _fail("candidate stream entries must be exact SixArmSpiderInstance values")
        instance.__post_init__()
        encoded = instance.to_bytes()
        encoded_instances.append(encoded)
        hasher.update(encoded)
        hasher.update(b"\n")
    if tuple(encoded_instances) != tuple(sorted(set(encoded_instances))):
        _fail("candidate stream must be canonical-byte sorted and unique")
    return f"sha256:{hasher.hexdigest()}"


@dataclass(frozen=True, slots=True, kw_only=True)
class ExactSpiderSelectionPool:
    """Compact commitment to one complete, deterministic exact edge layer."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            *_INERT_FIELDS,
            "arm_count",
            "candidate_count",
            "candidate_stream_digest",
            "edge_count",
            "generator_profile",
            "minimum_arm_length",
            "ordering",
            "schema_version",
            "type",
        }
    )

    edge_count: int
    candidate_count: int
    candidate_stream_digest: str
    minimum_arm_length: int = EXACT_SPIDER_MINIMUM_ARM_LENGTH
    arm_count: int = EXACT_SPIDER_ARM_COUNT
    ordering: str = EXACT_SPIDER_POOL_ORDERING
    generator_profile: str = EXACT_SPIDER_POOL_GENERATOR_PROFILE
    schema_version: int = SCHEMA_VERSION
    type: str = EXACT_SPIDER_SELECTION_POOL_TYPE
    authority_effect: str = "none"
    authoritative_status_created: bool = False
    closure_created: bool = False
    universal_claim_created: bool = False

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int or self.schema_version != SCHEMA_VERSION:
            _fail("selection pool schema_version is unsupported")
        if self.type != EXACT_SPIDER_SELECTION_POOL_TYPE:
            _fail("selection pool type is unsupported")
        if (
            self.minimum_arm_length != EXACT_SPIDER_MINIMUM_ARM_LENGTH
            or type(self.minimum_arm_length) is not int
            or self.arm_count != EXACT_SPIDER_ARM_COUNT
            or type(self.arm_count) is not int
            or self.ordering != EXACT_SPIDER_POOL_ORDERING
            or self.generator_profile != EXACT_SPIDER_POOL_GENERATOR_PROFILE
        ):
            _fail("selection pool generator contract changed")
        if (
            self.authority_effect != "none"
            or type(self.authoritative_status_created) is not bool
            or self.authoritative_status_created
            or type(self.closure_created) is not bool
            or self.closure_created
            or type(self.universal_claim_created) is not bool
            or self.universal_claim_created
        ):
            _fail("selection pool cannot create authority or a universal claim")
        _integer(
            self.edge_count,
            label="selection pool edge_count",
            minimum=EXACT_SPIDER_ARM_COUNT * EXACT_SPIDER_MINIMUM_ARM_LENGTH,
            maximum=EXACT_SPIDER_MAX_EDGE_COUNT,
        )
        _integer(
            self.candidate_count,
            label="selection pool candidate_count",
            minimum=EXACT_SPIDER_BATCH_SIZE,
            maximum=EXACT_SPIDER_MAX_POOL_SIZE,
        )
        _digest(self.candidate_stream_digest, label="selection pool candidate stream")

    @classmethod
    def from_edge_count(cls, edge_count: int) -> "ExactSpiderSelectionPool":
        instances = exact_spider_edge_layer(edge_count)
        return cls(
            edge_count=edge_count,
            candidate_count=len(instances),
            candidate_stream_digest=exact_spider_candidate_stream_digest(instances),
        )

    def regenerate_instances(self) -> tuple[SixArmSpiderInstance, ...]:
        instances = exact_spider_edge_layer(self.edge_count)
        if (
            len(instances) != self.candidate_count
            or exact_spider_candidate_stream_digest(instances)
            != self.candidate_stream_digest
        ):
            _fail("selection pool does not match deterministic generator replay")
        return instances

    @classmethod
    def from_dict(cls, value: object) -> "ExactSpiderSelectionPool":
        if type(value) is not dict:
            _fail("selection pool must be exactly an object")
        try:
            require_exact_keys(value, cls._FIELDS, label="exact spider selection pool")
        except GraphSchemaError as exc:
            raise ExactSpiderBatchPackageError(str(exc)) from exc
        _require_constants(
            value,
            label="exact spider selection pool",
            expected_type=EXACT_SPIDER_SELECTION_POOL_TYPE,
        )
        fixed = {
            "arm_count": EXACT_SPIDER_ARM_COUNT,
            "generator_profile": EXACT_SPIDER_POOL_GENERATOR_PROFILE,
            "minimum_arm_length": EXACT_SPIDER_MINIMUM_ARM_LENGTH,
            "ordering": EXACT_SPIDER_POOL_ORDERING,
        }
        if any(
            type(value.get(name)) is not type(expected)
            or value.get(name) != expected
            for name, expected in fixed.items()
        ):
            _fail("selection pool generator contract changed")
        try:
            return cls(
                edge_count=value["edge_count"],
                candidate_count=value["candidate_count"],
                candidate_stream_digest=value["candidate_stream_digest"],
            )
        except (KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, ExactSpiderBatchPackageError):
                raise
            raise ExactSpiderBatchPackageError(
                "selection pool fields are malformed"
            ) from exc

    @classmethod
    def from_bytes(
        cls,
        payload: bytes,
        *,
        replay_generator: bool = True,
    ) -> "ExactSpiderSelectionPool":
        value = _decode(payload, fields=cls._FIELDS, label="exact spider selection pool")
        result = cls.from_dict(value)
        if result.to_bytes() != payload:
            _fail("selection pool is not canonical")
        if replay_generator:
            result.regenerate_instances()
        return result

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            **_inert_dict(),
            "arm_count": self.arm_count,
            "candidate_count": self.candidate_count,
            "candidate_stream_digest": self.candidate_stream_digest,
            "edge_count": self.edge_count,
            "generator_profile": self.generator_profile,
            "minimum_arm_length": self.minimum_arm_length,
            "ordering": self.ordering,
            "schema_version": self.schema_version,
            "type": self.type,
        }

    def to_bytes(self) -> bytes:
        return _encode(self.to_dict(), label="exact spider selection pool")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


def exact_spider_selection_score(
    *,
    selection_domain: str,
    source_commit: str,
    instance: SixArmSpiderInstance,
) -> str:
    """Apply the prospectively declared domain/commit/instance byte rule."""

    domain = _selection_domain(selection_domain, label="selection score domain")
    commit = _source_commit(source_commit, label="selection score source commit")
    if type(instance) is not SixArmSpiderInstance:
        _fail("selection score instance must be an exact SixArmSpiderInstance")
    instance.__post_init__()
    seed = domain.encode("ascii") + b"\0" + commit.encode("ascii") + b"\0"
    return sha256_digest(seed + instance.to_bytes())


@dataclass(frozen=True, slots=True, kw_only=True)
class ExactSpiderHashSelection:
    """Replayable first-three selection under an exact domain and source commit."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            *_INERT_FIELDS,
            "candidate_count",
            "edge_count",
            "pool_payload_digest",
            "profile",
            "schema_version",
            "selected_instance_payload_digests",
            "selected_score_digests",
            "selection_domain",
            "source_commit",
            "type",
        }
    )

    edge_count: int
    candidate_count: int
    pool_payload_digest: str
    selection_domain: str
    source_commit: str
    selected_instance_payload_digests: tuple[str, ...]
    selected_score_digests: tuple[str, ...]
    schema_version: int = SCHEMA_VERSION
    type: str = EXACT_SPIDER_HASH_SELECTION_TYPE
    profile: str = EXACT_SPIDER_HASH_SELECTION_PROFILE
    authority_effect: str = "none"
    authoritative_status_created: bool = False
    closure_created: bool = False
    universal_claim_created: bool = False

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int or self.schema_version != SCHEMA_VERSION:
            _fail("hash selection schema_version is unsupported")
        if self.type != EXACT_SPIDER_HASH_SELECTION_TYPE:
            _fail("hash selection type is unsupported")
        if self.profile != EXACT_SPIDER_HASH_SELECTION_PROFILE:
            _fail("hash selection profile is unsupported")
        if (
            self.authority_effect != "none"
            or type(self.authoritative_status_created) is not bool
            or self.authoritative_status_created
            or type(self.closure_created) is not bool
            or self.closure_created
            or type(self.universal_claim_created) is not bool
            or self.universal_claim_created
        ):
            _fail("hash selection cannot create authority or a universal claim")
        _integer(
            self.edge_count,
            label="hash selection edge_count",
            minimum=EXACT_SPIDER_ARM_COUNT * EXACT_SPIDER_MINIMUM_ARM_LENGTH,
            maximum=EXACT_SPIDER_MAX_EDGE_COUNT,
        )
        _integer(
            self.candidate_count,
            label="hash selection candidate_count",
            minimum=EXACT_SPIDER_BATCH_SIZE,
            maximum=EXACT_SPIDER_MAX_POOL_SIZE,
        )
        _digest(self.pool_payload_digest, label="hash selection pool")
        _selection_domain(self.selection_domain, label="hash selection domain")
        _source_commit(self.source_commit, label="hash selection source commit")
        for values, label in (
            (self.selected_instance_payload_digests, "selected instances"),
            (self.selected_score_digests, "selected scores"),
        ):
            if type(values) is not tuple or len(values) != EXACT_SPIDER_BATCH_SIZE:
                _fail(f"hash selection {label} must contain exactly three digests")
            checked = tuple(
                _digest(digest, label=f"hash selection {label}[{ordinal}]")
                for ordinal, digest in enumerate(values)
            )
            if len(set(checked)) != EXACT_SPIDER_BATCH_SIZE:
                _fail(f"hash selection {label} must be unique")
        if self.selected_score_digests != tuple(sorted(self.selected_score_digests)):
            _fail("hash selection scores must be strictly ascending")

    @classmethod
    def from_pool(
        cls,
        pool: ExactSpiderSelectionPool,
        *,
        selection_domain: str,
        source_commit: str,
    ) -> "ExactSpiderHashSelection":
        if type(pool) is not ExactSpiderSelectionPool:
            _fail("hash selection requires an exact selection pool")
        pool.__post_init__()
        domain = _selection_domain(selection_domain, label="hash selection domain")
        commit = _source_commit(source_commit, label="hash selection source commit")
        ranked = sorted(
            (
                exact_spider_selection_score(
                    selection_domain=domain,
                    source_commit=commit,
                    instance=instance,
                ),
                instance.to_bytes(),
                instance,
            )
            for instance in pool.regenerate_instances()
        )
        chosen = ranked[:EXACT_SPIDER_BATCH_SIZE]
        return cls(
            edge_count=pool.edge_count,
            candidate_count=pool.candidate_count,
            pool_payload_digest=pool.payload_digest,
            selection_domain=domain,
            source_commit=commit,
            selected_instance_payload_digests=tuple(
                instance.payload_digest for _, _, instance in chosen
            ),
            selected_score_digests=tuple(score for score, _, _ in chosen),
        )

    def selected_instances(
        self,
        pool: ExactSpiderSelectionPool,
    ) -> tuple[SixArmSpiderInstance, ...]:
        self.require_matches(pool)
        by_digest = {
            instance.payload_digest: instance
            for instance in pool.regenerate_instances()
        }
        return tuple(
            by_digest[digest]
            for digest in self.selected_instance_payload_digests
        )

    def require_matches(self, pool: ExactSpiderSelectionPool) -> None:
        expected = type(self).from_pool(
            pool,
            selection_domain=self.selection_domain,
            source_commit=self.source_commit,
        )
        if self != expected:
            _fail("hash selection does not replay from its exact pool and seed bytes")

    @classmethod
    def from_dict(cls, value: object) -> "ExactSpiderHashSelection":
        if type(value) is not dict:
            _fail("hash selection must be exactly an object")
        try:
            require_exact_keys(value, cls._FIELDS, label="exact spider hash selection")
        except GraphSchemaError as exc:
            raise ExactSpiderBatchPackageError(str(exc)) from exc
        _require_constants(
            value,
            label="exact spider hash selection",
            expected_type=EXACT_SPIDER_HASH_SELECTION_TYPE,
        )
        if value.get("profile") != EXACT_SPIDER_HASH_SELECTION_PROFILE:
            _fail("hash selection profile is unsupported")
        raw_instances = value.get("selected_instance_payload_digests")
        raw_scores = value.get("selected_score_digests")
        if type(raw_instances) is not list or type(raw_scores) is not list:
            _fail("hash selection selected identities must be arrays")
        try:
            return cls(
                edge_count=value["edge_count"],
                candidate_count=value["candidate_count"],
                pool_payload_digest=value["pool_payload_digest"],
                selection_domain=value["selection_domain"],
                source_commit=value["source_commit"],
                selected_instance_payload_digests=tuple(raw_instances),
                selected_score_digests=tuple(raw_scores),
            )
        except (KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, ExactSpiderBatchPackageError):
                raise
            raise ExactSpiderBatchPackageError(
                "hash selection fields are malformed"
            ) from exc

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ExactSpiderHashSelection":
        value = _decode(payload, fields=cls._FIELDS, label="exact spider hash selection")
        result = cls.from_dict(value)
        if result.to_bytes() != payload:
            _fail("hash selection is not canonical")
        return result

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            **_inert_dict(),
            "candidate_count": self.candidate_count,
            "edge_count": self.edge_count,
            "pool_payload_digest": self.pool_payload_digest,
            "profile": self.profile,
            "schema_version": self.schema_version,
            "selected_instance_payload_digests": list(
                self.selected_instance_payload_digests
            ),
            "selected_score_digests": list(self.selected_score_digests),
            "selection_domain": self.selection_domain,
            "source_commit": self.source_commit,
            "type": self.type,
        }

    def to_bytes(self) -> bytes:
        return _encode(self.to_dict(), label="exact spider hash selection")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True, kw_only=True)
class ExactSpiderBatchManifest:
    """The exact ordered finite conjunction selected for one campaign."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            *_INERT_FIELDS,
            "conjunction_profile",
            "edge_count",
            "instances",
            "problem_id",
            "schema_version",
            "selected_score_digests",
            "selection_domain",
            "selection_payload_digest",
            "selection_pool_payload_digest",
            "source_commit",
            "type",
            "workflow_profile",
        }
    )

    problem_id: str
    edge_count: int
    selection_domain: str
    source_commit: str
    selection_pool_payload_digest: str
    selection_payload_digest: str
    selected_score_digests: tuple[str, ...]
    instances: tuple[SixArmSpiderInstance, ...]
    schema_version: int = SCHEMA_VERSION
    type: str = EXACT_SPIDER_BATCH_MANIFEST_TYPE
    conjunction_profile: str = EXACT_SPIDER_FINITE_CONJUNCTION_PROFILE
    workflow_profile: str = EXACT_SPIDER_BATCH_WORKFLOW_PROFILE
    authority_effect: str = "none"
    authoritative_status_created: bool = False
    closure_created: bool = False
    universal_claim_created: bool = False

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int or self.schema_version != SCHEMA_VERSION:
            _fail("batch manifest schema_version is unsupported")
        if self.type != EXACT_SPIDER_BATCH_MANIFEST_TYPE:
            _fail("batch manifest type is unsupported")
        if self.conjunction_profile != EXACT_SPIDER_FINITE_CONJUNCTION_PROFILE:
            _fail("batch manifest conjunction profile is unsupported")
        if self.workflow_profile != EXACT_SPIDER_BATCH_WORKFLOW_PROFILE:
            _fail("batch manifest workflow profile is unsupported")
        if type(self.problem_id) is not str or _PROBLEM_ID.fullmatch(self.problem_id) is None:
            _fail("batch manifest problem_id must be a bounded lowercase id")
        if (
            self.authority_effect != "none"
            or type(self.authoritative_status_created) is not bool
            or self.authoritative_status_created
            or type(self.closure_created) is not bool
            or self.closure_created
            or type(self.universal_claim_created) is not bool
            or self.universal_claim_created
        ):
            _fail("batch manifest cannot create authority or a universal claim")
        _integer(
            self.edge_count,
            label="batch manifest edge_count",
            minimum=EXACT_SPIDER_ARM_COUNT * EXACT_SPIDER_MINIMUM_ARM_LENGTH,
            maximum=EXACT_SPIDER_MAX_EDGE_COUNT,
        )
        _selection_domain(self.selection_domain, label="batch manifest selection domain")
        _source_commit(self.source_commit, label="batch manifest source commit")
        _digest(self.selection_pool_payload_digest, label="batch manifest pool")
        _digest(self.selection_payload_digest, label="batch manifest selection")
        if (
            type(self.selected_score_digests) is not tuple
            or len(self.selected_score_digests) != EXACT_SPIDER_BATCH_SIZE
        ):
            _fail("batch manifest must contain exactly three ordered scores")
        for ordinal, score in enumerate(self.selected_score_digests):
            _digest(score, label=f"batch manifest selected score[{ordinal}]")
        if self.selected_score_digests != tuple(sorted(self.selected_score_digests)):
            _fail("batch manifest selected scores must be strictly ascending")
        if (
            type(self.instances) is not tuple
            or len(self.instances) != EXACT_SPIDER_BATCH_SIZE
            or any(type(instance) is not SixArmSpiderInstance for instance in self.instances)
        ):
            _fail("batch manifest must contain exactly three exact instances")
        for instance in self.instances:
            instance.__post_init__()
            if instance.edge_count != self.edge_count:
                _fail("batch manifest instance lies outside its exact edge layer")
        if len(set(self.ordered_instance_payload_digests)) != EXACT_SPIDER_BATCH_SIZE:
            _fail("batch manifest instances must be unique")
        replayed_scores = tuple(
            exact_spider_selection_score(
                selection_domain=self.selection_domain,
                source_commit=self.source_commit,
                instance=instance,
            )
            for instance in self.instances
        )
        if replayed_scores != self.selected_score_digests:
            _fail("batch manifest scores do not bind its exact instance bytes")

    @property
    def ordered_instance_payload_digests(self) -> tuple[str, ...]:
        return tuple(instance.payload_digest for instance in self.instances)

    @classmethod
    def from_selection(
        cls,
        *,
        problem_id: str,
        pool: ExactSpiderSelectionPool,
        selection: ExactSpiderHashSelection,
    ) -> "ExactSpiderBatchManifest":
        if type(pool) is not ExactSpiderSelectionPool:
            _fail("batch manifest requires an exact selection pool")
        if type(selection) is not ExactSpiderHashSelection:
            _fail("batch manifest requires an exact hash selection")
        selection.require_matches(pool)
        return cls(
            problem_id=problem_id,
            edge_count=pool.edge_count,
            selection_domain=selection.selection_domain,
            source_commit=selection.source_commit,
            selection_pool_payload_digest=pool.payload_digest,
            selection_payload_digest=selection.payload_digest,
            selected_score_digests=selection.selected_score_digests,
            instances=selection.selected_instances(pool),
        )

    def require_matches(
        self,
        *,
        pool: ExactSpiderSelectionPool,
        selection: ExactSpiderHashSelection,
    ) -> None:
        expected = type(self).from_selection(
            problem_id=self.problem_id,
            pool=pool,
            selection=selection,
        )
        if self != expected:
            _fail("batch manifest does not match its pool and selection identities")

    @classmethod
    def from_dict(cls, value: object) -> "ExactSpiderBatchManifest":
        if type(value) is not dict:
            _fail("batch manifest must be exactly an object")
        try:
            require_exact_keys(value, cls._FIELDS, label="exact spider batch manifest")
        except GraphSchemaError as exc:
            raise ExactSpiderBatchPackageError(str(exc)) from exc
        _require_constants(
            value,
            label="exact spider batch manifest",
            expected_type=EXACT_SPIDER_BATCH_MANIFEST_TYPE,
        )
        if (
            value.get("conjunction_profile")
            != EXACT_SPIDER_FINITE_CONJUNCTION_PROFILE
            or value.get("workflow_profile") != EXACT_SPIDER_BATCH_WORKFLOW_PROFILE
        ):
            _fail("batch manifest profiles changed")
        raw_instances = value.get("instances")
        raw_scores = value.get("selected_score_digests")
        if type(raw_instances) is not list or type(raw_scores) is not list:
            _fail("batch manifest selected instances and scores must be arrays")
        try:
            return cls(
                problem_id=value["problem_id"],
                edge_count=value["edge_count"],
                selection_domain=value["selection_domain"],
                source_commit=value["source_commit"],
                selection_pool_payload_digest=value[
                    "selection_pool_payload_digest"
                ],
                selection_payload_digest=value["selection_payload_digest"],
                selected_score_digests=tuple(raw_scores),
                instances=tuple(
                    SixArmSpiderInstance.from_dict(instance)
                    for instance in raw_instances
                ),
            )
        except (KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, ExactSpiderBatchPackageError):
                raise
            raise ExactSpiderBatchPackageError(
                "batch manifest fields are malformed"
            ) from exc

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ExactSpiderBatchManifest":
        value = _decode(payload, fields=cls._FIELDS, label="exact spider batch manifest")
        result = cls.from_dict(value)
        if result.to_bytes() != payload:
            _fail("batch manifest is not canonical")
        return result

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            **_inert_dict(),
            "conjunction_profile": self.conjunction_profile,
            "edge_count": self.edge_count,
            "instances": [instance.to_dict() for instance in self.instances],
            "problem_id": self.problem_id,
            "schema_version": self.schema_version,
            "selected_score_digests": list(self.selected_score_digests),
            "selection_domain": self.selection_domain,
            "selection_payload_digest": self.selection_payload_digest,
            "selection_pool_payload_digest": self.selection_pool_payload_digest,
            "source_commit": self.source_commit,
            "type": self.type,
            "workflow_profile": self.workflow_profile,
        }

    def to_bytes(self) -> bytes:
        return _encode(self.to_dict(), label="exact spider batch manifest")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True, kw_only=True)
class ExactSpiderFrozenPackage:
    """A fully replayed compact pool, selection ancestry, and manifest."""

    pool: ExactSpiderSelectionPool
    selection: ExactSpiderHashSelection
    manifest: ExactSpiderBatchManifest

    def __post_init__(self) -> None:
        if type(self.pool) is not ExactSpiderSelectionPool:
            _fail("frozen package pool has the wrong type")
        if type(self.selection) is not ExactSpiderHashSelection:
            _fail("frozen package selection has the wrong type")
        if type(self.manifest) is not ExactSpiderBatchManifest:
            _fail("frozen package manifest has the wrong type")
        self.selection.require_matches(self.pool)
        self.manifest.require_matches(pool=self.pool, selection=self.selection)


def _repository_json_body(payload: bytes, *, label: str) -> bytes:
    """Remove exactly one repository text-file LF from canonical JSON bytes."""

    if type(payload) is not bytes or not payload.endswith(b"\n"):
        _fail(f"{label} must end in exactly one repository LF")
    body = payload[:-1]
    if not body or body.endswith((b"\n", b"\r")):
        _fail(f"{label} must end in exactly one repository LF")
    return body


def load_exact_spider_frozen_package(
    *,
    selection_pool_file: bytes,
    selection_ancestry_file: bytes,
    manifest_file: bytes,
) -> ExactSpiderFrozenPackage:
    """Replay a repository package without invoking any mathematical search."""

    pool = ExactSpiderSelectionPool.from_bytes(
        _repository_json_body(
            selection_pool_file,
            label="selection_pool.json",
        )
    )
    selection = ExactSpiderHashSelection.from_bytes(
        _repository_json_body(
            selection_ancestry_file,
            label="selection_ancestry.json",
        )
    )
    manifest = ExactSpiderBatchManifest.from_bytes(
        _repository_json_body(
            manifest_file,
            label="instances.json",
        )
    )
    return ExactSpiderFrozenPackage(
        pool=pool,
        selection=selection,
        manifest=manifest,
    )


def load_exact_spider_frozen_package_directory(
    package_directory: str | Path,
) -> ExactSpiderFrozenPackage:
    """Safely load the three fixed repository files from one real directory."""

    if not isinstance(package_directory, (str, Path)):
        _fail("frozen package directory must be a string or exact Path")
    configured = Path(package_directory)
    if configured.is_symlink() or not configured.is_dir():
        _fail("frozen package directory must be a real directory, not a symlink")
    try:
        root = configured.resolve(strict=True)
    except OSError as exc:
        raise ExactSpiderBatchPackageError(
            "frozen package directory cannot be resolved"
        ) from exc

    payloads: dict[str, bytes] = {}
    for filename in (
        "selection_pool.json",
        "selection_ancestry.json",
        "instances.json",
    ):
        candidate = configured / filename
        if candidate.is_symlink() or not candidate.is_file():
            _fail(f"frozen package file {filename!r} is missing or a symlink")
        try:
            resolved = candidate.resolve(strict=True)
            if resolved.parent != root:
                _fail(f"frozen package file {filename!r} escapes its directory")
            metadata = resolved.stat()
            if not 1 < metadata.st_size <= EXACT_SPIDER_MAX_PACKAGE_BYTES + 1:
                _fail(f"frozen package file {filename!r} is outside its byte bound")
            payload = resolved.read_bytes()
        except OSError as exc:
            raise ExactSpiderBatchPackageError(
                f"frozen package file {filename!r} cannot be read"
            ) from exc
        if len(payload) != metadata.st_size:
            _fail(f"frozen package file {filename!r} changed while being read")
        payloads[filename] = payload
    return load_exact_spider_frozen_package(
        selection_pool_file=payloads["selection_pool.json"],
        selection_ancestry_file=payloads["selection_ancestry.json"],
        manifest_file=payloads["instances.json"],
    )


__all__ = [
    "EXACT_SPIDER_ARM_COUNT",
    "EXACT_SPIDER_BATCH_MANIFEST_MEDIA_TYPE",
    "EXACT_SPIDER_BATCH_MANIFEST_TYPE",
    "EXACT_SPIDER_BATCH_SIZE",
    "EXACT_SPIDER_BATCH_WORKFLOW_PROFILE",
    "EXACT_SPIDER_FINITE_CONJUNCTION_PROFILE",
    "EXACT_SPIDER_HASH_SELECTION_MEDIA_TYPE",
    "EXACT_SPIDER_HASH_SELECTION_PROFILE",
    "EXACT_SPIDER_HASH_SELECTION_TYPE",
    "EXACT_SPIDER_MAX_EDGE_COUNT",
    "EXACT_SPIDER_MAX_PACKAGE_BYTES",
    "EXACT_SPIDER_MAX_POOL_SIZE",
    "EXACT_SPIDER_MINIMUM_ARM_LENGTH",
    "EXACT_SPIDER_POOL_GENERATOR_PROFILE",
    "EXACT_SPIDER_POOL_ORDERING",
    "EXACT_SPIDER_SELECTION_POOL_MEDIA_TYPE",
    "EXACT_SPIDER_SELECTION_POOL_TYPE",
    "ExactSpiderBatchManifest",
    "ExactSpiderBatchPackageError",
    "ExactSpiderFrozenPackage",
    "ExactSpiderHashSelection",
    "ExactSpiderSelectionPool",
    "exact_spider_candidate_stream_digest",
    "exact_spider_edge_layer",
    "exact_spider_selection_score",
    "load_exact_spider_frozen_package",
    "load_exact_spider_frozen_package_directory",
]
