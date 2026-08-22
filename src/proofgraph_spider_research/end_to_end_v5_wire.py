"""Canonical contracts for the decomposed FourTwos v5 experiment.

This module is additive on purpose.  The v4 research runner binds the bytes of
its wire implementation into component identities, so changing that module
would make an already retained v4 campaign impossible to reconstruct exactly.

The records below only coordinate a v5 campaign.  In particular, a checked
module receipt records an exact Lean replay, but it creates no ProofGraph
authority, closure, or universal claim by itself.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath
import re
from types import MappingProxyType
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

from .end_to_end_wire import LeanCheckObservation, LeanGoal


class EndToEndV5WireError(ValueError):
    """A decomposed FourTwos v5 wire record is malformed."""


FOUR_TWOS_V5_OBLIGATION_SPEC_TYPE: Final[str] = (
    "proofgraph.spiders.research/FourTwosV5ObligationSpec@1"
)
FOUR_TWOS_V5_OBLIGATION_MANIFEST_TYPE: Final[str] = (
    "proofgraph.spiders.research/FourTwosV5ObligationManifest@1"
)
CHECKED_LEAN_MODULE_MANIFEST_TYPE: Final[str] = (
    "proofgraph.spiders.research/CheckedLeanModuleManifest@1"
)
V5_CAMPAIGN_STATE_TYPE: Final[str] = (
    "proofgraph.spiders.research/FourTwosV5CampaignState@1"
)

FOUR_TWOS_V5_OBLIGATION_MANIFEST_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.four-twos-v5-obligation-manifest+json"
)
CHECKED_LEAN_MODULE_MANIFEST_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.checked-lean-module-manifest+json"
)
V5_CAMPAIGN_STATE_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.four-twos-v5-campaign-state+json"
)

FOUR_TWOS_V5_PROFILE: Final[str] = (
    "proofgraph.spiders.research/four-twos-decomposed-v5@1"
)

V5_OBLIGATION_FINITE_HANDOFF: Final[str] = "finite-handoff"
V5_OBLIGATION_EVEN_LABELS: Final[str] = "even-labels"
V5_OBLIGATION_ODD_LABELS: Final[str] = "odd-labels"
V5_OBLIGATION_EVEN_DIFFERENCES: Final[str] = "even-differences"
V5_OBLIGATION_ODD_DIFFERENCES: Final[str] = "odd-differences"
V5_OBLIGATION_ASSEMBLY: Final[str] = "assembly"

V5_STAGE_FINITE_HANDOFF: Final[str] = "finite-handoff"
V5_STAGE_EXPLORE_LABELS: Final[str] = "explore-labels"
V5_STAGE_EXPLORE_DIFFERENCES: Final[str] = "explore-differences"
V5_STAGE_FORMALIZE_OBLIGATION: Final[str] = "formalize-obligation"
V5_STAGE_CHECK_OBLIGATION: Final[str] = "check-obligation"
V5_STAGE_REPAIR_OBLIGATION: Final[str] = "repair-obligation"
V5_STAGE_FORMALIZE_ASSEMBLY: Final[str] = "formalize-assembly"
V5_STAGE_CHECK_ASSEMBLY: Final[str] = "check-assembly"
V5_STAGE_REPAIR_ASSEMBLY: Final[str] = "repair-assembly"
V5_STAGE_SKEPTIC: Final[str] = "skeptic-review"
V5_STAGE_AUDIT: Final[str] = "final-audit"
V5_STAGE_COMPLETE: Final[str] = "complete"
V5_STAGE_STOPPED: Final[str] = "stopped"

V5_STAGES: Final[frozenset[str]] = frozenset(
    {
        V5_STAGE_AUDIT,
        V5_STAGE_CHECK_ASSEMBLY,
        V5_STAGE_CHECK_OBLIGATION,
        V5_STAGE_COMPLETE,
        V5_STAGE_EXPLORE_DIFFERENCES,
        V5_STAGE_EXPLORE_LABELS,
        V5_STAGE_FINITE_HANDOFF,
        V5_STAGE_FORMALIZE_ASSEMBLY,
        V5_STAGE_FORMALIZE_OBLIGATION,
        V5_STAGE_REPAIR_ASSEMBLY,
        V5_STAGE_REPAIR_OBLIGATION,
        V5_STAGE_SKEPTIC,
        V5_STAGE_STOPPED,
    }
)
V5_OUTCOMES: Final[frozenset[str]] = frozenset(
    {"advanced", "failed", "inconclusive", "pending", "stopped", "succeeded"}
)
V5_ROLE_HISTORY_ORDER: Final[tuple[str, ...]] = ("constructor", "falsifier")

V5_MAX_PAYLOAD_BYTES: Final[int] = 256 * 1024
V5_MAX_ORDINAL: Final[int] = 100_000
V5_MAX_REPAIR_ROUND: Final[int] = 64
V5_MAX_SUMMARY_BYTES: Final[int] = 2 * 1024
V5_MAX_NAME_BYTES: Final[int] = 512
V5_MAX_TYPE_BYTES: Final[int] = 32 * 1024

_TOKEN = re.compile(r"\A[a-z][a-z0-9_.:/@+-]{0,127}\Z")
_LEAN_NAME = re.compile(
    r"\A[A-Za-z_][A-Za-z0-9_']*(?:\.[A-Za-z_][A-Za-z0-9_']*)*\Z"
)
_LEAN_MODULE = re.compile(
    r"\A[A-Z][A-Za-z0-9_]*(?:\.[A-Z][A-Za-z0-9_]*)*\Z"
)
_LIMITS: Final[CanonicalJSONLimits] = CanonicalJSONLimits(
    max_payload_bytes=V5_MAX_PAYLOAD_BYTES,
    max_depth=6,
    max_integer_digits=7,
)


def _fail(message: str) -> None:
    raise EndToEndV5WireError(message)


def _schema(value: object, *, label: str) -> int:
    try:
        return require_schema_version(value, label=label)
    except SATError as exc:
        raise EndToEndV5WireError(str(exc)) from exc


def _exact_keys(
    value: object, expected: frozenset[str], *, label: str
) -> dict[str, Any]:
    try:
        require_exact_keys(value, expected, label=label)  # type: ignore[arg-type]
    except SATError as exc:
        raise EndToEndV5WireError(str(exc)) from exc
    assert type(value) is dict
    return value


def _digest(value: object, *, label: str) -> str:
    try:
        return require_digest(value, label=label)
    except SATError as exc:
        raise EndToEndV5WireError(str(exc)) from exc


def _optional_digest(value: object, *, label: str) -> str | None:
    if value is None:
        return None
    return _digest(value, label=label)


def _integer(
    value: object,
    *,
    label: str,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    try:
        return require_exact_int(
            value, label=label, minimum=minimum, maximum=maximum
        )
    except SATError as exc:
        raise EndToEndV5WireError(str(exc)) from exc


def _exact_string(value: object, expected: str, *, label: str) -> str:
    if type(value) is not str or value != expected:
        _fail(f"{label} must equal {expected!r}")
    return value


def _exact_false(value: object, *, label: str) -> bool:
    if type(value) is not bool or value is not False:
        _fail(f"{label} must be exact boolean false")
    return value


def _token(value: object, *, label: str) -> str:
    if type(value) is not str or _TOKEN.fullmatch(value) is None:
        _fail(f"{label} must be a bounded lowercase token")
    return value


def _text(value: object, *, label: str, maximum_bytes: int) -> str:
    if (
        type(value) is not str
        or not value
        or value.strip() != value
        or "\x00" in value
    ):
        _fail(f"{label} must be trimmed nonempty NUL-free text")
    try:
        size = len(value.encode("utf-8", errors="strict"))
    except UnicodeEncodeError as exc:
        raise EndToEndV5WireError(f"{label} must be Unicode text") from exc
    if size > maximum_bytes:
        _fail(f"{label} exceeds its byte cap")
    return value


def _lean_name(value: object, *, label: str, module: bool = False) -> str:
    result = _text(value, label=label, maximum_bytes=V5_MAX_NAME_BYTES)
    pattern = _LEAN_MODULE if module else _LEAN_NAME
    if pattern.fullmatch(result) is None:
        _fail(f"{label} is not a canonical Lean {'module' if module else 'name'}")
    return result


def _lean_path(value: object, *, label: str, module_name: str) -> str:
    result = _text(value, label=label, maximum_bytes=V5_MAX_NAME_BYTES)
    if "\\" in result:
        _fail(f"{label} must use POSIX separators")
    candidate = PurePosixPath(result)
    if (
        candidate.is_absolute()
        or candidate.as_posix() != result
        or any(part in {"", ".", ".."} for part in candidate.parts)
        or candidate.suffix != ".lean"
    ):
        _fail(f"{label} must be a canonical relative .lean path")
    if result != module_name.replace(".", "/") + ".lean":
        _fail(f"{label} differs from module_name")
    return result


def _digest_tuple(
    value: object,
    *,
    label: str,
    maximum_count: int,
    unique: bool = True,
) -> tuple[str, ...]:
    if type(value) is not tuple or len(value) > maximum_count:
        _fail(f"{label} must be an exact bounded tuple")
    result = tuple(
        _digest(item, label=f"{label}[{index}]")
        for index, item in enumerate(value)
    )
    if unique and len(result) != len(set(result)):
        _fail(f"{label} must be duplicate-free")
    return result


def _wire_digest_tuple(
    value: object, *, label: str, maximum_count: int
) -> tuple[str, ...]:
    if type(value) is not list:
        _fail(f"{label} must be an array")
    return _digest_tuple(
        tuple(value), label=label, maximum_count=maximum_count
    )


def _decode(payload: bytes, *, label: str) -> dict[str, Any]:
    try:
        value = decode_canonical_object(payload, label=label, limits=_LIMITS)
    except SATError as exc:
        raise EndToEndV5WireError(str(exc)) from exc
    if type(value) is not dict:
        _fail(f"{label} must be exactly an object")
    return value


def _encode(value: Mapping[str, Any], *, label: str) -> bytes:
    try:
        return encode_canonical_object(value, label=label, limits=_LIMITS)
    except SATError as exc:
        raise EndToEndV5WireError(str(exc)) from exc


@dataclass(frozen=True, slots=True, kw_only=True)
class FourTwosV5ObligationSpec:
    """One frozen theorem interface in the decomposed v5 proof graph."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authoritative_status_created",
            "authority_effect",
            "branch",
            "closure_created",
            "expected_rendered_type",
            "kind",
            "module_name",
            "obligation_id",
            "ordinal",
            "schema_version",
            "source_path",
            "summary",
            "theorem_name",
            "type",
            "universal_claim_created",
        }
    )

    obligation_id: str
    ordinal: int
    kind: str
    branch: str
    summary: str
    module_name: str
    source_path: str
    theorem_name: str
    expected_rendered_type: str
    schema_version: int = SCHEMA_VERSION
    type: str = FOUR_TWOS_V5_OBLIGATION_SPEC_TYPE
    authority_effect: str = "none"
    authoritative_status_created: bool = False
    closure_created: bool = False
    universal_claim_created: bool = False

    def __post_init__(self) -> None:
        _schema(self.schema_version, label="FourTwosV5ObligationSpec.schema_version")
        _exact_string(
            self.type,
            FOUR_TWOS_V5_OBLIGATION_SPEC_TYPE,
            label="FourTwosV5ObligationSpec.type",
        )
        _exact_string(
            self.authority_effect,
            "none",
            label="FourTwosV5ObligationSpec.authority_effect",
        )
        for field_name in (
            "authoritative_status_created",
            "closure_created",
            "universal_claim_created",
        ):
            _exact_false(
                getattr(self, field_name),
                label=f"FourTwosV5ObligationSpec.{field_name}",
            )
        _token(self.obligation_id, label="FourTwosV5ObligationSpec.obligation_id")
        _integer(
            self.ordinal,
            label="FourTwosV5ObligationSpec.ordinal",
            minimum=0,
            maximum=5,
        )
        if self.kind not in {"assembly", "finite-handoff", "leaf"}:
            _fail("FourTwosV5ObligationSpec.kind is unsupported")
        if self.branch not in {"assembly", "differences", "finite", "labels"}:
            _fail("FourTwosV5ObligationSpec.branch is unsupported")
        expected_branch = {
            "assembly": "assembly",
            "finite-handoff": "finite",
            "leaf": self.branch,
        }[self.kind]
        if self.branch != expected_branch or (
            self.kind == "leaf" and self.branch not in {"labels", "differences"}
        ):
            _fail("FourTwosV5ObligationSpec kind and branch disagree")
        _text(
            self.summary,
            label="FourTwosV5ObligationSpec.summary",
            maximum_bytes=V5_MAX_SUMMARY_BYTES,
        )
        module = _lean_name(
            self.module_name,
            label="FourTwosV5ObligationSpec.module_name",
            module=True,
        )
        _lean_path(
            self.source_path,
            label="FourTwosV5ObligationSpec.source_path",
            module_name=module,
        )
        theorem = _lean_name(
            self.theorem_name, label="FourTwosV5ObligationSpec.theorem_name"
        )
        if not theorem.startswith(module + "."):
            _fail("FourTwosV5ObligationSpec.theorem_name must belong to module_name")
        _text(
            self.expected_rendered_type,
            label="FourTwosV5ObligationSpec.expected_rendered_type",
            maximum_bytes=V5_MAX_TYPE_BYTES,
        )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "FourTwosV5ObligationSpec":
        raw = _exact_keys(value, cls._FIELDS, label="FourTwosV5ObligationSpec")
        try:
            return cls(
                obligation_id=raw["obligation_id"],
                ordinal=raw["ordinal"],
                kind=raw["kind"],
                branch=raw["branch"],
                summary=raw["summary"],
                module_name=raw["module_name"],
                source_path=raw["source_path"],
                theorem_name=raw["theorem_name"],
                expected_rendered_type=raw["expected_rendered_type"],
                schema_version=raw["schema_version"],
                type=raw["type"],
                authority_effect=raw["authority_effect"],
                authoritative_status_created=raw["authoritative_status_created"],
                closure_created=raw["closure_created"],
                universal_claim_created=raw["universal_claim_created"],
            )
        except KeyError as exc:  # pragma: no cover - exact keys catches this
            raise EndToEndV5WireError(
                "FourTwosV5ObligationSpec is missing a required field"
            ) from exc

    @classmethod
    def from_bytes(cls, payload: bytes) -> "FourTwosV5ObligationSpec":
        return cls.from_dict(_decode(payload, label="FourTwosV5ObligationSpec"))

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authoritative_status_created": self.authoritative_status_created,
            "authority_effect": self.authority_effect,
            "branch": self.branch,
            "closure_created": self.closure_created,
            "expected_rendered_type": self.expected_rendered_type,
            "kind": self.kind,
            "module_name": self.module_name,
            "obligation_id": self.obligation_id,
            "ordinal": self.ordinal,
            "schema_version": self.schema_version,
            "source_path": self.source_path,
            "summary": self.summary,
            "theorem_name": self.theorem_name,
            "type": self.type,
            "universal_claim_created": self.universal_claim_created,
        }

    def to_bytes(self) -> bytes:
        return _encode(self.to_dict(), label="FourTwosV5ObligationSpec")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


def _spec(
    obligation_id: str,
    ordinal: int,
    kind: str,
    branch: str,
    summary: str,
    module_suffix: str,
    theorem_suffix: str,
    expected_rendered_type: str,
) -> FourTwosV5ObligationSpec:
    module_name = f"ProofGraphSpiderUniversal.{module_suffix}"
    return FourTwosV5ObligationSpec(
        obligation_id=obligation_id,
        ordinal=ordinal,
        kind=kind,
        branch=branch,
        summary=summary,
        module_name=module_name,
        source_path=module_name.replace(".", "/") + ".lean",
        theorem_name=f"{module_name}.{theorem_suffix}",
        expected_rendered_type=expected_rendered_type,
    )


FOUR_TWOS_V5_FINITE_HANDOFF_SPEC: Final[FourTwosV5ObligationSpec] = _spec(
    V5_OBLIGATION_FINITE_HANDOFF,
    0,
    "finite-handoff",
    "finite",
    "Kernel-checked exceptional FourTwos cases at long-arm lengths 2, 3, 4, and 5.",
    "GeneratedFourTwosV5FiniteHandoff",
    "fourTwos_v5_finite_handoff",
    "ProofGraphSpiderUniversal.FourTwosV5Goals.FiniteStatement",
)
FOUR_TWOS_V5_EVEN_LABELS_SPEC: Final[FourTwosV5ObligationSpec] = _spec(
    V5_OBLIGATION_EVEN_LABELS,
    1,
    "leaf",
    "labels",
    "Vertex labels form the exact canonical permutation for L = 2*k with k >= 3.",
    "GeneratedFourTwosV5EvenLabels",
    "fourTwos_v5_even_labels",
    "ProofGraphSpiderUniversal.FourTwosV5Goals.EvenLabelsStatement",
)
FOUR_TWOS_V5_ODD_LABELS_SPEC: Final[FourTwosV5ObligationSpec] = _spec(
    V5_OBLIGATION_ODD_LABELS,
    2,
    "leaf",
    "labels",
    "Vertex labels form the exact canonical permutation for L = 2*k+1 with k >= 3.",
    "GeneratedFourTwosV5OddLabels",
    "fourTwos_v5_odd_labels",
    "ProofGraphSpiderUniversal.FourTwosV5Goals.OddLabelsStatement",
)
FOUR_TWOS_V5_EVEN_DIFFERENCES_SPEC: Final[FourTwosV5ObligationSpec] = _spec(
    V5_OBLIGATION_EVEN_DIFFERENCES,
    3,
    "leaf",
    "differences",
    "Edge differences form the exact canonical permutation for L = 2*k with k >= 3.",
    "GeneratedFourTwosV5EvenDifferences",
    "fourTwos_v5_even_differences",
    "ProofGraphSpiderUniversal.FourTwosV5Goals.EvenDifferencesStatement",
)
FOUR_TWOS_V5_ODD_DIFFERENCES_SPEC: Final[FourTwosV5ObligationSpec] = _spec(
    V5_OBLIGATION_ODD_DIFFERENCES,
    4,
    "leaf",
    "differences",
    "Edge differences form the exact canonical permutation for L = 2*k+1 with k >= 3.",
    "GeneratedFourTwosV5OddDifferences",
    "fourTwos_v5_odd_differences",
    "ProofGraphSpiderUniversal.FourTwosV5Goals.OddDifferencesStatement",
)
FOUR_TWOS_V5_ASSEMBLY_SPEC: Final[FourTwosV5ObligationSpec] = _spec(
    V5_OBLIGATION_ASSEMBLY,
    5,
    "assembly",
    "assembly",
    "Assemble the finite handoff and four checked parity leaves into the exact FourTwos theorem.",
    "GeneratedFourTwosV5Assembly",
    "fourTwos_v5_assembled",
    "ProofGraphSpiderUniversal.EndToEndFourTwosGoal.Statement",
)

FOUR_TWOS_V5_LEAF_SPECS: Final[tuple[FourTwosV5ObligationSpec, ...]] = (
    FOUR_TWOS_V5_EVEN_LABELS_SPEC,
    FOUR_TWOS_V5_ODD_LABELS_SPEC,
    FOUR_TWOS_V5_EVEN_DIFFERENCES_SPEC,
    FOUR_TWOS_V5_ODD_DIFFERENCES_SPEC,
)
FOUR_TWOS_V5_PREASSEMBLY_SPECS: Final[tuple[FourTwosV5ObligationSpec, ...]] = (
    FOUR_TWOS_V5_FINITE_HANDOFF_SPEC,
    *FOUR_TWOS_V5_LEAF_SPECS,
)
FOUR_TWOS_V5_OBLIGATION_SPECS: Final[tuple[FourTwosV5ObligationSpec, ...]] = (
    *FOUR_TWOS_V5_PREASSEMBLY_SPECS,
    FOUR_TWOS_V5_ASSEMBLY_SPEC,
)
FOUR_TWOS_V5_OBLIGATION_BY_ID: Final[
    Mapping[str, FourTwosV5ObligationSpec]
] = MappingProxyType(
    {item.obligation_id: item for item in FOUR_TWOS_V5_OBLIGATION_SPECS}
)


@dataclass(frozen=True, slots=True, kw_only=True)
class FourTwosV5ObligationManifest:
    """The exact, ordered and non-extensible v5 decomposition manifest."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "assembly",
            "authoritative_status_created",
            "authority_effect",
            "closure_created",
            "finite_handoff",
            "ordered_leaves",
            "profile",
            "schema_version",
            "type",
            "universal_claim_created",
        }
    )

    finite_handoff: FourTwosV5ObligationSpec = FOUR_TWOS_V5_FINITE_HANDOFF_SPEC
    ordered_leaves: tuple[FourTwosV5ObligationSpec, ...] = FOUR_TWOS_V5_LEAF_SPECS
    assembly: FourTwosV5ObligationSpec = FOUR_TWOS_V5_ASSEMBLY_SPEC
    profile: str = FOUR_TWOS_V5_PROFILE
    schema_version: int = SCHEMA_VERSION
    type: str = FOUR_TWOS_V5_OBLIGATION_MANIFEST_TYPE
    authority_effect: str = "none"
    authoritative_status_created: bool = False
    closure_created: bool = False
    universal_claim_created: bool = False

    def __post_init__(self) -> None:
        _schema(
            self.schema_version,
            label="FourTwosV5ObligationManifest.schema_version",
        )
        _exact_string(
            self.type,
            FOUR_TWOS_V5_OBLIGATION_MANIFEST_TYPE,
            label="FourTwosV5ObligationManifest.type",
        )
        _exact_string(
            self.profile,
            FOUR_TWOS_V5_PROFILE,
            label="FourTwosV5ObligationManifest.profile",
        )
        _exact_string(
            self.authority_effect,
            "none",
            label="FourTwosV5ObligationManifest.authority_effect",
        )
        for field_name in (
            "authoritative_status_created",
            "closure_created",
            "universal_claim_created",
        ):
            _exact_false(
                getattr(self, field_name),
                label=f"FourTwosV5ObligationManifest.{field_name}",
            )
        if self.finite_handoff != FOUR_TWOS_V5_FINITE_HANDOFF_SPEC:
            _fail("FourTwosV5ObligationManifest finite handoff changed")
        if self.ordered_leaves != FOUR_TWOS_V5_LEAF_SPECS:
            _fail("FourTwosV5ObligationManifest leaf order or target changed")
        if self.assembly != FOUR_TWOS_V5_ASSEMBLY_SPEC:
            _fail("FourTwosV5ObligationManifest assembly changed")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "FourTwosV5ObligationManifest":
        raw = _exact_keys(value, cls._FIELDS, label="FourTwosV5ObligationManifest")
        if type(raw["ordered_leaves"]) is not list:
            _fail("FourTwosV5ObligationManifest.ordered_leaves must be an array")
        return cls(
            finite_handoff=FourTwosV5ObligationSpec.from_dict(raw["finite_handoff"]),
            ordered_leaves=tuple(
                FourTwosV5ObligationSpec.from_dict(item)
                for item in raw["ordered_leaves"]
            ),
            assembly=FourTwosV5ObligationSpec.from_dict(raw["assembly"]),
            profile=raw["profile"],
            schema_version=raw["schema_version"],
            type=raw["type"],
            authority_effect=raw["authority_effect"],
            authoritative_status_created=raw["authoritative_status_created"],
            closure_created=raw["closure_created"],
            universal_claim_created=raw["universal_claim_created"],
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "FourTwosV5ObligationManifest":
        return cls.from_dict(_decode(payload, label="FourTwosV5ObligationManifest"))

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "assembly": self.assembly.to_dict(),
            "authoritative_status_created": self.authoritative_status_created,
            "authority_effect": self.authority_effect,
            "closure_created": self.closure_created,
            "finite_handoff": self.finite_handoff.to_dict(),
            "ordered_leaves": [item.to_dict() for item in self.ordered_leaves],
            "profile": self.profile,
            "schema_version": self.schema_version,
            "type": self.type,
            "universal_claim_created": self.universal_claim_created,
        }

    def to_bytes(self) -> bytes:
        return _encode(self.to_dict(), label="FourTwosV5ObligationManifest")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


FOUR_TWOS_V5_OBLIGATION_MANIFEST: Final[FourTwosV5ObligationManifest] = (
    FourTwosV5ObligationManifest()
)


@dataclass(frozen=True, slots=True, kw_only=True)
class CheckedLeanModuleManifest:
    """Digest-bound receipt for one independently replayed v5 Lean module."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authoritative_status_created",
            "authority_effect",
            "base_project_payload_digest",
            "closure_created",
            "lean_check_result_digest",
            "lean_observation_payload_digest",
            "obligation_spec_digest",
            "schema_version",
            "source_archive_payload_digest",
            "source_payload_digest",
            "toolchain_digest",
            "type",
            "universal_claim_created",
            "v5_goal_payload_digest",
        }
    )

    obligation_spec_digest: str
    source_payload_digest: str
    source_archive_payload_digest: str
    v5_goal_payload_digest: str
    lean_observation_payload_digest: str
    lean_check_result_digest: str
    toolchain_digest: str
    base_project_payload_digest: str
    schema_version: int = SCHEMA_VERSION
    type: str = CHECKED_LEAN_MODULE_MANIFEST_TYPE
    authority_effect: str = "none"
    authoritative_status_created: bool = False
    closure_created: bool = False
    universal_claim_created: bool = False

    def __post_init__(self) -> None:
        _schema(
            self.schema_version, label="CheckedLeanModuleManifest.schema_version"
        )
        _exact_string(
            self.type,
            CHECKED_LEAN_MODULE_MANIFEST_TYPE,
            label="CheckedLeanModuleManifest.type",
        )
        _exact_string(
            self.authority_effect,
            "none",
            label="CheckedLeanModuleManifest.authority_effect",
        )
        for field_name in (
            "authoritative_status_created",
            "closure_created",
            "universal_claim_created",
        ):
            _exact_false(
                getattr(self, field_name),
                label=f"CheckedLeanModuleManifest.{field_name}",
            )
        for field_name in (
            "base_project_payload_digest",
            "lean_check_result_digest",
            "lean_observation_payload_digest",
            "obligation_spec_digest",
            "source_archive_payload_digest",
            "source_payload_digest",
            "toolchain_digest",
            "v5_goal_payload_digest",
        ):
            _digest(
                getattr(self, field_name),
                label=f"CheckedLeanModuleManifest.{field_name}",
            )
        known_specs = {item.payload_digest for item in FOUR_TWOS_V5_OBLIGATION_SPECS}
        if self.obligation_spec_digest not in known_specs:
            _fail("CheckedLeanModuleManifest names an unknown v5 obligation spec")

    def require_for(
        self,
        *,
        spec: FourTwosV5ObligationSpec,
        source_payload_digest: str,
        source_archive_payload_digest: str,
        v5_goal: object,
        observation: LeanCheckObservation,
        lean_check_result_digest: str,
    ) -> None:
        """Fail unless the receipt is the exact successful replay described."""

        if type(spec) is not FourTwosV5ObligationSpec:
            _fail("CheckedLeanModuleManifest spec has wrong type")
        if (
            type(v5_goal).__module__
            != "proofgraph_spider_research.end_to_end_v5_lean"
            or type(v5_goal).__name__ != "V5LeanGoal"
            or type(observation) is not LeanCheckObservation
        ):
            _fail("CheckedLeanModuleManifest Lean record has wrong type")
        inner_goal = getattr(v5_goal, "lean_goal", None)
        if type(inner_goal) is not LeanGoal:
            _fail("CheckedLeanModuleManifest V5 goal has no exact inner LeanGoal")
        validate_v5_goal = getattr(v5_goal, "__post_init__", None)
        if not callable(validate_v5_goal):  # pragma: no cover - exact type above
            _fail("CheckedLeanModuleManifest V5 goal cannot validate itself")
        validate_v5_goal()
        self.__post_init__()
        spec.__post_init__()
        inner_goal.__post_init__()
        observation.require_for(inner_goal)
        for value, label in (
            (source_payload_digest, "source payload"),
            (source_archive_payload_digest, "source archive"),
            (lean_check_result_digest, "Lean check result"),
        ):
            _digest(value, label=f"CheckedLeanModuleManifest {label}")
        if (
            self.obligation_spec_digest != spec.payload_digest
            or self.source_payload_digest != source_payload_digest
            or self.source_archive_payload_digest != source_archive_payload_digest
            or self.v5_goal_payload_digest != getattr(v5_goal, "payload_digest", None)
            or self.lean_observation_payload_digest != observation.payload_digest
            or self.lean_check_result_digest != lean_check_result_digest
            or self.toolchain_digest != inner_goal.toolchain_digest
            or self.base_project_payload_digest != inner_goal.base_project_payload_digest
        ):
            _fail("CheckedLeanModuleManifest differs from its exact replay inputs")
        if (
            getattr(v5_goal, "candidate_source_payload_digest", None)
            != source_payload_digest
        ):
            _fail("CheckedLeanModuleManifest source differs from V5LeanGoal candidate")
        if inner_goal.source_payload_digest != source_archive_payload_digest:
            _fail("CheckedLeanModuleManifest archive differs from LeanGoal source")
        if (
            inner_goal.module_name != spec.module_name
            or inner_goal.source_path != spec.source_path
            or inner_goal.theorem_name != spec.theorem_name
            or inner_goal.expected_rendered_type != spec.expected_rendered_type
        ):
            _fail("CheckedLeanModuleManifest LeanGoal differs from obligation spec")
        if observation.result != "pass":
            _fail("CheckedLeanModuleManifest requires an exact passing observation")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "CheckedLeanModuleManifest":
        raw = _exact_keys(value, cls._FIELDS, label="CheckedLeanModuleManifest")
        return cls(
            obligation_spec_digest=raw["obligation_spec_digest"],
            source_payload_digest=raw["source_payload_digest"],
            source_archive_payload_digest=raw["source_archive_payload_digest"],
            v5_goal_payload_digest=raw["v5_goal_payload_digest"],
            lean_observation_payload_digest=raw["lean_observation_payload_digest"],
            lean_check_result_digest=raw["lean_check_result_digest"],
            toolchain_digest=raw["toolchain_digest"],
            base_project_payload_digest=raw["base_project_payload_digest"],
            schema_version=raw["schema_version"],
            type=raw["type"],
            authority_effect=raw["authority_effect"],
            authoritative_status_created=raw["authoritative_status_created"],
            closure_created=raw["closure_created"],
            universal_claim_created=raw["universal_claim_created"],
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "CheckedLeanModuleManifest":
        return cls.from_dict(_decode(payload, label="CheckedLeanModuleManifest"))

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authoritative_status_created": self.authoritative_status_created,
            "authority_effect": self.authority_effect,
            "base_project_payload_digest": self.base_project_payload_digest,
            "closure_created": self.closure_created,
            "lean_check_result_digest": self.lean_check_result_digest,
            "lean_observation_payload_digest": self.lean_observation_payload_digest,
            "obligation_spec_digest": self.obligation_spec_digest,
            "schema_version": self.schema_version,
            "source_archive_payload_digest": self.source_archive_payload_digest,
            "source_payload_digest": self.source_payload_digest,
            "toolchain_digest": self.toolchain_digest,
            "type": self.type,
            "universal_claim_created": self.universal_claim_created,
            "v5_goal_payload_digest": self.v5_goal_payload_digest,
        }

    def to_bytes(self) -> bytes:
        return _encode(self.to_dict(), label="CheckedLeanModuleManifest")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True, kw_only=True)
class V5CampaignState:
    """Parent-linked cursor for a sequential execution of the branched v5 DAG."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "active_check_result_digest",
            "active_goal_payload_digest",
            "active_obligation_id",
            "active_observation_payload_digest",
            "active_repair_round",
            "active_source_archive_payload_digest",
            "active_source_payload_digest",
            "assembly_check_result_digest",
            "assembly_goal_payload_digest",
            "assembly_observation_payload_digest",
            "assembly_receipt_digest",
            "assembly_repair_round",
            "assembly_source_archive_payload_digest",
            "assembly_source_payload_digest",
            "audit_payload_digest",
            "authoritative_status_created",
            "authority_effect",
            "blocker",
            "campaign_descriptor_digest",
            "closure_created",
            "completed_receipt_digests",
            "difference_role_payload_digests",
            "label_role_payload_digests",
            "obligation_manifest_digest",
            "ordinal",
            "outcome",
            "parent_state_digest",
            "schema_version",
            "skeptic_payload_digest",
            "stage",
            "stop_subject_payload_digests",
            "transition_action_digest",
            "type",
            "universal_claim_created",
        }
    )

    campaign_descriptor_digest: str
    obligation_manifest_digest: str
    ordinal: int
    stage: str
    outcome: str
    blocker: str | None
    parent_state_digest: str | None = None
    transition_action_digest: str | None = None

    completed_receipt_digests: tuple[str, ...] = ()
    label_role_payload_digests: tuple[str, ...] = ()
    difference_role_payload_digests: tuple[str, ...] = ()

    active_obligation_id: str | None = None
    active_repair_round: int = 0
    active_goal_payload_digest: str | None = None
    active_source_payload_digest: str | None = None
    active_source_archive_payload_digest: str | None = None
    active_observation_payload_digest: str | None = None
    active_check_result_digest: str | None = None

    assembly_repair_round: int = 0
    assembly_goal_payload_digest: str | None = None
    assembly_source_payload_digest: str | None = None
    assembly_source_archive_payload_digest: str | None = None
    assembly_observation_payload_digest: str | None = None
    assembly_check_result_digest: str | None = None
    assembly_receipt_digest: str | None = None

    skeptic_payload_digest: str | None = None
    audit_payload_digest: str | None = None
    stop_subject_payload_digests: tuple[str, ...] = ()

    schema_version: int = SCHEMA_VERSION
    type: str = V5_CAMPAIGN_STATE_TYPE
    authority_effect: str = "none"
    authoritative_status_created: bool = False
    closure_created: bool = False
    universal_claim_created: bool = False

    def __post_init__(self) -> None:
        label = "V5CampaignState"
        _schema(self.schema_version, label=f"{label}.schema_version")
        _exact_string(self.type, V5_CAMPAIGN_STATE_TYPE, label=f"{label}.type")
        _exact_string(self.authority_effect, "none", label=f"{label}.authority_effect")
        for field_name in (
            "authoritative_status_created",
            "closure_created",
            "universal_claim_created",
        ):
            _exact_false(getattr(self, field_name), label=f"{label}.{field_name}")
        _digest(self.campaign_descriptor_digest, label=f"{label}.campaign_descriptor_digest")
        _digest(self.obligation_manifest_digest, label=f"{label}.obligation_manifest_digest")
        if self.obligation_manifest_digest != FOUR_TWOS_V5_OBLIGATION_MANIFEST.payload_digest:
            _fail("V5CampaignState obligation manifest differs from frozen v5 manifest")
        _integer(self.ordinal, label=f"{label}.ordinal", minimum=0, maximum=V5_MAX_ORDINAL)
        _integer(
            self.active_repair_round,
            label=f"{label}.active_repair_round",
            minimum=0,
            maximum=V5_MAX_REPAIR_ROUND,
        )
        _integer(
            self.assembly_repair_round,
            label=f"{label}.assembly_repair_round",
            minimum=0,
            maximum=V5_MAX_REPAIR_ROUND,
        )
        if type(self.stage) is not str or self.stage not in V5_STAGES:
            _fail("V5CampaignState.stage is unsupported")
        if type(self.outcome) is not str or self.outcome not in V5_OUTCOMES:
            _fail("V5CampaignState.outcome is unsupported")
        if self.blocker is not None:
            _token(self.blocker, label=f"{label}.blocker")

        parent = _optional_digest(self.parent_state_digest, label=f"{label}.parent_state_digest")
        action = _optional_digest(
            self.transition_action_digest, label=f"{label}.transition_action_digest"
        )
        if self.ordinal == 0:
            if parent is not None or action is not None:
                _fail("initial V5CampaignState cannot name a parent or action")
        elif parent is None or action is None:
            _fail("noninitial V5CampaignState must name its parent and action")

        completed = _digest_tuple(
            self.completed_receipt_digests,
            label=f"{label}.completed_receipt_digests",
            maximum_count=len(FOUR_TWOS_V5_PREASSEMBLY_SPECS),
        )
        labels = _digest_tuple(
            self.label_role_payload_digests,
            label=f"{label}.label_role_payload_digests",
            maximum_count=len(V5_ROLE_HISTORY_ORDER),
        )
        differences = _digest_tuple(
            self.difference_role_payload_digests,
            label=f"{label}.difference_role_payload_digests",
            maximum_count=len(V5_ROLE_HISTORY_ORDER),
        )
        stop_subjects = _digest_tuple(
            self.stop_subject_payload_digests,
            label=f"{label}.stop_subject_payload_digests",
            maximum_count=32,
        )
        optional_digest_fields = (
            "active_check_result_digest",
            "active_goal_payload_digest",
            "active_observation_payload_digest",
            "active_source_archive_payload_digest",
            "active_source_payload_digest",
            "assembly_check_result_digest",
            "assembly_goal_payload_digest",
            "assembly_observation_payload_digest",
            "assembly_receipt_digest",
            "assembly_source_archive_payload_digest",
            "assembly_source_payload_digest",
            "audit_payload_digest",
            "skeptic_payload_digest",
        )
        for field_name in optional_digest_fields:
            _optional_digest(getattr(self, field_name), label=f"{label}.{field_name}")
        if self.active_obligation_id is not None:
            _token(self.active_obligation_id, label=f"{label}.active_obligation_id")
            if self.active_obligation_id not in FOUR_TWOS_V5_OBLIGATION_BY_ID:
                _fail("V5CampaignState.active_obligation_id is unknown")

        if self.ordinal == 0 and (
            self.stage != V5_STAGE_FINITE_HANDOFF
            or self.outcome != "pending"
            or self.blocker is not None
            or completed
            or labels
            or differences
            or self.active_obligation_id != V5_OBLIGATION_FINITE_HANDOFF
            or self.active_repair_round != 0
            or any(getattr(self, field_name) is not None for field_name in optional_digest_fields)
            or self.assembly_repair_round != 0
            or stop_subjects
        ):
            _fail("initial V5CampaignState is not the exact pending finite handoff")

        if self.stage == V5_STAGE_COMPLETE:
            if self.outcome != "succeeded" or self.blocker is not None:
                _fail("complete V5CampaignState must be unblocked and succeeded")
        elif self.stage == V5_STAGE_STOPPED:
            if self.outcome != "stopped" or not self.blocker or not stop_subjects:
                _fail("stopped V5CampaignState requires stopped outcome, blocker, and subjects")
        elif self.outcome in {"stopped", "succeeded"}:
            _fail("only terminal V5CampaignState stages may use terminal outcomes")
        if self.outcome in {"failed", "inconclusive"} and self.blocker is None:
            _fail("failed or inconclusive V5CampaignState requires a blocker")
        if self.outcome in {"advanced", "pending"} and self.blocker is not None:
            _fail("advanced or pending V5CampaignState cannot carry a blocker")
        if self.ordinal > 0 and self.outcome == "pending":
            _fail("only initial V5CampaignState may have pending outcome")
        if self.stage != V5_STAGE_STOPPED and stop_subjects:
            _fail("only stopped V5CampaignState may name stop subjects")

        if self.stage != V5_STAGE_STOPPED:
            self._require_stage_shape(completed=completed, labels=labels, differences=differences)
        else:
            self._require_stopped_shape(completed=completed)

    def _require_role_histories(
        self, *, labels: tuple[str, ...], differences: tuple[str, ...]
    ) -> None:
        if len(labels) != len(V5_ROLE_HISTORY_ORDER) or len(differences) != len(
            V5_ROLE_HISTORY_ORDER
        ):
            _fail("v5 leaf work requires complete label and difference role histories")

    def _require_no_active_replay(self) -> None:
        if (
            self.active_goal_payload_digest is not None
            or self.active_source_payload_digest is not None
            or self.active_source_archive_payload_digest is not None
            or self.active_observation_payload_digest is not None
            or self.active_check_result_digest is not None
        ):
            _fail("V5CampaignState active replay fields are forbidden at this stage")

    def _require_no_assembly(self) -> None:
        if (
            self.assembly_repair_round != 0
            or self.assembly_goal_payload_digest is not None
            or self.assembly_source_payload_digest is not None
            or self.assembly_source_archive_payload_digest is not None
            or self.assembly_observation_payload_digest is not None
            or self.assembly_check_result_digest is not None
            or self.assembly_receipt_digest is not None
            or self.skeptic_payload_digest is not None
            or self.audit_payload_digest is not None
        ):
            _fail("V5CampaignState assembly/review fields are forbidden at this stage")

    def _require_active_leaf(self, completed: tuple[str, ...]) -> None:
        if not 1 <= len(completed) < len(FOUR_TWOS_V5_PREASSEMBLY_SPECS):
            _fail("active leaf stage requires a proper post-handoff receipt prefix")
        expected = FOUR_TWOS_V5_PREASSEMBLY_SPECS[len(completed)].obligation_id
        if self.active_obligation_id != expected:
            _fail("V5CampaignState active leaf is not the next ordered obligation")

    def _require_active_replay(self, *, checked: bool) -> None:
        if (
            self.active_goal_payload_digest is None
            or self.active_source_payload_digest is None
            or self.active_source_archive_payload_digest is None
        ):
            _fail("V5CampaignState active replay is incomplete")
        observed = (
            self.active_observation_payload_digest is not None
            and self.active_check_result_digest is not None
        )
        if checked != observed:
            _fail("V5CampaignState active check fields disagree with stage")

    def _require_assembly_replay(self, *, checked: bool) -> None:
        if (
            self.assembly_goal_payload_digest is None
            or self.assembly_source_payload_digest is None
            or self.assembly_source_archive_payload_digest is None
        ):
            _fail("V5CampaignState assembly replay is incomplete")
        observed = (
            self.assembly_observation_payload_digest is not None
            and self.assembly_check_result_digest is not None
        )
        if checked != observed:
            _fail("V5CampaignState assembly check fields disagree with stage")

    def _require_stage_shape(
        self,
        *,
        completed: tuple[str, ...],
        labels: tuple[str, ...],
        differences: tuple[str, ...],
    ) -> None:
        stage = self.stage
        if stage == V5_STAGE_FINITE_HANDOFF:
            if (
                completed
                or labels
                or differences
                or self.active_obligation_id != V5_OBLIGATION_FINITE_HANDOFF
            ):
                _fail("finite handoff stage has progressed v5 state")
            if self.active_repair_round != 0:
                _fail("finite handoff cannot have a repair round")
            self._require_no_active_replay()
            self._require_no_assembly()
            return
        if stage == V5_STAGE_EXPLORE_LABELS:
            if len(completed) != 1 or differences or self.active_obligation_id is not None:
                _fail("label exploration requires only the finite receipt")
            if self.active_repair_round != 0:
                _fail("label exploration cannot have a repair round")
            self._require_no_active_replay()
            self._require_no_assembly()
            return
        if stage == V5_STAGE_EXPLORE_DIFFERENCES:
            if (
                len(completed) != 1
                or len(labels) != len(V5_ROLE_HISTORY_ORDER)
                or self.active_obligation_id is not None
            ):
                _fail("difference exploration requires complete label exploration")
            if self.active_repair_round != 0:
                _fail("difference exploration cannot have a repair round")
            self._require_no_active_replay()
            self._require_no_assembly()
            return

        if stage in {
            V5_STAGE_FORMALIZE_OBLIGATION,
            V5_STAGE_CHECK_OBLIGATION,
            V5_STAGE_REPAIR_OBLIGATION,
        }:
            self._require_role_histories(labels=labels, differences=differences)
            self._require_active_leaf(completed)
            self._require_no_assembly()
            if stage == V5_STAGE_FORMALIZE_OBLIGATION:
                self._require_no_active_replay()
            elif stage == V5_STAGE_CHECK_OBLIGATION:
                self._require_active_replay(checked=False)
            else:
                if self.active_repair_round < 1:
                    _fail("repair-obligation stage requires a positive repair round")
                self._require_active_replay(checked=True)
            return

        self._require_role_histories(labels=labels, differences=differences)
        if len(completed) != len(FOUR_TWOS_V5_PREASSEMBLY_SPECS):
            _fail("assembly and review stages require every pre-assembly receipt")
        if self.active_obligation_id != V5_OBLIGATION_ASSEMBLY:
            _fail("assembly stages must name the exact assembly obligation")
        if self.active_repair_round != 0:
            _fail("assembly stages cannot retain a leaf repair round")
        self._require_no_active_replay()

        if stage == V5_STAGE_FORMALIZE_ASSEMBLY:
            if any(
                value is not None
                for value in (
                    self.assembly_goal_payload_digest,
                    self.assembly_source_payload_digest,
                    self.assembly_source_archive_payload_digest,
                    self.assembly_observation_payload_digest,
                    self.assembly_check_result_digest,
                    self.assembly_receipt_digest,
                    self.skeptic_payload_digest,
                    self.audit_payload_digest,
                )
            ):
                _fail("formalize-assembly has premature assembly outputs")
            return
        if stage == V5_STAGE_CHECK_ASSEMBLY:
            self._require_assembly_replay(checked=False)
            if any(
                value is not None
                for value in (
                    self.assembly_receipt_digest,
                    self.skeptic_payload_digest,
                    self.audit_payload_digest,
                )
            ):
                _fail("check-assembly has premature receipt or review")
            return
        if stage == V5_STAGE_REPAIR_ASSEMBLY:
            if self.assembly_repair_round < 1:
                _fail("repair-assembly stage requires a positive repair round")
            self._require_assembly_replay(checked=True)
            if any(
                value is not None
                for value in (
                    self.assembly_receipt_digest,
                    self.skeptic_payload_digest,
                    self.audit_payload_digest,
                )
            ):
                _fail("repair-assembly has premature receipt or review")
            return

        self._require_assembly_replay(checked=True)
        if self.assembly_receipt_digest is None:
            _fail("post-assembly stage requires the checked assembly receipt")
        if stage == V5_STAGE_SKEPTIC:
            if self.skeptic_payload_digest is not None or self.audit_payload_digest is not None:
                _fail("skeptic stage has premature review or audit output")
        elif stage == V5_STAGE_AUDIT:
            if self.skeptic_payload_digest is None or self.audit_payload_digest is not None:
                _fail("audit stage requires skeptic output and no audit output")
        elif stage == V5_STAGE_COMPLETE:
            if self.skeptic_payload_digest is None or self.audit_payload_digest is None:
                _fail("complete stage requires skeptic and audit outputs")
        else:  # pragma: no cover - closed stage enum above
            _fail("V5CampaignState stage shape is unsupported")

    def _require_stopped_shape(self, *, completed: tuple[str, ...]) -> None:
        if len(completed) > len(FOUR_TWOS_V5_PREASSEMBLY_SPECS):
            _fail("stopped V5CampaignState receipt prefix is too long")
        if self.active_obligation_id is not None:
            if len(completed) < len(FOUR_TWOS_V5_PREASSEMBLY_SPECS):
                expected = FOUR_TWOS_V5_PREASSEMBLY_SPECS[len(completed)].obligation_id
            else:
                expected = V5_OBLIGATION_ASSEMBLY
            if self.active_obligation_id != expected:
                _fail("stopped V5CampaignState active obligation skips its prefix")
        elif self.active_repair_round != 0:
            _fail("stopped V5CampaignState repair round lacks an active obligation")
        active_core = (
            self.active_goal_payload_digest,
            self.active_source_payload_digest,
            self.active_source_archive_payload_digest,
        )
        if any(item is not None for item in active_core) and not all(
            item is not None for item in active_core
        ):
            _fail("stopped V5CampaignState retains a partial active replay")
        active_check = (
            self.active_observation_payload_digest,
            self.active_check_result_digest,
        )
        if (active_check[0] is None) != (active_check[1] is None):
            _fail("stopped V5CampaignState retains a partial active check")
        if active_check[0] is not None and not all(
            item is not None for item in active_core
        ):
            _fail("stopped V5CampaignState active check lacks its replay inputs")
        if any(item is not None for item in (*active_core, *active_check)) and (
            self.active_obligation_id is None
            or self.active_obligation_id == V5_OBLIGATION_ASSEMBLY
        ):
            _fail("stopped V5CampaignState active leaf replay lacks its leaf")
        assembly_core = (
            self.assembly_goal_payload_digest,
            self.assembly_source_payload_digest,
            self.assembly_source_archive_payload_digest,
        )
        if any(item is not None for item in assembly_core) and not all(
            item is not None for item in assembly_core
        ):
            _fail("stopped V5CampaignState retains a partial assembly replay")
        assembly_check = (
            self.assembly_observation_payload_digest,
            self.assembly_check_result_digest,
        )
        if (assembly_check[0] is None) != (assembly_check[1] is None):
            _fail("stopped V5CampaignState retains a partial assembly check")
        if assembly_check[0] is not None and not all(
            item is not None for item in assembly_core
        ):
            _fail("stopped V5CampaignState assembly check lacks its replay inputs")
        assembly_values = (
            *assembly_core,
            *assembly_check,
            self.assembly_receipt_digest,
            self.skeptic_payload_digest,
            self.audit_payload_digest,
        )
        if any(item is not None for item in assembly_values) and (
            len(completed) != len(FOUR_TWOS_V5_PREASSEMBLY_SPECS)
            or self.active_obligation_id != V5_OBLIGATION_ASSEMBLY
        ):
            _fail("stopped V5CampaignState assembly data precedes completed leaves")
        if self.assembly_repair_round != 0 and not all(
            item is not None for item in assembly_core
        ):
            _fail("stopped V5CampaignState assembly repair lacks replay inputs")
        if self.assembly_receipt_digest is not None and (
            assembly_check[0] is None or not all(item is not None for item in assembly_core)
        ):
            _fail("stopped V5CampaignState assembly receipt lacks its exact check")
        if self.skeptic_payload_digest is not None and self.assembly_receipt_digest is None:
            _fail("stopped V5CampaignState skeptic output precedes assembly receipt")
        if self.audit_payload_digest is not None and self.skeptic_payload_digest is None:
            _fail("stopped V5CampaignState audit cannot precede skeptic output")

    def require_receipt_prefix(
        self,
        receipts: tuple[CheckedLeanModuleManifest, ...],
        *,
        assembly_receipt: CheckedLeanModuleManifest | None = None,
    ) -> None:
        """Resolve and validate the state receipt digests against exact specs.

        A cursor can only carry content addresses.  The adapter calls this
        method after resolving those addresses from CAS; it prevents an
        otherwise well-formed receipt for one leaf from occupying another
        leaf's position in the completed prefix.
        """

        self.__post_init__()
        if type(receipts) is not tuple or len(receipts) != len(
            self.completed_receipt_digests
        ):
            _fail("V5CampaignState resolved receipts differ from its prefix length")
        for index, receipt in enumerate(receipts):
            if type(receipt) is not CheckedLeanModuleManifest:
                _fail("V5CampaignState resolved receipt has wrong type")
            receipt.__post_init__()
            expected_spec = FOUR_TWOS_V5_PREASSEMBLY_SPECS[index]
            if (
                receipt.payload_digest != self.completed_receipt_digests[index]
                or receipt.obligation_spec_digest != expected_spec.payload_digest
            ):
                _fail("V5CampaignState resolved receipt breaks its obligation prefix")
        if self.assembly_receipt_digest is None:
            if assembly_receipt is not None:
                _fail("V5CampaignState received an undeclared assembly receipt")
            return
        if type(assembly_receipt) is not CheckedLeanModuleManifest:
            _fail("V5CampaignState assembly receipt is missing or has wrong type")
        assembly_receipt.__post_init__()
        if (
            assembly_receipt.payload_digest != self.assembly_receipt_digest
            or assembly_receipt.obligation_spec_digest
            != FOUR_TWOS_V5_ASSEMBLY_SPEC.payload_digest
        ):
            _fail("V5CampaignState assembly receipt differs from exact assembly")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "V5CampaignState":
        raw = _exact_keys(value, cls._FIELDS, label="V5CampaignState")
        for field_name, maximum in (
            ("completed_receipt_digests", len(FOUR_TWOS_V5_PREASSEMBLY_SPECS)),
            ("difference_role_payload_digests", len(V5_ROLE_HISTORY_ORDER)),
            ("label_role_payload_digests", len(V5_ROLE_HISTORY_ORDER)),
            ("stop_subject_payload_digests", 32),
        ):
            raw[field_name] = _wire_digest_tuple(
                raw[field_name], label=f"V5CampaignState.{field_name}", maximum_count=maximum
            )
        return cls(**raw)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "V5CampaignState":
        return cls.from_dict(_decode(payload, label="V5CampaignState"))

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        result = {field_name: getattr(self, field_name) for field_name in self._FIELDS}
        for field_name in (
            "completed_receipt_digests",
            "difference_role_payload_digests",
            "label_role_payload_digests",
            "stop_subject_payload_digests",
        ):
            result[field_name] = list(result[field_name])
        return result

    def to_bytes(self) -> bytes:
        return _encode(self.to_dict(), label="V5CampaignState")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


__all__ = [
    "CHECKED_LEAN_MODULE_MANIFEST_MEDIA_TYPE",
    "CHECKED_LEAN_MODULE_MANIFEST_TYPE",
    "FOUR_TWOS_V5_ASSEMBLY_SPEC",
    "FOUR_TWOS_V5_EVEN_DIFFERENCES_SPEC",
    "FOUR_TWOS_V5_EVEN_LABELS_SPEC",
    "FOUR_TWOS_V5_FINITE_HANDOFF_SPEC",
    "FOUR_TWOS_V5_LEAF_SPECS",
    "FOUR_TWOS_V5_OBLIGATION_BY_ID",
    "FOUR_TWOS_V5_OBLIGATION_MANIFEST",
    "FOUR_TWOS_V5_OBLIGATION_MANIFEST_MEDIA_TYPE",
    "FOUR_TWOS_V5_OBLIGATION_MANIFEST_TYPE",
    "FOUR_TWOS_V5_OBLIGATION_SPECS",
    "FOUR_TWOS_V5_OBLIGATION_SPEC_TYPE",
    "FOUR_TWOS_V5_ODD_DIFFERENCES_SPEC",
    "FOUR_TWOS_V5_ODD_LABELS_SPEC",
    "FOUR_TWOS_V5_PREASSEMBLY_SPECS",
    "FOUR_TWOS_V5_PROFILE",
    "V5_CAMPAIGN_STATE_MEDIA_TYPE",
    "V5_CAMPAIGN_STATE_TYPE",
    "V5_OBLIGATION_ASSEMBLY",
    "V5_OBLIGATION_EVEN_DIFFERENCES",
    "V5_OBLIGATION_EVEN_LABELS",
    "V5_OBLIGATION_FINITE_HANDOFF",
    "V5_OBLIGATION_ODD_DIFFERENCES",
    "V5_OBLIGATION_ODD_LABELS",
    "V5_ROLE_HISTORY_ORDER",
    "V5_STAGE_AUDIT",
    "V5_STAGE_CHECK_ASSEMBLY",
    "V5_STAGE_CHECK_OBLIGATION",
    "V5_STAGE_COMPLETE",
    "V5_STAGE_EXPLORE_DIFFERENCES",
    "V5_STAGE_EXPLORE_LABELS",
    "V5_STAGE_FINITE_HANDOFF",
    "V5_STAGE_FORMALIZE_ASSEMBLY",
    "V5_STAGE_FORMALIZE_OBLIGATION",
    "V5_STAGE_REPAIR_ASSEMBLY",
    "V5_STAGE_REPAIR_OBLIGATION",
    "V5_STAGE_SKEPTIC",
    "V5_STAGE_STOPPED",
    "V5_STAGES",
    "CheckedLeanModuleManifest",
    "EndToEndV5WireError",
    "FourTwosV5ObligationManifest",
    "FourTwosV5ObligationSpec",
    "V5CampaignState",
]
