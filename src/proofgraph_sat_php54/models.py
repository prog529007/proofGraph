"""Authority-inert wire models for the exact PHP(5,4) calibration.

The raw-LRAT codec checks only the bounded CaDiCaL-native text profile.  It
tracks dense clause ids and active references so malformed producer output is
quarantined early, but it deliberately does not replay RUP hints or establish
unsatisfiability.  Authority belongs to separately registered semantic
validators, never to successful construction of these values.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
import json
from typing import Any, ClassVar, Final

from proofgraph.canonical import canonical_json_bytes

from .errors import PHP54SafetyLimitError, PHP54SchemaError


SCHEMA_VERSION: Final[int] = 1
PHP54_SCOPE_SCHEMA: Final[str] = "proofgraph.sat.php54/PHP54Scope@1"
PHP54_SCOPE_TYPE: Final[str] = "exact-php-5-pigeons-4-holes-cnf-v1"
PHP54_FORMULA_PAYLOAD_DIGEST: Final[str] = (
    "sha256:6dcaae62ca4bca5ec55200900c00656f826fd8bcb265f9d9feb417a5b93c319a"
)
CADICAL_NATIVE_LRAT_PROFILE: Final[str] = (
    "cadical-3.0.1-native-text-lrat-v1"
)

PHP54_PIGEON_COUNT: Final[int] = 5
PHP54_HOLE_COUNT: Final[int] = 4
PHP54_VARIABLE_COUNT: Final[int] = 20
PHP54_CLAUSE_COUNT: Final[int] = 45

# These are parser-allocation boundaries, not claims about the expected proof.
MAX_RAW_LRAT_BYTES: Final[int] = 1_048_576
MAX_RAW_LRAT_LINE_BYTES: Final[int] = 65_536
MAX_RAW_LRAT_ACTIONS: Final[int] = 100_000
MAX_RAW_LRAT_TOKENS: Final[int] = 1_000_000
MAX_RAW_LRAT_ADDITIONS: Final[int] = 100_000
MAX_RAW_LRAT_DELETIONS: Final[int] = 100_000
MAX_RAW_LRAT_LITERALS: Final[int] = 500_000
MAX_RAW_LRAT_HINTS: Final[int] = 1_000_000
MAX_RAW_LRAT_DELETION_IDS: Final[int] = 500_000
MAX_RAW_LRAT_CLAUSE_ID: Final[int] = 1_000_000
MAX_RAW_LRAT_LIVE_CLAUSES: Final[int] = 200_000
MAX_SCOPE_BYTES: Final[int] = 4096


def _exact_mapping(value: object, expected: frozenset[str], *, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or any(type(key) is not str for key in value):
        raise PHP54SchemaError(f"{label} must be an object with exact string keys")
    if frozenset(value) != expected:
        raise PHP54SchemaError(f"{label} has an inexact field set")
    return value


def _strict_object(payload: bytes, *, label: str) -> dict[str, Any]:
    if type(payload) is not bytes or not 0 < len(payload) <= MAX_SCOPE_BYTES:
        raise PHP54SchemaError(f"{label} violates its byte boundary")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if type(key) is not str or key in result:
                raise PHP54SchemaError(f"{label} has duplicate or invalid keys")
            result[key] = value
        return result

    def reject_float(_token: str) -> Any:
        raise PHP54SchemaError(f"{label} forbids floating-point values")

    def reject_constant(_token: str) -> Any:
        raise PHP54SchemaError(f"{label} forbids non-finite values")

    try:
        decoded = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=pairs,
            parse_float=reject_float,
            parse_constant=reject_constant,
        )
    except PHP54SchemaError:
        raise
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise PHP54SchemaError(f"{label} is not strict JSON") from exc
    if type(decoded) is not dict:
        raise PHP54SchemaError(f"{label} is not one canonical JSON object")
    try:
        canonical = canonical_json_bytes(decoded)
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise PHP54SchemaError(f"{label} is not canonical JSON data") from exc
    if canonical != payload:
        raise PHP54SchemaError(f"{label} is not one canonical JSON object")
    return decoded


@dataclass(frozen=True, slots=True)
class PHP54Scope:
    """The singleton logical scope for the public PHP(5,4) formula."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "clause_count",
            "formula_payload_digest",
            "hole_count",
            "pigeon_count",
            "schema_version",
            "scope_type",
            "variable_count",
        }
    )

    formula_payload_digest: str = PHP54_FORMULA_PAYLOAD_DIGEST
    pigeon_count: int = PHP54_PIGEON_COUNT
    hole_count: int = PHP54_HOLE_COUNT
    variable_count: int = PHP54_VARIABLE_COUNT
    clause_count: int = PHP54_CLAUSE_COUNT
    scope_type: str = PHP54_SCOPE_TYPE
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        expected = {
            "formula_payload_digest": PHP54_FORMULA_PAYLOAD_DIGEST,
            "pigeon_count": PHP54_PIGEON_COUNT,
            "hole_count": PHP54_HOLE_COUNT,
            "variable_count": PHP54_VARIABLE_COUNT,
            "clause_count": PHP54_CLAUSE_COUNT,
            "scope_type": PHP54_SCOPE_TYPE,
            "schema_version": SCHEMA_VERSION,
        }
        for name, required in expected.items():
            observed = getattr(self, name)
            if type(observed) is not type(required) or observed != required:
                raise PHP54SchemaError(
                    f"PHP54Scope.{name} must equal the exact public scope value"
                )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "PHP54Scope":
        selected = _exact_mapping(value, cls._FIELDS, label="PHP54Scope")
        try:
            return cls(
                formula_payload_digest=selected["formula_payload_digest"],
                pigeon_count=selected["pigeon_count"],
                hole_count=selected["hole_count"],
                variable_count=selected["variable_count"],
                clause_count=selected["clause_count"],
                scope_type=selected["scope_type"],
                schema_version=selected["schema_version"],
            )
        except KeyError as exc:
            raise PHP54SchemaError("PHP54Scope is missing a required field") from exc

    @classmethod
    def from_bytes(cls, payload: bytes) -> "PHP54Scope":
        return cls.from_dict(_strict_object(payload, label="PHP54Scope"))

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "clause_count": self.clause_count,
            "formula_payload_digest": self.formula_payload_digest,
            "hole_count": self.hole_count,
            "pigeon_count": self.pigeon_count,
            "schema_version": self.schema_version,
            "scope_type": self.scope_type,
            "variable_count": self.variable_count,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())


@dataclass(frozen=True, slots=True)
class _RawLRATFacts:
    action_count: int
    addition_count: int
    deletion_count: int
    token_count: int
    literal_count: int
    hint_count: int
    deletion_id_count: int
    final_empty_clause_id: int


def _positive(token: bytes, *, label: str) -> int:
    if (
        not token
        or len(token) > len(str(MAX_RAW_LRAT_CLAUSE_ID))
        or token[:1] == b"0"
        or any(byte < 48 or byte > 57 for byte in token)
    ):
        raise PHP54SchemaError(f"{label} is not a canonical positive decimal")
    value = int(token)
    if not 1 <= value <= MAX_RAW_LRAT_CLAUSE_ID:
        raise PHP54SafetyLimitError(f"{label} exceeds the clause-id boundary")
    return value


def _literal(token: bytes, *, label: str) -> int:
    negative = token.startswith(b"-")
    magnitude = token[1:] if negative else token
    if (
        not magnitude
        or len(magnitude) > len(str(PHP54_VARIABLE_COUNT))
        or magnitude[:1] == b"0"
        or any(byte < 48 or byte > 57 for byte in magnitude)
    ):
        raise PHP54SchemaError(f"{label} is not a canonical nonzero literal")
    value = int(magnitude)
    if not 1 <= value <= PHP54_VARIABLE_COUNT:
        raise PHP54SchemaError(f"{label} is outside the exact formula variables")
    return -value if negative else value


def _raw_lrat_facts(payload: bytes) -> _RawLRATFacts:
    if type(payload) is not bytes:
        raise PHP54SchemaError("raw LRAT payload must be exactly bytes")
    if not payload:
        raise PHP54SchemaError("raw LRAT payload must not be empty")
    if len(payload) > MAX_RAW_LRAT_BYTES:
        raise PHP54SafetyLimitError("raw LRAT payload exceeds its byte boundary")
    if not payload.endswith(b"\n"):
        raise PHP54SchemaError("raw LRAT payload must end with one LF")
    action_count = payload.count(b"\n")
    if action_count > MAX_RAW_LRAT_ACTIONS:
        raise PHP54SafetyLimitError("raw LRAT payload exceeds its action boundary")
    if any(byte > 127 for byte in payload) or any(
        forbidden in payload for forbidden in (b"\r", b"\t", b"\x00")
    ):
        raise PHP54SchemaError("raw LRAT payload must be canonical ASCII/LF text")
    lines = payload[:-1].split(b"\n")
    if len(lines) != action_count or any(not line for line in lines):
        raise PHP54SchemaError("raw LRAT payload contains blank material")

    active = set(range(1, PHP54_CLAUSE_COUNT + 1))
    next_addition_id = PHP54_CLAUSE_COUNT + 1
    additions = 0
    deletions = 0
    tokens_seen = 0
    literals_seen = 0
    hints_seen = 0
    deletion_ids_seen = 0
    final_empty: int | None = None

    for action_number, line in enumerate(lines, start=1):
        if final_empty is not None:
            raise PHP54SchemaError("raw LRAT contains material after the empty clause")
        if len(line) > MAX_RAW_LRAT_LINE_BYTES:
            raise PHP54SafetyLimitError("raw LRAT line exceeds its byte boundary")
        if line.startswith(b" ") or line.endswith(b" ") or b"  " in line:
            raise PHP54SchemaError("raw LRAT spacing is noncanonical")
        token_count = line.count(b" ") + 1
        if tokens_seen > MAX_RAW_LRAT_TOKENS - token_count:
            raise PHP54SafetyLimitError("raw LRAT exceeds its token boundary")
        tokens_seen += token_count
        tokens = line.split(b" ")

        if len(tokens) >= 2 and tokens[1] == b"d":
            deletions += 1
            if deletions > MAX_RAW_LRAT_DELETIONS:
                raise PHP54SafetyLimitError(
                    "raw LRAT exceeds its deletion-action boundary"
                )
            if (
                len(tokens) < 4
                or tokens[-1] != b"0"
                or tokens.count(b"d") != 1
                or tokens.count(b"0") != 1
            ):
                raise PHP54SchemaError("raw LRAT deletion grammar is invalid")
            prefix = _positive(tokens[0], label="raw LRAT deletion prefix")
            if prefix != next_addition_id - 1:
                raise PHP54SchemaError(
                    "raw LRAT deletion prefix is not the latest addition id"
                )
            target_tokens = tokens[2:-1]
            if deletion_ids_seen > MAX_RAW_LRAT_DELETION_IDS - len(target_tokens):
                raise PHP54SafetyLimitError(
                    "raw LRAT exceeds its deletion-id boundary"
                )
            deletion_ids_seen += len(target_tokens)
            targets = tuple(
                _positive(token, label="raw LRAT deletion target")
                for token in target_tokens
            )
            if len(targets) != len(set(targets)):
                raise PHP54SchemaError("raw LRAT deletion targets repeat")
            if any(target not in active for target in targets):
                raise PHP54SchemaError(
                    "raw LRAT deletion target is future, deleted, or inactive"
                )
            active.difference_update(targets)
            continue

        additions += 1
        if additions > MAX_RAW_LRAT_ADDITIONS:
            raise PHP54SafetyLimitError("raw LRAT exceeds its addition boundary")
        if len(active) >= MAX_RAW_LRAT_LIVE_CLAUSES:
            raise PHP54SafetyLimitError("raw LRAT exceeds its live-clause boundary")
        if b"d" in tokens or tokens.count(b"0") != 2 or tokens[-1] != b"0":
            raise PHP54SchemaError("raw LRAT addition grammar is invalid")
        clause_end = tokens.index(b"0", 1)
        if clause_end == len(tokens) - 1:
            raise PHP54SchemaError("raw LRAT addition has no proof hints")
        clause_id = _positive(
            tokens[0], label=f"raw LRAT addition {action_number} id"
        )
        if clause_id != next_addition_id:
            raise PHP54SchemaError("raw LRAT addition ids are not dense")

        literal_tokens = tokens[1:clause_end]
        if literals_seen > MAX_RAW_LRAT_LITERALS - len(literal_tokens):
            raise PHP54SafetyLimitError("raw LRAT exceeds its literal boundary")
        literals_seen += len(literal_tokens)
        learned: set[int] = set()
        for token in literal_tokens:
            literal = _literal(token, label="raw LRAT learned literal")
            if literal in learned or -literal in learned:
                raise PHP54SchemaError(
                    "raw LRAT learned clause repeats or complements a literal"
                )
            learned.add(literal)

        hint_tokens = tokens[clause_end + 1 : -1]
        if not hint_tokens:
            raise PHP54SchemaError("raw LRAT addition has no proof hints")
        if hints_seen > MAX_RAW_LRAT_HINTS - len(hint_tokens):
            raise PHP54SafetyLimitError("raw LRAT exceeds its hint boundary")
        hints_seen += len(hint_tokens)
        for token in hint_tokens:
            if token.startswith(b"-"):
                raise PHP54SchemaError(
                    "raw CaDiCaL LRAT forbids negative RAT-group markers"
                )
            hint = _positive(token, label="raw LRAT hint")
            if hint not in active:
                raise PHP54SchemaError(
                    "raw LRAT hint is future, deleted, or inactive"
                )
        active.add(clause_id)
        next_addition_id += 1
        if not literal_tokens:
            final_empty = clause_id

    if final_empty is None:
        raise PHP54SchemaError("raw LRAT final action must add an empty clause")
    return _RawLRATFacts(
        action_count=action_count,
        addition_count=additions,
        deletion_count=deletions,
        token_count=tokens_seen,
        literal_count=literals_seen,
        hint_count=hints_seen,
        deletion_id_count=deletion_ids_seen,
        final_empty_clause_id=final_empty,
    )


@dataclass(frozen=True, slots=True)
class RawLRATRefutation:
    """One bounded native proof candidate with explicitly zero authority."""

    payload: bytes
    action_count: int = field(init=False)
    addition_count: int = field(init=False)
    deletion_count: int = field(init=False)
    token_count: int = field(init=False)
    final_empty_clause_id: int = field(init=False)

    profile: ClassVar[str] = CADICAL_NATIVE_LRAT_PROFILE
    structural_only: ClassVar[bool] = True
    semantic_replay_performed: ClassVar[bool] = False
    proofgraph_authorized: ClassVar[bool] = False

    def __post_init__(self) -> None:
        facts = _raw_lrat_facts(self.payload)
        object.__setattr__(self, "action_count", facts.action_count)
        object.__setattr__(self, "addition_count", facts.addition_count)
        object.__setattr__(self, "deletion_count", facts.deletion_count)
        object.__setattr__(self, "token_count", facts.token_count)
        object.__setattr__(self, "final_empty_clause_id", facts.final_empty_clause_id)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "RawLRATRefutation":
        return cls(payload=payload)

    def to_bytes(self) -> bytes:
        facts = _raw_lrat_facts(self.payload)
        if (
            facts.action_count != self.action_count
            or facts.addition_count != self.addition_count
            or facts.deletion_count != self.deletion_count
            or facts.token_count != self.token_count
            or facts.final_empty_clause_id != self.final_empty_clause_id
        ):
            raise PHP54SchemaError("raw LRAT retained facts were mutated")
        return self.payload


__all__ = [
    "CADICAL_NATIVE_LRAT_PROFILE",
    "MAX_RAW_LRAT_ACTIONS",
    "MAX_RAW_LRAT_BYTES",
    "MAX_RAW_LRAT_LINE_BYTES",
    "MAX_RAW_LRAT_TOKENS",
    "PHP54_CLAUSE_COUNT",
    "PHP54_FORMULA_PAYLOAD_DIGEST",
    "PHP54_HOLE_COUNT",
    "PHP54_PIGEON_COUNT",
    "PHP54_SCOPE_SCHEMA",
    "PHP54_SCOPE_TYPE",
    "PHP54_VARIABLE_COUNT",
    "PHP54Scope",
    "RawLRATRefutation",
    "SCHEMA_VERSION",
]
