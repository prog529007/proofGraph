"""Exact runtime inputs for the end-to-end Spider Lean boundary.

The model-facing repository snapshot belongs to the campaign descriptor.  This
record separately binds the immutable base Lean project, executable identity,
command, audit surface, and resource ceilings used to check generated source.
It contains configuration only and grants no mathematical authority.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph_graphs.wire import decode_canonical_object, require_exact_keys

from .end_to_end_lean import (
    build_deterministic_lean_audit_source,
    resolved_lean_toolchain_digest,
)
from .end_to_end_wire import lean_command_digest


class SpiderEndToEndRuntimeError(ValueError):
    """The frozen end-to-end runtime configuration is malformed."""


SPIDER_LEAN_RUNTIME_TYPE: Final[str] = (
    "proofgraph.spiders.research/SpiderLeanRuntimeConfig@1"
)
SPIDER_LEAN_RUNTIME_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.spider-lean-runtime+json"
)

FOUR_TWOS_MODULE_NAME: Final[str] = (
    "ProofGraphSpiderUniversal.GeneratedFourTwosFamily"
)
FOUR_TWOS_AUDIT_MODULE_NAME: Final[str] = (
    "ProofGraphSpiderUniversal.GeneratedFourTwosFamilyAudit"
)
FOUR_TWOS_SOURCE_PATH: Final[str] = (
    "ProofGraphSpiderUniversal/GeneratedFourTwosFamily.lean"
)
FOUR_TWOS_AUDIT_PATH: Final[str] = (
    "ProofGraphSpiderUniversal/GeneratedFourTwosFamilyAudit.lean"
)
FOUR_TWOS_THEOREM_NAME: Final[str] = (
    "ProofGraphSpiderUniversal.GeneratedFourTwosFamily.fourTwos_family_closed"
)
FOUR_TWOS_EXPECTED_RENDERED_TYPE: Final[str] = (
    "ProofGraphSpiderUniversal.EndToEndFourTwosGoal.Statement"
)
FOUR_TWOS_AUDIT_SOURCE: Final[bytes] = build_deterministic_lean_audit_source(
    module_name=FOUR_TWOS_MODULE_NAME,
    theorem_name=FOUR_TWOS_THEOREM_NAME,
    expected_rendered_type=FOUR_TWOS_EXPECTED_RENDERED_TYPE,
)

_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "allowed_axioms",
        "authoritative_status_created",
        "authority_effect",
        "base_project_payload_digest",
        "closure_created",
        "command",
        "command_digest",
        "max_peak_memory_bytes",
        "max_wall_time_ms",
        "schema_version",
        "toolchain_digest",
        "type",
        "universal_claim_created",
    }
)


def _fail(message: str) -> None:
    raise SpiderEndToEndRuntimeError(message)


@dataclass(frozen=True, slots=True, kw_only=True)
class SpiderLeanRuntimeConfig:
    """Result-free identity of the isolated Lean replay used by a campaign."""

    base_project_payload_digest: str
    command: tuple[str, ...]
    command_digest: str
    toolchain_digest: str
    allowed_axioms: tuple[str, ...] = (
        "Classical.choice",
        "Quot.sound",
        "propext",
    )
    max_wall_time_ms: int = 120_000
    max_peak_memory_bytes: int = 8 * 1024 * 1024 * 1024
    schema_version: int = 1

    def __post_init__(self) -> None:
        for value, label in (
            (self.base_project_payload_digest, "Lean base project"),
            (self.command_digest, "Lean command"),
            (self.toolchain_digest, "Lean toolchain"),
        ):
            try:
                validate_digest(value)
            except (TypeError, ValueError) as exc:
                raise SpiderEndToEndRuntimeError(
                    f"{label} must be a canonical digest"
                ) from exc
        if (
            type(self.command) is not tuple
            or not self.command
            or any(type(item) is not str or not item or "\x00" in item for item in self.command)
            or self.command_digest != lean_command_digest(self.command)
        ):
            _fail("Lean runtime command or command digest changed")
        if resolved_lean_toolchain_digest(self.command) != self.toolchain_digest:
            _fail("Lean runtime executable differs from its toolchain digest")
        if (
            type(self.allowed_axioms) is not tuple
            or self.allowed_axioms != tuple(sorted(set(self.allowed_axioms)))
            or any(type(item) is not str or not item for item in self.allowed_axioms)
        ):
            _fail("Lean runtime allowed axioms must be sorted and unique")
        if (
            type(self.max_wall_time_ms) is not int
            or not 1 <= self.max_wall_time_ms <= 60 * 60 * 1000
            or type(self.max_peak_memory_bytes) is not int
            or not 64 * 1024 * 1024 <= self.max_peak_memory_bytes <= 64 * 1024 * 1024 * 1024
        ):
            _fail("Lean runtime resource limits are outside their bounds")
        if type(self.schema_version) is not int or self.schema_version != 1:
            _fail("Lean runtime schema version is unsupported")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "allowed_axioms": list(self.allowed_axioms),
            "authoritative_status_created": False,
            "authority_effect": "none",
            "base_project_payload_digest": self.base_project_payload_digest,
            "closure_created": False,
            "command": list(self.command),
            "command_digest": self.command_digest,
            "max_peak_memory_bytes": self.max_peak_memory_bytes,
            "max_wall_time_ms": self.max_wall_time_ms,
            "schema_version": self.schema_version,
            "toolchain_digest": self.toolchain_digest,
            "type": SPIDER_LEAN_RUNTIME_TYPE,
            "universal_claim_created": False,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "SpiderLeanRuntimeConfig":
        if type(payload) is not bytes or not 0 < len(payload) <= 128 * 1024:
            _fail("Lean runtime bytes are outside their bound")
        try:
            value = decode_canonical_object(payload, label="Spider Lean runtime")
            require_exact_keys(value, _FIELDS, label="Spider Lean runtime")
        except ValueError as exc:
            raise SpiderEndToEndRuntimeError(str(exc)) from exc
        assert type(value) is dict
        if (
            value.get("authoritative_status_created") is not False
            or value.get("authority_effect") != "none"
            or value.get("closure_created") is not False
            or value.get("type") != SPIDER_LEAN_RUNTIME_TYPE
            or value.get("universal_claim_created") is not False
            or type(value.get("command")) is not list
            or type(value.get("allowed_axioms")) is not list
        ):
            _fail("Lean runtime constants or array fields changed")
        result = cls(
            base_project_payload_digest=value["base_project_payload_digest"],
            command=tuple(value["command"]),
            command_digest=value["command_digest"],
            toolchain_digest=value["toolchain_digest"],
            allowed_axioms=tuple(value["allowed_axioms"]),
            max_wall_time_ms=value["max_wall_time_ms"],
            max_peak_memory_bytes=value["max_peak_memory_bytes"],
            schema_version=value["schema_version"],
        )
        if result.to_bytes() != payload:
            _fail("Lean runtime bytes are not canonical")
        return result


__all__ = [
    "FOUR_TWOS_AUDIT_MODULE_NAME",
    "FOUR_TWOS_AUDIT_PATH",
    "FOUR_TWOS_AUDIT_SOURCE",
    "FOUR_TWOS_EXPECTED_RENDERED_TYPE",
    "FOUR_TWOS_MODULE_NAME",
    "FOUR_TWOS_SOURCE_PATH",
    "FOUR_TWOS_THEOREM_NAME",
    "SPIDER_LEAN_RUNTIME_MEDIA_TYPE",
    "SPIDER_LEAN_RUNTIME_TYPE",
    "SpiderEndToEndRuntimeError",
    "SpiderLeanRuntimeConfig",
]
