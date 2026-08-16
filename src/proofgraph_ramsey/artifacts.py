"""Closed artifact-kind registry for the isolated Ramsey domain pack."""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final, TypeAlias

from proofgraph.canonical import validate_artifact_kind

from .errors import RamseySchemaError
from .refutation_models import (
    MAX_REFUTATION_PAYLOAD_BYTES,
    R33RefutationCertificate,
    RamseyAssignmentCertificate,
)


RamseyArtifactPayload: TypeAlias = (
    RamseyAssignmentCertificate | R33RefutationCertificate
)

_RAMSEY_PAYLOAD_TYPES: Final[tuple[type[Any], ...]] = (
    R33RefutationCertificate,
    RamseyAssignmentCertificate,
)


@dataclass(frozen=True, slots=True)
class RamseyArtifactKindRegistration:
    """One exact Ramsey payload schema associated with one artifact kind."""

    kind: str
    schema_name: str
    payload_type: type[Any]
    logical_scope_required: bool = True

    def __post_init__(self) -> None:
        if type(self.kind) is not str:
            raise RamseySchemaError("Ramsey artifact kind must be a string")
        try:
            validate_artifact_kind(self.kind)
        except (TypeError, ValueError) as exc:
            raise RamseySchemaError("invalid Ramsey artifact kind") from exc
        if not self.kind.startswith("proofgraph.ramsey/"):
            raise RamseySchemaError(
                "Ramsey artifact kinds must use the proofgraph.ramsey namespace"
            )
        if type(self.schema_name) is not str or not self.schema_name:
            raise RamseySchemaError(
                "Ramsey artifact schema_name must be a nonempty string"
            )
        if self.payload_type not in _RAMSEY_PAYLOAD_TYPES:
            raise RamseySchemaError("Ramsey artifact payload_type is unsupported")
        if self.schema_name != self.payload_type.__name__:
            raise RamseySchemaError(
                "Ramsey artifact schema_name must equal its payload type name"
            )
        if type(self.logical_scope_required) is not bool:
            raise RamseySchemaError(
                "Ramsey artifact logical_scope_required must be boolean"
            )

    def metadata(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "logical_scope_required": self.logical_scope_required,
            "schema_name": self.schema_name,
        }

    def decode(self, payload: bytes) -> RamseyArtifactPayload:
        if type(payload) is not bytes:
            raise RamseySchemaError(
                "registered Ramsey artifact payload must be bytes"
            )
        if len(payload) > MAX_REFUTATION_PAYLOAD_BYTES:
            raise RamseySchemaError(
                "registered Ramsey artifact payload exceeds the safety limit"
            )
        try:
            return self.payload_type.from_bytes(payload)
        except RecursionError as exc:
            raise RamseySchemaError(
                "registered Ramsey artifact JSON nesting is too deep"
            ) from exc


def _registration(
    kind_suffix: str, payload_type: type[Any]
) -> RamseyArtifactKindRegistration:
    return RamseyArtifactKindRegistration(
        kind=f"proofgraph.ramsey/{kind_suffix}@1",
        schema_name=payload_type.__name__,
        payload_type=payload_type,
    )


_REGISTRATIONS: Final[tuple[RamseyArtifactKindRegistration, ...]] = (
    _registration("R33RefutationCertificate", R33RefutationCertificate),
    _registration("RamseyAssignmentCertificate", RamseyAssignmentCertificate),
)

if tuple(item.kind for item in _REGISTRATIONS) != tuple(
    sorted(item.kind for item in _REGISTRATIONS)
):
    raise RuntimeError("Ramsey artifact-kind registry must be sorted")
if len({item.kind for item in _REGISTRATIONS}) != len(_REGISTRATIONS):
    raise RuntimeError("Ramsey artifact-kind registry contains a collision")

RAMSEY_ARTIFACT_KIND_REGISTRY: Final[
    MappingProxyType[str, RamseyArtifactKindRegistration]
] = MappingProxyType({item.kind: item for item in _REGISTRATIONS})


def get_artifact_kind_registration(
    kind: str,
) -> RamseyArtifactKindRegistration:
    if type(kind) is not str:
        raise RamseySchemaError("Ramsey artifact kind must be a string")
    try:
        validate_artifact_kind(kind)
    except (TypeError, ValueError) as exc:
        raise RamseySchemaError("invalid Ramsey artifact kind") from exc
    selected = RAMSEY_ARTIFACT_KIND_REGISTRY.get(kind)
    if selected is None:
        raise RamseySchemaError(f"unregistered Ramsey artifact kind {kind!r}")
    return selected


def decode_registered_artifact(
    kind: str, payload: bytes
) -> RamseyArtifactPayload:
    return get_artifact_kind_registration(kind).decode(payload)


__all__ = [
    "RAMSEY_ARTIFACT_KIND_REGISTRY",
    "RamseyArtifactKindRegistration",
    "RamseyArtifactPayload",
    "decode_registered_artifact",
    "get_artifact_kind_registration",
]
