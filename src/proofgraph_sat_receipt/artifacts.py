"""Closed one-kind registry for the PHP(5,4) receipt calibration."""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final, TypeAlias

from proofgraph.canonical import validate_artifact_kind
from proofgraph_sat.errors import SATError

from .errors import SATReceiptSchemaError
from .models import PHP54_COMPOUND_ARTIFACT_KIND, PHP54UnsatCompoundEvidence


SATReceiptArtifactPayload: TypeAlias = PHP54UnsatCompoundEvidence


@dataclass(frozen=True, slots=True)
class SATReceiptArtifactKindRegistration:
    """The sole problem-specific compound payload registration."""

    kind: str
    schema_name: str
    payload_type: type[Any]
    logical_scope_required: bool = True

    def __post_init__(self) -> None:
        if type(self.kind) is not str:
            raise SATReceiptSchemaError("artifact kind must be an exact string")
        try:
            validate_artifact_kind(self.kind)
        except (TypeError, ValueError) as exc:
            raise SATReceiptSchemaError("invalid SAT receipt artifact kind") from exc
        if self.kind != PHP54_COMPOUND_ARTIFACT_KIND:
            raise SATReceiptSchemaError("only the PHP54 compound artifact kind is supported")
        if self.schema_name != "PHP54UnsatCompoundEvidence":
            raise SATReceiptSchemaError("artifact schema_name is unsupported")
        if self.payload_type is not PHP54UnsatCompoundEvidence:
            raise SATReceiptSchemaError("artifact payload_type is unsupported")
        if type(self.logical_scope_required) is not bool or not self.logical_scope_required:
            raise SATReceiptSchemaError("compound evidence requires an exact logical scope")

    def metadata(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "kind": self.kind,
            "logical_scope_required": self.logical_scope_required,
            "schema_name": self.schema_name,
        }

    def decode(self, payload: bytes) -> SATReceiptArtifactPayload:
        if type(payload) is not bytes:
            raise SATReceiptSchemaError("registered compound payload must be exactly bytes")
        try:
            return PHP54UnsatCompoundEvidence.from_bytes(payload)
        except SATError as exc:
            raise SATReceiptSchemaError(str(exc)) from exc


_REGISTRATION: Final[SATReceiptArtifactKindRegistration] = (
    SATReceiptArtifactKindRegistration(
        kind=PHP54_COMPOUND_ARTIFACT_KIND,
        schema_name="PHP54UnsatCompoundEvidence",
        payload_type=PHP54UnsatCompoundEvidence,
    )
)

SAT_RECEIPT_ARTIFACT_KIND_REGISTRY: Final[
    MappingProxyType[str, SATReceiptArtifactKindRegistration]
] = MappingProxyType({_REGISTRATION.kind: _REGISTRATION})


def get_artifact_kind_registration(kind: str) -> SATReceiptArtifactKindRegistration:
    if type(kind) is not str:
        raise SATReceiptSchemaError("SAT receipt artifact kind must be an exact string")
    try:
        validate_artifact_kind(kind)
    except (TypeError, ValueError) as exc:
        raise SATReceiptSchemaError("invalid SAT receipt artifact kind") from exc
    selected = SAT_RECEIPT_ARTIFACT_KIND_REGISTRY.get(kind)
    if selected is None:
        raise SATReceiptSchemaError(f"unregistered SAT receipt artifact kind {kind!r}")
    return selected


def decode_registered_artifact(kind: str, payload: bytes) -> SATReceiptArtifactPayload:
    return get_artifact_kind_registration(kind).decode(payload)


__all__ = [
    "SAT_RECEIPT_ARTIFACT_KIND_REGISTRY",
    "SATReceiptArtifactKindRegistration",
    "SATReceiptArtifactPayload",
    "decode_registered_artifact",
    "get_artifact_kind_registration",
]
