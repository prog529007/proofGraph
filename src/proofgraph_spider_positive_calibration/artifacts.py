"""Closed compound-artifact adapter for the exact positive calibration.

This module is a source-level proposal only.  Importing it does not register a
kind with ProofGraph core, and decoding the existing seven-role manifest does
not authorize it as evidence.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final, TypeAlias

from proofgraph.canonical import validate_artifact_kind
from proofgraph_sat.errors import SATError
from proofgraph_sat.wire import sha256_digest
from proofgraph_spiders.positive_models import (
    ROLE_ORDER,
    S2X6_ENCODING_DIGEST,
    S2X6_FORMULA_DIGEST,
    S2X6_GRAPH_DIGEST,
    S2X6_INSTANCE_DIGEST,
    S2X6_LABELING_DIGEST,
    S2X6_MANIFEST_DIGEST,
    S2X6_MODEL_DIGEST,
    S2X6_RESULT_BYTE_COUNT,
    S2X6_RESULT_DIGEST,
    SpiderPositiveEvidenceManifest,
)

from .errors import SpiderPositiveCalibrationSchemaError


S2X6_POSITIVE_COMPOUND_ARTIFACT_KIND: Final[str] = (
    "proofgraph.spiders.positive.s2x6/S2X6GracefulCompoundEvidence@1"
)

S2X6PositiveArtifactPayload: TypeAlias = SpiderPositiveEvidenceManifest

_EXACT_COMPONENT_IDENTITIES: Final[
    tuple[tuple[str, str, int], ...]
] = (
    ("instance", S2X6_INSTANCE_DIGEST, 104),
    ("graph", S2X6_GRAPH_DIGEST, 124),
    ("encoding_manifest", S2X6_ENCODING_DIGEST, 618),
    ("formula", S2X6_FORMULA_DIGEST, 71_534),
    ("solver_result", S2X6_RESULT_DIGEST, S2X6_RESULT_BYTE_COUNT),
    ("sat_model", S2X6_MODEL_DIGEST, 527),
    ("graceful_labeling", S2X6_LABELING_DIGEST, 264),
)

if tuple(role for role, _digest, _size in _EXACT_COMPONENT_IDENTITIES) != ROLE_ORDER:
    raise RuntimeError("exact-positive component identity order drifted")


@dataclass(frozen=True, slots=True)
class S2X6PositiveArtifactKindRegistration:
    """The sole proposed kind; all seven component roles remain internal."""

    kind: str
    schema_name: str
    payload_type: type[Any]
    logical_scope_required: bool = True

    def __post_init__(self) -> None:
        if type(self.kind) is not str:
            raise SpiderPositiveCalibrationSchemaError(
                "artifact kind must be an exact string"
            )
        try:
            validate_artifact_kind(self.kind)
        except (TypeError, ValueError) as exc:
            raise SpiderPositiveCalibrationSchemaError(
                "invalid exact-positive spider artifact kind"
            ) from exc
        if self.kind != S2X6_POSITIVE_COMPOUND_ARTIFACT_KIND:
            raise SpiderPositiveCalibrationSchemaError(
                "only the exact S(2^6) positive compound kind is supported"
            )
        if type(self.schema_name) is not str or (
            self.schema_name != "SpiderPositiveEvidenceManifest"
        ):
            raise SpiderPositiveCalibrationSchemaError(
                "artifact schema_name is unsupported"
            )
        if self.payload_type is not SpiderPositiveEvidenceManifest:
            raise SpiderPositiveCalibrationSchemaError(
                "artifact payload_type is unsupported"
            )
        if type(self.logical_scope_required) is not bool or not (
            self.logical_scope_required
        ):
            raise SpiderPositiveCalibrationSchemaError(
                "positive compound evidence requires an exact logical scope"
            )

    def metadata(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "kind": self.kind,
            "logical_scope_required": self.logical_scope_required,
            "schema_name": self.schema_name,
        }

    def decode(self, payload: bytes) -> S2X6PositiveArtifactPayload:
        if type(payload) is not bytes:
            raise SpiderPositiveCalibrationSchemaError(
                "positive compound payload must be exactly bytes"
            )
        try:
            decoded = SpiderPositiveEvidenceManifest.from_bytes(payload)
            decoded.__post_init__()
            if sha256_digest(payload) != S2X6_MANIFEST_DIGEST:
                raise SpiderPositiveCalibrationSchemaError(
                    "positive compound payload is not the exact frozen manifest"
                )
            observed = tuple(
                (component.role, component.payload_digest, component.byte_count)
                for component in decoded.components
            )
            if observed != _EXACT_COMPONENT_IDENTITIES:
                raise SpiderPositiveCalibrationSchemaError(
                    "positive compound components are not the exact frozen identities"
                )
            return decoded
        except SpiderPositiveCalibrationSchemaError:
            raise
        except SATError as exc:
            raise SpiderPositiveCalibrationSchemaError(str(exc)) from exc


_REGISTRATION: Final[S2X6PositiveArtifactKindRegistration] = (
    S2X6PositiveArtifactKindRegistration(
        kind=S2X6_POSITIVE_COMPOUND_ARTIFACT_KIND,
        schema_name="SpiderPositiveEvidenceManifest",
        payload_type=SpiderPositiveEvidenceManifest,
    )
)

S2X6_POSITIVE_ARTIFACT_KIND_REGISTRY: Final[
    MappingProxyType[str, S2X6PositiveArtifactKindRegistration]
] = MappingProxyType({_REGISTRATION.kind: _REGISTRATION})


def get_artifact_kind_registration(
    kind: str,
) -> S2X6PositiveArtifactKindRegistration:
    if type(kind) is not str:
        raise SpiderPositiveCalibrationSchemaError(
            "exact-positive spider artifact kind must be an exact string"
        )
    try:
        validate_artifact_kind(kind)
    except (TypeError, ValueError) as exc:
        raise SpiderPositiveCalibrationSchemaError(
            "invalid exact-positive spider artifact kind"
        ) from exc
    selected = S2X6_POSITIVE_ARTIFACT_KIND_REGISTRY.get(kind)
    if selected is None:
        raise SpiderPositiveCalibrationSchemaError(
            f"unregistered exact-positive spider artifact kind {kind!r}"
        )
    return selected


def decode_registered_artifact(
    kind: str, payload: bytes
) -> S2X6PositiveArtifactPayload:
    return get_artifact_kind_registration(kind).decode(payload)


__all__ = [
    "S2X6_POSITIVE_ARTIFACT_KIND_REGISTRY",
    "S2X6_POSITIVE_COMPOUND_ARTIFACT_KIND",
    "S2X6PositiveArtifactKindRegistration",
    "S2X6PositiveArtifactPayload",
    "decode_registered_artifact",
    "get_artifact_kind_registration",
]
