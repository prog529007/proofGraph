"""Explicit, collision-free registrations for domain packs and artifact codecs.

Nothing in this module imports or discovers a domain implementation.  A caller
constructs a registry from exact pack instances and exact codecs, which keeps
the core free of ambient plugin registration side effects.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from .canonical import (
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_artifact_kind,
    validate_digest,
)
from .interfaces import DomainPack


class DomainRegistryError(SchemaValidationError):
    """An explicit domain or artifact registration is inconsistent."""


def _trimmed(name: str, value: object) -> str:
    if type(value) is not str or not value or value.strip() != value:
        raise DomainRegistryError(f"{name} must be a nonempty trimmed string")
    return value


@dataclass(frozen=True, slots=True)
class ArtifactKindRegistration:
    """One exact artifact kind and its canonical byte codec.

    ``decode`` may return a domain-specific immutable value.  ``encode`` must
    return its canonical bytes.  The registry accepts a payload only when the
    exact input bytes survive a decode/encode round trip.
    """

    kind: str
    schema_name: str
    decode: Callable[[bytes], object]
    encode: Callable[[object], bytes]
    logical_scope_required: bool = True

    def __post_init__(self) -> None:
        try:
            validate_artifact_kind(self.kind)
        except (TypeError, ValueError) as exc:
            raise DomainRegistryError("invalid registered artifact kind") from exc
        _trimmed("schema_name", self.schema_name)
        if not callable(self.decode) or not callable(self.encode):
            raise DomainRegistryError("artifact codec endpoints must be callable")
        if type(self.logical_scope_required) is not bool:
            raise DomainRegistryError("logical_scope_required must be boolean")

    def metadata(self) -> Mapping[str, Any]:
        return MappingProxyType(
            {
                "kind": self.kind,
                "logical_scope_required": self.logical_scope_required,
                "schema_name": self.schema_name,
            }
        )

    def decode_canonical(self, payload: bytes) -> object:
        if type(payload) is not bytes:
            raise DomainRegistryError("artifact payload must be exact bytes")
        try:
            decoded = self.decode(payload)
            encoded = self.encode(decoded)
        except DomainRegistryError:
            raise
        except Exception as exc:
            raise DomainRegistryError(
                f"registered decoder rejected {self.kind!r}: {exc}"
            ) from exc
        if type(encoded) is not bytes:
            raise DomainRegistryError("artifact encoder must return exact bytes")
        if encoded != payload:
            raise DomainRegistryError(
                f"artifact payload for {self.kind!r} is not canonical"
            )
        return decoded

    @classmethod
    def from_registration(cls, registration: object) -> "ArtifactKindRegistration":
        """Adapt an existing domain-owned closed kind registration explicitly."""

        kind = getattr(registration, "kind", None)
        schema_name = getattr(registration, "schema_name", None)
        logical_scope_required = getattr(
            registration, "logical_scope_required", None
        )
        decoder = getattr(registration, "decode", None)
        if not callable(decoder):
            raise DomainRegistryError("domain artifact registration lacks decode()")

        def encode(value: object) -> bytes:
            encoder = getattr(value, "to_bytes", None)
            if not callable(encoder):
                raise DomainRegistryError(
                    "decoded artifact payload does not expose to_bytes()"
                )
            encoded = encoder()
            if type(encoded) is not bytes:
                raise DomainRegistryError("artifact to_bytes() must return bytes")
            return encoded

        return cls(
            kind=kind,
            schema_name=schema_name,
            decode=decoder,
            encode=encode,
            logical_scope_required=logical_scope_required,
        )


@dataclass(frozen=True, slots=True)
class DomainPackRegistration:
    """One attested domain implementation with an explicit closed kind set.

    ``implementation_digest`` identifies the application-reviewed code/data
    closure implementing the pack.  ``registration_digest`` then binds that
    attestation to this exact interface, conformance declaration, and codec
    metadata; callable bytecode is deliberately not introspected or guessed.
    """

    pack: DomainPack
    implementation_digest: str
    artifact_kinds: tuple[ArtifactKindRegistration, ...]
    _attested_identity: str = field(init=False, repr=False)
    _attested_metadata_bytes: bytes = field(init=False, repr=False)
    _attested_artifact_kinds: tuple[
        tuple[ArtifactKindRegistration, str, str, bool, object, object], ...
    ] = field(init=False, repr=False)
    _registration_digest: str = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.pack, DomainPack):
            raise DomainRegistryError(
                "pack must implement the versioned DomainPack protocol"
            )
        pack_id = _trimmed("domain_pack_id", self.pack.domain_pack_id)
        pack_version = _trimmed(
            "domain_pack_version", self.pack.domain_pack_version
        )
        if self.pack.interface_version != "proofgraph.domain-pack/1":
            raise DomainRegistryError(
                "domain pack interface_version must be 'proofgraph.domain-pack/1'"
            )
        try:
            validate_digest(self.implementation_digest)
        except (TypeError, ValueError) as exc:
            raise DomainRegistryError(
                "domain pack implementation_digest is invalid"
            ) from exc
        expected_identity = f"{pack_id}@{pack_version}"
        exposed_identity = getattr(self.pack, "domain_pack_and_version", expected_identity)
        if exposed_identity != expected_identity:
            raise DomainRegistryError(
                "domain pack identity differs from its id/version fields"
            )
        if type(self.artifact_kinds) is not tuple or not self.artifact_kinds:
            raise DomainRegistryError(
                "a domain pack must register a nonempty tuple of artifact kinds"
            )
        if any(type(item) is not ArtifactKindRegistration for item in self.artifact_kinds):
            raise DomainRegistryError(
                "artifact_kinds must contain exact ArtifactKindRegistration values"
            )
        kinds = tuple(item.kind for item in self.artifact_kinds)
        if kinds != tuple(sorted(kinds)):
            raise DomainRegistryError("artifact kind registrations must be sorted")
        if len(kinds) != len(set(kinds)):
            raise DomainRegistryError("artifact kind registration collision")
        prefix = f"{pack_id}/"
        if any(not kind.startswith(prefix) for kind in kinds):
            raise DomainRegistryError(
                "artifact kinds must use their domain pack ID as namespace"
            )

        try:
            metadata = self.pack.conformance_metadata()
            if not isinstance(metadata, Mapping):
                raise DomainRegistryError(
                    "domain pack conformance metadata must be an object"
                )
            canonical_json_bytes(metadata)
        except Exception as exc:
            if isinstance(exc, DomainRegistryError):
                raise
            raise DomainRegistryError(
                "domain pack conformance metadata is not canonical JSON"
            ) from exc
        if metadata.get("domain_pack_id") != pack_id or metadata.get(
            "domain_pack_version"
        ) != pack_version:
            raise DomainRegistryError(
                "domain pack conformance metadata identity differs"
            )
        if metadata.get("interface_version") != self.pack.interface_version:
            raise DomainRegistryError(
                "domain pack conformance metadata interface differs"
            )
        metadata_identity = metadata.get("domain_pack_and_version")
        if metadata_identity is not None and metadata_identity != expected_identity:
            raise DomainRegistryError(
                "domain pack conformance metadata composite identity differs"
            )
        expected_kinds = [dict(item.metadata()) for item in self.artifact_kinds]
        if metadata.get("artifact_kinds") != expected_kinds:
            raise DomainRegistryError(
                "domain pack conformance artifact_kinds differ from registration"
            )
        metadata_bytes = canonical_json_bytes(metadata)
        registration_digest = sha256_digest(
            canonical_json_bytes(
                {
                    "artifact_kinds": expected_kinds,
                    "conformance_metadata": metadata,
                    "domain_pack_and_version": expected_identity,
                    "domain_pack_id": pack_id,
                    "domain_pack_version": pack_version,
                    "implementation_digest": self.implementation_digest,
                    "interface_version": self.pack.interface_version,
                    "schema_version": 1,
                }
            )
        )
        object.__setattr__(self, "_attested_identity", expected_identity)
        object.__setattr__(self, "_attested_metadata_bytes", metadata_bytes)
        object.__setattr__(
            self,
            "_attested_artifact_kinds",
            tuple(
                (
                    item,
                    item.kind,
                    item.schema_name,
                    item.logical_scope_required,
                    item.decode,
                    item.encode,
                )
                for item in self.artifact_kinds
            ),
        )
        object.__setattr__(self, "_registration_digest", registration_digest)

    @property
    def domain_pack_and_version(self) -> str:
        return f"{self.pack.domain_pack_id}@{self.pack.domain_pack_version}"

    @property
    def registration_digest(self) -> str:
        self.require_current()
        return self._registration_digest

    def require_current(self) -> "DomainPackRegistration":
        """Reject mutable pack identity or conformance drift after registration."""

        try:
            identity = f"{self.pack.domain_pack_id}@{self.pack.domain_pack_version}"
            metadata_bytes = canonical_json_bytes(self.pack.conformance_metadata())
            artifacts_current = (
                type(self.artifact_kinds) is tuple
                and len(self.artifact_kinds) == len(self._attested_artifact_kinds)
                and all(
                    item is attested
                    and item.kind == kind
                    and item.schema_name == schema_name
                    and item.logical_scope_required is logical_scope_required
                    and item.decode is decoder
                    and item.encode is encoder
                    for item, (
                        attested,
                        kind,
                        schema_name,
                        logical_scope_required,
                        decoder,
                        encoder,
                    ) in zip(
                        self.artifact_kinds,
                        self._attested_artifact_kinds,
                        strict=True,
                    )
                )
            )
        except Exception as exc:
            raise DomainRegistryError(
                "domain pack drifted after explicit registration"
            ) from exc
        if (
            self.pack.interface_version != "proofgraph.domain-pack/1"
            or identity != self._attested_identity
            or metadata_bytes != self._attested_metadata_bytes
            or not artifacts_current
        ):
            raise DomainRegistryError(
                "domain pack drifted after explicit registration"
            )
        return self


class DomainPackRegistry:
    """Immutable lookup over explicitly registered domain implementations."""

    interface_version = "core.domain-pack-registry/1"

    def __init__(self, registrations: Sequence[DomainPackRegistration]):
        if not isinstance(registrations, (tuple, list)):
            raise DomainRegistryError("registrations must be an ordered sequence")
        supplied = tuple(registrations)
        if any(type(item) is not DomainPackRegistration for item in supplied):
            raise DomainRegistryError(
                "registry entries must be exact DomainPackRegistration values"
            )
        identities = tuple(item.domain_pack_and_version for item in supplied)
        if identities != tuple(sorted(identities)):
            raise DomainRegistryError("domain pack registrations must be sorted")
        if len(identities) != len(set(identities)):
            raise DomainRegistryError("domain pack identity collision")

        packs: dict[str, DomainPackRegistration] = {}
        kinds: dict[str, tuple[str, ArtifactKindRegistration]] = {}
        for registration in supplied:
            identity = registration.domain_pack_and_version
            packs[identity] = registration
            for artifact in registration.artifact_kinds:
                if artifact.kind in kinds:
                    raise DomainRegistryError(
                        f"artifact kind collision: {artifact.kind!r}"
                    )
                kinds[artifact.kind] = (identity, artifact)
        self._registrations = supplied
        self._packs = MappingProxyType(packs)
        self._kinds = MappingProxyType(kinds)

    @property
    def registrations(self) -> tuple[DomainPackRegistration, ...]:
        return self._registrations

    def pack(self, domain_pack_and_version: str) -> DomainPackRegistration:
        identity = _trimmed("domain_pack_and_version", domain_pack_and_version)
        try:
            return self._packs[identity].require_current()
        except KeyError as exc:
            raise DomainRegistryError(f"unregistered domain pack {identity!r}") from exc

    def artifact_kind(
        self, domain_pack_and_version: str, kind: str
    ) -> ArtifactKindRegistration:
        pack = self.pack(domain_pack_and_version)
        try:
            registered_pack, registration = self._kinds[kind]
        except KeyError as exc:
            raise DomainRegistryError(f"unregistered artifact kind {kind!r}") from exc
        if registered_pack != pack.domain_pack_and_version:
            raise DomainRegistryError(
                "artifact kind is registered to a different domain pack"
            )
        # ``pack()`` above has re-established that this is the exact attested
        # codec object with its original callable endpoints.
        return registration

    def decode_artifact(
        self, domain_pack_and_version: str, kind: str, payload: bytes
    ) -> object:
        return self.artifact_kind(
            domain_pack_and_version, kind
        ).decode_canonical(payload)

    def normalize_scope(
        self, domain_pack_and_version: str, payload: Mapping[str, Any]
    ) -> bytes:
        registration = self.pack(domain_pack_and_version)
        try:
            normalized = registration.pack.normalize_scope(payload)
        except Exception as exc:
            raise DomainRegistryError(f"domain scope normalization failed: {exc}") from exc
        if type(normalized) is not bytes:
            raise DomainRegistryError("domain scope normalizer must return bytes")
        # Normalizing an already normalized JSON-shaped scope must be stable
        # when the pack exposes canonical JSON.  Opaque domain encodings remain
        # allowed; the exact returned bytes are what callers digest.
        return normalized


__all__ = [
    "ArtifactKindRegistration",
    "DomainPackRegistration",
    "DomainPackRegistry",
    "DomainRegistryError",
]
