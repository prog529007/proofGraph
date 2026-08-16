from __future__ import annotations

from dataclasses import dataclass
import json
import unittest

from proofgraph.canonical import canonical_json_bytes
from proofgraph.canonical import sha256_digest
from proofgraph.domain_registry import (
    ArtifactKindRegistration,
    DomainPackRegistration,
    DomainPackRegistry,
    DomainRegistryError,
)


@dataclass(frozen=True)
class Payload:
    value: int

    def to_bytes(self) -> bytes:
        return canonical_json_bytes({"value": self.value})


def decode(payload: bytes) -> Payload:
    value = json.loads(payload.decode("utf-8"))
    if type(value) is not dict or set(value) != {"value"}:
        raise ValueError("wrong payload shape")
    return Payload(value=int(value["value"]))


@dataclass
class Pack:
    domain_pack_version: str = "1"
    interface_version: str = "proofgraph.domain-pack/1"
    metadata_kind: str = "tests.discovery/Candidate@1"
    domain_pack_id = "tests.discovery"

    @property
    def domain_pack_and_version(self) -> str:
        return f"{self.domain_pack_id}@{self.domain_pack_version}"

    def normalize_scope(self, payload):
        return canonical_json_bytes(payload)

    def conformance_metadata(self):
        return {
            "artifact_kinds": [
                {
                    "kind": self.metadata_kind,
                    "logical_scope_required": True,
                    "schema_name": "Payload",
                }
            ],
            "domain_pack_and_version": self.domain_pack_and_version,
            "domain_pack_id": self.domain_pack_id,
            "domain_pack_version": self.domain_pack_version,
            "interface_version": self.interface_version,
            "schema_version": 1,
        }


def artifact() -> ArtifactKindRegistration:
    return ArtifactKindRegistration(
        kind="tests.discovery/Candidate@1",
        schema_name="Payload",
        decode=decode,
        encode=lambda value: value.to_bytes(),
    )


def implementation_digest(label: str = "pack") -> str:
    return sha256_digest(label.encode("utf-8"))


class DomainPackRegistryTests(unittest.TestCase):
    def test_explicit_registration_decodes_only_exact_canonical_bytes(self) -> None:
        registry = DomainPackRegistry(
            (
                DomainPackRegistration(
                    pack=Pack(),
                    implementation_digest=implementation_digest(),
                    artifact_kinds=(artifact(),),
                ),
            )
        )
        payload = Payload(7).to_bytes()
        self.assertEqual(
            registry.decode_artifact(
                "tests.discovery@1", "tests.discovery/Candidate@1", payload
            ),
            Payload(7),
        )
        with self.assertRaisesRegex(DomainRegistryError, "not canonical"):
            registry.decode_artifact(
                "tests.discovery@1",
                "tests.discovery/Candidate@1",
                b'{"value": 7}',
            )

    def test_unknown_pack_kind_namespace_and_collisions_fail_closed(self) -> None:
        registered = DomainPackRegistration(
            pack=Pack(),
            implementation_digest=implementation_digest(),
            artifact_kinds=(artifact(),),
        )
        registry = DomainPackRegistry((registered,))
        with self.assertRaisesRegex(DomainRegistryError, "unregistered domain"):
            registry.pack("tests.discovery@2")
        with self.assertRaisesRegex(DomainRegistryError, "unregistered artifact"):
            registry.artifact_kind(
                "tests.discovery@1", "tests.discovery/Other@1"
            )
        with self.assertRaisesRegex(DomainRegistryError, "namespace"):
            DomainPackRegistration(
                pack=Pack(),
                implementation_digest=implementation_digest(),
                artifact_kinds=(
                    ArtifactKindRegistration(
                        kind="tests.other/Candidate@1",
                        schema_name="Payload",
                        decode=decode,
                        encode=lambda value: value.to_bytes(),
                    ),
                ),
            )
        with self.assertRaisesRegex(DomainRegistryError, "collision"):
            DomainPackRegistry(
                (
                    registered,
                    DomainPackRegistration(
                        pack=Pack(domain_pack_version="2"),
                        implementation_digest=implementation_digest("pack-v2"),
                        artifact_kinds=(artifact(),),
                    ),
                )
            )

    def test_registration_order_is_canonical(self) -> None:
        with self.assertRaisesRegex(DomainRegistryError, "sorted"):
            DomainPackRegistry(
                (
                    DomainPackRegistration(
                        pack=Pack(domain_pack_version="2"),
                        implementation_digest=implementation_digest("pack-v2"),
                        artifact_kinds=(artifact(),),
                    ),
                    DomainPackRegistration(
                        pack=Pack(domain_pack_version="1"),
                        implementation_digest=implementation_digest("pack-v1"),
                        artifact_kinds=(artifact(),),
                    ),
                )
            )

    def test_interface_conformance_and_post_registration_drift_fail_closed(self) -> None:
        with self.assertRaisesRegex(DomainRegistryError, "interface_version"):
            DomainPackRegistration(
                pack=Pack(interface_version="proofgraph.domain-pack/2"),
                implementation_digest=implementation_digest(),
                artifact_kinds=(artifact(),),
            )
        with self.assertRaisesRegex(DomainRegistryError, "artifact_kinds"):
            DomainPackRegistration(
                pack=Pack(metadata_kind="tests.discovery/Other@1"),
                implementation_digest=implementation_digest(),
                artifact_kinds=(artifact(),),
            )

        mutable_pack = Pack()
        registration = DomainPackRegistration(
            pack=mutable_pack,
            implementation_digest=implementation_digest(),
            artifact_kinds=(artifact(),),
        )
        registry = DomainPackRegistry((registration,))
        mutable_pack.metadata_kind = "tests.discovery/Other@1"
        with self.assertRaisesRegex(DomainRegistryError, "drifted"):
            registry.pack("tests.discovery@1")

        codec = artifact()
        codec_registration = DomainPackRegistration(
            pack=Pack(),
            implementation_digest=implementation_digest("codec-pack"),
            artifact_kinds=(codec,),
        )
        codec_registry = DomainPackRegistry((codec_registration,))
        object.__setattr__(codec, "decode", lambda payload: Payload(999))
        object.__setattr__(codec, "encode", lambda value: Payload(7).to_bytes())
        with self.assertRaisesRegex(DomainRegistryError, "drifted"):
            codec_registry.decode_artifact(
                "tests.discovery@1",
                "tests.discovery/Candidate@1",
                Payload(7).to_bytes(),
            )


if __name__ == "__main__":
    unittest.main()
