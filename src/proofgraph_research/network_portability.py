"""Directional, byte-checked checkpoint transfer; never proof or ABI equivalence."""

from dataclasses import dataclass
import json
from pathlib import Path, PurePosixPath

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from .adaptive_codex import AdaptiveWorkspaceCheckpoint


CONTRACT_PROFILE = "proofgraph.research.portable-checkpoint-contract/1"
CERTIFICATE_PROFILE = "proofgraph.research.portable-checkpoint-certificate/1"
HANDOFF_PROFILE = "proofgraph.research.network-checkpoint-handoff/1"
PORTABLE_EXTENSIONS = (".json", ".lean", ".md", ".py", ".txt")
FORBIDDEN_DIRECTORIES = frozenset((".git", ".lake", ".venv", "__pycache__", "build", "dist", "node_modules"))


class CheckpointNotPortable(ValueError):
    """The complete retained checkpoint fails the approved transfer contract."""


def canonical_record(payload, profile):
    if type(payload) is not bytes or not 0 < len(payload) <= 1024 * 1024:
        raise ValueError("network portability record exceeds its bound")
    value = json.loads(payload)
    if type(value) is not dict or value.get("profile") != profile or canonical_json_bytes(value) != payload:
        raise ValueError("network portability record is not exact canonical JSON")
    return value


@dataclass(frozen=True)
class PortableCheckpointContract:
    source_checker_identity_digest: str
    target_checker_identity_digest: str
    extensions: tuple[str, ...] = PORTABLE_EXTENSIONS
    max_total_bytes: int = 2 * 1024 * 1024

    def __post_init__(self):
        validate_digest(self.source_checker_identity_digest)
        validate_digest(self.target_checker_identity_digest)
        if self.source_checker_identity_digest == self.target_checker_identity_digest:
            raise ValueError("portable transfer requires distinct source and target profiles")
        if (type(self.extensions) is not tuple or not self.extensions
            or any(item not in PORTABLE_EXTENSIONS for item in self.extensions)
            or self.extensions != tuple(sorted(set(self.extensions)))):
            raise ValueError("portable extensions must be a sorted subset of the supported text formats")
        if type(self.max_total_bytes) is not int or not 1 <= self.max_total_bytes <= 2 * 1024 * 1024:
            raise ValueError("portable checkpoint byte bound is invalid")

    @property
    def pair(self):
        return self.source_checker_identity_digest, self.target_checker_identity_digest

    def to_dict(self):
        return {"profile": CONTRACT_PROFILE, "source_checker_identity_digest": self.source_checker_identity_digest,
            "target_checker_identity_digest": self.target_checker_identity_digest,
            "extensions": list(self.extensions), "max_total_bytes": self.max_total_bytes}

    @property
    def digest(self):
        return sha256_digest(canonical_json_bytes(self.to_dict()))

    @classmethod
    def from_dict(cls, value):
        if type(value) is not dict or type(value.get("extensions")) is not list:
            raise ValueError("portable contract requires an exact object and extension array")
        result = cls(value["source_checker_identity_digest"], value["target_checker_identity_digest"],
            tuple(value["extensions"]), value["max_total_bytes"])
        if result.to_dict() != value:
            raise ValueError("portable contract has inexact fields")
        return result


def _reject_json_constant(value):
    raise CheckpointNotPortable("portable JSON contains a non-finite constant")


def certify_checkpoint(contract, checkpoint, *, source_terminal_digest, target_worker_identity_digest):
    """Validate the entire inventory and bind one operational transfer certificate.

    The owner approves a pair of exact toolchains. These checks certify only
    bounded UTF-8 source/data transport. Target execution must check its results
    anew; neither textual source nor a certificate proves semantic portability.
    """
    if type(contract) is not PortableCheckpointContract or type(checkpoint) is not AdaptiveWorkspaceCheckpoint:
        raise TypeError("portable certification requires an exact contract and checkpoint")
    contract.__post_init__()
    checkpoint.__post_init__()
    validate_digest(source_terminal_digest)
    validate_digest(target_worker_identity_digest)
    manifest = checkpoint.manifest
    if manifest.total_size_bytes > contract.max_total_bytes:
        raise CheckpointNotPortable("checkpoint exceeds the transfer byte bound")
    blobs = {item.payload_digest: item.payload for item in checkpoint.blobs}
    for item in manifest.files:
        path = PurePosixPath(item.path)
        if (item.executable or path.suffix not in contract.extensions
            or any(part in FORBIDDEN_DIRECTORIES for part in path.parts[:-1])):
            raise CheckpointNotPortable("checkpoint contains an executable, cache, or unsupported file")
        payload = blobs[item.payload_digest]
        try:
            content = payload.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise CheckpointNotPortable("checkpoint contains non-UTF-8 bytes") from exc
        if any(ord(character) < 32 and character not in "\t\n\r" or ord(character) == 127 for character in content):
            raise CheckpointNotPortable("checkpoint contains binary control bytes")
        if path.suffix == ".json":
            try:
                json.loads(content, parse_constant=_reject_json_constant)
            except (ValueError, RecursionError) as exc:
                raise CheckpointNotPortable("checkpoint JSON is invalid") from exc
    return canonical_json_bytes({
        "profile": CERTIFICATE_PROFILE, "authority_effect": "none", "operational_only": True,
        "certifier_implementation_digest": sha256_digest(Path(__file__).read_bytes()),
        "contract_digest": contract.digest, "checkpoint_manifest_digest": manifest.payload_digest,
        "source_node_digest": manifest.source_node_digest, "source_terminal_digest": source_terminal_digest,
        "source_checker_identity_digest": contract.source_checker_identity_digest,
        "target_checker_identity_digest": contract.target_checker_identity_digest,
        "target_worker_identity_digest": target_worker_identity_digest,
    })


@dataclass(frozen=True)
class NetworkCheckpointHandoff:
    """Concrete context bound into the new child campaign and rechecked on restore."""

    record: bytes
    checkpoint: AdaptiveWorkspaceCheckpoint | None = None
    contract: PortableCheckpointContract | None = None
    certificate: bytes | None = None

    def __post_init__(self):
        value = canonical_record(self.record, HANDOFF_PROFILE)
        fields = {"profile", "source_node_digest", "target_worker_identity_digest", "target_checker_identity_digest",
            "workspace_mode", "checkpoint_manifest_digest", "certificate_digest", "placement_digest"}
        if set(value) != fields or value["workspace_mode"] not in ("fresh", "same_profile", "portable_checkpoint"):
            raise ValueError("network checkpoint handoff has inexact fields")
        for key in ("source_node_digest", "target_worker_identity_digest", "target_checker_identity_digest", "placement_digest"):
            validate_digest(value[key])
        if self.checkpoint is not None:
            if type(self.checkpoint) is not AdaptiveWorkspaceCheckpoint:
                raise ValueError("handoff checkpoint has wrong type")
            self.checkpoint.__post_init__()
        actual = None if self.checkpoint is None else self.checkpoint.manifest.payload_digest
        if value["checkpoint_manifest_digest"] != actual:
            raise ValueError("handoff checkpoint identity changed")
        if value["workspace_mode"] == "fresh" and self.checkpoint is not None:
            raise ValueError("fresh workspace contains a checkpoint")
        if value["workspace_mode"] == "same_profile" and self.checkpoint is None:
            raise ValueError("same-profile restore has no checkpoint")
        if value["workspace_mode"] == "portable_checkpoint":
            if self.contract is None or self.checkpoint is None or self.certificate is None:
                raise ValueError("portable handoff requires its complete certificate and bytes")
            certificate = canonical_record(self.certificate, CERTIFICATE_PROFILE)
            expected = certify_checkpoint(self.contract, self.checkpoint,
                source_terminal_digest=certificate["source_terminal_digest"],
                target_worker_identity_digest=value["target_worker_identity_digest"])
            if (self.certificate != expected or value["certificate_digest"] != sha256_digest(expected)
                or value["target_checker_identity_digest"] != self.contract.target_checker_identity_digest):
                raise ValueError("portable handoff certificate differs from its target or bytes")
        elif self.certificate is not None or self.contract is not None or value["certificate_digest"] is not None:
            raise ValueError("uncertified handoff contains a portability claim")

    @property
    def digest(self):
        return sha256_digest(self.record)


def validate_worker_handoff(envelope, resolved_inputs, checkpoint, binding):
    """Recheck the certificate inside the destination worker before writing work/."""
    records = []
    for digest in envelope.context_digests:
        payload = resolved_inputs[digest]
        if not payload.startswith(b"{"):
            continue
        # Most contexts are other strict records or source text.
        try:
            value = json.loads(payload)
        except (ValueError, UnicodeError, RecursionError):
            continue
        if type(value) is dict and value.get("profile") == HANDOFF_PROFILE:
            records.append((payload, value))
    if not records:
        return
    if len(records) != 1:
        raise ValueError("worker received multiple network handoffs")
    payload, value = records[0]
    if sha256_digest(payload) not in envelope.context_digests:
        raise ValueError("handoff bytes differ from the action")
    contract = certificate = None
    if value.get("certificate_digest") is not None:
        certificate = resolved_inputs[value["certificate_digest"]]
        if sha256_digest(certificate) != value["certificate_digest"]:
            raise ValueError("portable certificate bytes differ from the action")
        record = canonical_record(certificate, CERTIFICATE_PROFILE)
        contract = PortableCheckpointContract.from_dict(canonical_record(
            resolved_inputs[record["contract_digest"]], CONTRACT_PROFILE))
        if record["source_node_digest"] not in binding.allowed_dependency_node_digests:
            raise ValueError("portable checkpoint source is not a node prerequisite")
    handoff = NetworkCheckpointHandoff(payload, checkpoint, contract, certificate)
    if value["source_node_digest"] not in binding.allowed_dependency_node_digests:
        raise ValueError("handoff source is not a node prerequisite")
    # The execution profile is already bound to the exact action and worker.
    from .adaptive_codex import AdaptiveGraphContextManifest
    manifests = []
    for digest in envelope.context_digests:
        try:
            manifests.append(AdaptiveGraphContextManifest.from_bytes(resolved_inputs[digest]))
        except ValueError:
            continue
    if len(manifests) != 1 or manifests[0].node_digest != binding.node_digest:
        raise ValueError("handoff has no exact graph context")
    context = manifests[0]
    profiles = [item for item in context.contexts if item.semantic_role == "execution_profile"]
    if len(profiles) != 1:
        raise ValueError("handoff has no exact execution profile")
    profile = json.loads(resolved_inputs[profiles[0].payload_digest])
    for key in ("worker_identity_digest", "checker_identity_digest"):
        if value["target_" + key] != profile[key]:
            raise ValueError("handoff targets another execution profile")
    if certificate is not None and record["source_terminal_digest"] not in context.result_digests:
        raise ValueError("portable checkpoint source terminal is not an input result")
    if checkpoint is not None:
        from .adaptive_packet import AdaptiveResearchPacket
        sources = [item for item in context.contexts if item.semantic_role == "checked_parent_packet"
                   and item.source_node_digest == checkpoint.manifest.source_node_digest]
        if len(sources) != 1:
            raise ValueError("handoff checkpoint has no exact checked source packet")
        source_packet = AdaptiveResearchPacket.from_bytes(resolved_inputs[sources[0].payload_digest])
        if (source_packet.workspace_checkpoint_output_digest != checkpoint.manifest.payload_digest
            or source_packet.node_digest != checkpoint.manifest.source_node_digest
            or certificate is not None and sources[0].result_digest != record["source_terminal_digest"]):
            raise ValueError("handoff checkpoint differs from its checked source packet or result")
    return handoff
