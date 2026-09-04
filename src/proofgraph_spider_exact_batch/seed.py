"""Result-free ProofGraph seed for one exact ordered three-spider batch.

The seed contains only immutable input identities, exact statements, unresolved
claims, and a non-closing dependency edge.  It does not contain a graceful
labeling, a search outcome, a readiness assessment, or any authority-bearing
closure.  A campaign spec is intentionally deferred until the component and
adapter identities are implemented and pinned.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.models import Artifact, Claim, EvidenceEdge, ScopeRef
from proofgraph.storage import ContentAddressedStore
from proofgraph_research.journal import ResearchInitialGraph
from proofgraph_spiders.discovery_domain import (
    DOMAIN_PACK_AND_VERSION,
    canonical_instance_scope,
)

from .package import (
    EXACT_SPIDER_BATCH_MANIFEST_MEDIA_TYPE,
    EXACT_SPIDER_FINITE_CONJUNCTION_PROFILE,
    EXACT_SPIDER_HASH_SELECTION_MEDIA_TYPE,
    EXACT_SPIDER_SELECTION_POOL_MEDIA_TYPE,
    ExactSpiderBatchManifest,
    ExactSpiderHashSelection,
    ExactSpiderSelectionPool,
)
from .wire import (
    EXACT_SPIDER_BATCH_WORKFLOW_MEDIA_TYPE,
    ExactSpiderBatchWorkflow,
)


class ExactSpiderBatchSeedError(ValueError):
    """An exact-spider-batch result-free seed is inconsistent."""


EXACT_SPIDER_BATCH_ADAPTER_ID: Final[str] = (
    "proofgraph.spiders.exact-batch.adapter/1"
)
EXACT_SPIDER_BATCH_COORDINATOR_DERIVATION_PROFILE: Final[str] = (
    "proofgraph.spiders.exact-batch/coordinator-derivation-source-closure/1"
)
EXACT_SPIDER_BATCH_ROOT_SCOPE_PROFILE: Final[str] = (
    "ordered-three-exact-six-arm-spider-conjunction-scope-v1"
)
EXACT_SPIDER_BATCH_SEED_PROFILE: Final[str] = (
    "proofgraph.spiders.exact-batch/result-free-seed/1"
)

SELECTION_POOL_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/ExactSpiderSelectionPool@1"
)
HASH_SELECTION_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/ExactSpiderHashSelection@1"
)
BATCH_MANIFEST_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/ExactSpiderBatchManifest@1"
)
BATCH_WORKFLOW_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/ExactSpiderBatchWorkflow@1"
)
INSTANCE_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/ExactSixArmSpiderInstance@1"
)
STATEMENT_ARTIFACT_KIND: Final[str] = "core/FormalStatement@1"

SIX_ARM_SPIDER_INSTANCE_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.six-arm-spider-instance+json"
)
STATEMENT_MEDIA_TYPE: Final[str] = "text/plain; charset=utf-8"

EXACT_SPIDER_BATCH_BASE_COORDINATOR_SOURCES: Final[tuple[str, ...]] = (
    "package.py",
    "seed.py",
    "wire.py",
)
EXACT_SPIDER_BATCH_FUTURE_COORDINATOR_SOURCES: Final[tuple[str, ...]] = (
    "adapter.py",
    "components.py",
    "experiment.py",
    "guided_search.py",
    "hints.py",
    "inconclusive.py",
    "launch.py",
)
_PRODUCER_PREFIX: Final[bytes] = (
    b"proofgraph.spiders.exact-batch.result-free-seed/1\0"
)


def _fail(message: str) -> None:
    raise ExactSpiderBatchSeedError(message)


def _coordinator_source_filenames(
    additional_source_filenames: tuple[str, ...],
) -> tuple[str, ...]:
    if type(additional_source_filenames) is not tuple:
        _fail("additional coordinator source filenames must be an exact tuple")
    if additional_source_filenames != tuple(sorted(set(additional_source_filenames))):
        _fail(
            "additional coordinator source filenames must be sorted and "
            "duplicate-free"
        )
    reserved_filenames = {
        *EXACT_SPIDER_BATCH_BASE_COORDINATOR_SOURCES,
        *EXACT_SPIDER_BATCH_FUTURE_COORDINATOR_SOURCES,
    }
    for filename in additional_source_filenames:
        if (
            type(filename) is not str
            or not filename
            or not filename.isascii()
            or len(filename.encode("utf-8")) > 128
            or "/" in filename
            or "\\" in filename
            or "\0" in filename
            or not filename.endswith(".py")
            or filename in {".", ".."}
        ):
            _fail(
                "additional coordinator sources must be bounded direct .py "
                "filenames"
            )
        if filename in reserved_filenames:
            _fail("additional coordinator sources must not repeat reserved sources")
    return tuple(
        sorted(
            {
                *EXACT_SPIDER_BATCH_BASE_COORDINATOR_SOURCES,
                *EXACT_SPIDER_BATCH_FUTURE_COORDINATOR_SOURCES,
                *additional_source_filenames,
            }
        )
    )


def exact_spider_batch_coordinator_source_inventory(
    *,
    additional_source_filenames: tuple[str, ...] = (),
) -> tuple[tuple[str, str | None], ...]:
    """Return the full package-local source inventory, including absences.

    Reserved coordinator implementation filenames are always present in the
    inventory.  Their ``None`` marker changes to an exact digest as soon as the
    file exists, so the package/seed/wire-only identity cannot survive the
    implementation handoff.
    """

    source_root = Path(__file__).parent
    identities: list[tuple[str, str | None]] = []
    for filename in _coordinator_source_filenames(additional_source_filenames):
        path = source_root / filename
        if path.is_symlink():
            _fail(f"coordinator derivation source {filename!r} is not a real file")
        if not path.exists():
            identities.append((filename, None))
            continue
        if not path.is_file():
            _fail(f"coordinator derivation source {filename!r} is not a real file")
        try:
            resolved = path.resolve(strict=True)
            if resolved.parent != source_root.resolve(strict=True):
                _fail(f"coordinator derivation source {filename!r} escapes the package")
            metadata = resolved.stat()
            payload = resolved.read_bytes()
        except OSError as exc:
            raise ExactSpiderBatchSeedError(
                f"coordinator derivation source {filename!r} cannot be read"
            ) from exc
        if (
            not payload
            or len(payload) != metadata.st_size
            or len(payload) > 2 * 1024 * 1024
        ):
            _fail(f"coordinator derivation source {filename!r} is outside its bound")
        identities.append((filename, sha256_digest(payload)))
    return tuple(identities)


def exact_spider_batch_coordinator_derivation_identity_digest(
    *,
    additional_source_filenames: tuple[str, ...] = (),
) -> str:
    """Digest the exact coordinator source closure used by this seed.

    The future adapter must expose this same value.  Adding or changing adapter
    derivation code therefore changes the workflow and campaign identity rather
    than silently reusing an old coordinator contract.
    """

    inventory = exact_spider_batch_coordinator_source_inventory(
        additional_source_filenames=additional_source_filenames
    )
    identities = [
        (
            {"path": filename, "present": False}
            if payload_digest is None
            else {
                "path": filename,
                "payload_digest": payload_digest,
                "present": True,
            }
        )
        for filename, payload_digest in inventory
    ]
    return sha256_digest(
        canonical_json_bytes(
            {
                "adapter_id": EXACT_SPIDER_BATCH_ADAPTER_ID,
                "profile": EXACT_SPIDER_BATCH_COORDINATOR_DERIVATION_PROFILE,
                "sources": identities,
            }
        )
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class ExactSpiderBatchSeed:
    """Self-contained unresolved conjunction and every exact input byte."""

    pool: ExactSpiderSelectionPool
    selection: ExactSpiderHashSelection
    manifest: ExactSpiderBatchManifest
    workflow: ExactSpiderBatchWorkflow
    initial_graph: ResearchInitialGraph
    root_statement: Artifact
    root_claim: Claim
    pool_artifact: Artifact
    selection_artifact: Artifact
    manifest_artifact: Artifact
    workflow_artifact: Artifact
    instance_artifacts: tuple[Artifact, ...]
    instance_statements: tuple[Artifact, ...]
    instance_claims: tuple[Claim, ...]
    dependency_edge: EvidenceEdge
    payloads: Mapping[str, bytes]
    additional_coordinator_source_filenames: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if type(self.pool) is not ExactSpiderSelectionPool:
            _fail("seed pool has the wrong type")
        if type(self.selection) is not ExactSpiderHashSelection:
            _fail("seed selection has the wrong type")
        if type(self.manifest) is not ExactSpiderBatchManifest:
            _fail("seed manifest has the wrong type")
        if type(self.workflow) is not ExactSpiderBatchWorkflow:
            _fail("seed workflow has the wrong type")
        self.selection.require_matches(self.pool)
        self.manifest.require_matches(pool=self.pool, selection=self.selection)
        self.workflow.require_matches(self.manifest)
        _coordinator_source_filenames(self.additional_coordinator_source_filenames)
        expected_derivation = exact_spider_batch_coordinator_derivation_identity_digest(
            additional_source_filenames=(
                self.additional_coordinator_source_filenames
            )
        )
        if self.workflow.coordinator_derivation_identity_digest != expected_derivation:
            _fail("seed workflow names another coordinator derivation identity")
        if type(self.initial_graph) is not ResearchInitialGraph:
            _fail("seed initial graph has the wrong type")
        self.initial_graph.require_valid_digest()
        if self.initial_graph.root_question_digest != self.root_claim.claim_digest:
            _fail("seed root claim differs from the initial graph")
        for record, expected_type, label in (
            (self.root_statement, Artifact, "root statement"),
            (self.root_claim, Claim, "root claim"),
            (self.pool_artifact, Artifact, "pool artifact"),
            (self.selection_artifact, Artifact, "selection artifact"),
            (self.manifest_artifact, Artifact, "manifest artifact"),
            (self.workflow_artifact, Artifact, "workflow artifact"),
            (self.dependency_edge, EvidenceEdge, "dependency edge"),
        ):
            if type(record) is not expected_type:
                _fail(f"seed {label} has the wrong type")
            record.require_valid_digest()
        for records, expected_type, label in (
            (self.instance_artifacts, Artifact, "instance artifacts"),
            (self.instance_statements, Artifact, "instance statements"),
            (self.instance_claims, Claim, "instance claims"),
        ):
            if (
                type(records) is not tuple
                or len(records) != 3
                or any(type(record) is not expected_type for record in records)
            ):
                _fail(f"seed {label} must contain exactly three records")
            for record in records:
                record.require_valid_digest()
        if tuple(
            artifact.payload_digest for artifact in self.instance_artifacts
        ) != self.manifest.ordered_instance_payload_digests:
            _fail("seed instance artifact order differs from the manifest")
        if self.dependency_edge.parent_claim_digest != self.root_claim.claim_digest:
            _fail("seed dependency edge targets another root claim")
        if set(self.dependency_edge.child_claim_digests) != {
            claim.claim_digest for claim in self.instance_claims
        }:
            _fail("seed dependency edge does not name all three leaves exactly")
        if not isinstance(self.payloads, Mapping):
            _fail("seed payload inventory must be a mapping")
        frozen_payloads: dict[str, bytes] = {}
        for digest, payload in self.payloads.items():
            if type(digest) is not str or type(payload) is not bytes:
                _fail("seed payload inventory has a wrong key or value type")
            if sha256_digest(payload) != digest:
                _fail("seed payload bytes differ from their content identity")
            frozen_payloads[digest] = payload
        required_payload_digests = {
            self.pool.payload_digest,
            self.selection.payload_digest,
            self.manifest.payload_digest,
            self.workflow.payload_digest,
            self.root_statement.payload_digest,
            *(artifact.payload_digest for artifact in self.instance_artifacts),
            *(artifact.payload_digest for artifact in self.instance_statements),
        }
        if set(frozen_payloads) != required_payload_digests:
            _fail("seed payload inventory is not the exact result-free closure")
        object.__setattr__(self, "payloads", MappingProxyType(frozen_payloads))


def _producer(manifest: ExactSpiderBatchManifest) -> str:
    return sha256_digest(_PRODUCER_PREFIX + manifest.payload_digest.encode("ascii"))


def _root_scope(
    manifest: ExactSpiderBatchManifest,
    workflow: ExactSpiderBatchWorkflow,
) -> ScopeRef:
    scope_payload = {
        "conjunction_profile": EXACT_SPIDER_FINITE_CONJUNCTION_PROFILE,
        "finite_conjunction_size": 3,
        "manifest_payload_digest": manifest.payload_digest,
        "ordered_instance_payload_digests": list(
            manifest.ordered_instance_payload_digests
        ),
        "scope_profile": EXACT_SPIDER_BATCH_ROOT_SCOPE_PROFILE,
        "selection_payload_digest": manifest.selection_payload_digest,
        "selection_pool_payload_digest": manifest.selection_pool_payload_digest,
        "universal_claim": False,
        "workflow_payload_digest": workflow.payload_digest,
    }
    return ScopeRef(
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        normalized_scope_digest=sha256_digest(canonical_json_bytes(scope_payload)),
        scope_payload=scope_payload,
    )


def _instance_scope(instance) -> ScopeRef:  # type intentionally checked by helper
    return ScopeRef(
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        normalized_scope_digest=instance.payload_digest,
        scope_payload=canonical_instance_scope(instance),
    )


def _root_statement_payload(manifest: ExactSpiderBatchManifest) -> bytes:
    digests = manifest.ordered_instance_payload_digests
    return (
        "Exact finite conjunction: each of the following three ordered "
        "SixArmSpiderInstance payloads admits a graceful labeling: "
        f"{digests[0]}, {digests[1]}, {digests[2]}. This statement makes no "
        "claim about any spider outside these exact three instances.\n"
    ).encode("ascii")


def _instance_statement_payload(instance, *, ordinal: int) -> bytes:
    lengths = ",".join(str(length) for length in instance.arm_lengths)
    return (
        f"Exact leaf {ordinal}: the SixArmSpiderInstance with arm lengths "
        f"({lengths}) and payload {instance.payload_digest} admits a graceful "
        "labeling.\n"
    ).encode("ascii")


def _artifact(
    *,
    payload_digest: str,
    kind: str,
    problem_id: str,
    scope: ScopeRef,
    producer: str,
    parents: tuple[str, ...],
    media_type: str,
    source: str,
    manifest_payload_digest: str,
    ordinal: int | None = None,
) -> Artifact:
    provenance: dict[str, object] = {
        "manifest_payload_digest": manifest_payload_digest,
        "seed_profile": EXACT_SPIDER_BATCH_SEED_PROFILE,
        "source": source,
    }
    if ordinal is not None:
        provenance["ordinal"] = ordinal
    return Artifact(
        payload_digest=payload_digest,
        kind=kind,
        problem_version=problem_id,
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        logical_scope=scope,
        producer_attempt=producer,
        parent_artifact_digests=tuple(sorted(parents)),
        declared_trust_requirements={
            "authority_effect": "none",
            "classification": "result-free-research-seed",
        },
        provenance=provenance,
        media_type=media_type,
    ).with_digest()


def prepare_exact_spider_batch_seed(
    *,
    pool: ExactSpiderSelectionPool,
    selection: ExactSpiderHashSelection,
    manifest: ExactSpiderBatchManifest,
    dfs_node_limit: int,
    store: ContentAddressedStore | None = None,
    additional_coordinator_source_filenames: tuple[str, ...] = (),
) -> ExactSpiderBatchSeed:
    """Build and optionally persist the exact unresolved seed.

    This function only regenerates the finite input layer and checks identities.
    It never invokes a graceful-labeling search, a renderer, Lean, or Codex.
    """

    if type(pool) is not ExactSpiderSelectionPool:
        _fail("seed preparation requires an exact selection pool")
    if type(selection) is not ExactSpiderHashSelection:
        _fail("seed preparation requires an exact hash selection")
    if type(manifest) is not ExactSpiderBatchManifest:
        _fail("seed preparation requires an exact batch manifest")
    selection.require_matches(pool)
    manifest.require_matches(pool=pool, selection=selection)
    workflow = ExactSpiderBatchWorkflow.from_manifest(
        manifest,
        dfs_node_limit=dfs_node_limit,
        coordinator_derivation_identity_digest=(
            exact_spider_batch_coordinator_derivation_identity_digest(
                additional_source_filenames=additional_coordinator_source_filenames
            )
        ),
    )
    producer = _producer(manifest)
    root_scope = _root_scope(manifest, workflow)

    pool_artifact = _artifact(
        payload_digest=pool.payload_digest,
        kind=SELECTION_POOL_ARTIFACT_KIND,
        problem_id=manifest.problem_id,
        scope=root_scope,
        producer=producer,
        parents=(),
        media_type=EXACT_SPIDER_SELECTION_POOL_MEDIA_TYPE,
        source="deterministic-exact-edge-layer-generator-commitment",
        manifest_payload_digest=manifest.payload_digest,
    )
    selection_artifact = _artifact(
        payload_digest=selection.payload_digest,
        kind=HASH_SELECTION_ARTIFACT_KIND,
        problem_id=manifest.problem_id,
        scope=root_scope,
        producer=producer,
        parents=(pool_artifact.artifact_digest,),
        media_type=EXACT_SPIDER_HASH_SELECTION_MEDIA_TYPE,
        source="prospective-domain-commit-hash-selection",
        manifest_payload_digest=manifest.payload_digest,
    )
    manifest_artifact = _artifact(
        payload_digest=manifest.payload_digest,
        kind=BATCH_MANIFEST_ARTIFACT_KIND,
        problem_id=manifest.problem_id,
        scope=root_scope,
        producer=producer,
        parents=(selection_artifact.artifact_digest,),
        media_type=EXACT_SPIDER_BATCH_MANIFEST_MEDIA_TYPE,
        source="ordered-exact-three-instance-manifest",
        manifest_payload_digest=manifest.payload_digest,
    )
    workflow_artifact = _artifact(
        payload_digest=workflow.payload_digest,
        kind=BATCH_WORKFLOW_ARTIFACT_KIND,
        problem_id=manifest.problem_id,
        scope=root_scope,
        producer=producer,
        parents=(manifest_artifact.artifact_digest,),
        media_type=EXACT_SPIDER_BATCH_WORKFLOW_MEDIA_TYPE,
        source="prospective-exact-batch-workflow",
        manifest_payload_digest=manifest.payload_digest,
    )

    root_statement_payload = _root_statement_payload(manifest)
    root_statement = _artifact(
        payload_digest=sha256_digest(root_statement_payload),
        kind=STATEMENT_ARTIFACT_KIND,
        problem_id=manifest.problem_id,
        scope=root_scope,
        producer=producer,
        parents=(manifest_artifact.artifact_digest, workflow_artifact.artifact_digest),
        media_type=STATEMENT_MEDIA_TYPE,
        source="exact-finite-conjunction-statement",
        manifest_payload_digest=manifest.payload_digest,
    )
    root_claim = Claim(
        problem_version=manifest.problem_id,
        kind="existence",
        statement_artifact_digest=root_statement.artifact_digest,
        logical_scope=root_scope,
    ).with_digest()

    instance_artifacts: list[Artifact] = []
    instance_statements: list[Artifact] = []
    instance_claims: list[Claim] = []
    payloads: dict[str, bytes] = {
        pool.payload_digest: pool.to_bytes(),
        selection.payload_digest: selection.to_bytes(),
        manifest.payload_digest: manifest.to_bytes(),
        workflow.payload_digest: workflow.to_bytes(),
        root_statement.payload_digest: root_statement_payload,
    }
    for ordinal, instance in enumerate(manifest.instances):
        scope = _instance_scope(instance)
        instance_artifact = _artifact(
            payload_digest=instance.payload_digest,
            kind=INSTANCE_ARTIFACT_KIND,
            problem_id=manifest.problem_id,
            scope=scope,
            producer=producer,
            parents=(manifest_artifact.artifact_digest,),
            media_type=SIX_ARM_SPIDER_INSTANCE_MEDIA_TYPE,
            source="exact-selected-six-arm-spider-instance",
            manifest_payload_digest=manifest.payload_digest,
            ordinal=ordinal,
        )
        statement_payload = _instance_statement_payload(instance, ordinal=ordinal)
        statement = _artifact(
            payload_digest=sha256_digest(statement_payload),
            kind=STATEMENT_ARTIFACT_KIND,
            problem_id=manifest.problem_id,
            scope=scope,
            producer=producer,
            parents=(instance_artifact.artifact_digest,),
            media_type=STATEMENT_MEDIA_TYPE,
            source="exact-instance-existence-statement",
            manifest_payload_digest=manifest.payload_digest,
            ordinal=ordinal,
        )
        claim = Claim(
            problem_version=manifest.problem_id,
            kind="existence",
            statement_artifact_digest=statement.artifact_digest,
            logical_scope=scope,
        ).with_digest()
        instance_artifacts.append(instance_artifact)
        instance_statements.append(statement)
        instance_claims.append(claim)
        payloads[instance.payload_digest] = instance.to_bytes()
        payloads[statement.payload_digest] = statement_payload

    dependency_edge = EvidenceEdge(
        # This merely records the intended finite dependency.  A closing
        # decomposes_into edge is deferred until all three Lean leaves and the
        # assembly have been independently checked.
        kind="depends_on",
        parent_claim_digest=root_claim.claim_digest,
        child_claim_digests=tuple(
            sorted(claim.claim_digest for claim in instance_claims)
        ),
        evidence_artifact_digests=(),
    ).with_digest()
    artifacts = tuple(
        sorted(
            (
                pool_artifact,
                selection_artifact,
                manifest_artifact,
                workflow_artifact,
                root_statement,
                *instance_artifacts,
                *instance_statements,
            ),
            key=lambda artifact: artifact.artifact_digest,
        )
    )
    claims = tuple(
        sorted(
            (root_claim, *instance_claims),
            key=lambda claim: claim.claim_digest,
        )
    )
    initial_graph = ResearchInitialGraph(
        root_question_digest=root_claim.claim_digest,
        artifacts=artifacts,
        claims=claims,
        edges=(dependency_edge,),
        assessments=(),
        opaque_observation_digests=(workflow.payload_digest,),
    ).with_digest()

    seed = ExactSpiderBatchSeed(
        pool=pool,
        selection=selection,
        manifest=manifest,
        workflow=workflow,
        initial_graph=initial_graph,
        root_statement=root_statement,
        root_claim=root_claim,
        pool_artifact=pool_artifact,
        selection_artifact=selection_artifact,
        manifest_artifact=manifest_artifact,
        workflow_artifact=workflow_artifact,
        instance_artifacts=tuple(instance_artifacts),
        instance_statements=tuple(instance_statements),
        instance_claims=tuple(instance_claims),
        dependency_edge=dependency_edge,
        payloads=payloads,
        additional_coordinator_source_filenames=(
            additional_coordinator_source_filenames
        ),
    )
    if store is not None:
        if not isinstance(store, ContentAddressedStore):
            _fail("seed persistence requires a content-addressed store")
        for digest, payload in seed.payloads.items():
            stored = store.put(payload, expected_id=digest)
            if stored != digest or store.get(digest) != payload:
                _fail("content-addressed store changed an exact seed payload")
    return seed


__all__ = [
    "BATCH_MANIFEST_ARTIFACT_KIND",
    "BATCH_WORKFLOW_ARTIFACT_KIND",
    "EXACT_SPIDER_BATCH_ADAPTER_ID",
    "EXACT_SPIDER_BATCH_COORDINATOR_DERIVATION_PROFILE",
    "EXACT_SPIDER_BATCH_BASE_COORDINATOR_SOURCES",
    "EXACT_SPIDER_BATCH_FUTURE_COORDINATOR_SOURCES",
    "EXACT_SPIDER_BATCH_ROOT_SCOPE_PROFILE",
    "EXACT_SPIDER_BATCH_SEED_PROFILE",
    "ExactSpiderBatchSeed",
    "ExactSpiderBatchSeedError",
    "HASH_SELECTION_ARTIFACT_KIND",
    "INSTANCE_ARTIFACT_KIND",
    "SELECTION_POOL_ARTIFACT_KIND",
    "SIX_ARM_SPIDER_INSTANCE_MEDIA_TYPE",
    "STATEMENT_ARTIFACT_KIND",
    "STATEMENT_MEDIA_TYPE",
    "exact_spider_batch_coordinator_derivation_identity_digest",
    "exact_spider_batch_coordinator_source_inventory",
    "prepare_exact_spider_batch_seed",
]
