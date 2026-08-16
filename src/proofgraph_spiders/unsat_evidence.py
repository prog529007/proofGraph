"""Primary compound checker for one exact graceful-spider CNF/LRAT pair.

This module is an unregistered, authority-inert incubator.  Successful return
means only that the five bound byte strings agree, the formula is the exact
deterministic encoding of the bound singleton instance, and the primary local
strict LRAT replay derives an empty clause.  It does not close or even create
a ProofGraph claim.
"""

from __future__ import annotations

from proofgraph_graphs.errors import GraphSchemaError
from proofgraph_graphs.models import SimpleGraph
from proofgraph_sat.errors import SATSafetyLimitError, SATSchemaError
from proofgraph_sat.lrat import LRATReplayResult, replay_lrat
from proofgraph_sat.lrat_models import LRAT_WIRE_PROFILE
from proofgraph_sat.wire import (
    CanonicalJSONLimits,
    decode_canonical_object,
    sha256_digest,
)

from .graphs import spider_graph
from .models import SixArmSpiderInstance
from .sat_encoding import build_graceful_spider_cnf, verify_graceful_spider_cnf
from .sat_models import GracefulSpiderCNFEncoding
from .unsat_models import (
    ClaimedLRATUnsatFacts,
    LocallyVerifiedSpiderCNFUnsatFacts,
    MAX_SPIDER_UNSAT_TOTAL_COMPONENT_BYTES,
    ROLE_ORDER,
    ROLE_SPECS,
    SpiderRootUniversalScope,
    SpiderSingletonInstanceScope,
    SpiderUnsatEvidenceManifest,
    SpiderUnsatPayloadIdentity,
)


BoundSpiderUnsatPayloads = tuple[tuple[str, bytes], ...]


def _precheck_json_payload(payload: bytes, *, role: str) -> None:
    """Bound nesting before the older frozen graph JSON decoders run."""

    decode_canonical_object(
        payload,
        label=f"compound {role} payload",
        limits=CanonicalJSONLimits(
            max_payload_bytes=ROLE_SPECS[role].maximum_bytes,
            max_depth=8,
            max_integer_digits=20,
        ),
    )


def _identity(role: str, payload: bytes) -> SpiderUnsatPayloadIdentity:
    if type(payload) is not bytes:
        raise SATSchemaError(f"compound payload {role!r} must be exactly bytes")
    spec = ROLE_SPECS[role]
    return SpiderUnsatPayloadIdentity(
        role=role,
        payload_type=spec.payload_type,
        media_type=spec.media_type,
        profile=spec.profile,
        payload_digest=sha256_digest(payload),
        byte_count=len(payload),
    )


def assemble_untrusted_spider_unsat_candidate(
    instance: SixArmSpiderInstance,
    normalized_lrat_payload: bytes,
    claimed_lrat_facts: ClaimedLRATUnsatFacts,
) -> tuple[bytes, BoundSpiderUnsatPayloads]:
    """Assemble canonical candidate bytes without asserting that LRAT is valid.

    Keeping assembly separate from verification is intentional: a solver may
    emit an invalid candidate, and that candidate must remain representable so
    both validators can reject it.  The exact spider graph and formula are
    always regenerated here; callers cannot substitute a strengthened CNF.
    """

    if type(instance) is not SixArmSpiderInstance:
        raise GraphSchemaError(
            "compound UNSAT assembly requires an exact SixArmSpiderInstance"
        )
    instance.__post_init__()
    if type(normalized_lrat_payload) is not bytes:
        raise SATSchemaError("normalized LRAT candidate must be exactly bytes")
    if len(normalized_lrat_payload) > ROLE_SPECS["normalized_lrat"].maximum_bytes:
        raise SATSafetyLimitError("normalized LRAT candidate exceeds compound cap")
    if type(claimed_lrat_facts) is not ClaimedLRATUnsatFacts:
        raise SATSchemaError("claimed LRAT facts have the wrong exact type")
    claimed_lrat_facts.__post_init__()

    graph_payload = spider_graph(instance).to_bytes()
    encoding, formula_payload = build_graceful_spider_cnf(instance)
    if (
        claimed_lrat_facts.formula_variable_count != encoding.variable_count
        or claimed_lrat_facts.formula_clause_count != encoding.clause_count
    ):
        raise SATSchemaError(
            "claimed LRAT formula counts do not match the exact spider encoding"
        )
    payloads: BoundSpiderUnsatPayloads = (
        ("instance", instance.to_bytes()),
        ("graph", graph_payload),
        ("encoding_manifest", encoding.to_bytes()),
        ("formula", formula_payload),
        ("normalized_lrat", normalized_lrat_payload),
    )
    components = tuple(_identity(role, payload) for role, payload in payloads)
    manifest = SpiderUnsatEvidenceManifest(
        components=components,
        singleton_scope=SpiderSingletonInstanceScope(
            instance_payload_digest=components[0].payload_digest
        ),
        claimed_lrat_facts=claimed_lrat_facts,
        root_scope=SpiderRootUniversalScope(),
    )
    return manifest.to_bytes(), payloads


def _bind_payloads(
    manifest: SpiderUnsatEvidenceManifest,
    payloads: BoundSpiderUnsatPayloads,
) -> dict[str, bytes]:
    if type(payloads) is not tuple:
        raise SATSchemaError("compound payload bindings must be exactly a tuple")
    if len(payloads) != len(ROLE_ORDER):
        raise SATSchemaError("compound payload bindings must contain exactly five roles")

    checked: list[tuple[str, bytes]] = []
    total = 0
    for index, binding in enumerate(payloads):
        if type(binding) is not tuple or len(binding) != 2:
            raise SATSchemaError(
                f"compound payload binding {index} must be an exact two-item tuple"
            )
        role, payload = binding
        if type(role) is not str or role != ROLE_ORDER[index]:
            raise SATSchemaError(
                "compound payload bindings must exactly follow required role order"
            )
        if type(payload) is not bytes:
            raise SATSchemaError(f"compound payload {role!r} must be exactly bytes")
        role_cap = ROLE_SPECS[role].maximum_bytes
        if len(payload) > role_cap:
            raise SATSafetyLimitError(
                f"compound payload {role!r} exceeds its byte cap"
            )
        if len(payload) > MAX_SPIDER_UNSAT_TOTAL_COMPONENT_BYTES - total:
            raise SATSafetyLimitError("compound payload byte total exceeds cap")
        total += len(payload)
        identity = manifest.components[index]
        if identity.role != role:
            raise SATSchemaError("manifest and external payload roles differ")
        if identity.byte_count != len(payload):
            raise SATSchemaError(f"compound payload {role!r} size is not bound")
        if identity.payload_digest != sha256_digest(payload):
            raise SATSchemaError(f"compound payload {role!r} digest is not bound")
        checked.append((role, payload))
    return dict(checked)


def _require_replay_facts(
    claimed: ClaimedLRATUnsatFacts,
    replayed: LRATReplayResult,
    *,
    formula_payload: bytes,
    proof_payload: bytes,
) -> None:
    if replayed.formula_payload_digest != sha256_digest(formula_payload):
        raise SATSchemaError("primary replay formula identity is inconsistent")
    if replayed.proof_payload_digest != sha256_digest(proof_payload):
        raise SATSchemaError("primary replay proof identity is inconsistent")
    if replayed.proof_byte_count != len(proof_payload):
        raise SATSchemaError("primary replay proof size is inconsistent")
    if replayed.proof_format != LRAT_WIRE_PROFILE:
        raise SATSchemaError("primary replay proof profile is inconsistent")
    comparisons = {
        "formula_variable_count": replayed.formula_variable_count,
        "formula_clause_count": replayed.formula_clause_count,
        "proof_step_count": replayed.proof_step_count,
        "addition_count": replayed.addition_count,
        "deletion_count": replayed.deletion_count,
        "final_empty_clause_id": replayed.final_empty_clause_id,
    }
    for field_name, actual in comparisons.items():
        if getattr(claimed, field_name) != actual:
            raise SATSchemaError(
                f"claimed LRAT fact {field_name!r} differs from primary replay"
            )


def verify_spider_unsat_candidate(
    manifest_payload: bytes,
    payloads: BoundSpiderUnsatPayloads,
) -> LocallyVerifiedSpiderCNFUnsatFacts:
    """Locally verify one exact-instance CNF UNSAT candidate, without authority."""

    if type(manifest_payload) is not bytes:
        raise SATSchemaError("compound manifest payload must be exactly bytes")
    manifest = SpiderUnsatEvidenceManifest.from_bytes(manifest_payload)
    manifest.__post_init__()
    bound = _bind_payloads(manifest, payloads)

    _precheck_json_payload(bound["instance"], role="instance")
    instance = SixArmSpiderInstance.from_bytes(bound["instance"])
    if instance.to_bytes() != bound["instance"]:
        raise SATSchemaError("instance payload did not round-trip exactly")
    if instance.payload_digest != manifest.singleton_scope.instance_payload_digest:
        raise SATSchemaError("singleton scope is not the parsed instance")

    _precheck_json_payload(bound["graph"], role="graph")
    graph = SimpleGraph.from_bytes(bound["graph"])
    expected_graph = spider_graph(instance)
    if graph != expected_graph or graph.to_bytes() != bound["graph"]:
        raise SATSchemaError("graph is not the exact deterministic instance graph")

    _precheck_json_payload(bound["encoding_manifest"], role="encoding_manifest")
    encoding = GracefulSpiderCNFEncoding.from_bytes(bound["encoding_manifest"])
    if encoding.to_bytes() != bound["encoding_manifest"]:
        raise SATSchemaError("encoding manifest did not round-trip exactly")
    if not verify_graceful_spider_cnf(instance, encoding, bound["formula"]):
        raise SATSchemaError("formula is not the exact bound spider encoding")
    if encoding.graph_payload_digest != graph.payload_digest:
        raise SATSchemaError("encoding manifest is not bound to the exact graph")

    replayed = replay_lrat(bound["formula"], bound["normalized_lrat"])
    _require_replay_facts(
        manifest.claimed_lrat_facts,
        replayed,
        formula_payload=bound["formula"],
        proof_payload=bound["normalized_lrat"],
    )

    identities = {component.role: component for component in manifest.components}
    return LocallyVerifiedSpiderCNFUnsatFacts(
        manifest_payload_digest=sha256_digest(manifest_payload),
        instance_payload_digest=identities["instance"].payload_digest,
        graph_payload_digest=identities["graph"].payload_digest,
        encoding_manifest_payload_digest=identities[
            "encoding_manifest"
        ].payload_digest,
        formula_payload_digest=replayed.formula_payload_digest,
        proof_payload_digest=replayed.proof_payload_digest,
        formula_variable_count=replayed.formula_variable_count,
        formula_clause_count=replayed.formula_clause_count,
        proof_step_count=replayed.proof_step_count,
        addition_count=replayed.addition_count,
        deletion_count=replayed.deletion_count,
        final_empty_clause_id=replayed.final_empty_clause_id,
    )


__all__ = [
    "BoundSpiderUnsatPayloads",
    "assemble_untrusted_spider_unsat_candidate",
    "verify_spider_unsat_candidate",
]
