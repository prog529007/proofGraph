"""Primary checker for the exact CaDiCaL ``S(2^6)`` positive chain.

The checker regenerates every producer-independent byte string and replays
both the SAT assignment and graceful-labeling semantics.  Success is an
authority-free local control result for one known instance only.
"""

from __future__ import annotations

from proofgraph_graphs.models import SimpleGraph
from proofgraph_sat.cadical import (
    OUTCOME_FOUND_ASSIGNMENT,
    parse_cadical_result,
)
from proofgraph_sat.errors import SATSafetyLimitError, SATSchemaError
from proofgraph_sat.models import SATModelCertificate
from proofgraph_sat.sat import verify_sat_model_certificate
from proofgraph_sat.wire import CanonicalJSONLimits, decode_canonical_object, sha256_digest

from .graceful import verify_graceful_labeling
from .graphs import spider_graph
from .models import GracefulLabelingCertificate, SixArmSpiderInstance
from .positive_models import (
    LocallyVerifiedS2X6PositiveFacts,
    MAX_SPIDER_POSITIVE_TOTAL_COMPONENT_BYTES,
    ROLE_ORDER,
    ROLE_SPECS,
    S2X6_ARM_LENGTHS,
    S2X6_RESULT_BYTE_COUNT,
    S2X6_RESULT_DIGEST,
    S2X6_SOLVER_VERTEX_LABELS,
    SpiderPositiveEvidenceManifest,
    SpiderPositivePayloadIdentity,
)
from .sat_encoding import (
    build_graceful_spider_cnf,
    graceful_labeling_from_sat_model,
    verify_graceful_spider_cnf,
)
from .sat_models import GracefulSpiderCNFEncoding


BoundSpiderPositivePayloads = tuple[tuple[str, bytes], ...]


def _precheck_json_payload(payload: bytes, *, role: str) -> None:
    decode_canonical_object(
        payload,
        label=f"positive compound {role} payload",
        limits=CanonicalJSONLimits(
            max_payload_bytes=ROLE_SPECS[role].maximum_bytes,
            max_depth=8,
            max_integer_digits=20,
        ),
    )


def _identity(role: str, payload: bytes) -> SpiderPositivePayloadIdentity:
    if type(payload) is not bytes:
        raise SATSchemaError(f"positive compound payload {role!r} must be exact bytes")
    spec = ROLE_SPECS[role]
    return SpiderPositivePayloadIdentity(
        role=role,
        payload_type=spec.payload_type,
        media_type=spec.media_type,
        profile=spec.profile,
        payload_digest=sha256_digest(payload),
        byte_count=len(payload),
    )


def _require_exact_result(result_payload: bytes) -> None:
    if type(result_payload) is not bytes:
        raise SATSchemaError("CaDiCaL positive result must be exactly bytes")
    if len(result_payload) != S2X6_RESULT_BYTE_COUNT:
        raise SATSchemaError("CaDiCaL positive result is not the exact locked fixture")
    if sha256_digest(result_payload) != S2X6_RESULT_DIGEST:
        raise SATSchemaError("CaDiCaL positive result is not the exact locked fixture")


def assemble_s2x6_cadical_positive_candidate(
    result_payload: bytes,
) -> tuple[bytes, BoundSpiderPositivePayloads]:
    """Build the exact seven-link candidate from the locked solver result.

    Assembly derives the SAT model and labeling; it does not grant them
    authority.  Both are replayed from bytes again by each validator.
    """

    _require_exact_result(result_payload)
    instance = SixArmSpiderInstance(arm_lengths=S2X6_ARM_LENGTHS)
    graph = spider_graph(instance)
    encoding, formula_payload = build_graceful_spider_cnf(instance)
    parsed = parse_cadical_result(formula_payload, result_payload, exit_code=10)
    if parsed.outcome != OUTCOME_FOUND_ASSIGNMENT or parsed.model_certificate is None:
        raise SATSchemaError("locked CaDiCaL control did not contain a SAT model")
    model_payload = parsed.model_certificate.to_bytes()
    labeling = graceful_labeling_from_sat_model(
        instance,
        encoding,
        formula_payload,
        model_payload,
    )
    if labeling.vertex_labels != S2X6_SOLVER_VERTEX_LABELS:
        raise SATSchemaError("locked CaDiCaL control decoded to unexpected labels")

    payloads: BoundSpiderPositivePayloads = (
        ("instance", instance.to_bytes()),
        ("graph", graph.to_bytes()),
        ("encoding_manifest", encoding.to_bytes()),
        ("formula", formula_payload),
        ("solver_result", result_payload),
        ("sat_model", model_payload),
        ("graceful_labeling", labeling.to_bytes()),
    )
    manifest = SpiderPositiveEvidenceManifest(
        components=tuple(_identity(role, payload) for role, payload in payloads)
    )
    return manifest.to_bytes(), payloads


def _bind_payloads(
    manifest: SpiderPositiveEvidenceManifest,
    payloads: BoundSpiderPositivePayloads,
) -> dict[str, bytes]:
    if type(payloads) is not tuple:
        raise SATSchemaError("positive payload bindings must be exactly a tuple")
    if len(payloads) != len(ROLE_ORDER):
        raise SATSchemaError("positive payload bindings must contain seven roles")

    answer: dict[str, bytes] = {}
    total = 0
    for index, expected_role in enumerate(ROLE_ORDER):
        binding = payloads[index]
        if type(binding) is not tuple or len(binding) != 2:
            raise SATSchemaError(
                f"positive payload binding {index} must be an exact pair"
            )
        role, payload = binding
        if type(role) is not str or role != expected_role:
            raise SATSchemaError("positive payload roles/order are invalid")
        if type(payload) is not bytes:
            raise SATSchemaError(f"positive payload {role!r} must be exactly bytes")
        cap = ROLE_SPECS[role].maximum_bytes
        if len(payload) > cap:
            raise SATSafetyLimitError(f"positive payload {role!r} exceeds its cap")
        if len(payload) > MAX_SPIDER_POSITIVE_TOTAL_COMPONENT_BYTES - total:
            raise SATSafetyLimitError("positive payload byte total exceeds cap")
        total += len(payload)
        identity = manifest.components[index]
        if identity.role != role:
            raise SATSchemaError("manifest and external positive roles differ")
        if identity.byte_count != len(payload):
            raise SATSchemaError(f"positive payload {role!r} size is not bound")
        if identity.payload_digest != sha256_digest(payload):
            raise SATSchemaError(f"positive payload {role!r} digest is not bound")
        answer[role] = payload
    return answer


def verify_s2x6_cadical_positive_candidate(
    manifest_payload: bytes,
    payloads: BoundSpiderPositivePayloads,
) -> LocallyVerifiedS2X6PositiveFacts:
    """Replay the complete exact-positive chain without ProofGraph authority."""

    if type(manifest_payload) is not bytes:
        raise SATSchemaError("positive manifest payload must be exactly bytes")
    manifest = SpiderPositiveEvidenceManifest.from_bytes(manifest_payload)
    manifest.__post_init__()
    bound = _bind_payloads(manifest, payloads)

    _precheck_json_payload(bound["instance"], role="instance")
    instance = SixArmSpiderInstance.from_bytes(bound["instance"])
    if (
        instance.arm_lengths != S2X6_ARM_LENGTHS
        or instance.to_bytes() != bound["instance"]
        or instance.payload_digest != manifest.singleton_scope.instance_payload_digest
    ):
        raise SATSchemaError("positive instance is not the exact S(2^6) singleton")

    _precheck_json_payload(bound["graph"], role="graph")
    graph = SimpleGraph.from_bytes(bound["graph"])
    expected_graph = spider_graph(instance)
    if graph != expected_graph or graph.to_bytes() != bound["graph"]:
        raise SATSchemaError("positive graph is not the deterministic S(2^6) graph")

    _precheck_json_payload(bound["encoding_manifest"], role="encoding_manifest")
    encoding = GracefulSpiderCNFEncoding.from_bytes(bound["encoding_manifest"])
    if encoding.to_bytes() != bound["encoding_manifest"]:
        raise SATSchemaError("positive encoding manifest did not round-trip exactly")
    if not verify_graceful_spider_cnf(instance, encoding, bound["formula"]):
        raise SATSchemaError("positive formula is not the exact S(2^6) encoding")
    if encoding.graph_payload_digest != graph.payload_digest:
        raise SATSchemaError("positive encoding is not bound to the exact graph")

    _require_exact_result(bound["solver_result"])
    result = parse_cadical_result(
        bound["formula"],
        bound["solver_result"],
        exit_code=manifest.solver_identity.exit_code,
    )
    if (
        result.outcome != OUTCOME_FOUND_ASSIGNMENT
        or result.exit_code != 10
        or result.formula_payload_digest != encoding.formula_payload_digest
        or result.result_payload_digest != sha256_digest(bound["solver_result"])
        or result.result_byte_count != len(bound["solver_result"])
        or result.model_certificate is None
    ):
        raise SATSchemaError("primary CaDiCaL positive result facts are inconsistent")

    _precheck_json_payload(bound["sat_model"], role="sat_model")
    model = SATModelCertificate.from_bytes(bound["sat_model"])
    if (
        model.to_bytes() != bound["sat_model"]
        or result.model_certificate.to_bytes() != bound["sat_model"]
        or not verify_sat_model_certificate(bound["formula"], bound["sat_model"])
    ):
        raise SATSchemaError("primary SAT model is not the result-derived model")

    decoded = graceful_labeling_from_sat_model(
        instance,
        encoding,
        bound["formula"],
        bound["sat_model"],
    )
    _precheck_json_payload(bound["graceful_labeling"], role="graceful_labeling")
    labeling = GracefulLabelingCertificate.from_bytes(bound["graceful_labeling"])
    if (
        labeling.to_bytes() != bound["graceful_labeling"]
        or decoded.to_bytes() != bound["graceful_labeling"]
        or labeling.vertex_labels != S2X6_SOLVER_VERTEX_LABELS
        or not verify_graceful_labeling(instance, labeling)
    ):
        raise SATSchemaError(
            "primary graceful labeling is not the solver-derived S(2^6) witness"
        )

    identities = {component.role: component for component in manifest.components}
    return LocallyVerifiedS2X6PositiveFacts(
        manifest_payload_digest=sha256_digest(manifest_payload),
        instance_payload_digest=identities["instance"].payload_digest,
        graph_payload_digest=identities["graph"].payload_digest,
        encoding_manifest_payload_digest=identities[
            "encoding_manifest"
        ].payload_digest,
        formula_payload_digest=identities["formula"].payload_digest,
        solver_result_payload_digest=identities["solver_result"].payload_digest,
        sat_model_payload_digest=identities["sat_model"].payload_digest,
        graceful_labeling_payload_digest=identities[
            "graceful_labeling"
        ].payload_digest,
        solver_binary_payload_digest=(
            manifest.solver_identity.solver_binary_payload_digest
        ),
        vertex_labels=labeling.vertex_labels,
    )


__all__ = [
    "BoundSpiderPositivePayloads",
    "assemble_s2x6_cadical_positive_candidate",
    "verify_s2x6_cadical_positive_candidate",
]
