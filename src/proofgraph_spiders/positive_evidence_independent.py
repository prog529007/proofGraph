"""Import-isolated checker for the exact ``S(2^6)`` positive chain.

This route does not import the positive manifest model, primary positive
checker, primary graph/CNF builders, primary SAT evaluator, primary graceful
semantics, or CaDiCaL adapter.  It parses and binds the compound record again,
regenerates the graph and full CNF through independent code, parses the exact
solver assignment, and independently rechecks SAT and gracefulness.

Success is still only a local singleton control and grants no authority.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re
from typing import Any

from proofgraph_sat.errors import SATSafetyLimitError, SATSchemaError
from proofgraph_sat.independent import independent_verify_sat_model_certificate
from proofgraph_sat.models import SATModelCertificate

from .independent import verify_graceful_labeling_independent
from .models import GracefulLabelingCertificate, SixArmSpiderInstance
from .sat_encoding_independent import verify_graceful_spider_cnf_independent
from .sat_models import GracefulSpiderCNFEncoding


_MANIFEST_CAP = 64 * 1024
_INSTANCE_CAP = 4 * 1024
_GRAPH_CAP = 64 * 1024
_ENCODING_CAP = 64 * 1024
_FORMULA_CAP = 16 * 1024 * 1024
_RESULT_CAP = 16 * 1024 * 1024
_MODEL_CAP = 2 * 1024 * 1024
_LABELING_CAP = 64 * 1024
_TOTAL_CAP = (
    _INSTANCE_CAP
    + _GRAPH_CAP
    + _ENCODING_CAP
    + _FORMULA_CAP
    + _RESULT_CAP
    + _MODEL_CAP
    + _LABELING_CAP
)
_JSON_DEPTH_CAP = 8
_JSON_INTEGER_DIGIT_CAP = 20
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")

_INSTANCE_DIGEST = (
    "sha256:f360cf9e02804810febdc2c091a3c472fa0163b0198ba938fc8f1e500fd05423"
)
_RESULT_DIGEST = (
    "sha256:e931ee5848128b416be99f50a9f3f5fd861a5ad810b4253838643954030231e6"
)
_BINARY_DIGEST = (
    "sha256:dee047a017f871d7bc2613f6977852e205d04e96f578ae0a2fa86e5c5d5a3eeb"
)
_MANIFEST_DIGEST = (
    "sha256:860e8c25c5ca7de501c2dd8fa7413d83eef490b7ba54364353ba3f2db2f7af63"
)
_GRAPH_DIGEST = (
    "sha256:eba64b28130eddbb3c0eb6e463f9e6d114254bca685207932867312d3171b23c"
)
_ENCODING_DIGEST = (
    "sha256:10e1561cdca0e1a2ebf1612a6d24927cd705446b98cba2d211bc17979cd9b542"
)
_FORMULA_DIGEST = (
    "sha256:a6aeb037697304fc2f8b1dd9d6893b2cfb969366d35ca1498dae2eeaa4b5b88c"
)
_MODEL_DIGEST = (
    "sha256:ae3e4b88a92b3910dd5dc9dba52660d6cd0c1f576704f7394c0ed7d613106913"
)
_LABELING_DIGEST = (
    "sha256:16f0525e582c273c7c05813b0e5db1eef6a26e2eb856f696b105dde874f99df2"
)
_SOURCE_COMMIT = "c60730422e758ef1cebe7aeddf2dda31c996bf04"
_EXPECTED_ARMS = (2, 2, 2, 2, 2, 2)
_EXPECTED_LABELS = (0, 1, 4, 11, 3, 9, 5, 7, 2, 10, 8, 12, 6)

_ROLE_ORDER = (
    "instance",
    "graph",
    "encoding_manifest",
    "formula",
    "solver_result",
    "sat_model",
    "graceful_labeling",
)
_ROLE_SPECS = {
    "instance": (
        "proofgraph.spiders/SixArmSpiderInstance@1-incubator",
        "application/vnd.proofgraph.six-arm-spider-instance+json",
        "canonical-sorted-six-arm-spider-instance-v1",
        _INSTANCE_CAP,
    ),
    "graph": (
        "proofgraph.spiders/DeterministicSpiderGraph@1-incubator",
        "application/vnd.proofgraph.simple-graph+json",
        "hub-zero-arms-contiguous-outward-graph-v1",
        _GRAPH_CAP,
    ),
    "encoding_manifest": (
        "proofgraph.spiders/GracefulSpiderCNFEncoding@1-incubator",
        "application/vnd.proofgraph.graceful-spider-cnf-encoding+json",
        "graceful-spider-onehot-pairwise-v1",
        _ENCODING_CAP,
    ),
    "formula": (
        "proofgraph.sat/CanonicalDimacsCNF@1-incubator",
        "text/x-dimacs; charset=us-ascii",
        "strict-dimacs-cnf-v1",
        _FORMULA_CAP,
    ),
    "solver_result": (
        "proofgraph.sat/CadicalCompetitionResult@1-incubator",
        "text/x-cadical-result; charset=us-ascii",
        "cadical-3.0.1-strict-complete-model-v1",
        _RESULT_CAP,
    ),
    "sat_model": (
        "proofgraph.sat/SATModelCertificate@1-incubator",
        "application/vnd.proofgraph.sat-model+json",
        "variable-index-ascending-bitstring-v1",
        _MODEL_CAP,
    ),
    "graceful_labeling": (
        "proofgraph.spiders/GracefulLabelingCertificate@1-incubator",
        "application/vnd.proofgraph.graceful-labeling+json",
        "vertex-index-ascending-label-sequence-v1",
        _LABELING_CAP,
    ),
}

_MANIFEST_FIELDS = {
    "authority_profile",
    "authorization_ceiling",
    "candidate_conclusion",
    "components",
    "evidence_polarity",
    "manifest_profile",
    "negative_evidence_authorized",
    "proofgraph_authorized",
    "schema_version",
    "singleton_scope",
    "solver_identity",
    "universal_spider_claim_established",
}
_COMPONENT_FIELDS = {
    "byte_count",
    "media_type",
    "payload_digest",
    "payload_type",
    "profile",
    "role",
}
_SCOPE_FIELDS = {
    "arm_lengths",
    "cardinality",
    "instance_payload_digest",
    "scope_profile",
}
_SOLVER_FIELDS = {
    "exit_code",
    "producer_profile",
    "semantic_status",
    "solver_binary_payload_digest",
    "solver_name",
    "solver_source_commit",
    "solver_version",
}
_INSTANCE_FIELDS = {"arm_lengths", "schema_version", "vertex_encoding"}
_ENCODING_FIELDS = {
    "clause_count",
    "clause_encoding",
    "edge_count",
    "encoding",
    "formula_payload_digest",
    "graph_payload_digest",
    "instance_payload_digest",
    "schema_version",
    "total_literal_count",
    "variable_count",
    "variable_encoding",
    "vertex_count",
}
_MODEL_FIELDS = {
    "assignment_encoding",
    "formula_payload_digest",
    "schema_version",
    "values",
    "variable_count",
}
_LABELING_FIELDS = {
    "graph_payload_digest",
    "instance_payload_digest",
    "schema_version",
    "vertex_labels",
}


@dataclass(frozen=True, slots=True)
class IndependentlyVerifiedS2X6PositiveFacts:
    manifest_payload_digest: str
    instance_payload_digest: str
    graph_payload_digest: str
    encoding_manifest_payload_digest: str
    formula_payload_digest: str
    solver_result_payload_digest: str
    sat_model_payload_digest: str
    graceful_labeling_payload_digest: str
    solver_binary_payload_digest: str
    vertex_labels: tuple[int, ...]
    local_conclusion: str = (
        "locally-verified-exact-s2x6-sat-and-graceful-control-v1"
    )
    authorization_ceiling: str = "exact-s2x6-only"
    negative_evidence_authorized: bool = False
    universal_spider_claim_established: bool = False
    proofgraph_authorized: bool = False

    def __post_init__(self) -> None:
        for field_name in (
            "manifest_payload_digest",
            "instance_payload_digest",
            "graph_payload_digest",
            "encoding_manifest_payload_digest",
            "formula_payload_digest",
            "solver_result_payload_digest",
            "sat_model_payload_digest",
            "graceful_labeling_payload_digest",
            "solver_binary_payload_digest",
        ):
            _digest(getattr(self, field_name), f"independent result {field_name}")
        _same_int_tuple(
            self.vertex_labels,
            _EXPECTED_LABELS,
            "independent result vertex_labels",
        )
        constants = {
            "manifest_payload_digest": _MANIFEST_DIGEST,
            "instance_payload_digest": _INSTANCE_DIGEST,
            "graph_payload_digest": _GRAPH_DIGEST,
            "encoding_manifest_payload_digest": _ENCODING_DIGEST,
            "formula_payload_digest": _FORMULA_DIGEST,
            "solver_result_payload_digest": _RESULT_DIGEST,
            "sat_model_payload_digest": _MODEL_DIGEST,
            "graceful_labeling_payload_digest": _LABELING_DIGEST,
            "solver_binary_payload_digest": _BINARY_DIGEST,
            "local_conclusion": (
                "locally-verified-exact-s2x6-sat-and-graceful-control-v1"
            ),
            "authorization_ceiling": "exact-s2x6-only",
            "negative_evidence_authorized": False,
            "universal_spider_claim_established": False,
            "proofgraph_authorized": False,
        }
        for field_name, expected in constants.items():
            _same(
                getattr(self, field_name),
                expected,
                f"independent result {field_name}",
            )


def _hash(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _keys(value: object, expected: set[str], context: str) -> dict[str, Any]:
    if type(value) is not dict or set(value) != expected:
        raise SATSchemaError(f"{context} has inexact fields")
    if any(type(key) is not str for key in value):
        raise SATSchemaError(f"{context} keys must be exact strings")
    return value


def _same(value: object, expected: object, context: str) -> None:
    if type(value) is not type(expected) or value != expected:
        raise SATSchemaError(f"{context} is unsupported")


def _same_int_tuple(
    value: object, expected: tuple[int, ...], context: str
) -> None:
    if (
        type(value) is not tuple
        or len(value) != len(expected)
        or any(type(item) is not int for item in value)
        or any(item != expected_item for item, expected_item in zip(value, expected))
    ):
        raise SATSchemaError(f"{context} is unsupported")


def _natural(value: object, context: str, *, positive: bool = False) -> int:
    if type(value) is not int or value < (1 if positive else 0):
        qualifier = "positive" if positive else "nonnegative"
        raise SATSchemaError(f"{context} must be an exact {qualifier} integer")
    return value


def _digest(value: object, context: str) -> str:
    if type(value) is not str or _DIGEST.fullmatch(value) is None:
        raise SATSchemaError(f"{context} is not a canonical SHA-256 digest")
    return value


def _scan_depth(text: str, context: str) -> None:
    depth = 0
    quoted = False
    escaped = False
    for character in text:
        if quoted:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                quoted = False
            continue
        if character == '"':
            quoted = True
        elif character in "[{":
            depth += 1
            if depth > _JSON_DEPTH_CAP:
                raise SATSafetyLimitError(f"{context} exceeds JSON depth cap")
        elif character in "]}":
            depth -= 1
            if depth < 0:
                raise SATSchemaError(f"{context} has unbalanced JSON")


def _canonical_json(payload: bytes, cap: int, context: str) -> dict[str, Any]:
    if type(payload) is not bytes:
        raise SATSchemaError(f"{context} must be exactly bytes")
    if len(payload) > cap:
        raise SATSafetyLimitError(f"{context} exceeds its byte cap")
    try:
        text = payload.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise SATSchemaError(f"{context} is not strict UTF-8") from exc
    _scan_depth(text, context)

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        answer: dict[str, Any] = {}
        for key, item in items:
            if key in answer:
                raise SATSchemaError(f"{context} repeats JSON key {key!r}")
            answer[key] = item
        return answer

    def integer(token: str) -> int:
        digits = token[1:] if token.startswith("-") else token
        if len(digits) > _JSON_INTEGER_DIGIT_CAP:
            raise SATSafetyLimitError(f"{context} JSON integer exceeds digit cap")
        return int(token)

    def reject(_: str) -> Any:
        raise SATSchemaError(f"{context} forbids floats and non-finite constants")

    try:
        decoded = json.loads(
            text,
            object_pairs_hook=pairs,
            parse_int=integer,
            parse_float=reject,
            parse_constant=reject,
        )
        rendered = json.dumps(
            decoded,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    except (RecursionError, TypeError, ValueError, UnicodeError) as exc:
        if isinstance(exc, (SATSchemaError, SATSafetyLimitError)):
            raise
        raise SATSchemaError(f"{context} is invalid JSON") from exc
    if type(decoded) is not dict or rendered != payload:
        raise SATSchemaError(f"{context} is not one canonical JSON object")
    return decoded


def _check_manifest(value: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    _keys(value, _MANIFEST_FIELDS, "independent positive manifest")
    constants = {
        "schema_version": 1,
        "manifest_profile": "six-arm-graceful-spider-exact-s2x6-positive-chain-v1",
        "authority_profile": "unregistered-authority-inert-incubator-v1",
        "authorization_ceiling": "exact-s2x6-only",
        "candidate_conclusion": (
            "exact-s2x6-cadical-sat-and-graceful-control-candidate-v1"
        ),
        "evidence_polarity": "positive",
        "negative_evidence_authorized": False,
        "universal_spider_claim_established": False,
        "proofgraph_authorized": False,
    }
    for key, expected in constants.items():
        _same(value[key], expected, f"positive manifest {key}")

    scope = _keys(value["singleton_scope"], _SCOPE_FIELDS, "positive singleton scope")
    scope_constants = {
        "arm_lengths": [2, 2, 2, 2, 2, 2],
        "cardinality": 1,
        "instance_payload_digest": _INSTANCE_DIGEST,
        "scope_profile": "exact-s2x6-singleton-positive-control-v1",
    }
    for key, expected in scope_constants.items():
        _same(scope[key], expected, f"positive singleton scope {key}")

    solver = _keys(value["solver_identity"], _SOLVER_FIELDS, "positive solver identity")
    solver_constants = {
        "exit_code": 10,
        "producer_profile": "cadical-3.0.1-strict-complete-model-v1",
        "semantic_status": "SATISFIABLE",
        "solver_binary_payload_digest": _BINARY_DIGEST,
        "solver_name": "CaDiCaL",
        "solver_source_commit": _SOURCE_COMMIT,
        "solver_version": "3.0.1",
    }
    for key, expected in solver_constants.items():
        _same(solver[key], expected, f"positive solver identity {key}")

    raw_components = value["components"]
    if type(raw_components) is not list or len(raw_components) != len(_ROLE_ORDER):
        raise SATSchemaError("positive manifest must bind exactly seven components")
    components: list[dict[str, Any]] = []
    total = 0
    for index, expected_role in enumerate(_ROLE_ORDER):
        component = _keys(
            raw_components[index], _COMPONENT_FIELDS, f"positive component {index}"
        )
        _same(component["role"], expected_role, f"positive component {index} role")
        expected_type, expected_media, expected_profile, byte_cap = _ROLE_SPECS[
            expected_role
        ]
        _same(component["payload_type"], expected_type, f"{expected_role} type")
        _same(component["media_type"], expected_media, f"{expected_role} media")
        _same(component["profile"], expected_profile, f"{expected_role} profile")
        _digest(component["payload_digest"], f"{expected_role} digest")
        size = _natural(component["byte_count"], f"{expected_role} size", positive=True)
        if size > byte_cap:
            raise SATSafetyLimitError(f"{expected_role} manifest size exceeds cap")
        if size > _TOTAL_CAP - total:
            raise SATSafetyLimitError("positive manifest component total exceeds cap")
        total += size
        components.append(component)
    if components[0]["payload_digest"] != _INSTANCE_DIGEST:
        raise SATSchemaError("positive instance role exceeds its singleton scope")
    return components, solver


def _bind(
    components: list[dict[str, Any]], payloads: tuple[tuple[str, bytes], ...]
) -> dict[str, bytes]:
    if type(payloads) is not tuple or len(payloads) != len(_ROLE_ORDER):
        raise SATSchemaError("independent positive bindings need seven roles")
    answer: dict[str, bytes] = {}
    total = 0
    for index, expected_role in enumerate(_ROLE_ORDER):
        binding = payloads[index]
        if type(binding) is not tuple or len(binding) != 2:
            raise SATSchemaError("independent positive binding shape is invalid")
        role, payload = binding
        if type(role) is not str or role != expected_role:
            raise SATSchemaError("independent positive roles/order are invalid")
        if type(payload) is not bytes:
            raise SATSchemaError(f"independent positive {role} must be exact bytes")
        cap = _ROLE_SPECS[role][3]
        if len(payload) > cap:
            raise SATSafetyLimitError(f"independent positive {role} exceeds cap")
        if len(payload) > _TOTAL_CAP - total:
            raise SATSafetyLimitError("independent positive payload total exceeds cap")
        total += len(payload)
        identity = components[index]
        if (
            identity["byte_count"] != len(payload)
            or identity["payload_digest"] != _hash(payload)
        ):
            raise SATSchemaError(f"independent positive {role} identity differs")
        answer[role] = payload
    return answer


def _parse_instance(payload: bytes) -> SixArmSpiderInstance:
    value = _canonical_json(payload, _INSTANCE_CAP, "independent positive instance")
    _keys(value, _INSTANCE_FIELDS, "independent positive instance")
    _same(value["schema_version"], 1, "positive instance schema")
    _same(
        value["vertex_encoding"],
        "hub-zero-arms-contiguous-outward-v1",
        "positive instance vertex encoding",
    )
    _same(value["arm_lengths"], [2, 2, 2, 2, 2, 2], "positive instance arms")
    if _hash(payload) != _INSTANCE_DIGEST:
        raise SATSchemaError("positive instance identity is not exact S(2^6)")
    return SixArmSpiderInstance(arm_lengths=_EXPECTED_ARMS)


def _independent_graph_bytes() -> bytes:
    edges: list[list[int]] = []
    next_vertex = 1
    for length in _EXPECTED_ARMS:
        previous = 0
        for _ in range(length):
            current = next_vertex
            next_vertex += 1
            edges.append([previous, current])
            previous = current
    return json.dumps(
        {"edges": sorted(edges), "schema_version": 1, "vertex_count": 13},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("ascii")


def _parse_encoding(payload: bytes) -> GracefulSpiderCNFEncoding:
    value = _canonical_json(
        payload, _ENCODING_CAP, "independent positive encoding manifest"
    )
    _keys(value, _ENCODING_FIELDS, "independent positive encoding manifest")
    constants = {
        "schema_version": 1,
        "encoding": "graceful-spider-onehot-pairwise-v1",
        "variable_encoding": "vertex-major-label-then-edge-major-difference-v1",
        "clause_encoding": (
            "vertex-label-difference-exactly-one-then-edge-label-link-v1"
        ),
        "vertex_count": 13,
        "edge_count": 12,
        "variable_count": 313,
        "clause_count": 5690,
        "total_literal_count": 13778,
    }
    for key, expected in constants.items():
        _same(value[key], expected, f"positive encoding {key}")
    for key in (
        "instance_payload_digest",
        "graph_payload_digest",
        "formula_payload_digest",
    ):
        _digest(value[key], f"positive encoding {key}")
    return GracefulSpiderCNFEncoding.from_dict(value)


def _canonical_literal(token: bytes, expected_variable: int) -> str:
    negative = token.startswith(b"-")
    magnitude = token[1:] if negative else token
    if (
        not magnitude
        or any(byte < 48 or byte > 57 for byte in magnitude)
        or magnitude == b"0"
        or (len(magnitude) > 1 and magnitude.startswith(b"0"))
    ):
        raise SATSchemaError("independent positive result literal is noncanonical")
    if int(magnitude) != expected_variable:
        raise SATSchemaError("independent positive result variables are not ascending")
    return "0" if negative else "1"


def _parse_exact_result(payload: bytes) -> str:
    if type(payload) is not bytes:
        raise SATSchemaError("independent positive result must be exact bytes")
    if len(payload) != 1488 or _hash(payload) != _RESULT_DIGEST:
        raise SATSchemaError("independent positive result is not the locked fixture")
    if (
        not payload.endswith(b"\n")
        or payload.endswith(b"\n\n")
        or b"\r" in payload
        or b"\t" in payload
        or b"\x00" in payload
        or any(byte > 0x7F for byte in payload)
    ):
        raise SATSchemaError("independent positive result wire syntax is invalid")
    lines = payload[:-1].split(b"\n")
    if not lines or lines[0] != b"s SATISFIABLE":
        raise SATSchemaError("independent positive result lacks exact SAT marker")
    tokens: list[bytes] = []
    for line in lines[1:]:
        if (
            not line.startswith(b"v ")
            or line.startswith(b"v  ")
            or line.endswith(b" ")
            or b"  " in line
        ):
            raise SATSchemaError("independent positive result model spacing is invalid")
        row = line[2:].split(b" ")
        if len(row) > 314 - len(tokens):
            raise SATSchemaError("independent positive result has too many tokens")
        tokens.extend(row)
    if len(tokens) != 314 or tokens[-1] != b"0" or b"0" in tokens[:-1]:
        raise SATSchemaError("independent positive result assignment is incomplete")
    return "".join(
        _canonical_literal(token, variable)
        for variable, token in enumerate(tokens[:-1], start=1)
    )


def _parse_model(payload: bytes, *, formula_digest: str, result_bits: str) -> SATModelCertificate:
    value = _canonical_json(payload, _MODEL_CAP, "independent positive SAT model")
    _keys(value, _MODEL_FIELDS, "independent positive SAT model")
    constants = {
        "schema_version": 1,
        "assignment_encoding": "variable-index-ascending-bitstring-v1",
        "formula_payload_digest": formula_digest,
        "variable_count": 313,
        "values": result_bits,
    }
    for key, expected in constants.items():
        _same(value[key], expected, f"positive SAT model {key}")
    return SATModelCertificate.from_dict(value)


def _decode_vertex_labels(bits: str) -> tuple[int, ...]:
    labels: list[int] = []
    vertex_count = 13
    for vertex in range(vertex_count):
        selected = tuple(
            label
            for label in range(vertex_count)
            if bits[vertex * vertex_count + label] == "1"
        )
        if len(selected) != 1:
            raise SATSchemaError("independent model does not select one vertex label")
        labels.append(selected[0])
    return tuple(labels)


def _parse_labeling(
    payload: bytes,
    *,
    instance_digest: str,
    graph_digest: str,
    decoded_labels: tuple[int, ...],
) -> GracefulLabelingCertificate:
    value = _canonical_json(
        payload, _LABELING_CAP, "independent positive graceful labeling"
    )
    _keys(value, _LABELING_FIELDS, "independent positive graceful labeling")
    constants = {
        "schema_version": 1,
        "instance_payload_digest": instance_digest,
        "graph_payload_digest": graph_digest,
        "vertex_labels": list(decoded_labels),
    }
    for key, expected in constants.items():
        _same(value[key], expected, f"positive graceful labeling {key}")
    return GracefulLabelingCertificate.from_dict(value)


def verify_s2x6_cadical_positive_candidate_independent(
    manifest_payload: bytes,
    payloads: tuple[tuple[str, bytes], ...],
) -> IndependentlyVerifiedS2X6PositiveFacts:
    """Independently replay all seven links of the exact positive control."""

    manifest = _canonical_json(
        manifest_payload, _MANIFEST_CAP, "independent positive manifest"
    )
    components, solver = _check_manifest(manifest)
    bound = _bind(components, payloads)

    instance = _parse_instance(bound["instance"])
    expected_graph = _independent_graph_bytes()
    _canonical_json(bound["graph"], _GRAPH_CAP, "independent positive graph")
    if bound["graph"] != expected_graph:
        raise SATSchemaError("independent positive graph regeneration differs")

    encoding = _parse_encoding(bound["encoding_manifest"])
    if (
        encoding.instance_payload_digest != _hash(bound["instance"])
        or encoding.graph_payload_digest != _hash(bound["graph"])
        or encoding.formula_payload_digest != _hash(bound["formula"])
        or not verify_graceful_spider_cnf_independent(
            instance, encoding, bound["formula"]
        )
    ):
        raise SATSchemaError("independent positive CNF regeneration differs")

    result_bits = _parse_exact_result(bound["solver_result"])
    model = _parse_model(
        bound["sat_model"],
        formula_digest=_hash(bound["formula"]),
        result_bits=result_bits,
    )
    if (
        model.to_bytes() != bound["sat_model"]
        or not independent_verify_sat_model_certificate(
            bound["formula"], bound["sat_model"]
        )
    ):
        raise SATSchemaError("independent positive SAT replay rejected the model")

    decoded_labels = _decode_vertex_labels(result_bits)
    if decoded_labels != _EXPECTED_LABELS:
        raise SATSchemaError("independent solver-derived labels are unexpected")
    labeling = _parse_labeling(
        bound["graceful_labeling"],
        instance_digest=_hash(bound["instance"]),
        graph_digest=_hash(bound["graph"]),
        decoded_labels=decoded_labels,
    )
    if (
        labeling.to_bytes() != bound["graceful_labeling"]
        or not verify_graceful_labeling_independent(instance, labeling)
    ):
        raise SATSchemaError(
            "independent graceful replay rejected the solver-derived labeling"
        )

    identities = {component["role"]: component for component in components}
    return IndependentlyVerifiedS2X6PositiveFacts(
        manifest_payload_digest=_hash(manifest_payload),
        instance_payload_digest=identities["instance"]["payload_digest"],
        graph_payload_digest=identities["graph"]["payload_digest"],
        encoding_manifest_payload_digest=identities[
            "encoding_manifest"
        ]["payload_digest"],
        formula_payload_digest=identities["formula"]["payload_digest"],
        solver_result_payload_digest=identities[
            "solver_result"
        ]["payload_digest"],
        sat_model_payload_digest=identities["sat_model"]["payload_digest"],
        graceful_labeling_payload_digest=identities[
            "graceful_labeling"
        ]["payload_digest"],
        solver_binary_payload_digest=solver["solver_binary_payload_digest"],
        vertex_labels=labeling.vertex_labels,
    )


__all__ = [
    "IndependentlyVerifiedS2X6PositiveFacts",
    "verify_s2x6_cadical_positive_candidate_independent",
]
