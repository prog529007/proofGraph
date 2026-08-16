"""Independent compound checker for exact graceful-spider UNSAT candidates.

This route intentionally does not import the primary compound schema/parser,
primary graph builder, primary spider CNF generator, primary DIMACS parser, or
primary LRAT checker.  It separately parses the manifest and JSON payloads,
reconstructs the deterministic graph, invokes the separately implemented CNF
byte regenerator, and uses the independent strict LRAT replay.

Success remains an unregistered local fact about one exact CNF.  It does not
grant ProofGraph authority or establish the provisional universal root claim.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re
from typing import Any

from proofgraph_sat.errors import SATSafetyLimitError, SATSchemaError
from proofgraph_sat.lrat_independent import (
    IndependentLRATReplayResult,
    independent_replay_lrat,
)

from .models import SixArmSpiderInstance
from .sat_encoding_independent import verify_graceful_spider_cnf_independent
from .sat_models import GracefulSpiderCNFEncoding


_MANIFEST_CAP = 64 * 1024
_INSTANCE_CAP = 4 * 1024
_GRAPH_CAP = 64 * 1024
_ENCODING_CAP = 64 * 1024
_FORMULA_CAP = 16 * 1024 * 1024
_PROOF_CAP = 16 * 1024 * 1024
_TOTAL_CAP = _INSTANCE_CAP + _GRAPH_CAP + _ENCODING_CAP + _FORMULA_CAP + _PROOF_CAP
_JSON_DEPTH_CAP = 8
_JSON_INTEGER_DIGIT_CAP = 20
_EDGE_CAP = 32
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")

_ROLE_ORDER = (
    "instance",
    "graph",
    "encoding_manifest",
    "formula",
    "normalized_lrat",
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
    "normalized_lrat": (
        "proofgraph.sat/LRATProofTrace@1-incubator",
        "text/x-lrat; charset=us-ascii",
        "dense-full-lrat-text-v1",
        _PROOF_CAP,
    ),
}

_MANIFEST_FIELDS = {
    "authority_profile",
    "candidate_conclusion",
    "claimed_lrat_facts",
    "components",
    "evidence_polarity",
    "manifest_profile",
    "proofgraph_authorized",
    "root_claim_established",
    "root_relation",
    "root_scope",
    "schema_version",
    "singleton_scope",
}
_COMPONENT_FIELDS = {
    "byte_count",
    "media_type",
    "payload_digest",
    "payload_type",
    "profile",
    "role",
}
_ROOT_FIELDS = {
    "arm_count",
    "arm_order",
    "minimum_arm_length",
    "quantifier",
    "scope_profile",
    "statement_profile",
}
_SINGLETON_FIELDS = {
    "cardinality",
    "instance_payload_digest",
    "quantifier",
    "scope_profile",
}
_FACT_FIELDS = {
    "addition_count",
    "deletion_count",
    "final_empty_clause_id",
    "formula_clause_count",
    "formula_variable_count",
    "initial_clause_ids",
    "proof_step_count",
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


@dataclass(frozen=True, slots=True)
class IndependentlyVerifiedSpiderCNFUnsatFacts:
    manifest_payload_digest: str
    instance_payload_digest: str
    graph_payload_digest: str
    encoding_manifest_payload_digest: str
    formula_payload_digest: str
    proof_payload_digest: str
    formula_variable_count: int
    formula_clause_count: int
    proof_step_count: int
    addition_count: int
    deletion_count: int
    final_empty_clause_id: int
    local_conclusion: str = "locally-verified-exact-instance-cnf-unsat-v1"
    proofgraph_authorized: bool = False
    root_claim_established: bool = False

    def __post_init__(self) -> None:
        for field_name in (
            "manifest_payload_digest",
            "instance_payload_digest",
            "graph_payload_digest",
            "encoding_manifest_payload_digest",
            "formula_payload_digest",
            "proof_payload_digest",
        ):
            _digest(getattr(self, field_name), f"independent result {field_name}")
        caps = {
            "formula_variable_count": 1_000_000,
            "formula_clause_count": 1_000_000,
            "proof_step_count": 1_000_000,
            "addition_count": 1_000_000,
            "deletion_count": 1_000_000,
            "final_empty_clause_id": 2_000_000,
        }
        for field_name, maximum in caps.items():
            value = _natural(
                getattr(self, field_name),
                f"independent result {field_name}",
                positive=field_name == "final_empty_clause_id",
            )
            if value > maximum:
                raise SATSafetyLimitError(
                    f"independent result {field_name} exceeds cap"
                )
        if self.addition_count < 1:
            raise SATSchemaError("independent result requires an addition")
        if self.proof_step_count != self.addition_count + self.deletion_count:
            raise SATSchemaError("independent result step accounting is inconsistent")
        if self.final_empty_clause_id != self.formula_clause_count + self.addition_count:
            raise SATSchemaError("independent result final id is not dense")
        _same(
            self.local_conclusion,
            "locally-verified-exact-instance-cnf-unsat-v1",
            "independent result conclusion",
        )
        _same(
            self.proofgraph_authorized,
            False,
            "independent result ProofGraph authority",
        )
        _same(
            self.root_claim_established,
            False,
            "independent result root status",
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
    _keys(value, _MANIFEST_FIELDS, "independent compound manifest")
    _same(value["schema_version"], 1, "manifest schema_version")
    constants = {
        "manifest_profile": "six-arm-graceful-spider-compound-unsat-candidate-v1",
        "authority_profile": "unregistered-authority-inert-incubator-v1",
        "candidate_conclusion": "exact-instance-cnf-unsat-candidate-v1",
        "evidence_polarity": "negative",
        "root_relation": "singleton-counterexample-candidate-for-universal-refutation-v1",
        "proofgraph_authorized": False,
        "root_claim_established": False,
    }
    for key, expected in constants.items():
        _same(value[key], expected, f"manifest {key}")

    root = _keys(value["root_scope"], _ROOT_FIELDS, "root scope")
    root_expected = {
        "arm_count": 6,
        "arm_order": "nondecreasing",
        "minimum_arm_length": 2,
        "quantifier": "forall",
        "scope_profile": "all-sorted-six-nontrivial-arm-spiders-v1",
        "statement_profile": "every-instance-admits-a-graceful-labeling-v1",
    }
    for key, expected in root_expected.items():
        _same(root[key], expected, f"root scope {key}")

    singleton = _keys(
        value["singleton_scope"], _SINGLETON_FIELDS, "singleton scope"
    )
    singleton_expected = {
        "cardinality": 1,
        "quantifier": "exists",
        "scope_profile": "one-canonical-six-arm-spider-instance-v1",
    }
    for key, expected in singleton_expected.items():
        _same(singleton[key], expected, f"singleton scope {key}")
    _digest(singleton["instance_payload_digest"], "singleton instance digest")

    raw_components = value["components"]
    if type(raw_components) is not list or len(raw_components) != len(_ROLE_ORDER):
        raise SATSchemaError("manifest must bind exactly five components")
    components: list[dict[str, Any]] = []
    total = 0
    for index, expected_role in enumerate(_ROLE_ORDER):
        component = _keys(
            raw_components[index], _COMPONENT_FIELDS, f"component {index}"
        )
        _same(component["role"], expected_role, f"component {index} role")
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
            raise SATSafetyLimitError("manifest component size total exceeds cap")
        total += size
        components.append(component)
    if singleton["instance_payload_digest"] != components[0]["payload_digest"]:
        raise SATSchemaError("singleton scope does not bind the instance role")

    facts = _keys(value["claimed_lrat_facts"], _FACT_FIELDS, "claimed LRAT facts")
    capped_facts = {
        "formula_variable_count": 1_000_000,
        "formula_clause_count": 1_000_000,
        "proof_step_count": 1_000_000,
        "addition_count": 1_000_000,
        "deletion_count": 1_000_000,
        "final_empty_clause_id": 2_000_000,
    }
    for key, maximum in capped_facts.items():
        number = _natural(
            facts[key],
            f"claimed LRAT {key}",
            positive=key == "final_empty_clause_id",
        )
        if number > maximum:
            raise SATSafetyLimitError(f"claimed LRAT {key} exceeds cap")
    _same(
        facts["initial_clause_ids"],
        "dimacs-line-order-one-based-v1",
        "claimed LRAT initial id profile",
    )
    if facts["proof_step_count"] != facts["addition_count"] + facts["deletion_count"]:
        raise SATSchemaError("claimed LRAT step accounting is inconsistent")
    if facts["addition_count"] < 1:
        raise SATSchemaError("claimed LRAT facts omit the empty-clause addition")
    if facts["final_empty_clause_id"] != facts["formula_clause_count"] + facts["addition_count"]:
        raise SATSchemaError("claimed LRAT final id is not dense")
    return components, facts


def _bind(
    components: list[dict[str, Any]], payloads: tuple[tuple[str, bytes], ...]
) -> dict[str, bytes]:
    if type(payloads) is not tuple or len(payloads) != len(_ROLE_ORDER):
        raise SATSchemaError("independent payload bindings need exactly five roles")
    answer: dict[str, bytes] = {}
    total = 0
    for index, expected_role in enumerate(_ROLE_ORDER):
        binding = payloads[index]
        if type(binding) is not tuple or len(binding) != 2:
            raise SATSchemaError("independent payload binding shape is invalid")
        role, payload = binding
        if type(role) is not str or role != expected_role:
            raise SATSchemaError("independent payload roles/order are invalid")
        if type(payload) is not bytes:
            raise SATSchemaError(f"independent {role} payload must be exact bytes")
        cap = _ROLE_SPECS[role][3]
        if len(payload) > cap:
            raise SATSafetyLimitError(f"independent {role} payload exceeds cap")
        if len(payload) > _TOTAL_CAP - total:
            raise SATSafetyLimitError("independent payload total exceeds cap")
        total += len(payload)
        identity = components[index]
        if identity["byte_count"] != len(payload) or identity["payload_digest"] != _hash(payload):
            raise SATSchemaError(f"independent {role} payload identity differs")
        answer[role] = payload
    return answer


def _parse_instance(payload: bytes) -> tuple[SixArmSpiderInstance, tuple[int, ...]]:
    value = _canonical_json(payload, _INSTANCE_CAP, "independent spider instance")
    _keys(value, _INSTANCE_FIELDS, "independent spider instance")
    _same(value["schema_version"], 1, "instance schema_version")
    _same(
        value["vertex_encoding"],
        "hub-zero-arms-contiguous-outward-v1",
        "instance vertex encoding",
    )
    raw = value["arm_lengths"]
    if type(raw) is not list or len(raw) != 6:
        raise SATSchemaError("instance must have exactly six arm lengths")
    arms = tuple(_natural(length, "arm length", positive=True) for length in raw)
    if any(length < 2 for length in arms) or arms != tuple(sorted(arms)):
        raise SATSchemaError("instance arms must be sorted and at least two")
    if sum(arms) > _EDGE_CAP:
        raise SATSafetyLimitError("instance exceeds independent 32-edge CNF cap")
    return SixArmSpiderInstance(arm_lengths=arms), arms


def _independent_graph_bytes(arms: tuple[int, ...]) -> bytes:
    edges: list[list[int]] = []
    next_vertex = 1
    for length in arms:
        previous = 0
        for _ in range(length):
            current = next_vertex
            next_vertex += 1
            edges.append([previous, current])
            previous = current
    value = {
        "edges": sorted(edges),
        "schema_version": 1,
        "vertex_count": sum(arms) + 1,
    }
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("ascii")


def _parse_encoding(payload: bytes) -> GracefulSpiderCNFEncoding:
    value = _canonical_json(
        payload, _ENCODING_CAP, "independent spider encoding manifest"
    )
    _keys(value, _ENCODING_FIELDS, "independent spider encoding manifest")
    _same(value["schema_version"], 1, "encoding schema_version")
    constants = {
        "encoding": "graceful-spider-onehot-pairwise-v1",
        "variable_encoding": "vertex-major-label-then-edge-major-difference-v1",
        "clause_encoding": "vertex-label-difference-exactly-one-then-edge-label-link-v1",
    }
    for key, expected in constants.items():
        _same(value[key], expected, f"encoding {key}")
    for key in (
        "instance_payload_digest",
        "graph_payload_digest",
        "formula_payload_digest",
    ):
        _digest(value[key], f"encoding {key}")
    for key in (
        "vertex_count",
        "edge_count",
        "variable_count",
        "clause_count",
        "total_literal_count",
    ):
        _natural(value[key], f"encoding {key}")
    return GracefulSpiderCNFEncoding.from_dict(value)


def _compare_replay(
    facts: dict[str, Any], replayed: IndependentLRATReplayResult, formula: bytes, proof: bytes
) -> None:
    if replayed.formula_payload_digest != _hash(formula):
        raise SATSchemaError("independent replay formula digest is inconsistent")
    if replayed.proof_payload_digest != _hash(proof):
        raise SATSchemaError("independent replay proof digest is inconsistent")
    if replayed.proof_byte_count != len(proof):
        raise SATSchemaError("independent replay proof size is inconsistent")
    if replayed.proof_format != "dense-full-lrat-text-v1":
        raise SATSchemaError("independent replay proof profile is inconsistent")
    for key in (
        "formula_variable_count",
        "formula_clause_count",
        "proof_step_count",
        "addition_count",
        "deletion_count",
        "final_empty_clause_id",
    ):
        if facts[key] != getattr(replayed, key):
            raise SATSchemaError(f"claimed LRAT {key} differs from independent replay")


def verify_spider_unsat_candidate_independent(
    manifest_payload: bytes,
    payloads: tuple[tuple[str, bytes], ...],
) -> IndependentlyVerifiedSpiderCNFUnsatFacts:
    """Independently derive local exact-instance CNF UNSAT facts."""

    manifest = _canonical_json(
        manifest_payload, _MANIFEST_CAP, "independent compound manifest"
    )
    components, facts = _check_manifest(manifest)
    bound = _bind(components, payloads)

    instance, arms = _parse_instance(bound["instance"])
    expected_graph = _independent_graph_bytes(arms)
    # Parse as JSON as well as comparing bytes so hostile structure fails at
    # this independent boundary before any digest-only conclusion.
    _canonical_json(bound["graph"], _GRAPH_CAP, "independent spider graph")
    if bound["graph"] != expected_graph:
        raise SATSchemaError("graph is not independently regenerated from instance")

    encoding = _parse_encoding(bound["encoding_manifest"])
    if encoding.instance_payload_digest != _hash(bound["instance"]):
        raise SATSchemaError("encoding does not bind independently parsed instance")
    if encoding.graph_payload_digest != _hash(expected_graph):
        raise SATSchemaError("encoding does not bind independently regenerated graph")
    if not verify_graceful_spider_cnf_independent(
        instance, encoding, bound["formula"]
    ):
        raise SATSchemaError("formula is not the independent exact spider encoding")

    replayed = independent_replay_lrat(
        bound["formula"], bound["normalized_lrat"]
    )
    _compare_replay(
        facts,
        replayed,
        bound["formula"],
        bound["normalized_lrat"],
    )
    by_role = {component["role"]: component for component in components}
    return IndependentlyVerifiedSpiderCNFUnsatFacts(
        manifest_payload_digest=_hash(manifest_payload),
        instance_payload_digest=by_role["instance"]["payload_digest"],
        graph_payload_digest=by_role["graph"]["payload_digest"],
        encoding_manifest_payload_digest=by_role["encoding_manifest"][
            "payload_digest"
        ],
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
    "IndependentlyVerifiedSpiderCNFUnsatFacts",
    "verify_spider_unsat_candidate_independent",
]
