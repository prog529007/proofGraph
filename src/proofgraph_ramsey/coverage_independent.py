"""Independent replay of R33 exact-union boundary coverage.

This module deliberately does not import the Ramsey primary scope, coverage,
wire, or domain-pack implementations.  It repeats canonical JSON parsing,
scope normalization, digesting, and set reasoning over the two fixed boundary
names.
"""

from __future__ import annotations

from collections.abc import Mapping
import hashlib
import json
import re
from typing import Any

from proofgraph.coverage import CoverageCheck, CoverageRelation
from proofgraph.models import CoverageCertificate, CoverageObligation, ScopeRef


_DOMAIN = "proofgraph.ramsey@1"
_SCOPE_TYPE = "r33-boundary-obligation-set-v1"
_CERTIFICATE_TYPE = "proofgraph.ramsey/R33BoundaryExactUnion@1"
_RELATION = "exact_union_coverage"
_LOWER = "k5_lower_boundary"
_UPPER = "k6_upper_boundary"
_ROOT = (_LOWER, _UPPER)
_CHILDREN = ((_LOWER,), (_UPPER,))
_MAX_PAYLOAD_BYTES = 16 * 1024
_DIGEST_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")


def _plain(value: object) -> object:
    if value is None or type(value) in (bool, int, str):
        return value
    if type(value) is float:
        raise ValueError("floats are outside the R33 coverage wire")
    if isinstance(value, Mapping):
        result: dict[str, object] = {}
        for key, item in value.items():
            if type(key) is not str or key in result:
                raise ValueError("invalid mapping")
            result[key] = _plain(item)
        return result
    if type(value) in (tuple, list):
        return [_plain(item) for item in value]
    raise ValueError("non-JSON value")


def _canonical(value: object) -> bytes:
    return json.dumps(
        _plain(value),
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _digest(payload: bytes) -> str:
    if type(payload) is not bytes:
        raise ValueError("digest input must be bytes")
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _valid_digest(value: object) -> bool:
    return type(value) is str and _DIGEST_RE.fullmatch(value) is not None


def _decode_exact_object(payload: bytes) -> dict[str, Any]:
    if type(payload) is not bytes or len(payload) > _MAX_PAYLOAD_BYTES:
        raise ValueError("invalid payload transport")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, item in items:
            if type(key) is not str or key in result:
                raise ValueError("duplicate or invalid key")
            result[key] = item
        return result

    value = json.loads(
        payload.decode("utf-8", errors="strict"),
        object_pairs_hook=pairs,
        parse_constant=lambda item: (_ for _ in ()).throw(
            ValueError(f"invalid constant {item!r}")
        ),
    )
    if type(value) is not dict or _canonical(value) != payload:
        raise ValueError("payload is not one canonical object")
    return value


def _parse_scope(scope_ref: ScopeRef) -> tuple[str, ...] | None:
    if type(scope_ref) is not ScopeRef:
        return None
    if (
        type(scope_ref.schema_version) is not int
        or scope_ref.schema_version != 1
        or type(scope_ref.domain_pack_and_version) is not str
        or scope_ref.domain_pack_and_version != _DOMAIN
        or not _valid_digest(scope_ref.normalized_scope_digest)
        or not isinstance(scope_ref.scope_payload, Mapping)
    ):
        return None
    value = scope_ref.scope_payload
    if set(value) != {"obligations", "schema_version", "scope_type"}:
        return None
    if any(type(key) is not str for key in value):
        return None
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        return None
    if type(value["scope_type"]) is not str or value["scope_type"] != _SCOPE_TYPE:
        return None
    raw_obligations = value["obligations"]
    if type(raw_obligations) is not tuple:
        return None
    if not raw_obligations or len(raw_obligations) > 2:
        return None
    if any(
        type(item) is not str or item not in _ROOT
        for item in raw_obligations
    ):
        return None
    obligations = tuple(raw_obligations)
    if obligations != tuple(sorted(set(obligations))):
        return None
    normalized = _canonical(
        {
            "obligations": list(obligations),
            "schema_version": 1,
            "scope_type": _SCOPE_TYPE,
        }
    )
    if scope_ref.normalized_scope_digest != _digest(normalized):
        return None
    return obligations


def _scope_record(scope_ref: ScopeRef) -> dict[str, object]:
    return {
        "domain_pack_and_version": scope_ref.domain_pack_and_version,
        "normalized_scope_digest": scope_ref.normalized_scope_digest,
        "schema_version": scope_ref.schema_version,
        "scope_payload": _plain(scope_ref.scope_payload),
    }


def _independent_obligation_digest(obligation: CoverageObligation) -> str:
    value = {
        "child_scopes": [
            _scope_record(scope) for scope in obligation.child_scopes
        ],
        "parent_scope": _scope_record(obligation.parent_scope),
        "relation": obligation.relation,
        "schema_version": obligation.schema_version,
    }
    return _digest(_canonical(value))


def _parse_payload(payload: bytes) -> tuple[
    str, tuple[str, str], tuple[str, ...], tuple[tuple[str, ...], ...]
] | None:
    value = _decode_exact_object(payload)
    if set(value) != {
        "certificate_type",
        "child_obligation_sets",
        "child_scope_digests",
        "domain_pack_and_version",
        "parent_obligations",
        "parent_scope_digest",
        "relation",
        "schema_version",
    }:
        return None
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        return None
    exact_strings = (
        (value["domain_pack_and_version"], _DOMAIN),
        (value["relation"], _RELATION),
        (value["certificate_type"], _CERTIFICATE_TYPE),
    )
    if any(
        type(actual) is not str or actual != expected
        for actual, expected in exact_strings
    ):
        return None
    parent_digest = value["parent_scope_digest"]
    child_digests = value["child_scope_digests"]
    parent_obligations = value["parent_obligations"]
    child_sets = value["child_obligation_sets"]
    if not _valid_digest(parent_digest):
        return None
    if (
        type(child_digests) is not list
        or len(child_digests) != 2
        or any(not _valid_digest(item) for item in child_digests)
    ):
        return None
    if (
        type(parent_obligations) is not list
        or tuple(parent_obligations) != _ROOT
        or any(type(item) is not str for item in parent_obligations)
    ):
        return None
    if (
        type(child_sets) is not list
        or len(child_sets) != 2
        or any(type(item) is not list for item in child_sets)
    ):
        return None
    concrete_child_sets = tuple(tuple(item) for item in child_sets)
    if concrete_child_sets != _CHILDREN or any(
        type(name) is not str
        for obligations in concrete_child_sets
        for name in obligations
    ):
        return None
    return (
        parent_digest,
        tuple(child_digests),
        tuple(parent_obligations),
        concrete_child_sets,
    )


class IndependentR33BoundaryExactUnionValidator:
    """Second implementation of the exact-union boundary proof."""

    __slots__ = ("_validator_digest",)

    interface_version = "core.coverage-validator/1"
    domain_pack_and_version = _DOMAIN

    def __init__(self, validator_digest: str):
        if not _valid_digest(validator_digest):
            raise ValueError("independent coverage validator digest is invalid")
        self._validator_digest = validator_digest

    @property
    def validator_digest(self) -> str:
        return self._validator_digest

    @staticmethod
    def _check(accepted: bool, diagnostic: str) -> CoverageCheck:
        return CoverageCheck(
            accepted,
            CoverageRelation.EXACT_UNION_COVERAGE,
            diagnostic,
        )

    def validate(
        self,
        obligation: CoverageObligation,
        certificate: CoverageCertificate,
        payload: bytes,
    ) -> CoverageCheck:
        try:
            if type(obligation) is not CoverageObligation:
                return self._check(False, "obligation type rejected")
            if type(certificate) is not CoverageCertificate:
                return self._check(False, "certificate type rejected")
            if type(payload) is not bytes:
                return self._check(False, "payload type rejected")
            if (
                type(obligation.schema_version) is not int
                or obligation.schema_version != 1
                or type(certificate.schema_version) is not int
                or certificate.schema_version != 1
                or type(obligation.relation) is not str
                or obligation.relation != _RELATION
                or type(certificate.certificate_type) is not str
                or certificate.certificate_type != _CERTIFICATE_TYPE
                or not _valid_digest(certificate.obligation_digest)
                or not _valid_digest(certificate.payload_digest)
            ):
                return self._check(False, "envelope shape rejected")
            if (
                type(obligation.child_scopes) is not tuple
                or len(obligation.child_scopes) != 2
            ):
                return self._check(False, "exactly two children are required")
            parent = _parse_scope(obligation.parent_scope)
            children = tuple(_parse_scope(item) for item in obligation.child_scopes)
            if parent is None or any(item is None for item in children):
                return self._check(False, "scope normalization rejected")
            if certificate.obligation_digest != _independent_obligation_digest(
                obligation
            ):
                return self._check(False, "obligation digest rejected")
            if certificate.payload_digest != _digest(payload):
                return self._check(False, "payload digest rejected")
            decoded = _parse_payload(payload)
            if decoded is None:
                return self._check(False, "payload wire rejected")
            parent_digest, child_digests, payload_parent, payload_children = decoded
            scope_digests = (
                obligation.parent_scope.normalized_scope_digest,
                tuple(item.normalized_scope_digest for item in obligation.child_scopes),
            )
            if parent_digest != scope_digests[0] or child_digests != scope_digests[1]:
                return self._check(False, "payload scope digest binding rejected")
            concrete_children = tuple(item for item in children if item is not None)
            if payload_parent != parent or payload_children != concrete_children:
                return self._check(False, "payload obligation binding rejected")
            if parent != _ROOT or concrete_children != _CHILDREN:
                return self._check(False, "boundary identities rejected")
            left, right = map(set, concrete_children)
            if left & right or left | right != set(parent):
                return self._check(False, "exact disjoint union rejected")
            return self._check(True, "independent exact-union replay accepted")
        except (
            AttributeError,
            KeyError,
            TypeError,
            ValueError,
            UnicodeError,
            OverflowError,
            RecursionError,
        ):
            return self._check(False, "malformed independent coverage input")


__all__ = ["IndependentR33BoundaryExactUnionValidator"]
