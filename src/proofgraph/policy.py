"""Fail-closed acceptance-policy comparison and evidence eligibility.

Every operation in this module receives the policy and registry explicitly.
There is no ambient validator discovery: a validation record is eligible only
when all content identities verify, its validator resolves uniquely through
the frozen registry, and an explicit resolver reconstructs the exact pinned
execution DAG that produced its result.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
import json
from typing import Any, Protocol, runtime_checkable

from .bundle import VerifiedReproductionBundle, verify_reproduction_bundle
from .canonical import canonical_json_bytes, sha256_digest, validate_digest
from .errors import PolicyError
from .models import (
    AcceptancePolicy,
    Artifact,
    ArtifactValidationRequirement,
    ClosureRouteSubject,
    NodeSpec,
    PolicyComparison,
    PolicyComparisonRecord,
    ReproducerEntry,
    ReproductionLevel,
    ReproductionExecutionRecord,
    ReproductionRecord,
    TrustClassification,
    ValidationRecord,
    ValidatorExecutionRecord,
    ValidatorEntry,
    ValidatorRegistry,
)


@runtime_checkable
class ValidationExecutionResolver(Protocol):
    """Resolve one validation to its exact, independently checked execution DAG.

    The protocol keeps policy comparison independent of a storage transport.
    Production claim closure accepts only the core immutable runtime snapshot;
    offline capsules provide the same closed resolution contract after replay.
    """

    def require_chain(
        self,
        validation_record: ValidationRecord,
        artifact: Artifact,
        capability: str,
        policy: AcceptancePolicy,
        registry: ValidatorRegistry,
        entry: ValidatorEntry,
        problem_manifest_digest: str,
    ) -> tuple[ValidatorExecutionRecord, ...]: ...


@runtime_checkable
class ReproductionExecutionResolver(Protocol):
    """Resolve one publication record to an exact executed bundle command."""

    def require_execution(
        self,
        record: ReproductionRecord,
        *,
        route_subject: ClosureRouteSubject,
        problem_manifest_digest: str,
        bundle: VerifiedReproductionBundle,
        policy: AcceptancePolicy,
        registry: ValidatorRegistry,
        entry: ReproducerEntry,
    ) -> ReproductionExecutionRecord: ...


_TRUST_RANK = {
    TrustClassification.UNVERIFIED: 0,
    TrustClassification.EXTERNAL_CHECKED: 1,
    TrustClassification.LEAN_NATIVE_VERIFIED: 2,
    TrustClassification.LEAN_KERNEL_VERIFIED: 3,
}

_POSITIVE_RESULTS = frozenset({"passed", "success", "succeeded", "valid", "verified"})

_LEAN_VERIFIER_TRUST = frozenset(
    {
        TrustClassification.LEAN_NATIVE_VERIFIED,
        TrustClassification.LEAN_KERNEL_VERIFIED,
    }
)

_LEAN_VERIFIER_OUTPUT_KEYS = frozenset(
    {
        "schema_version",
        "accepted",
        "artifact_digest",
        "artifact_envelope_digest",
        "payload_digest",
        "validator_digest",
        "validator_implementation_digest",
        "toolchain_digest",
        "policy_digest",
        "locked_spec_digest",
        "theorem_name",
        "theorem_type",
        "build_output_digest",
        "axiom_result",
        "command_digest",
        "exit_status",
        "exit_code",
    }
)

_LEAN_ARTIFACT_PROVENANCE_KEYS = frozenset(
    {
        "schema_version",
        "locked_spec_digest",
        "theorem_name",
        "theorem_type",
        "build_output_digest",
        "command_digest",
    }
)

_POLICY_FIELDS = (
    "schema_version",
    "digest",
    "version",
    "validator_registry_digest",
    "required_validation_capabilities",
    "artifact_validation_requirements",
    "minimum_trust_classification",
    "allowed_axioms",
    "native_decide",
    "lean_version",
    "mathlib_revision",
    "result_verification_required",
    "build_reproduction_required",
    "independent_second_check_required",
)

_SEMANTIC_POLICY_FIELDS = frozenset(_POLICY_FIELDS) - {"digest", "version"}


def _policy_error(message: str, exc: Exception | None = None) -> PolicyError:
    error = PolicyError(message)
    if exc is not None:
        error.__cause__ = exc
    return error


def _require_digest_valid(record: Any, label: str) -> None:
    verify = getattr(record, "verify_digest", None)
    if not callable(verify):
        raise PolicyError(f"{label} is not a digest-bearing ProofGraph record")
    try:
        valid = verify()
    except (TypeError, ValueError) as exc:
        raise _policy_error(f"{label} has an invalid digest", exc)
    if not valid:
        raise PolicyError(f"{label} digest does not match its canonical content")


def _require_policy_registry(
    policy: AcceptancePolicy, registry: ValidatorRegistry
) -> None:
    if type(policy) is not AcceptancePolicy:
        raise PolicyError("policy must be an exact AcceptancePolicy")
    if type(registry) is not ValidatorRegistry:
        raise PolicyError("registry must be an exact ValidatorRegistry")
    _require_digest_valid(policy, "acceptance policy")
    _require_digest_valid(registry, "validator registry")
    if policy.validator_registry_digest != registry.digest:
        raise PolicyError(
            "acceptance policy is not bound to the supplied validator registry"
        )


def _set_comparison(
    baseline: Iterable[str], candidate: Iterable[str], *, additions_are_stronger: bool
) -> PolicyComparison:
    baseline_set = frozenset(baseline)
    candidate_set = frozenset(candidate)
    if candidate_set == baseline_set:
        return PolicyComparison.EQUAL
    if candidate_set > baseline_set:
        return (
            PolicyComparison.STRONGER
            if additions_are_stronger
            else PolicyComparison.WEAKER
        )
    if candidate_set < baseline_set:
        return (
            PolicyComparison.WEAKER
            if additions_are_stronger
            else PolicyComparison.STRONGER
        )
    return PolicyComparison.INCOMPATIBLE


def _equality_comparison(baseline: Any, candidate: Any) -> PolicyComparison:
    return (
        PolicyComparison.EQUAL
        if candidate == baseline
        else PolicyComparison.INCOMPATIBLE
    )


def _ordered_comparison(baseline_rank: int, candidate_rank: int) -> PolicyComparison:
    if candidate_rank == baseline_rank:
        return PolicyComparison.EQUAL
    if candidate_rank > baseline_rank:
        return PolicyComparison.STRONGER
    return PolicyComparison.WEAKER


def _boolean_comparison(baseline: bool, candidate: bool) -> PolicyComparison:
    return _ordered_comparison(int(baseline), int(candidate))


def _artifact_requirement_map(
    requirements: Sequence[ArtifactValidationRequirement],
) -> dict[str, frozenset[str]]:
    result: dict[str, frozenset[str]] = {}
    for requirement in requirements:
        if requirement.artifact_kind in result:
            # The model rejects this already, but comparison remains fail-closed
            # if it receives a forged instance.
            raise PolicyError(
                f"duplicate artifact policy for {requirement.artifact_kind!r}"
            )
        result[requirement.artifact_kind] = frozenset(
            requirement.required_capabilities
        )
    return result


def _artifact_map_comparison(
    baseline: Sequence[ArtifactValidationRequirement],
    candidate: Sequence[ArtifactValidationRequirement],
) -> PolicyComparison:
    baseline_map = _artifact_requirement_map(baseline)
    candidate_map = _artifact_requirement_map(candidate)

    # Adding an allowed artifact kind changes the accepted schema universe and
    # is therefore incomparable, regardless of capability requirements.
    if candidate_map.keys() - baseline_map.keys():
        return PolicyComparison.INCOMPATIBLE

    dimensions: list[PolicyComparison] = []
    if baseline_map.keys() - candidate_map.keys():
        dimensions.append(PolicyComparison.STRONGER)
    for kind in candidate_map.keys() & baseline_map.keys():
        dimensions.append(
            _set_comparison(
                baseline_map[kind],
                candidate_map[kind],
                additions_are_stronger=True,
            )
        )
    return _combine_comparisons(dimensions)


def _combine_comparisons(
    comparisons: Iterable[PolicyComparison],
) -> PolicyComparison:
    seen = set(comparisons)
    seen.discard(PolicyComparison.EQUAL)
    if not seen:
        return PolicyComparison.EQUAL
    if PolicyComparison.INCOMPATIBLE in seen or len(seen) > 1:
        return PolicyComparison.INCOMPATIBLE
    return next(iter(seen))


def compare_acceptance_policies(
    baseline: AcceptancePolicy, candidate: AcceptancePolicy
) -> PolicyComparisonRecord:
    """Compare *candidate* with the policy *baseline* locks.

    ``digest`` and ``version`` are reported because comparison records name
    every field, but they are identity metadata with no independent strength
    order.  Their field result is therefore always ``equal`` (equal *strength*,
    not necessarily equal literal value); ``baseline_policy_digest`` and
    ``candidate_policy_digest`` preserve their distinct identities.
    """

    if not isinstance(baseline, AcceptancePolicy) or not isinstance(
        candidate, AcceptancePolicy
    ):
        raise PolicyError("both policies must be AcceptancePolicy records")
    _require_digest_valid(baseline, "baseline acceptance policy")
    _require_digest_valid(candidate, "candidate acceptance policy")

    field_results: dict[str, PolicyComparison] = {
        "schema_version": _equality_comparison(
            baseline.schema_version, candidate.schema_version
        ),
        "digest": PolicyComparison.EQUAL,
        "version": PolicyComparison.EQUAL,
        "validator_registry_digest": _equality_comparison(
            baseline.validator_registry_digest, candidate.validator_registry_digest
        ),
        "required_validation_capabilities": _set_comparison(
            baseline.required_validation_capabilities,
            candidate.required_validation_capabilities,
            additions_are_stronger=True,
        ),
        "artifact_validation_requirements": _artifact_map_comparison(
            baseline.artifact_validation_requirements,
            candidate.artifact_validation_requirements,
        ),
        "minimum_trust_classification": _ordered_comparison(
            _TRUST_RANK[baseline.minimum_trust_classification],
            _TRUST_RANK[candidate.minimum_trust_classification],
        ),
        "allowed_axioms": _set_comparison(
            baseline.allowed_axioms,
            candidate.allowed_axioms,
            additions_are_stronger=False,
        ),
        "native_decide": _ordered_comparison(
            int(baseline.native_decide.value == "forbidden"),
            int(candidate.native_decide.value == "forbidden"),
        ),
        "lean_version": _equality_comparison(
            baseline.lean_version, candidate.lean_version
        ),
        "mathlib_revision": _equality_comparison(
            baseline.mathlib_revision, candidate.mathlib_revision
        ),
        "result_verification_required": _boolean_comparison(
            baseline.result_verification_required,
            candidate.result_verification_required,
        ),
        "build_reproduction_required": _boolean_comparison(
            baseline.build_reproduction_required,
            candidate.build_reproduction_required,
        ),
        "independent_second_check_required": _boolean_comparison(
            baseline.independent_second_check_required,
            candidate.independent_second_check_required,
        ),
    }
    if tuple(field_results) != _POLICY_FIELDS:
        raise AssertionError("policy comparison does not name every schema field")

    overall = _combine_comparisons(
        field_results[field] for field in _SEMANTIC_POLICY_FIELDS
    )
    return PolicyComparisonRecord(
        baseline_policy_digest=baseline.digest,
        candidate_policy_digest=candidate.digest,
        comparison=overall,
        field_comparisons=field_results,
    ).with_digest()


compare_policies = compare_acceptance_policies


def require_policy_at_least_as_strong(
    baseline: AcceptancePolicy, candidate: AcceptancePolicy
) -> PolicyComparisonRecord:
    """Return the comparison or reject a weak/incompatible candidate policy."""

    comparison = compare_acceptance_policies(baseline, candidate)
    if comparison.comparison not in (
        PolicyComparison.EQUAL,
        PolicyComparison.STRONGER,
    ):
        raise PolicyError(
            f"candidate policy is {comparison.comparison.value} relative to baseline"
        )
    return comparison


def _artifact_requirement(
    policy: AcceptancePolicy, artifact_kind: str
) -> ArtifactValidationRequirement:
    matches = [
        requirement
        for requirement in policy.artifact_validation_requirements
        if requirement.artifact_kind == artifact_kind
    ]
    if len(matches) != 1:
        if not matches:
            raise PolicyError(
                f"artifact kind {artifact_kind!r} is not allowed by the policy"
            )
        raise PolicyError(f"artifact kind {artifact_kind!r} is mapped more than once")
    return matches[0]


def _ordered_unique(values: Iterable[str]) -> tuple[str, ...]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return tuple(result)


def required_capabilities_for_artifact(
    policy: AcceptancePolicy,
    artifact_kind: str,
    *,
    node_spec: NodeSpec | None = None,
) -> tuple[str, ...]:
    """Return policy requirements unioned with any NodeSpec additions."""

    _require_digest_valid(policy, "acceptance policy")
    requirement = _artifact_requirement(policy, artifact_kind)
    additions: tuple[str, ...] = ()
    if node_spec is not None:
        if not isinstance(node_spec, NodeSpec):
            raise PolicyError("node_spec must be a NodeSpec")
        additions = node_spec.required_validation_capabilities
    return _ordered_unique(
        (
            *policy.required_validation_capabilities,
            *requirement.required_capabilities,
            *additions,
        )
    )


def _validator_entries_by_capability(
    registry: ValidatorRegistry, capability: str
) -> tuple[ValidatorEntry, ...]:
    return tuple(
        entry for entry in registry.validator_entries if entry.capability == capability
    )


def resolve_required_validators(
    policy: AcceptancePolicy,
    registry: ValidatorRegistry,
    artifact_kind: str,
    *,
    node_spec: NodeSpec | None = None,
) -> tuple[ValidatorEntry, ...]:
    """Resolve exactly one pinned validator per required capability.

    Trust is aggregated only after every required validation is selected.  A
    lower-tier independent checker is therefore allowed to coexist with a
    higher-tier formal validator under a high minimum-trust policy.
    """

    _require_policy_registry(policy, registry)
    capabilities = required_capabilities_for_artifact(
        policy, artifact_kind, node_spec=node_spec
    )
    resolved: list[ValidatorEntry] = []
    for capability in capabilities:
        entries = _validator_entries_by_capability(registry, capability)
        if len(entries) != 1:
            raise PolicyError(
                f"required capability {capability!r} resolves to {len(entries)} "
                "validators; exactly one is required"
            )
        entry = entries[0]
        resolved.append(entry)
    return tuple(resolved)


@dataclass(frozen=True, slots=True)
class PolicyResolver:
    """A frozen, explicitly bound policy/registry resolver."""

    policy: AcceptancePolicy
    registry: ValidatorRegistry

    def __post_init__(self) -> None:
        _require_policy_registry(self.policy, self.registry)

    def capabilities(
        self, artifact_kind: str, *, node_spec: NodeSpec | None = None
    ) -> tuple[str, ...]:
        return required_capabilities_for_artifact(
            self.policy, artifact_kind, node_spec=node_spec
        )

    def validators(
        self, artifact_kind: str, *, node_spec: NodeSpec | None = None
    ) -> tuple[ValidatorEntry, ...]:
        return resolve_required_validators(
            self.policy,
            self.registry,
            artifact_kind,
            node_spec=node_spec,
        )


def _is_positive_result(result: bool | str) -> bool:
    return result is True or (
        isinstance(result, str) and result in _POSITIVE_RESULTS
    )


def _duplicate_rejecting_object(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _nonfinite_rejected(value: str) -> Any:
    raise ValueError(f"non-finite JSON constant {value!r}")


def _require_lean_artifact_provenance(artifact: Artifact) -> Mapping[str, Any]:
    provenance = artifact.provenance.get("lean_validation")
    if not isinstance(provenance, Mapping):
        raise PolicyError(
            "Lean-verified artifact lacks an exact lean_validation provenance binding"
        )
    if set(provenance) != _LEAN_ARTIFACT_PROVENANCE_KEYS:
        raise PolicyError("Lean artifact provenance has an inexact schema")
    if type(provenance.get("schema_version")) is not int or provenance.get(
        "schema_version"
    ) != 1:
        raise PolicyError("Lean artifact provenance has an unsupported schema version")
    for field in (
        "locked_spec_digest",
        "build_output_digest",
        "command_digest",
    ):
        try:
            validate_digest(provenance.get(field))  # type: ignore[arg-type]
        except (TypeError, ValueError) as exc:
            raise _policy_error(
                f"Lean artifact provenance has an invalid {field}", exc
            )
    for field in ("theorem_name", "theorem_type"):
        value = provenance.get(field)
        if not isinstance(value, str) or not value or value != value.strip():
            raise PolicyError(
                f"Lean artifact provenance has an invalid {field}"
            )
    return provenance


def require_lean_artifact_verifier_output(
    result: bool | str,
    *,
    artifact: Artifact,
    entry: ValidatorEntry,
    policy: AcceptancePolicy,
) -> Mapping[str, Any]:
    """Strictly validate canonical kernel/native verifier output.

    A high-trust validator result is not a boolean assertion.  It is the exact
    canonical JSON object emitted by the pinned verifier after consuming the
    artifact envelope, payload, locked Lean ``Spec`` bytes, and build output.
    Every binding independently available from the artifact, registry entry,
    or policy is recomputed here before the result can become eligible.
    """

    if entry.supported_trust_classification not in _LEAN_VERIFIER_TRUST:
        raise PolicyError("validator entry does not claim Lean native/kernel trust")
    if not isinstance(result, str):
        raise PolicyError(
            "Lean native/kernel validation requires canonical inline verifier output"
        )
    try:
        decoded = json.loads(
            result,
            object_pairs_hook=_duplicate_rejecting_object,
            parse_constant=_nonfinite_rejected,
        )
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise _policy_error("Lean verifier output is not strict JSON", exc)
    if not isinstance(decoded, dict):
        raise PolicyError("Lean verifier output must be a JSON object")
    try:
        canonical = canonical_json_bytes(decoded).decode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise _policy_error("Lean verifier output is not canonical JSON", exc)
    if canonical != result:
        raise PolicyError("Lean verifier output is not exact canonical JSON")
    if set(decoded) != _LEAN_VERIFIER_OUTPUT_KEYS:
        raise PolicyError("Lean verifier output has an inexact schema")
    if type(decoded["schema_version"]) is not int or decoded["schema_version"] != 1:
        raise PolicyError("Lean verifier output has an unsupported schema version")
    if type(decoded["accepted"]) is not bool or decoded["accepted"] is not True:
        raise PolicyError("Lean verifier output did not accept the artifact")
    if type(decoded["exit_code"]) is not int or decoded["exit_code"] != 0:
        raise PolicyError("Lean verifier output reports a nonzero command exit")
    if decoded["exit_status"] != "succeeded":
        raise PolicyError("Lean verifier output reports an unsuccessful command")

    for field in (
        "artifact_digest",
        "artifact_envelope_digest",
        "payload_digest",
        "validator_digest",
        "validator_implementation_digest",
        "toolchain_digest",
        "policy_digest",
        "locked_spec_digest",
        "build_output_digest",
        "command_digest",
    ):
        try:
            validate_digest(decoded[field])
        except (TypeError, ValueError) as exc:
            raise _policy_error(f"Lean verifier output has an invalid {field}", exc)
    for field in ("theorem_name", "theorem_type"):
        value = decoded[field]
        if not isinstance(value, str) or not value or value != value.strip():
            raise PolicyError(f"Lean verifier output has an invalid {field}")

    axiom_result = decoded["axiom_result"]
    if not isinstance(axiom_result, list) or not all(
        isinstance(value, str) and value and value == value.strip()
        for value in axiom_result
    ):
        raise PolicyError("Lean verifier output has an invalid axiom_result")
    if len(axiom_result) != len(set(axiom_result)):
        raise PolicyError("Lean verifier output repeats an axiom")
    if axiom_result != sorted(axiom_result):
        raise PolicyError("Lean verifier output axioms are not canonically sorted")
    forbidden_axioms = set(axiom_result) - set(policy.allowed_axioms)
    if forbidden_axioms:
        raise PolicyError("Lean verifier output reports axioms forbidden by policy")

    provenance = _require_lean_artifact_provenance(artifact)
    expected = {
        "artifact_digest": artifact.artifact_digest,
        "artifact_envelope_digest": sha256_digest(
            canonical_json_bytes(artifact.to_dict())
        ),
        "payload_digest": artifact.payload_digest,
        "validator_digest": entry.validator_digest,
        "validator_implementation_digest": entry.implementation_digest,
        "toolchain_digest": entry.toolchain_digest,
        "policy_digest": policy.digest,
        "locked_spec_digest": provenance["locked_spec_digest"],
        "theorem_name": provenance["theorem_name"],
        "theorem_type": provenance["theorem_type"],
        "build_output_digest": provenance["build_output_digest"],
        "command_digest": provenance["command_digest"],
    }
    for field, value in expected.items():
        if decoded[field] != value:
            raise PolicyError(
                f"Lean verifier output {field} is not bound to the exact "
                "artifact/registry/policy input"
            )
    return decoded


def require_validation_eligible(
    record: ValidationRecord,
    *,
    artifact: Artifact,
    capability: str,
    policy: AcceptancePolicy,
    registry: ValidatorRegistry,
    execution_resolver: ValidationExecutionResolver,
    problem_manifest_digest: str,
    node_spec: NodeSpec | None = None,
) -> ValidatorEntry:
    """Validate one record against an exact artifact, capability, and policy."""

    if not isinstance(record, ValidationRecord):
        raise PolicyError("record must be a ValidationRecord")
    if not isinstance(artifact, Artifact):
        raise PolicyError("artifact must be an Artifact")
    _require_policy_registry(policy, registry)
    _require_digest_valid(artifact, "artifact")
    _require_digest_valid(record, "validation record")
    try:
        validate_digest(problem_manifest_digest)
    except (TypeError, ValueError) as exc:
        raise _policy_error("problem manifest identity is invalid", exc)

    required = required_capabilities_for_artifact(
        policy, artifact.kind, node_spec=node_spec
    )
    if capability not in required:
        raise PolicyError(
            f"capability {capability!r} is not required for artifact kind {artifact.kind!r}"
        )
    entries = _validator_entries_by_capability(registry, capability)
    if len(entries) != 1:
        raise PolicyError(
            f"capability {capability!r} does not resolve to exactly one validator"
        )
    entry = entries[0]
    if record.artifact_digest != artifact.artifact_digest:
        raise PolicyError("validation record is bound to a different artifact")
    if record.acceptance_policy_digest != policy.digest:
        raise PolicyError("validation record is bound to a different acceptance policy")
    if artifact.logical_scope is None:
        raise PolicyError("a scoped ValidationRecord cannot validate an unscoped artifact")
    if record.logical_scope != artifact.logical_scope:
        raise PolicyError("validation record logical scope does not match the artifact")
    if record.validator_digest != entry.validator_digest:
        raise PolicyError("validation record was not produced by the pinned validator")
    if record.toolchain_digest != entry.toolchain_digest:
        raise PolicyError("validation record toolchain is not the pinned toolchain")
    if record.supported_trust_classification != entry.supported_trust_classification:
        raise PolicyError("validation record trust claim does not match the registry")
    if entry.supported_trust_classification in _LEAN_VERIFIER_TRUST:
        require_lean_artifact_verifier_output(
            record.result,
            artifact=artifact,
            entry=entry,
            policy=policy,
        )
    elif not _is_positive_result(record.result):
        raise PolicyError("validation record does not contain a positive result")
    if not isinstance(execution_resolver, ValidationExecutionResolver):
        raise PolicyError(
            "validation eligibility requires an explicit execution-evidence resolver"
        )
    try:
        execution_chain = execution_resolver.require_chain(
            record,
            artifact,
            capability,
            policy,
            registry,
            entry,
            problem_manifest_digest,
        )
    except Exception as exc:
        raise _policy_error(
            "validation record lacks an exact eligible execution chain", exc
        )
    if (
        not isinstance(execution_chain, tuple)
        or not execution_chain
        or any(type(item) is not ValidatorExecutionRecord for item in execution_chain)
    ):
        raise PolicyError(
            "execution resolver did not return a nonempty exact receipt chain"
        )
    try:
        for item in execution_chain:
            item.require_valid_digest()
    except (TypeError, ValueError) as exc:
        raise _policy_error("execution resolver returned an invalid receipt", exc)
    return entry


def require_artifact_validations(
    artifact: Artifact,
    records: Sequence[ValidationRecord],
    *,
    policy: AcceptancePolicy,
    registry: ValidatorRegistry,
    execution_resolver: ValidationExecutionResolver,
    problem_manifest_digest: str,
    node_spec: NodeSpec | None = None,
) -> tuple[ValidationRecord, ...]:
    """Require eligible evidence for every capability applicable to an artifact."""

    if not isinstance(artifact, Artifact):
        raise PolicyError("artifact must be an Artifact")
    _require_digest_valid(artifact, "artifact")
    entries = resolve_required_validators(
        policy, registry, artifact.kind, node_spec=node_spec
    )
    selected: list[ValidationRecord] = []
    for entry in entries:
        matches: list[ValidationRecord] = []
        for record in records:
            if record.validator_digest != entry.validator_digest:
                continue
            try:
                require_validation_eligible(
                    record,
                    artifact=artifact,
                    capability=entry.capability,
                    policy=policy,
                    registry=registry,
                    execution_resolver=execution_resolver,
                    problem_manifest_digest=problem_manifest_digest,
                    node_spec=node_spec,
                )
            except PolicyError:
                continue
            matches.append(record)
        if len(matches) != 1:
            raise PolicyError(
                f"required capability {entry.capability!r} has {len(matches)} "
                "eligible validation records; exactly one is required"
            )
        selected.append(matches[0])

    aggregate_rank = max(
        (
            _TRUST_RANK[record.supported_trust_classification]
            for record in selected
        ),
        default=_TRUST_RANK[TrustClassification.UNVERIFIED],
    )
    minimum_rank = _TRUST_RANK[policy.minimum_trust_classification]
    if aggregate_rank < minimum_rank:
        raise PolicyError(
            "aggregate artifact trust classification does not meet policy minimum "
            f"{policy.minimum_trust_classification.value}"
        )

    if policy.independent_second_check_required:
        validator_digests = {entry.validator_digest for entry in entries}
        implementation_digests = {entry.implementation_digest for entry in entries}
        if (
            len(selected) < 2
            or len(validator_digests) < 2
            or len(implementation_digests) < 2
        ):
            raise PolicyError(
                "independent second check requires at least two eligible records "
                "with distinct validator and implementation digests"
            )
    return tuple(selected)


def required_reproduction_levels(
    policy: AcceptancePolicy,
) -> tuple[ReproductionLevel, ...]:
    """Return the reproduction levels made mandatory by policy flags."""

    _require_digest_valid(policy, "acceptance policy")
    levels: list[ReproductionLevel] = []
    if policy.result_verification_required:
        levels.append(ReproductionLevel.RESULT_VERIFICATION)
    if policy.build_reproduction_required:
        levels.append(ReproductionLevel.BUILD_REPRODUCTION)
    return tuple(levels)


def _matching_reproducer_entries(
    registry: ValidatorRegistry, record: ReproductionRecord
) -> tuple[ReproducerEntry, ...]:
    return tuple(
        entry
        for entry in registry.reproducer_entries
        if entry.level is record.level
        and entry.runner_digest == record.runner_digest
        and record.command_digest in entry.allowed_command_digests
        and entry.toolchain_digest == record.toolchain_digest
    )


def require_reproduction_eligible(
    record: ReproductionRecord,
    *,
    route_subject: ClosureRouteSubject,
    problem_manifest_digest: str,
    bundle: VerifiedReproductionBundle,
    policy: AcceptancePolicy,
    registry: ValidatorRegistry,
    execution_resolver: ReproductionExecutionResolver,
) -> ReproducerEntry:
    """Validate one reproduction and its exact bundle-command execution."""

    if type(record) is not ReproductionRecord:
        raise PolicyError("record must be a ReproductionRecord")
    if type(route_subject) is not ClosureRouteSubject:
        raise PolicyError("route_subject must be an exact ClosureRouteSubject")
    if type(bundle) is not VerifiedReproductionBundle:
        raise PolicyError("bundle must be an exact VerifiedReproductionBundle")
    try:
        validate_digest(problem_manifest_digest)
        route_subject.require_valid_digest()
        verified_bundle = verify_reproduction_bundle(bundle.archive_bytes)
    except (TypeError, ValueError) as exc:
        raise _policy_error("reproduction route, manifest, or bundle is invalid", exc)
    except Exception as exc:
        raise _policy_error("reproduction bundle failed exact-byte verification", exc)
    if verified_bundle != bundle:
        raise PolicyError("reproduction bundle differs from its exact archive bytes")
    _require_policy_registry(policy, registry)
    _require_digest_valid(record, "reproduction record")

    if route_subject.problem_manifest_digest != problem_manifest_digest:
        raise PolicyError("reproduction route is bound to a different ProblemManifest")
    if route_subject.acceptance_policy_digest != policy.digest:
        raise PolicyError("reproduction route is bound to a different policy")
    if record.subject_digest != route_subject.digest:
        raise PolicyError("reproduction record is bound to a different subject")
    if record.bundle_digest != bundle.bundle_digest:
        raise PolicyError("reproduction record is bound to a different bundle")
    if (
        bundle.manifest.subject_digest != route_subject.digest
        or bundle.manifest.problem_manifest_digest != problem_manifest_digest
        or bundle.manifest.acceptance_policy_digest != policy.digest
    ):
        raise PolicyError(
            "reproduction bundle route, ProblemManifest, or policy binding differs"
        )
    if record.acceptance_policy_digest != policy.digest:
        raise PolicyError("reproduction record is bound to a different policy")
    matches = _matching_reproducer_entries(registry, record)
    if len(matches) != 1:
        raise PolicyError(
            "reproduction runner, command, and toolchain do not resolve to "
            "exactly one frozen registry entry"
        )
    if bundle.manifest.toolchain_digest != matches[0].toolchain_digest:
        raise PolicyError(
            "reproduction bundle toolchain is not the pinned reproducer toolchain"
        )
    if not _is_positive_result(record.result):
        raise PolicyError("reproduction record does not contain a positive result")
    if record.exit_code != 0:
        raise PolicyError("reproduction command did not exit successfully")
    if not isinstance(execution_resolver, ReproductionExecutionResolver):
        raise PolicyError(
            "reproduction eligibility requires an explicit execution-evidence resolver"
        )
    try:
        receipt = execution_resolver.require_execution(
            record,
            route_subject=route_subject,
            problem_manifest_digest=problem_manifest_digest,
            bundle=bundle,
            policy=policy,
            registry=registry,
            entry=matches[0],
        )
    except Exception as exc:
        raise _policy_error(
            "reproduction record lacks an exact eligible execution receipt", exc
        )
    if type(receipt) is not ReproductionExecutionRecord:
        raise PolicyError(
            "reproduction resolver did not return an exact execution receipt"
        )
    try:
        receipt.require_valid_digest()
    except (TypeError, ValueError) as exc:
        raise _policy_error("reproduction execution receipt is invalid", exc)
    return matches[0]


def require_reproductions(
    records: Sequence[ReproductionRecord],
    *,
    route_subject: ClosureRouteSubject,
    problem_manifest_digest: str,
    bundles: Mapping[ReproductionLevel, VerifiedReproductionBundle],
    policy: AcceptancePolicy,
    registry: ValidatorRegistry,
    execution_resolver: ReproductionExecutionResolver,
) -> tuple[ReproductionRecord, ...]:
    """Require exactly one eligible record at every policy-mandated level."""

    _require_policy_registry(policy, registry)
    try:
        route_subject.require_valid_digest()
        validate_digest(problem_manifest_digest)
    except (TypeError, ValueError) as exc:
        raise _policy_error("expected route or ProblemManifest identity is invalid", exc)
    levels = required_reproduction_levels(policy)
    selected: list[ReproductionRecord] = []
    for level in levels:
        if level not in bundles:
            raise PolicyError(
                f"no verified bundle supplied for required level {level.value}"
            )
        matches: list[ReproductionRecord] = []
        for record in records:
            if record.level is not level:
                continue
            try:
                require_reproduction_eligible(
                    record,
                    route_subject=route_subject,
                    problem_manifest_digest=problem_manifest_digest,
                    bundle=bundles[level],
                    policy=policy,
                    registry=registry,
                    execution_resolver=execution_resolver,
                )
            except PolicyError:
                continue
            matches.append(record)
        if len(matches) != 1:
            raise PolicyError(
                f"required reproduction level {level.value!r} has {len(matches)} "
                "eligible records; exactly one is required"
            )
        selected.append(matches[0])
    return tuple(selected)


__all__ = [
    "PolicyResolver",
    "ReproductionExecutionResolver",
    "ValidationExecutionResolver",
    "compare_acceptance_policies",
    "compare_policies",
    "require_artifact_validations",
    "require_lean_artifact_verifier_output",
    "require_policy_at_least_as_strong",
    "require_reproduction_eligible",
    "require_reproductions",
    "require_validation_eligible",
    "required_capabilities_for_artifact",
    "required_reproduction_levels",
    "resolve_required_validators",
]
