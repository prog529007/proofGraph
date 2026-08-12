from __future__ import annotations

from dataclasses import FrozenInstanceError, replace
import json
from pathlib import Path
import sys
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from proofgraph.canonical import (  # noqa: E402
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
)
from proofgraph.bundle import (  # noqa: E402
    BundleCommand,
    ReproductionBundleManifest,
    VerifiedReproductionBundle,
    build_reproduction_bundle,
    verify_reproduction_bundle,
)
from proofgraph.errors import PolicyError  # noqa: E402
from proofgraph.models import (  # noqa: E402
    AcceptancePolicy,
    Artifact,
    ArtifactValidationRequirement,
    ClaimStatus,
    ClosureRouteSubject,
    NativeDecidePolicy,
    NodeSpec,
    PolicyComparison,
    ReproducerEntry,
    ReproductionExecutionRecord,
    ReproductionLevel,
    ReproductionRecord,
    ScopeRef,
    TrustClassification,
    ValidationRecord,
    ValidatorExecutionRecord,
    ValidatorInputBinding,
    ValidatorEntry,
    ValidatorRegistry,
    ValidatorStorageClass,
)
from proofgraph.policy import (  # noqa: E402
    PolicyResolver,
    ReproductionExecutionResolver,
    compare_acceptance_policies,
    require_artifact_validations as _require_artifact_validations,
    require_policy_at_least_as_strong,
    require_reproduction_eligible,
    require_reproductions,
    require_validation_eligible as _require_validation_eligible,
    required_capabilities_for_artifact,
    required_reproduction_levels,
    resolve_required_validators,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode())


class _UnitExecutionResolver:
    """Policy-unit authority stub; closure tests use real immutable snapshots."""

    def require_chain(
        self,
        validation_record: ValidationRecord,
        artifact: Artifact,
        capability: str,
        policy: AcceptancePolicy,
        registry: ValidatorRegistry,
        entry: ValidatorEntry,
        problem_manifest_digest: str,
    ) -> tuple[ValidatorExecutionRecord, ...]:
        return (
            ValidatorExecutionRecord(
                validation_record_digest=validation_record.digest,
                stage="artifact_binding",
                artifact_digest=artifact.artifact_digest,
                capability=capability,
                acceptance_policy_digest=policy.digest,
                validator_registry_digest=registry.digest,
                validator_digest=entry.validator_digest,
                validator_implementation_digest=entry.implementation_digest,
                validator_toolchain_digest=entry.toolchain_digest,
                workflow_spec_digest=entry.implementation_digest,
                command_spec_digest=digest(f"command-spec:{capability}"),
                stage_implementation_digest=digest(f"stage:{capability}"),
                stage_toolchain_digest=entry.toolchain_digest,
                executable_alias="python3",
                executable_digest=digest("python3"),
                resolved_executable_path="/usr/bin/python3",
                attempt_id=f"unit-{capability}",
                attempt_record_digest=digest(f"attempt:{capability}"),
                terminal_event_digest=digest(f"terminal:{capability}"),
                input_bindings=(
                    ValidatorInputBinding(
                        role="artifact_envelope",
                        relative_path="artifact.json",
                        blob_digest=artifact.artifact_digest,
                        storage_class=ValidatorStorageClass.ORDINARY,
                    ),
                    ValidatorInputBinding(
                        role="artifact_payload",
                        relative_path="payload.bin",
                        blob_digest=artifact.payload_digest,
                        storage_class=ValidatorStorageClass.ORDINARY,
                    ),
                ),
                upstream_execution_digests=(),
                result_blob_digest=digest(f"result:{validation_record.digest}"),
                stdout_digest=digest(f"stdout:{validation_record.digest}"),
                stderr_digest=digest(f"stderr:{validation_record.digest}"),
                executor_authority_digest=digest("unit-executor-authority"),
                executor_interface_version="core.executor/1",
                isolation_backend="unit-test/1",
                timestamp="2026-08-11T00:00:00Z",
            ).with_digest(),
        )


_UNIT_EXECUTIONS = _UnitExecutionResolver()


class _UnitReproductionExecutionResolver:
    """Issue a strict receipt for the exact reproduction context under test."""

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
    ) -> ReproductionExecutionRecord:
        del registry
        commands = tuple(
            command
            for command in bundle.manifest.commands
            if command.level is record.level
            and command.command_digest == record.command_digest
        )
        if len(commands) != 1:
            raise LookupError("the exact bundle command is unavailable")
        command = commands[0]
        return ReproductionExecutionRecord(
            reproduction_record_digest=record.digest,
            route_subject_digest=route_subject.digest,
            problem_manifest_digest=problem_manifest_digest,
            bundle_digest=bundle.bundle_digest,
            level=record.level,
            command_digest=command.command_digest,
            executable_digest=command.executable_digest,
            resolved_executable_path="/usr/bin/python3",
            runner_digest=record.runner_digest,
            runner_implementation_digest=entry.implementation_digest,
            toolchain_digest=record.toolchain_digest,
            acceptance_policy_digest=policy.digest,
            exit_code=record.exit_code,
            exit_status="succeeded",
            result=record.result,
            stdout_digest=digest(f"reproduction-stdout:{record.digest}"),
            stderr_digest=digest(f"reproduction-stderr:{record.digest}"),
            output_blob_digests=(),
            output_manifest_digest=digest(
                f"reproduction-output-manifest:{record.digest}"
            ),
            log_digest=record.log_digest,
            environment_digest=record.environment_digest,
            executor_authority_digest=digest("unit-reproduction-executor-authority"),
            issuer_authority_digest=digest("unit-reproduction-issuer-authority"),
            executor_interface_version="core.executor/1",
            isolation_backend="unit-test/1",
            timestamp=record.timestamp,
        ).with_digest()


_UNIT_REPRODUCTION_EXECUTIONS: ReproductionExecutionResolver = (
    _UnitReproductionExecutionResolver()
)


def require_validation_eligible(*args: object, **kwargs: object) -> ValidatorEntry:
    kwargs.setdefault("execution_resolver", _UNIT_EXECUTIONS)
    kwargs.setdefault("problem_manifest_digest", digest("unit-problem-manifest"))
    return _require_validation_eligible(*args, **kwargs)  # type: ignore[arg-type]


def require_artifact_validations(
    *args: object, **kwargs: object
) -> tuple[ValidationRecord, ...]:
    kwargs.setdefault("execution_resolver", _UNIT_EXECUTIONS)
    kwargs.setdefault("problem_manifest_digest", digest("unit-problem-manifest"))
    return _require_artifact_validations(*args, **kwargs)  # type: ignore[arg-type]


TRUST_LEVELS = tuple(TrustClassification)
TRUST_RANK = {value: index for index, value in enumerate(TRUST_LEVELS)}


def validator(
    capability: str,
    *,
    trust: TrustClassification = TrustClassification.EXTERNAL_CHECKED,
) -> ValidatorEntry:
    return ValidatorEntry(
        capability=capability,
        validator_digest=digest(f"validator:{capability}"),
        implementation_digest=digest(f"implementation:{capability}"),
        toolchain_digest=digest(f"toolchain:{capability}"),
        supported_trust_classification=trust,
    )


def reproduction_command(level: ReproductionLevel) -> BundleCommand:
    return BundleCommand.create(
        level=level,
        argv=("python3", "-c", "raise SystemExit(0)"),
        executable_digest=digest(f"reproduction-executable:{level.value}"),
        cwd=".",
        expected_exit_code=0,
        timeout_seconds=10,
        memory_bytes=268_435_456,
        process_limit=1,
    )


def reproducer(level: ReproductionLevel) -> ReproducerEntry:
    return ReproducerEntry(
        level=level,
        runner_digest=digest(f"runner:{level.value}"),
        allowed_command_digests=(reproduction_command(level).command_digest,),
        implementation_digest=digest(f"reproducer:{level.value}"),
        toolchain_digest=digest(f"repro-toolchain:{level.value}"),
    )


def make_registry(
    *,
    validators: tuple[ValidatorEntry, ...] | None = None,
    reproducers: tuple[ReproducerEntry, ...] | None = None,
) -> ValidatorRegistry:
    return ValidatorRegistry(
        validator_entries=(
            (
                validator("schema"),
                validator("graph"),
                validator("node-extra"),
            )
            if validators is None
            else validators
        ),
        reproducer_entries=(
            (
                reproducer(ReproductionLevel.RESULT_VERIFICATION),
                reproducer(ReproductionLevel.BUILD_REPRODUCTION),
            )
            if reproducers is None
            else reproducers
        ),
    ).with_digest()


def make_policy(registry_digest: str, **overrides: object) -> AcceptancePolicy:
    values: dict[str, object] = {
        "version": "1",
        "validator_registry_digest": registry_digest,
        "required_validation_capabilities": ("schema",),
        "artifact_validation_requirements": (
            ArtifactValidationRequirement(
                artifact_kind="graphs/WitnessFamily@1",
                required_capabilities=("graph",),
            ),
            ArtifactValidationRequirement(
                artifact_kind="core/Claim@1",
                required_capabilities=("schema",),
            ),
        ),
        "minimum_trust_classification": TrustClassification.EXTERNAL_CHECKED,
        "allowed_axioms": ("propext", "Classical.choice"),
        "native_decide": NativeDecidePolicy.ALLOWED,
        "lean_version": "4.32.2",
        "mathlib_revision": "v4.32.2",
        "result_verification_required": False,
        "build_reproduction_required": False,
        "independent_second_check_required": False,
    }
    values.update(overrides)
    return AcceptancePolicy(**values).with_digest()  # type: ignore[arg-type]


def make_node(*capabilities: str) -> NodeSpec:
    return NodeSpec(
        id="search",
        version="1",
        implementation_digest=digest("node-implementation"),
        domain_pack_and_version="graphs@1",
        input_types=("core/Claim@1",),
        output_types=("graphs/WitnessFamily@1",),
        deterministic=True,
        resource_limits={"wall_seconds": 10},
        network_policy={"mode": "forbidden"},
        required_validation_capabilities=capabilities,
        retry_policy={"max_attempts": 1},
        toolchain_digest=digest("node-toolchain"),
    )


class PolicyComparisonTests(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = make_registry()
        self.baseline = make_policy(self.registry.digest)

    def compare(self, **overrides: object):
        return compare_acceptance_policies(
            self.baseline,
            make_policy(self.registry.digest, **overrides),
        )

    def test_equal_comparison_is_digest_valid_and_names_every_field(self) -> None:
        result = compare_acceptance_policies(self.baseline, self.baseline)
        self.assertTrue(result.verify_digest())
        self.assertIs(result.comparison, PolicyComparison.EQUAL)
        self.assertEqual(
            set(result.field_comparisons),
            set(self.baseline.to_dict()),
        )
        self.assertTrue(
            all(value is PolicyComparison.EQUAL for value in result.field_comparisons.values())
        )

    def test_version_and_digest_are_named_but_have_no_strength_order(self) -> None:
        candidate = make_policy(self.registry.digest, version="2")
        self.assertNotEqual(candidate.digest, self.baseline.digest)
        result = compare_acceptance_policies(self.baseline, candidate)
        self.assertIs(result.comparison, PolicyComparison.EQUAL)
        self.assertIs(result.field_comparisons["digest"], PolicyComparison.EQUAL)
        self.assertIs(result.field_comparisons["version"], PolicyComparison.EQUAL)
        self.assertEqual(result.baseline_policy_digest, self.baseline.digest)
        self.assertEqual(result.candidate_policy_digest, candidate.digest)

    def test_equality_only_fields_are_incompatible_when_changed(self) -> None:
        alternate_registry = make_registry(
            validators=(validator("schema"), validator("graph"))
        )
        cases = (
            ("validator_registry_digest", alternate_registry.digest),
            ("lean_version", "4.33.0"),
            ("mathlib_revision", "v4.33.0"),
        )
        for field, value in cases:
            with self.subTest(field=field):
                result = self.compare(**{field: value})
                self.assertIs(result.comparison, PolicyComparison.INCOMPATIBLE)
                self.assertIs(
                    result.field_comparisons[field], PolicyComparison.INCOMPATIBLE
                )

    def test_capability_set_order_is_exhaustive(self) -> None:
        cases = (
            (("schema",), PolicyComparison.EQUAL),
            (("schema", "semantic"), PolicyComparison.STRONGER),
            ((), PolicyComparison.WEAKER),
            (("different",), PolicyComparison.INCOMPATIBLE),
        )
        for capabilities, expected in cases:
            with self.subTest(capabilities=capabilities):
                result = self.compare(required_validation_capabilities=capabilities)
                self.assertIs(result.comparison, expected)

    def test_artifact_allowlist_order_is_exact(self) -> None:
        witness = ArtifactValidationRequirement(
            artifact_kind="graphs/WitnessFamily@1",
            required_capabilities=("graph",),
        )
        claim = ArtifactValidationRequirement(
            artifact_kind="core/Claim@1",
            required_capabilities=("schema",),
        )
        cases = (
            ((witness,), PolicyComparison.STRONGER, "removing a kind is stricter"),
            (
                (
                    witness,
                    claim,
                    ArtifactValidationRequirement(
                        artifact_kind="core/LeanModule@1",
                        required_capabilities=("schema",),
                    ),
                ),
                PolicyComparison.INCOMPATIBLE,
                "adding a kind changes the schema universe",
            ),
            (
                (
                    replace(witness, required_capabilities=("graph", "semantic")),
                    claim,
                ),
                PolicyComparison.STRONGER,
                "gaining a capability is stronger",
            ),
            (
                (replace(witness, required_capabilities=()), claim),
                PolicyComparison.WEAKER,
                "losing a capability is weaker",
            ),
            (
                (
                    replace(witness, required_capabilities=("semantic",)),
                    claim,
                ),
                PolicyComparison.INCOMPATIBLE,
                "simultaneously adding and losing capabilities is incomparable",
            ),
        )
        for requirements, expected, description in cases:
            with self.subTest(description=description):
                result = self.compare(artifact_validation_requirements=requirements)
                self.assertIs(result.comparison, expected)

    def test_allowed_axioms_reverse_the_set_order(self) -> None:
        cases = (
            (("propext", "Classical.choice"), PolicyComparison.EQUAL),
            (("propext",), PolicyComparison.STRONGER),
            (
                ("propext", "Classical.choice", "Quot.sound"),
                PolicyComparison.WEAKER,
            ),
            (("Quot.sound",), PolicyComparison.INCOMPATIBLE),
        )
        for axioms, expected in cases:
            with self.subTest(axioms=axioms):
                self.assertIs(self.compare(allowed_axioms=axioms).comparison, expected)

    def test_trust_order_is_exhaustive(self) -> None:
        for baseline_trust in TRUST_LEVELS:
            baseline = make_policy(
                self.registry.digest,
                minimum_trust_classification=baseline_trust,
            )
            for candidate_trust in TRUST_LEVELS:
                with self.subTest(
                    baseline=baseline_trust.value, candidate=candidate_trust.value
                ):
                    candidate = make_policy(
                        self.registry.digest,
                        minimum_trust_classification=candidate_trust,
                    )
                    result = compare_acceptance_policies(baseline, candidate)
                    expected = (
                        PolicyComparison.EQUAL
                        if TRUST_RANK[candidate_trust] == TRUST_RANK[baseline_trust]
                        else PolicyComparison.STRONGER
                        if TRUST_RANK[candidate_trust] > TRUST_RANK[baseline_trust]
                        else PolicyComparison.WEAKER
                    )
                    self.assertIs(result.comparison, expected)

    def test_native_decide_and_required_flags_have_the_required_direction(self) -> None:
        self.assertIs(
            self.compare(native_decide=NativeDecidePolicy.FORBIDDEN).comparison,
            PolicyComparison.STRONGER,
        )
        for field in (
            "result_verification_required",
            "build_reproduction_required",
            "independent_second_check_required",
        ):
            with self.subTest(field=field):
                self.assertIs(
                    self.compare(**{field: True}).comparison,
                    PolicyComparison.STRONGER,
                )

        strict = make_policy(
            self.registry.digest,
            native_decide=NativeDecidePolicy.FORBIDDEN,
            result_verification_required=True,
        )
        relaxed = make_policy(self.registry.digest)
        self.assertIs(
            compare_acceptance_policies(strict, relaxed).comparison,
            PolicyComparison.WEAKER,
        )

    def test_mixed_stronger_and_weaker_dimensions_are_incompatible(self) -> None:
        result = self.compare(
            allowed_axioms=("propext",),
            required_validation_capabilities=(),
        )
        self.assertIs(
            result.field_comparisons["allowed_axioms"], PolicyComparison.STRONGER
        )
        self.assertIs(
            result.field_comparisons["required_validation_capabilities"],
            PolicyComparison.WEAKER,
        )
        self.assertIs(result.comparison, PolicyComparison.INCOMPATIBLE)

    def test_comparison_rejects_mutated_digests_and_strength_guard_fails_closed(self) -> None:
        mutated = replace(self.baseline, lean_version="tampered")
        with self.assertRaisesRegex(PolicyError, "digest"):
            compare_acceptance_policies(self.baseline, mutated)

        stronger = make_policy(
            self.registry.digest, native_decide=NativeDecidePolicy.FORBIDDEN
        )
        self.assertIs(
            require_policy_at_least_as_strong(self.baseline, stronger).comparison,
            PolicyComparison.STRONGER,
        )
        with self.assertRaises(PolicyError):
            require_policy_at_least_as_strong(stronger, self.baseline)


class RegistryResolutionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = make_registry()
        self.policy = make_policy(self.registry.digest)

    def test_policy_artifact_and_node_requirements_are_unioned_in_order(self) -> None:
        node = make_node("node-extra", "schema")
        capabilities = required_capabilities_for_artifact(
            self.policy, "graphs/WitnessFamily@1", node_spec=node
        )
        self.assertEqual(capabilities, ("schema", "graph", "node-extra"))
        entries = resolve_required_validators(
            self.policy,
            self.registry,
            "graphs/WitnessFamily@1",
            node_spec=node,
        )
        self.assertEqual(tuple(entry.capability for entry in entries), capabilities)

        empty_node = make_node()
        self.assertEqual(
            required_capabilities_for_artifact(
                self.policy, "graphs/WitnessFamily@1", node_spec=empty_node
            ),
            ("schema", "graph"),
            "a NodeSpec cannot remove policy requirements",
        )

    def test_resolver_is_frozen_and_rejects_ambient_substitution(self) -> None:
        resolver = PolicyResolver(self.policy, self.registry)
        self.assertEqual(
            tuple(entry.capability for entry in resolver.validators("core/Claim@1")),
            ("schema",),
        )
        with self.assertRaises(FrozenInstanceError):
            resolver.registry = make_registry()  # type: ignore[misc]

        alternate = make_registry(validators=(validator("schema"), validator("graph")))
        with self.assertRaisesRegex(PolicyError, "not bound"):
            resolve_required_validators(
                self.policy, alternate, "graphs/WitnessFamily@1"
            )

    def test_record_subclasses_cannot_override_policy_authority(self) -> None:
        class PolicyLookalike(AcceptancePolicy):
            def verify_digest(self) -> bool:
                return True

        class RegistryLookalike(ValidatorRegistry):
            def verify_digest(self) -> bool:
                return True

        lookalike_policy = PolicyLookalike.from_dict(self.policy.to_dict())
        lookalike_registry = RegistryLookalike.from_dict(self.registry.to_dict())
        with self.assertRaisesRegex(PolicyError, "exact AcceptancePolicy"):
            PolicyResolver(lookalike_policy, self.registry)  # type: ignore[arg-type]
        with self.assertRaisesRegex(PolicyError, "exact ValidatorRegistry"):
            PolicyResolver(self.policy, lookalike_registry)  # type: ignore[arg-type]

    def test_unknown_kind_and_missing_validator_fail_closed(self) -> None:
        with self.assertRaisesRegex(PolicyError, "not allowed"):
            resolve_required_validators(
                self.policy, self.registry, "graphs/Unknown@1"
            )

        incomplete = make_registry(validators=(validator("schema"),))
        incomplete_policy = make_policy(incomplete.digest)
        with self.assertRaisesRegex(PolicyError, "0 validators"):
            resolve_required_validators(
                incomplete_policy, incomplete, "graphs/WitnessFamily@1"
            )

    def test_resolution_keeps_lower_tier_required_validators(self) -> None:
        mixed = make_registry(
            validators=(
                validator("schema", trust=TrustClassification.EXTERNAL_CHECKED),
                validator("graph", trust=TrustClassification.LEAN_KERNEL_VERIFIED),
            )
        )
        kernel_policy = make_policy(
            mixed.digest,
            minimum_trust_classification=TrustClassification.LEAN_KERNEL_VERIFIED,
        )
        resolved = resolve_required_validators(
            kernel_policy, mixed, "graphs/WitnessFamily@1"
        )
        self.assertEqual(
            tuple(entry.supported_trust_classification for entry in resolved),
            (
                TrustClassification.EXTERNAL_CHECKED,
                TrustClassification.LEAN_KERNEL_VERIFIED,
            ),
        )

    def test_duplicate_capabilities_and_artifact_kinds_are_rejected(self) -> None:
        with self.assertRaisesRegex(SchemaValidationError, "duplicate capabilities"):
            ValidatorRegistry(
                validator_entries=(validator("schema"), validator("schema")),
                reproducer_entries=(),
            )
        requirement = ArtifactValidationRequirement(
            artifact_kind="core/Claim@1", required_capabilities=("schema",)
        )
        with self.assertRaisesRegex(SchemaValidationError, "duplicate kinds"):
            make_policy(
                self.registry.digest,
                artifact_validation_requirements=(requirement, requirement),
            )


class EligibilityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = make_registry()
        self.policy = make_policy(
            self.registry.digest,
            result_verification_required=True,
            build_reproduction_required=True,
        )
        self.scope = ScopeRef(
            domain_pack_and_version="graphs@1",
            normalized_scope_digest=digest("scope"),
            scope_payload={"n": {"min": 8}},
        )
        self.artifact = Artifact(
            payload_digest=digest("payload"),
            kind="graphs/WitnessFamily@1",
            problem_version="p@1",
            domain_pack_and_version="graphs@1",
            logical_scope=self.scope,
            producer_attempt="attempt-1",
            parent_artifact_digests=(),
            declared_trust_requirements={"minimum": "external_checked"},
            provenance={
                "generator": digest("generator"),
                "lean_validation": {
                    "schema_version": 1,
                    "locked_spec_digest": digest("lean-spec"),
                    "theorem_name": "Tests.target",
                    "theorem_type": "Tests.Target",
                    "build_output_digest": digest("lean-build-output"),
                    "command_digest": digest("lean-validator-command"),
                },
            },
            media_type="application/json",
        ).with_digest()
        self.problem_manifest_digest = digest("unit-problem-manifest")
        self.route_subject = self.route_for(self.policy)
        self.reproduction_bundles = {
            level: self.bundle_for(level, self.route_subject, self.policy, self.registry)
            for level in (
                ReproductionLevel.RESULT_VERIFICATION,
                ReproductionLevel.BUILD_REPRODUCTION,
            )
        }

    def route_for(self, policy: AcceptancePolicy) -> ClosureRouteSubject:
        return ClosureRouteSubject(
            problem_manifest_digest=self.problem_manifest_digest,
            claim_digest=digest("unit-claim"),
            logical_scope=self.scope,
            derived_status=ClaimStatus.PROVED,
            supporting_edge_digest=digest("unit-supporting-edge"),
            dependency_closure_digest=digest("unit-dependency-closure"),
            acceptance_policy_digest=policy.digest,
            closure_validator_digest=digest("unit-closure-validator"),
        ).with_digest()

    def bundle_for(
        self,
        level: ReproductionLevel,
        route_subject: ClosureRouteSubject,
        policy: AcceptancePolicy,
        registry: ValidatorRegistry,
    ) -> VerifiedReproductionBundle:
        entry = next(
            item for item in registry.reproducer_entries if item.level is level
        )
        command = reproduction_command(level)
        manifest = ReproductionBundleManifest(
            subject_digest=route_subject.digest,
            problem_id="unit-problem",
            problem_version="1",
            problem_manifest_digest=self.problem_manifest_digest,
            problem_specification_hash=digest("unit-problem-specification"),
            acceptance_policy_digest=policy.digest,
            toolchain_digest=entry.toolchain_digest,
            required_platform={"machine": "unit", "system": "Unit"},
            files=(),
            commands=(command,),
            provenance={"fixture": "policy-unit"},
            citation={"title": "Policy unit fixture"},
            license={"spdx": "CC0-1.0"},
        ).with_digest()
        return verify_reproduction_bundle(build_reproduction_bundle(manifest, {}))

    def validation_for(
        self, capability: str, *, result: bool | str = True
    ) -> ValidationRecord:
        entry = next(
            item
            for item in self.registry.validator_entries
            if item.capability == capability
        )
        return self.validation_for_entry(entry, self.policy, result=result)

    def validation_for_entry(
        self,
        entry: ValidatorEntry,
        policy: AcceptancePolicy,
        *,
        result: bool | str = True,
    ) -> ValidationRecord:
        if result is True and entry.supported_trust_classification in {
            TrustClassification.LEAN_NATIVE_VERIFIED,
            TrustClassification.LEAN_KERNEL_VERIFIED,
        }:
            provenance = self.artifact.provenance["lean_validation"]
            result = canonical_json_bytes(
                {
                    "schema_version": 1,
                    "accepted": True,
                    "artifact_digest": self.artifact.artifact_digest,
                    "artifact_envelope_digest": sha256_digest(
                        canonical_json_bytes(self.artifact.to_dict())
                    ),
                    "payload_digest": self.artifact.payload_digest,
                    "validator_digest": entry.validator_digest,
                    "validator_implementation_digest": entry.implementation_digest,
                    "toolchain_digest": entry.toolchain_digest,
                    "policy_digest": policy.digest,
                    "locked_spec_digest": provenance["locked_spec_digest"],
                    "theorem_name": provenance["theorem_name"],
                    "theorem_type": provenance["theorem_type"],
                    "build_output_digest": provenance["build_output_digest"],
                    "axiom_result": [],
                    "command_digest": provenance["command_digest"],
                    "exit_status": "succeeded",
                    "exit_code": 0,
                }
            ).decode("utf-8")
        return ValidationRecord(
            artifact_digest=self.artifact.artifact_digest,
            validator_digest=entry.validator_digest,
            logical_scope=self.scope,
            result=result,
            supported_trust_classification=entry.supported_trust_classification,
            toolchain_digest=entry.toolchain_digest,
            acceptance_policy_digest=policy.digest,
            timestamp="2026-08-11T00:00:00Z",
        ).with_digest()

    def test_validation_execution_evidence_is_mandatory_and_nonempty(self) -> None:
        record = self.validation_for("schema")
        with self.assertRaises(TypeError):
            _require_validation_eligible(
                record,
                artifact=self.artifact,
                capability="schema",
                policy=self.policy,
                registry=self.registry,
                problem_manifest_digest=digest("unit-problem-manifest"),
            )

        class EmptyResolver:
            def require_chain(self, *args: object) -> tuple[ValidatorExecutionRecord, ...]:
                return ()

        with self.assertRaisesRegex(PolicyError, "nonempty exact receipt"):
            _require_validation_eligible(
                record,
                artifact=self.artifact,
                capability="schema",
                policy=self.policy,
                registry=self.registry,
                execution_resolver=EmptyResolver(),
                problem_manifest_digest=digest("unit-problem-manifest"),
            )

    def test_lean_trust_requires_exact_canonical_bound_verifier_output(self) -> None:
        entry = validator(
            "graph", trust=TrustClassification.LEAN_KERNEL_VERIFIED
        )
        registry = make_registry(
            validators=(validator("schema"), entry, validator("node-extra"))
        )
        policy = make_policy(registry.digest)
        valid = self.validation_for_entry(entry, policy)
        self.assertEqual(
            require_validation_eligible(
                valid,
                artifact=self.artifact,
                capability="graph",
                policy=policy,
                registry=registry,
            ),
            entry,
        )

        for weak_result in (True, "verified", "passed"):
            with self.subTest(weak_result=weak_result):
                record = replace(valid, digest="", result=weak_result).with_digest()
                with self.assertRaises(PolicyError):
                    require_validation_eligible(
                        record,
                        artifact=self.artifact,
                        capability="graph",
                        policy=policy,
                        registry=registry,
                    )

        original_output = json.loads(valid.result)
        mutations = {
            "payload_digest": digest("substituted-payload"),
            "artifact_envelope_digest": digest("substituted-envelope"),
            "locked_spec_digest": digest("substituted-spec"),
            "theorem_name": "Tests.substituted",
            "theorem_type": "False",
            "build_output_digest": digest("substituted-build-output"),
            "validator_implementation_digest": digest("substituted-implementation"),
            "command_digest": digest("substituted-command"),
            "exit_status": "failed",
            "exit_code": 1,
        }
        for field, value in mutations.items():
            with self.subTest(field=field):
                changed_output = {**original_output, field: value}
                changed = replace(
                    valid,
                    digest="",
                    result=canonical_json_bytes(changed_output).decode("utf-8"),
                ).with_digest()
                with self.assertRaises(PolicyError):
                    require_validation_eligible(
                        changed,
                        artifact=self.artifact,
                        capability="graph",
                        policy=policy,
                        registry=registry,
                    )

    def test_lean_output_parser_rejects_duplicate_nonfinite_and_noncanonical_json(self) -> None:
        entry = validator(
            "graph", trust=TrustClassification.LEAN_NATIVE_VERIFIED
        )
        registry = make_registry(
            validators=(validator("schema"), entry, validator("node-extra"))
        )
        policy = make_policy(registry.digest)
        valid = self.validation_for_entry(entry, policy)
        assert isinstance(valid.result, str)
        invalid_outputs = (
            valid.result + " ",
            valid.result.replace(
                '"accepted":true,', '"accepted":true,"accepted":true,', 1
            ),
            valid.result.replace('"exit_code":0', '"exit_code":NaN', 1),
        )
        for invalid in invalid_outputs:
            with self.subTest(output=invalid[-32:]):
                record = replace(valid, digest="", result=invalid).with_digest()
                with self.assertRaises(PolicyError):
                    require_validation_eligible(
                        record,
                        artifact=self.artifact,
                        capability="graph",
                        policy=policy,
                        registry=registry,
                    )

    def reproduction_for(
        self,
        level: ReproductionLevel,
        *,
        route_subject: ClosureRouteSubject | None = None,
        bundle: VerifiedReproductionBundle | None = None,
        policy: AcceptancePolicy | None = None,
        registry: ValidatorRegistry | None = None,
    ) -> ReproductionRecord:
        route_subject = self.route_subject if route_subject is None else route_subject
        bundle = self.reproduction_bundles[level] if bundle is None else bundle
        policy = self.policy if policy is None else policy
        registry = self.registry if registry is None else registry
        entry = next(
            item for item in registry.reproducer_entries if item.level is level
        )
        return ReproductionRecord(
            subject_digest=route_subject.digest,
            acceptance_policy_digest=policy.digest,
            level=level,
            result="passed",
            bundle_digest=bundle.bundle_digest,
            runner_digest=entry.runner_digest,
            command_digest=entry.allowed_command_digests[0],
            log_digest=digest(f"log:{level.value}"),
            exit_code=0,
            environment_digest=digest("environment"),
            toolchain_digest=entry.toolchain_digest,
            timestamp="2026-08-11T00:01:00Z",
        ).with_digest()

    def test_validation_requires_exact_bindings_and_pins(self) -> None:
        record = self.validation_for("graph")
        entry = require_validation_eligible(
            record,
            artifact=self.artifact,
            capability="graph",
            policy=self.policy,
            registry=self.registry,
        )
        self.assertEqual(entry.capability, "graph")

        other_scope = ScopeRef(
            domain_pack_and_version="graphs@1",
            normalized_scope_digest=digest("other-scope"),
            scope_payload={"n": 9},
        )
        mutations = (
            ("artifact_digest", digest("other-artifact")),
            ("acceptance_policy_digest", digest("other-policy")),
            ("logical_scope", other_scope),
            ("validator_digest", digest("other-validator")),
            ("toolchain_digest", digest("other-toolchain")),
            ("supported_trust_classification", TrustClassification.UNVERIFIED),
            ("result", False),
        )
        for field, value in mutations:
            with self.subTest(field=field):
                changed = replace(record, **{field: value}).with_digest()
                with self.assertRaises(PolicyError):
                    require_validation_eligible(
                        changed,
                        artifact=self.artifact,
                        capability="graph",
                        policy=self.policy,
                        registry=self.registry,
                    )

        tampered = replace(record, timestamp="2026-08-11T00:00:01Z")
        with self.assertRaisesRegex(PolicyError, "digest"):
            require_validation_eligible(
                tampered,
                artifact=self.artifact,
                capability="graph",
                policy=self.policy,
                registry=self.registry,
            )

    def test_complete_validation_set_is_exact_and_node_additions_are_required(self) -> None:
        schema = self.validation_for("schema")
        graph = self.validation_for("graph")
        self.assertEqual(
            require_artifact_validations(
                self.artifact,
                (schema, graph),
                policy=self.policy,
                registry=self.registry,
            ),
            (schema, graph),
        )
        with self.assertRaisesRegex(PolicyError, "0 eligible"):
            require_artifact_validations(
                self.artifact,
                (schema,),
                policy=self.policy,
                registry=self.registry,
            )
        with self.assertRaisesRegex(PolicyError, "2 eligible"):
            require_artifact_validations(
                self.artifact,
                (schema, graph, graph),
                policy=self.policy,
                registry=self.registry,
            )

        # The third validator is pinned by the NodeSpec addition.  A record for
        # it has the same subject/scope bindings as every other validator.
        node_record = self.validation_for("node-extra")
        self.assertEqual(
            len(
                require_artifact_validations(
                    self.artifact,
                    (schema, graph, node_record),
                    policy=self.policy,
                    registry=self.registry,
                    node_spec=make_node("node-extra"),
                )
            ),
            3,
        )

    def test_trust_is_aggregated_across_all_required_validations(self) -> None:
        external = validator(
            "schema", trust=TrustClassification.EXTERNAL_CHECKED
        )
        kernel = validator(
            "graph", trust=TrustClassification.LEAN_KERNEL_VERIFIED
        )
        mixed_registry = make_registry(validators=(external, kernel))
        kernel_policy = make_policy(
            mixed_registry.digest,
            minimum_trust_classification=TrustClassification.LEAN_KERNEL_VERIFIED,
            independent_second_check_required=True,
        )
        external_record = self.validation_for_entry(external, kernel_policy)
        kernel_record = self.validation_for_entry(kernel, kernel_policy)
        selected = require_artifact_validations(
            self.artifact,
            (external_record, kernel_record),
            policy=kernel_policy,
            registry=mixed_registry,
        )
        self.assertEqual(selected, (external_record, kernel_record))

        external_graph = validator(
            "graph", trust=TrustClassification.EXTERNAL_CHECKED
        )
        external_registry = make_registry(
            validators=(external, external_graph)
        )
        external_policy = make_policy(
            external_registry.digest,
            minimum_trust_classification=TrustClassification.LEAN_KERNEL_VERIFIED,
        )
        external_only_records = (
            self.validation_for_entry(external, external_policy),
            self.validation_for_entry(external_graph, external_policy),
        )
        with self.assertRaisesRegex(PolicyError, "aggregate artifact trust"):
            require_artifact_validations(
                self.artifact,
                external_only_records,
                policy=external_policy,
                registry=external_registry,
            )

    def test_independent_second_check_requires_distinct_validator_and_code(self) -> None:
        strict_policy = make_policy(
            self.registry.digest,
            independent_second_check_required=True,
        )
        strict_records = tuple(
            self.validation_for_entry(entry, strict_policy)
            for entry in self.registry.validator_entries
            if entry.capability in {"schema", "graph"}
        )
        self.assertEqual(
            len(
                require_artifact_validations(
                    self.artifact,
                    strict_records,
                    policy=strict_policy,
                    registry=self.registry,
                )
            ),
            2,
        )

        schema = validator("schema")
        graph = validator("graph")
        collisions = (
            (
                replace(graph, validator_digest=schema.validator_digest),
                "validator",
            ),
            (
                replace(graph, implementation_digest=schema.implementation_digest),
                "implementation",
            ),
        )
        for colliding_graph, collision in collisions:
            with self.subTest(collision=collision):
                registry = make_registry(validators=(schema, colliding_graph))
                policy = make_policy(
                    registry.digest,
                    independent_second_check_required=True,
                )
                records = (
                    self.validation_for_entry(schema, policy),
                    self.validation_for_entry(colliding_graph, policy),
                )
                with self.assertRaisesRegex(PolicyError, "independent second check"):
                    require_artifact_validations(
                        self.artifact,
                        records,
                        policy=policy,
                        registry=registry,
                    )

    def test_reproduction_requires_exact_pinned_tuple_and_positive_exit(self) -> None:
        record = self.reproduction_for(ReproductionLevel.RESULT_VERIFICATION)
        bundle = self.reproduction_bundles[ReproductionLevel.RESULT_VERIFICATION]
        entry = require_reproduction_eligible(
            record,
            route_subject=self.route_subject,
            problem_manifest_digest=self.problem_manifest_digest,
            bundle=bundle,
            policy=self.policy,
            registry=self.registry,
            execution_resolver=_UNIT_REPRODUCTION_EXECUTIONS,
        )
        self.assertIs(entry.level, ReproductionLevel.RESULT_VERIFICATION)

        mutations = (
            ("subject_digest", digest("other-subject")),
            ("bundle_digest", digest("other-bundle")),
            ("acceptance_policy_digest", digest("other-policy")),
            ("runner_digest", digest("other-runner")),
            ("command_digest", digest("other-command")),
            ("toolchain_digest", digest("other-toolchain")),
            ("result", False),
            ("exit_code", 1),
        )
        for field, value in mutations:
            with self.subTest(field=field):
                changed = replace(record, **{field: value}).with_digest()
                with self.assertRaises(PolicyError):
                    require_reproduction_eligible(
                        changed,
                        route_subject=self.route_subject,
                        problem_manifest_digest=self.problem_manifest_digest,
                        bundle=bundle,
                        policy=self.policy,
                        registry=self.registry,
                        execution_resolver=_UNIT_REPRODUCTION_EXECUTIONS,
                    )

        tampered = replace(record, timestamp="2026-08-11T00:00:01Z")
        with self.assertRaisesRegex(PolicyError, "digest"):
            require_reproduction_eligible(
                tampered,
                route_subject=self.route_subject,
                problem_manifest_digest=self.problem_manifest_digest,
                bundle=bundle,
                policy=self.policy,
                registry=self.registry,
                execution_resolver=_UNIT_REPRODUCTION_EXECUTIONS,
            )

    def test_reproduction_execution_resolver_is_mandatory_and_nonempty(self) -> None:
        record = self.reproduction_for(ReproductionLevel.RESULT_VERIFICATION)
        bundle = self.reproduction_bundles[ReproductionLevel.RESULT_VERIFICATION]
        with self.assertRaises(TypeError):
            require_reproduction_eligible(
                record,
                route_subject=self.route_subject,
                problem_manifest_digest=self.problem_manifest_digest,
                bundle=bundle,
                policy=self.policy,
                registry=self.registry,
            )

        class EmptyResolver:
            def require_execution(self, *args: object, **kwargs: object) -> None:
                raise LookupError("no retained execution receipt")

        with self.assertRaisesRegex(PolicyError, "lacks an exact eligible"):
            require_reproduction_eligible(
                record,
                route_subject=self.route_subject,
                problem_manifest_digest=self.problem_manifest_digest,
                bundle=bundle,
                policy=self.policy,
                registry=self.registry,
                execution_resolver=EmptyResolver(),
            )

    def test_required_reproduction_levels_and_complete_set(self) -> None:
        result = self.reproduction_for(ReproductionLevel.RESULT_VERIFICATION)
        build = self.reproduction_for(ReproductionLevel.BUILD_REPRODUCTION)
        self.assertEqual(
            required_reproduction_levels(self.policy),
            (
                ReproductionLevel.RESULT_VERIFICATION,
                ReproductionLevel.BUILD_REPRODUCTION,
            ),
        )
        bundles = self.reproduction_bundles
        self.assertEqual(
            require_reproductions(
                (result, build),
                route_subject=self.route_subject,
                problem_manifest_digest=self.problem_manifest_digest,
                bundles=bundles,
                policy=self.policy,
                registry=self.registry,
                execution_resolver=_UNIT_REPRODUCTION_EXECUTIONS,
            ),
            (result, build),
        )
        with self.assertRaisesRegex(PolicyError, "0 eligible"):
            require_reproductions(
                (result,),
                route_subject=self.route_subject,
                problem_manifest_digest=self.problem_manifest_digest,
                bundles=bundles,
                policy=self.policy,
                registry=self.registry,
                execution_resolver=_UNIT_REPRODUCTION_EXECUTIONS,
            )
        with self.assertRaisesRegex(PolicyError, "no verified bundle"):
            require_reproductions(
                (result, build),
                route_subject=self.route_subject,
                problem_manifest_digest=self.problem_manifest_digest,
                bundles={result.level: bundles[result.level]},
                policy=self.policy,
                registry=self.registry,
                execution_resolver=_UNIT_REPRODUCTION_EXECUTIONS,
            )

    def test_ambiguous_reproducer_registration_fails_closed(self) -> None:
        duplicate = reproducer(ReproductionLevel.RESULT_VERIFICATION)
        registry = make_registry(
            reproducers=(
                duplicate,
                duplicate,
                reproducer(ReproductionLevel.BUILD_REPRODUCTION),
            )
        )
        policy = make_policy(
            registry.digest,
            result_verification_required=True,
            build_reproduction_required=True,
        )
        route_subject = self.route_for(policy)
        bundle = self.bundle_for(
            ReproductionLevel.RESULT_VERIFICATION,
            route_subject,
            policy,
            registry,
        )
        entry = duplicate
        record = self.reproduction_for(
            ReproductionLevel.RESULT_VERIFICATION,
            route_subject=route_subject,
            bundle=bundle,
            policy=policy,
            registry=registry,
        )
        with self.assertRaisesRegex(PolicyError, "exactly one"):
            require_reproduction_eligible(
                record,
                route_subject=route_subject,
                problem_manifest_digest=self.problem_manifest_digest,
                bundle=bundle,
                policy=policy,
                registry=registry,
                execution_resolver=_UNIT_REPRODUCTION_EXECUTIONS,
            )


if __name__ == "__main__":
    unittest.main()
