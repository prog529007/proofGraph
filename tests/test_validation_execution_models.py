from __future__ import annotations

from dataclasses import replace
import unittest

from proofgraph.canonical import SchemaValidationError, sha256_digest
from proofgraph.models import (
    ClaimStatus,
    ClosureRouteSubject,
    ScopeRef,
    ValidatorCommandSpec,
    ValidatorExecutionRecord,
    ValidatorInputBinding,
    ValidatorResultChannel,
    ValidatorResultProtocol,
    ValidatorStorageClass,
    ValidatorUpstreamBinding,
    ValidatorUpstreamChannel,
    ValidatorWorkflowSpec,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def scope() -> ScopeRef:
    return ScopeRef(
        domain_pack_and_version="tests/1",
        normalized_scope_digest=digest("scope"),
        scope_payload={"n": 4},
    )


def command_spec(*, stage: str = "lean_build") -> ValidatorCommandSpec:
    return ValidatorCommandSpec(
        stage=stage,
        stage_implementation_digest=digest(f"{stage}-implementation"),
        stage_toolchain_digest=digest("toolchain"),
        executable_alias="python3",
        executable_digest=digest("python3"),
        argv_template=("python3", "{script}", "{subject}"),
        input_layout={"script": "bin/check.py", "subject": "inputs/Spec.lean"},
        fixed_input_digests={"script": digest("script")},
        dynamic_input_roles=("subject",),
        required_upstream_bindings={},
        passive_input_roles=(),
        result_channel=ValidatorResultChannel.STDOUT,
        result_protocol=ValidatorResultProtocol.OPAQUE_SUCCESS,
        expected_exit_code=0,
        environment={"LEAN_ABORT_ON_PANIC": "1"},
        resource_limits={
            "timeout_seconds": 30,
            "memory_bytes": 256 * 1024 * 1024,
            "process_limit": 1,
        },
        network_policy={"mode": "disabled"},
    ).with_digest()


class ValidatorExecutionModelTests(unittest.TestCase):
    def test_route_subject_is_terminal_digest_bound_and_exact(self) -> None:
        route = ClosureRouteSubject(
            problem_manifest_digest=digest("problem-manifest"),
            claim_digest=digest("claim"),
            logical_scope=scope(),
            derived_status=ClaimStatus.DISPROVED,
            supporting_edge_digest=digest("edge"),
            dependency_closure_digest=digest("dependencies"),
            acceptance_policy_digest=digest("policy"),
            closure_validator_digest=digest("closure-validator"),
        ).with_digest()
        self.assertTrue(route.verify_digest())
        self.assertEqual(ClosureRouteSubject.from_dict(route.to_dict()), route)
        with self.assertRaises(SchemaValidationError):
            replace(route, derived_status=ClaimStatus.UNRESOLVED)

    def test_command_spec_round_trip_and_closed_protocol_literals(self) -> None:
        spec = command_spec()
        self.assertTrue(spec.verify_digest())
        self.assertEqual(ValidatorCommandSpec.from_dict(spec.to_dict()), spec)
        self.assertEqual(
            {item.value for item in ValidatorResultProtocol},
            {
                "canonical-json-accepted/1",
                "canonical-json-inline/1",
                "opaque-success/1",
            },
        )

    def test_command_spec_rejects_ambiguous_or_ignored_inputs(self) -> None:
        base = command_spec()
        mutations = (
            {"input_layout": {"script": "../check.py", "subject": "Spec.lean"}},
            {"argv_template": ("python3", "{script}")},
            {"dynamic_input_roles": ()},
            {"fixed_input_digests": {"script": digest("script"), "subject": digest("x")}},
            {"resource_limits": {"timeout_seconds": True, "memory_bytes": 1, "process_limit": 1}},
            {"resource_limits": {"timeout_seconds": 1, "memory_bytes": 1, "process_limit": 2}},
            {"network_policy": {"mode": "forbidden"}},
            {"network_policy": {"mode": "disabled", "ignored": True}},
            {"environment": {"LD_PRELOAD": "/tmp/x"}},
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation), self.assertRaises(
                SchemaValidationError
            ):
                replace(base, digest="", **mutation)

    def test_artifact_binding_reserves_exact_dynamic_artifact_roles(self) -> None:
        upstream = ValidatorUpstreamBinding(
            stage="lean_build", channel=ValidatorUpstreamChannel.RESULT
        )
        binding = ValidatorCommandSpec(
            stage="artifact_binding",
            stage_implementation_digest=digest("binder"),
            stage_toolchain_digest=digest("toolchain"),
            executable_alias="python3",
            executable_digest=digest("python3"),
            argv_template=(
                "python3",
                "{script}",
                "{artifact_envelope}",
                "{artifact_payload}",
                "{lean_result}",
            ),
            input_layout={
                "script": "bin/bind.py",
                "artifact_envelope": "inputs/artifact.json",
                "artifact_payload": "inputs/artifact.bin",
                "lean_result": "inputs/lean.result",
            },
            fixed_input_digests={"script": digest("binder-script")},
            dynamic_input_roles=("artifact_envelope", "artifact_payload"),
            required_upstream_bindings={"lean_result": upstream},
            passive_input_roles=(),
            result_channel=ValidatorResultChannel.STDOUT,
            result_protocol=ValidatorResultProtocol.CANONICAL_JSON_INLINE,
            expected_exit_code=0,
            environment={},
            resource_limits={
                "timeout_seconds": 30,
                "memory_bytes": 1_000_000,
                "process_limit": 1,
            },
            network_policy={"mode": "disabled"},
        ).with_digest()
        self.assertTrue(binding.verify_digest())
        with self.assertRaises(SchemaValidationError):
            replace(
                binding,
                digest="",
                dynamic_input_roles=("artifact_envelope",),
                fixed_input_digests={
                    "script": digest("binder-script"),
                    "artifact_payload": digest("payload"),
                },
            )

    def test_passive_inputs_are_staged_but_never_interpolated_into_argv(self) -> None:
        upstream = ValidatorUpstreamBinding(
            stage="lean_build", channel=ValidatorUpstreamChannel.RESULT
        )
        spec = ValidatorCommandSpec(
            stage="lean_audit",
            stage_implementation_digest=digest("lean-audit"),
            stage_toolchain_digest=digest("toolchain"),
            executable_alias="lean",
            executable_digest=digest("lean"),
            argv_template=("lean", "{audit_source}"),
            input_layout={
                "audit_source": "Audit.lean",
                "spec_olean": "Spec.olean",
            },
            fixed_input_digests={"audit_source": digest("audit-source")},
            dynamic_input_roles=(),
            required_upstream_bindings={"spec_olean": upstream},
            passive_input_roles=("spec_olean",),
            result_channel=ValidatorResultChannel.STDOUT,
            result_protocol=ValidatorResultProtocol.OPAQUE_SUCCESS,
            expected_exit_code=0,
            environment={},
            resource_limits={
                "timeout_seconds": 30,
                "memory_bytes": 1_000_000,
                "process_limit": 1,
            },
            network_policy={"mode": "disabled"},
        ).with_digest()
        self.assertTrue(spec.verify_digest())
        self.assertEqual(ValidatorCommandSpec.from_dict(spec.to_dict()), spec)
        for mutation in (
            {"passive_input_roles": ("missing",)},
            {"passive_input_roles": ("spec_olean", "spec_olean")},
            {
                "passive_input_roles": ("spec_olean",),
                "argv_template": ("lean", "{audit_source}", "{spec_olean}"),
            },
            {
                "passive_input_roles": (),
                "argv_template": ("lean", "{audit_source}"),
            },
        ):
            with self.subTest(mutation=mutation), self.assertRaises(
                SchemaValidationError
            ):
                replace(spec, digest="", **mutation)

    def test_workflow_and_execution_records_are_strict_and_digest_bound(self) -> None:
        spec = command_spec()
        workflow = ValidatorWorkflowSpec(
            validator_digest=digest("validator"),
            toolchain_digest=digest("toolchain"),
            command_spec_digests=(spec.digest,),
        ).with_digest()
        binding = ValidatorInputBinding(
            role="script",
            relative_path="bin/check.py",
            blob_digest=digest("script"),
            storage_class=ValidatorStorageClass.ORDINARY,
        )
        record = ValidatorExecutionRecord(
            validation_record_digest=digest("validation"),
            stage=spec.stage,
            artifact_digest=digest("artifact"),
            capability="lean.kernel",
            acceptance_policy_digest=digest("policy"),
            validator_registry_digest=digest("registry"),
            validator_digest=workflow.validator_digest,
            validator_implementation_digest=workflow.digest,
            validator_toolchain_digest=workflow.toolchain_digest,
            workflow_spec_digest=workflow.digest,
            command_spec_digest=spec.digest,
            stage_implementation_digest=spec.stage_implementation_digest,
            stage_toolchain_digest=spec.stage_toolchain_digest,
            executable_alias=spec.executable_alias,
            executable_digest=spec.executable_digest,
            resolved_executable_path="/usr/bin/python3.12",
            attempt_id="validator-attempt",
            attempt_record_digest=digest("attempt-envelope"),
            terminal_event_digest=digest("terminal"),
            input_bindings=(binding,),
            upstream_execution_digests=(),
            result_blob_digest=digest("result"),
            stdout_digest=digest("stdout"),
            stderr_digest=digest("stderr"),
            executor_authority_digest=digest("executor-authority"),
            executor_interface_version="core.executor/1",
            isolation_backend="linux-landlock-seccomp/1",
            timestamp="2026-08-11T00:00:00Z",
        ).with_digest()
        self.assertTrue(record.verify_digest())
        self.assertEqual(ValidatorExecutionRecord.from_dict(record.to_dict()), record)
        with self.assertRaises(SchemaValidationError):
            replace(record, digest="", workflow_spec_digest=digest("other"))
        with self.assertRaises(SchemaValidationError):
            replace(record, digest="", input_bindings=(binding, binding))


if __name__ == "__main__":
    unittest.main()
