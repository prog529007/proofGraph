from __future__ import annotations

from dataclasses import replace
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from proofgraph.canonical import (
    SchemaValidationError,
    canonical_json_bytes,
    record_digest,
    sha256_digest,
)
from proofgraph.onboarding import (
    CAMPAIGN_PLAN_PATH,
    PACKAGE_LOCK_ROOT_PATH,
    SEMANTIC_REVIEW_REQUEST_PATH,
    CampaignActivationError,
    CampaignActivationRecordV2,
    CampaignApprovalError,
    CampaignBudget,
    CampaignExecutionPolicy,
    CampaignPackageError,
    CampaignPackageBuildFile,
    CampaignPreflightError,
    CampaignPreflightReceipt,
    CampaignStopPolicy,
    PackagePublicationError,
    PreflightCheck,
    ProblemProfile,
    ProblemProfileError,
    ProblemProfileRegistry,
    ProfileInput,
    SemanticReviewApproval,
    StrategyCommandBinding,
    build_campaign_package,
    load_campaign_package,
    publish_campaign_package,
)


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "problems" / "synthetic_false"

PROFILE_FILES = {
    "acceptance_policy.yaml": ("acceptance_policy", "application/json"),
    "counterexample.schema.json": ("counterexample_schema", "application/schema+json"),
    "executable_model.py": ("executable_model", "text/x-python"),
    "lean/ProofGraphSynthetic/False/Spec.lean": ("formal_model", "text/x-lean"),
    "literature.md": ("literature_snapshot", "text/markdown"),
    "problem.yaml": ("problem_manifest", "application/json"),
    "reproduction_commands.lock.json": ("reproduction_lock", "application/json"),
    "sanity/examples.json": ("sanity_suite", "application/json"),
    "statement.md": ("statement_snapshot", "text/markdown"),
    "toolchain.lock.json": ("toolchain_lock", "application/json"),
    "validator_implementations.lock.json": ("implementation_lock", "application/json"),
    "validator_registry.yaml": ("validator_registry", "application/json"),
}


def profile() -> ProblemProfile:
    execution_policy = CampaignExecutionPolicy.production_local(
        max_stdout_bytes=1024,
        max_stderr_bytes=1024,
        max_output_file_bytes=1024 * 1024,
        max_aggregate_output_bytes=1024 * 1024,
    )
    return ProblemProfile(
        profile_id="synthetic.bounded-square",
        profile_version="1.0.0",
        domain_pack_and_version="proofgraph.synthetic@1",
        domain_pack_registration_digest=sha256_digest(
            b"proofgraph.synthetic@1 trusted registration"
        ),
        required_inputs=tuple(
            ProfileInput(path=path, role=role, media_type=media_type)
            for path, (role, media_type) in sorted(PROFILE_FILES.items())
        ),
        accepted_artifact_kinds=(
            "core/FormalStatement@1",
            "synthetic/BoundedSquareCounterexample@1",
        ),
        required_validation_capabilities=(
            "synthetic.candidate.external",
            "synthetic.claim.lean_kernel",
            "synthetic.semantic_triangle.external",
        ),
        strategy_ids=("synthetic.search",),
        strategy_command_bindings=(
            StrategyCommandBinding(
                strategy_id="synthetic.search",
                command_spec_digest=sha256_digest(
                    b"synthetic.search reviewed command"
                ),
                expected_edge_kind="refutes",
            ),
        ),
        execution_policy=execution_policy,
        root_claim_kind="conjecture",
        route_template="leaf-evidence-route-v1",
        implementation_lock_paths=("validator_implementations.lock.json",),
        reproduction_lock_paths=("reproduction_commands.lock.json",),
    ).with_digest()


def campaign_build(*, source: Path = SOURCE):
    return build_campaign_package(
        source,
        profile=profile(),
        campaign_id="synthetic-false-discovery",
        campaign_version="1.0.0",
        root_claim={"claim_digest": sha256_digest(b"synthetic root claim")},
        budget=CampaignBudget(
            max_attempts=8,
            max_wall_time_seconds=60,
            max_retries_per_action=1,
        ),
        stop_policy=CampaignStopPolicy(stop_on_first_eligible_route=True),
        requested_by="test-review-coordinator",
        requested_at="2026-08-13T00:00:00Z",
    )


def external_gate_records(build):
    approval = SemanticReviewApproval(
        semantic_review_request_digest=build.semantic_review_request.digest,
        problem_id=build.campaign_plan.problem_id,
        problem_version=build.campaign_plan.problem_version,
        campaign_plan_digest=build.campaign_plan.digest,
        problem_profile_digest=build.profile.digest,
        package_lock_root_digest=build.package_lock_root.digest,
        execution_policy_digest=build.profile.execution_policy.digest,
        executor_authority_digest=(
            build.profile.execution_policy.executor_authority_digest
        ),
        approved_by="external-reviewer",
        approved_at="2026-08-13T00:00:01Z",
    ).with_digest()
    subjects = {
        "acceptance_policy": build.problem_package.acceptance_policy.digest,
        "campaign_plan": build.campaign_plan.digest,
        "execution_policy": build.profile.execution_policy.digest,
        "executor_authority": (
            build.profile.execution_policy.executor_authority_digest
        ),
        "package_lock_root": build.package_lock_root.digest,
        "problem_profile": build.profile.digest,
        "semantic_fingerprint": build.problem_package.semantic_fingerprint,
        "validator_registry": build.problem_package.validator_registry.digest,
    }
    preflight = CampaignPreflightReceipt(
        campaign_id=build.campaign_plan.campaign_id,
        campaign_plan_digest=build.campaign_plan.digest,
        problem_profile_digest=build.profile.digest,
        package_lock_root_digest=build.package_lock_root.digest,
        semantic_review_approval_digest=approval.digest,
        execution_policy_digest=build.profile.execution_policy.digest,
        executor_authority_digest=(
            build.profile.execution_policy.executor_authority_digest
        ),
        checks=tuple(
            PreflightCheck(name=name, subject_digest=digest, passed=True)
            for name, digest in sorted(subjects.items())
        ),
        passed=True,
        checked_at="2026-08-13T00:00:02Z",
    ).with_digest()
    activation = CampaignActivationRecordV2(
        campaign_id=build.campaign_plan.campaign_id,
        campaign_plan_digest=build.campaign_plan.digest,
        problem_profile_digest=build.profile.digest,
        package_lock_root_digest=build.package_lock_root.digest,
        semantic_review_request_digest=build.semantic_review_request.digest,
        semantic_review_approval_digest=approval.digest,
        semantic_fingerprint=build.problem_package.semantic_fingerprint,
        problem_manifest_digest=build.campaign_plan.problem_manifest_digest,
        acceptance_policy_digest=build.problem_package.acceptance_policy.digest,
        validator_registry_digest=build.problem_package.validator_registry.digest,
        preflight_receipt_digest=preflight.digest,
        execution_policy_digest=build.profile.execution_policy.digest,
        executor_authority_digest=(
            build.profile.execution_policy.executor_authority_digest
        ),
        activated_at="2026-08-13T00:00:03Z",
    ).with_digest()
    return approval, preflight, activation


class ProblemProfileTests(unittest.TestCase):
    def test_production_execution_policy_is_exact_and_positive(self) -> None:
        policy = profile().execution_policy
        self.assertEqual(policy.mode, "production")
        with self.assertRaises(SchemaValidationError):
            replace(
                policy,
                executor_authority_digest=sha256_digest(b"substituted executor"),
            )
        with self.assertRaises(SchemaValidationError):
            CampaignExecutionPolicy(
                mode="production",
                executor_authority_digest=policy.executor_authority_digest,
                executor_interface_version=policy.executor_interface_version,
                isolation_backend=policy.isolation_backend,
                max_stdout_bytes=0,
                max_stderr_bytes=1,
                max_output_file_bytes=1,
                max_aggregate_output_bytes=1,
                max_output_entries=1,
            )

    def test_registry_requires_exact_digest_valid_unique_profiles(self) -> None:
        selected = profile()
        registry = ProblemProfileRegistry((selected,))
        self.assertEqual(
            registry.resolve(selected.profile_id, selected.profile_version), selected
        )
        with self.assertRaises(ProblemProfileError):
            registry.register(selected)
        registry.freeze()
        with self.assertRaises(ProblemProfileError):
            registry.register(replace(selected, profile_version="2.0.0").with_digest())
        with self.assertRaises(ProblemProfileError):
            registry.resolve(selected.profile_id, "missing")

        corrupted = profile()
        object.__setattr__(corrupted, "root_claim_kind", "")
        object.__setattr__(corrupted, "digest", record_digest(corrupted))
        with self.assertRaises(ProblemProfileError):
            ProblemProfileRegistry((corrupted,))

    def test_profiles_and_campaign_policies_fail_closed(self) -> None:
        selected = profile()
        with self.assertRaises(SchemaValidationError):
            replace(selected, strategy_ids=("z", "a")).with_digest()
        with self.assertRaises(SchemaValidationError):
            replace(
                selected,
                required_inputs=selected.required_inputs
                + (selected.required_inputs[-1],),
            ).with_digest()
        with self.assertRaises(SchemaValidationError):
            CampaignBudget(
                max_attempts=True,  # type: ignore[arg-type]
                max_wall_time_seconds=1,
                max_retries_per_action=0,
            )
        with self.assertRaises(SchemaValidationError):
            CampaignStopPolicy(
                stop_on_first_eligible_route=True,
                budget_exhaustion_outcome="disproved",
            )
        with self.assertRaisesRegex(SchemaValidationError, "bind every"):
            replace(selected, strategy_command_bindings=()).with_digest()

    def test_empty_capability_and_lock_sets_are_valid_but_nested_subclasses_are_not(self) -> None:
        selected = profile()
        minimal = replace(
            selected,
            required_validation_capabilities=(),
            implementation_lock_paths=(),
            reproduction_lock_paths=(),
        ).with_digest()
        self.assertTrue(minimal.verify_digest())

        class DerivedInput(ProfileInput):
            pass

        derived = DerivedInput(
            path=selected.required_inputs[0].path,
            role=selected.required_inputs[0].role,
            media_type=selected.required_inputs[0].media_type,
        )
        with self.assertRaisesRegex(SchemaValidationError, "exact ProfileInput"):
            replace(
                selected,
                required_inputs=(derived, *selected.required_inputs[1:]),
            ).with_digest()


class CampaignPackageLifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.build = campaign_build()
        self.registry = ProblemProfileRegistry((self.build.profile,)).freeze()
        temporary = tempfile.TemporaryDirectory(prefix="proofgraph-onboarding-")
        self.addCleanup(temporary.cleanup)
        self.destination = Path(temporary.name)
        self.package = publish_campaign_package(self.build, self.destination)

    def test_build_is_deterministic_and_contains_no_approval(self) -> None:
        again = campaign_build()
        self.assertEqual(self.build.campaign_plan, again.campaign_plan)
        self.assertEqual(self.build.package_lock_root, again.package_lock_root)
        self.assertEqual(
            self.build.semantic_review_request, again.semantic_review_request
        )
        self.assertEqual(self.build.files, again.files)
        paths = {entry.path for entry in self.build.files}
        self.assertEqual(
            paths,
            set(PROFILE_FILES)
            | {
                CAMPAIGN_PLAN_PATH,
                PACKAGE_LOCK_ROOT_PATH,
                SEMANTIC_REVIEW_REQUEST_PATH,
            },
        )
        self.assertFalse(any("approval" in path.casefold() for path in paths))
        self.assertFalse(any("activation" in path.casefold() for path in paths))

    def test_unverified_test_policy_can_never_be_production_execution_ready(self) -> None:
        base = profile()
        test_policy = CampaignExecutionPolicy(
            mode="unverified_test",
            executor_authority_digest=sha256_digest(b"test executor authority"),
            executor_interface_version="tests.executor/1",
            isolation_backend="tests.in-process/1",
            max_stdout_bytes=1024,
            max_stderr_bytes=1024,
            max_output_file_bytes=4096,
            max_aggregate_output_bytes=4096,
            max_output_entries=8,
        ).with_digest()
        test_profile = replace(
            base, execution_policy=test_policy, digest=""
        ).with_digest()
        build = build_campaign_package(
            SOURCE,
            profile=test_profile,
            campaign_id="synthetic-unverified-test",
            campaign_version="1",
            root_claim={"claim_digest": sha256_digest(b"test root")},
            budget=CampaignBudget(
                max_attempts=1,
                max_wall_time_seconds=1,
                max_retries_per_action=0,
            ),
            stop_policy=CampaignStopPolicy(stop_on_first_eligible_route=True),
            requested_by="test",
            requested_at="2026-08-13T00:00:00Z",
        )
        package = publish_campaign_package(build, self.destination / "test-only")
        approval, preflight, activation = external_gate_records(build)
        loaded = load_campaign_package(
            package,
            registry=ProblemProfileRegistry((test_profile,)).freeze(),
            approval=approval,
            preflight=preflight,
            activation=activation,
        )
        self.assertFalse(loaded.execution_ready)
        self.assertTrue(loaded.unverified_test_ready)

    def test_builder_rejects_profile_omitting_a_semantic_package_input(self) -> None:
        selected = profile()
        without_literature = replace(
            selected,
            required_inputs=tuple(
                item for item in selected.required_inputs if item.path != "literature.md"
            ),
        ).with_digest()
        with self.assertRaisesRegex(
            ProblemProfileError, "omits semantic package inputs"
        ):
            build_campaign_package(
                SOURCE,
                profile=without_literature,
                campaign_id="missing-input",
                campaign_version="1",
                root_claim={"claim_digest": sha256_digest(b"root")},
                budget=CampaignBudget(
                    max_attempts=1,
                    max_wall_time_seconds=1,
                    max_retries_per_action=0,
                ),
                stop_policy=CampaignStopPolicy(
                    stop_on_first_eligible_route=True
                ),
                requested_by="test",
                requested_at="2026-08-13T00:00:00Z",
            )

    def test_lifecycle_matrix_requires_every_exact_external_gate(self) -> None:
        plain = load_campaign_package(self.package, registry=self.registry)
        self.assertTrue(plain.semantic_valid)
        self.assertFalse(plain.approved)
        self.assertFalse(plain.execution_ready)

        approval, preflight, activation = external_gate_records(self.build)
        approved = load_campaign_package(
            self.package, registry=self.registry, approval=approval
        )
        self.assertTrue(approved.approved)
        self.assertFalse(approved.execution_ready)

        preflighted = load_campaign_package(
            self.package,
            registry=self.registry,
            approval=approval,
            preflight=preflight,
        )
        self.assertTrue(preflighted.approved)
        self.assertFalse(preflighted.execution_ready)

        ready = load_campaign_package(
            self.package,
            registry=self.registry,
            approval=approval,
            preflight=preflight,
            activation=activation,
        )
        self.assertTrue(ready.semantic_valid)
        self.assertTrue(ready.approved)
        self.assertTrue(ready.execution_ready)
        self.assertEqual(ready.reverify(self.registry), ready)

    def test_stale_approval_preflight_and_activation_fail_closed(self) -> None:
        approval, preflight, activation = external_gate_records(self.build)
        with self.assertRaises(CampaignApprovalError):
            load_campaign_package(
                self.package,
                registry=self.registry,
                approval=replace(
                    approval,
                    package_lock_root_digest=sha256_digest(b"wrong lock"),
                ).with_digest(),
            )
        with self.assertRaises(CampaignPreflightError):
            load_campaign_package(
                self.package,
                registry=self.registry,
                preflight=preflight,
            )
        failed_check = replace(preflight.checks[0], passed=False)
        failed = replace(
            preflight,
            checks=(failed_check, *preflight.checks[1:]),
            passed=False,
        ).with_digest()
        with self.assertRaises(CampaignPreflightError):
            load_campaign_package(
                self.package,
                registry=self.registry,
                approval=approval,
                preflight=failed,
            )
        wrong_preflight = replace(
            preflight,
            package_lock_root_digest=sha256_digest(b"other package"),
        ).with_digest()
        with self.assertRaises(CampaignPreflightError):
            load_campaign_package(
                self.package,
                registry=self.registry,
                approval=approval,
                preflight=wrong_preflight,
            )
        incomplete_preflight = replace(
            preflight, checks=preflight.checks[1:]
        ).with_digest()
        with self.assertRaises(CampaignPreflightError):
            load_campaign_package(
                self.package,
                registry=self.registry,
                approval=approval,
                preflight=incomplete_preflight,
            )
        with self.assertRaises(CampaignActivationError):
            load_campaign_package(
                self.package,
                registry=self.registry,
                approval=approval,
                activation=activation,
            )
        wrong_activation = replace(
            activation,
            campaign_plan_digest=sha256_digest(b"other plan"),
        ).with_digest()
        with self.assertRaises(CampaignActivationError):
            load_campaign_package(
                self.package,
                registry=self.registry,
                approval=approval,
                preflight=preflight,
                activation=wrong_activation,
            )
        with self.assertRaises(CampaignApprovalError):
            load_campaign_package(
                self.package,
                registry=self.registry,
                approval=canonical_json_bytes(approval.to_dict()),  # type: ignore[arg-type]
            )
        object.__setattr__(approval, "problem_version", "mutated-after-init")
        with self.assertRaises(CampaignApprovalError):
            load_campaign_package(
                self.package, registry=self.registry, approval=approval
            )

    def test_digest_rebound_post_init_gate_mutations_fail_schema_reparse(self) -> None:
        approval, preflight, activation = external_gate_records(self.build)
        object.__setattr__(approval, "decision", "reject")
        object.__setattr__(approval, "digest", record_digest(approval))
        rebound_preflight = replace(
            preflight,
            semantic_review_approval_digest=approval.digest,
        ).with_digest()
        rebound_activation = replace(
            activation,
            semantic_review_approval_digest=approval.digest,
            preflight_receipt_digest=rebound_preflight.digest,
        ).with_digest()
        with self.assertRaises(CampaignApprovalError):
            load_campaign_package(
                self.package,
                registry=self.registry,
                approval=approval,
                preflight=rebound_preflight,
                activation=rebound_activation,
            )

        approval, preflight, activation = external_gate_records(self.build)
        object.__setattr__(preflight, "passed", False)
        object.__setattr__(preflight, "digest", record_digest(preflight))
        rebound_activation = replace(
            activation, preflight_receipt_digest=preflight.digest
        ).with_digest()
        with self.assertRaises(CampaignPreflightError):
            load_campaign_package(
                self.package,
                registry=self.registry,
                approval=approval,
                preflight=preflight,
                activation=rebound_activation,
            )

        approval, preflight, activation = external_gate_records(self.build)
        object.__setattr__(activation, "type", "proofgraph.campaign.activation/999")
        object.__setattr__(activation, "digest", record_digest(activation))
        with self.assertRaises(CampaignActivationError):
            load_campaign_package(
                self.package,
                registry=self.registry,
                approval=approval,
                preflight=preflight,
                activation=activation,
            )

    def test_approval_and_gate_chronology_fail_closed(self) -> None:
        approval, preflight, activation = external_gate_records(self.build)
        early_approval = replace(
            approval, approved_at="2026-08-12T23:59:59Z"
        ).with_digest()
        with self.assertRaises(CampaignApprovalError):
            load_campaign_package(
                self.package, registry=self.registry, approval=early_approval
            )
        early_preflight = replace(
            preflight, checked_at="2026-08-13T00:00:00Z"
        ).with_digest()
        with self.assertRaises(CampaignPreflightError):
            load_campaign_package(
                self.package,
                registry=self.registry,
                approval=approval,
                preflight=early_preflight,
            )
        early_activation = replace(
            activation, activated_at="2026-08-13T00:00:01Z"
        ).with_digest()
        with self.assertRaises(CampaignActivationError):
            load_campaign_package(
                self.package,
                registry=self.registry,
                approval=approval,
                preflight=preflight,
                activation=early_activation,
            )

    def test_publication_is_immutable_and_refuses_existing_version(self) -> None:
        self.assertEqual(
            self.package,
            self.destination
            / self.build.campaign_plan.problem_id
            / self.build.campaign_plan.problem_version,
        )
        self.assertTrue(self.package.is_dir())
        mode = (self.package / CAMPAIGN_PLAN_PATH).stat().st_mode
        self.assertEqual(mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH), 0)
        with self.assertRaises(PackagePublicationError):
            publish_campaign_package(self.build, self.destination)
        stages = tuple(self.package.parent.glob(".*.stage-*"))
        self.assertEqual(stages, ())

    def test_noncanonical_control_record_and_locked_byte_drift_fail(self) -> None:
        plan_path = self.package / CAMPAIGN_PLAN_PATH
        plan_path.chmod(0o644)
        plan_path.write_bytes(canonical_json_bytes(self.build.campaign_plan.to_dict()) + b"\n")
        with self.assertRaisesRegex(CampaignPackageError, "canonical"):
            load_campaign_package(self.package, registry=self.registry)

        # Restore the plan, then mutate a byte-inventoried semantic input.
        plan_path.write_bytes(canonical_json_bytes(self.build.campaign_plan.to_dict()))
        statement = self.package / "statement.md"
        statement.chmod(0o644)
        statement.write_bytes(statement.read_bytes() + b"drift")
        with self.assertRaises(CampaignPackageError):
            load_campaign_package(self.package, registry=self.registry)


class CampaignPackageAdversarialBuildTests(unittest.TestCase):
    def test_mutated_nested_budget_and_stop_policy_are_reparsed(self) -> None:
        budget = CampaignBudget(
            max_attempts=1,
            max_wall_time_seconds=1,
            max_retries_per_action=0,
        )
        object.__setattr__(budget, "max_attempts", True)
        with self.assertRaises(CampaignPackageError):
            build_campaign_package(
                SOURCE,
                profile=profile(),
                campaign_id="mutated-budget",
                campaign_version="1",
                root_claim={"claim_digest": sha256_digest(b"root")},
                budget=budget,
                stop_policy=CampaignStopPolicy(
                    stop_on_first_eligible_route=True
                ),
                requested_by="test",
                requested_at="2026-08-13T00:00:00Z",
            )

        stop = CampaignStopPolicy(stop_on_first_eligible_route=True)
        object.__setattr__(stop, "budget_exhaustion_outcome", "proved")
        with self.assertRaises(CampaignPackageError):
            build_campaign_package(
                SOURCE,
                profile=profile(),
                campaign_id="mutated-stop",
                campaign_version="1",
                root_claim={"claim_digest": sha256_digest(b"root")},
                budget=CampaignBudget(
                    max_attempts=1,
                    max_wall_time_seconds=1,
                    max_retries_per_action=0,
                ),
                stop_policy=stop,
                requested_by="test",
                requested_at="2026-08-13T00:00:00Z",
            )

    def test_failed_stage_is_never_published_and_is_cleaned_up(self) -> None:
        build = campaign_build()
        broken_files = tuple(
            CampaignPackageBuildFile(
                path=entry.path,
                payload=(
                    entry.payload + b"\n"
                    if entry.path == CAMPAIGN_PLAN_PATH
                    else entry.payload
                ),
            )
            for entry in build.files
        )
        broken = replace(build, files=broken_files)
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-onboarding-atomic-"
        ) as directory:
            destination = Path(directory)
            with self.assertRaises(PackagePublicationError):
                publish_campaign_package(broken, destination)
            problem_root = destination / build.campaign_plan.problem_id
            target = problem_root / build.campaign_plan.problem_version
            self.assertFalse(target.exists())
            self.assertEqual(tuple(problem_root.glob(".*.stage-*")), ())

    def test_rename_and_fsync_failures_leave_no_partial_target_or_stage(self) -> None:
        build = campaign_build()
        for operation in ("rename", "fsync"):
            with self.subTest(operation=operation), tempfile.TemporaryDirectory(
                prefix="proofgraph-onboarding-publish-failure-"
            ) as directory:
                destination = Path(directory)
                with patch(
                    f"proofgraph.onboarding.os.{operation}",
                    side_effect=OSError("injected failure"),
                ):
                    with self.assertRaises(PackagePublicationError):
                        publish_campaign_package(build, destination)
                problem_root = destination / build.campaign_plan.problem_id
                target = problem_root / build.campaign_plan.problem_version
                self.assertFalse(target.exists())
                self.assertEqual(tuple(problem_root.glob(".*.stage-*")), ())

        with tempfile.TemporaryDirectory(
            prefix="proofgraph-onboarding-post-rename-fsync-"
        ) as directory:
            destination = Path(directory)
            real_fsync = os.fsync

            def fail_directory_fsync(descriptor: int) -> None:
                if stat.S_ISDIR(os.fstat(descriptor).st_mode):
                    raise OSError("injected post-rename directory fsync failure")
                real_fsync(descriptor)

            with patch(
                "proofgraph.onboarding.os.fsync", side_effect=fail_directory_fsync
            ):
                with self.assertRaises(PackagePublicationError):
                    publish_campaign_package(build, destination)
            problem_root = destination / build.campaign_plan.problem_id
            target = problem_root / build.campaign_plan.problem_version
            self.assertFalse(target.exists())
            self.assertEqual(tuple(problem_root.glob(".*.stage-*")), ())

    def test_path_subclasses_and_mutated_typed_builds_are_rejected(self) -> None:
        class DerivedPath(type(Path())):
            pass

        with self.assertRaises(CampaignPackageError):
            campaign_build(source=DerivedPath(SOURCE))
        build = campaign_build()
        object.__setattr__(build.campaign_plan, "campaign_id", "post-init-mutation")
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-onboarding-mutated-build-"
        ) as directory:
            with self.assertRaises(PackagePublicationError):
                publish_campaign_package(build, Path(directory))

    def test_special_source_file_and_symlink_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-onboarding-source-") as directory:
            copied = Path(directory) / "package"
            # copytree deliberately omits transient bytecode from the fixture.
            copied.mkdir()
            for relative in PROFILE_FILES:
                source = SOURCE / relative
                target = copied / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(source.read_bytes())
            fifo = copied / "untrusted.fifo"
            os.mkfifo(fifo)
            try:
                with self.assertRaises(CampaignPackageError):
                    campaign_build(source=copied)
            finally:
                fifo.unlink()
            (copied / "linked").symlink_to("statement.md")
            with self.assertRaises(CampaignPackageError):
                campaign_build(source=copied)

    def test_file_size_cap_and_profile_mismatch_fail_before_publication(self) -> None:
        selected = profile()
        missing_capability = replace(
            selected,
            required_validation_capabilities=(
                "synthetic.candidate.external",
                "synthetic.semantic_triangle.external",
            ),
        ).with_digest()
        with self.assertRaises(ProblemProfileError):
            build_campaign_package(
                SOURCE,
                profile=missing_capability,
                campaign_id="bad",
                campaign_version="1",
                root_claim={"claim_digest": sha256_digest(b"claim")},
                budget=CampaignBudget(
                    max_attempts=1,
                    max_wall_time_seconds=1,
                    max_retries_per_action=0,
                ),
                stop_policy=CampaignStopPolicy(
                    stop_on_first_eligible_route=True
                ),
                requested_by="test",
                requested_at="2026-08-13T00:00:00Z",
            )

        import proofgraph.onboarding as onboarding

        old_cap = onboarding.MAX_PACKAGE_FILE_BYTES
        try:
            onboarding.MAX_PACKAGE_FILE_BYTES = 8
            with self.assertRaises(CampaignPackageError):
                campaign_build()
        finally:
            onboarding.MAX_PACKAGE_FILE_BYTES = old_cap

    def test_empty_directory_fanout_is_bounded(self) -> None:
        import proofgraph.onboarding as onboarding

        with tempfile.TemporaryDirectory(
            prefix="proofgraph-onboarding-directory-cap-"
        ) as directory:
            copied = Path(directory) / "package"
            copied.mkdir()
            for relative in PROFILE_FILES:
                source = SOURCE / relative
                target = copied / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(source.read_bytes())
            old_cap = onboarding.MAX_PACKAGE_TREE_ENTRIES
            try:
                onboarding.MAX_PACKAGE_TREE_ENTRIES = len(PROFILE_FILES) + 2
                for index in range(3):
                    (copied / f"empty-{index}").mkdir()
                with self.assertRaisesRegex(
                    CampaignPackageError, "tree-entry cap"
                ):
                    campaign_build(source=copied)
            finally:
                onboarding.MAX_PACKAGE_TREE_ENTRIES = old_cap


if __name__ == "__main__":
    unittest.main()
