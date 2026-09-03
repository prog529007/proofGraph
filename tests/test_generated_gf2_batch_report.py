from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT, ROOT / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from proofgraph.calibration_batch import (  # noqa: E402
    CalibrationBatchError,
    CalibrationScenario,
    ObservationDisposition,
    expected_control_disposition,
)
from proofgraph.calibration_registry import parse_calibration_registry  # noqa: E402
from proofgraph.campaign import (  # noqa: E402
    AttemptOutputBinding,
    BoundedLocalCampaignExecutor,
    CampaignExecutionReceipt,
    ProducerIsolationReceiptV2,
    campaign_records,
)
from proofgraph.canonical import canonical_json_bytes, record_digest  # noqa: E402
from proofgraph.executor import LocalExecutor  # noqa: E402
from proofgraph.interfaces import ExecutionRequest, ExecutionResult  # noqa: E402
from proofgraph.models import (  # noqa: E402
    ClaimStatus,
    ClosureRecord,
    ReproductionExecutionRecord,
    ReproductionRecord,
    ValidationRecord,
)
from proofgraph.runtime import RuntimeWorkspace  # noqa: E402
from tools.lock_generated_gf2_package import (  # noqa: E402
    CASES,
    PACKAGE_RELATIVE,
)
from tools.report_generated_gf2_batch import (  # noqa: E402
    GF2_PLANNED_CONTROLS,
    GeneratedGF2BatchReportError,
    assemble_generated_gf2_batch_report,
    generated_gf2_case_key,
    observe_completed_generated_gf2_run,
    observe_failed_generated_gf2_workspace,
)
from tools.run_generated_gf2_campaign import (  # noqa: E402
    prepare_generated_gf2_campaign,
    run_generated_gf2_campaign,
)
from tests.test_generated_gf2_campaign_e2e import explicit_authority  # noqa: E402
from tests.historical_v1_test_support import (  # noqa: E402
    requires_historical_v1_campaign_runtime,
)


REGISTRY = ROOT / "calibrations" / "registry.json"
GENERATION_COMMITMENT = (
    ROOT / "problems" / "generated_gf2_calibration" / "generation_commitment.json"
)
SOURCE_PACKAGES = ROOT / PACKAGE_RELATIVE
LOCK_NAMES = (
    "reproduction_commands.lock.json",
    "toolchain.lock.json",
    "validator_implementations.lock.json",
)


def _load_discover(path: Path):
    namespace = {
        "__file__": str(path),
        "__name__": "batch_report_test_discover",
    }
    exec(compile(path.read_bytes(), str(path), "exec"), namespace)
    return type(
        "LoadedDiscover",
        (),
        {"produce": staticmethod(namespace["produce"])},
    )


def _tree_snapshot(root: Path) -> tuple[tuple[str, bytes], ...]:
    return tuple(
        (path.relative_to(root).as_posix(), path.read_bytes())
        for path in sorted(root.rglob("*"))
        if path.is_file()
    )


def _ledger_snapshot(runtime_root: Path) -> tuple[tuple[object, ...], ...]:
    with RuntimeWorkspace(runtime_root) as workspace:
        workspace.validate_integrity()
        return tuple(
            (
                record.record_id,
                record.kind,
                record.identity_field,
                record.envelope_digest,
                record.canonical_bytes,
            )
            for record in workspace.ledger.records()
        )


def _registry_missing_one_gf2_control(payload: bytes):
    """Return a test-only, re-digested registry without touching the checkout."""

    value = json.loads(payload)
    for entry in value["entries"]:
        if entry["family_id"] != "generated-gf2":
            continue
        entry["failure_controls"] = [
            control
            for control in entry["failure_controls"]
            if control["control_id"] != "timeout-after-valid-output"
        ]
        entry["entry_digest"] = record_digest(entry, "entry_digest")
    value["registry_digest"] = record_digest(value, "registry_digest")
    return parse_calibration_registry(canonical_json_bytes(value) + b"\n")


@requires_historical_v1_campaign_runtime
class GeneratedGF2BatchReportAdapterTests(unittest.TestCase):
    """Durable GF(2) repetitions and controls exercise the report adapter."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory(prefix="gf2-batch-report-")
        cls.base = Path(cls.temporary.name)
        cls.checked_registry_payload = REGISTRY.read_bytes()
        cls.checked_registry = parse_calibration_registry(
            cls.checked_registry_payload
        )
        cls.mismatched_registry = _registry_missing_one_gf2_control(
            cls.checked_registry_payload
        )
        checked_control_sets = {
            tuple(
                CalibrationScenario(control.control_id)
                for control in entry.failure_controls
            )
            for entry in cls.checked_registry.entries
            if entry.family_id == "generated-gf2"
        }
        if len(checked_control_sets) != 1:
            raise AssertionError("checked GF(2) registry control sets disagree")
        cls.checked_controls = checked_control_sets.pop()
        if cls.checked_controls != GF2_PLANNED_CONTROLS:
            raise AssertionError("checked GF(2) registry omits planned controls")
        cls.commitment_payload = GENERATION_COMMITMENT.read_bytes()
        cls.source_snapshot_before = _tree_snapshot(SOURCE_PACKAGES)
        cls.preparations = {}
        cls.authorities = {}
        cls.results = {}

        for case in sorted(CASES):
            preparation = prepare_generated_gf2_campaign(
                case,
                SOURCE_PACKAGES / case,
                cls.base / f"published-{case}",
                requested_by="test-only batch coordinator",
                requested_at="2026-08-16T12:00:00Z",
            )
            authority = explicit_authority(preparation)
            cls.preparations[case] = preparation
            cls.authorities[case] = authority
            for repetition in (1, 2):
                cls.results[(case, repetition)] = run_generated_gf2_campaign(
                    preparation,
                    cls.base / f"successful-{case}-{repetition}",
                    legacy_approval=authority[0],
                    semantic_review_approval=authority[1],
                    preflight=authority[2],
                    activation=authority[3],
                )

        cls.failure_roots = {}
        cls.failure_exceptions = {}
        cls._build_failure_workspaces()

        cls.source_snapshot_after_runs = _tree_snapshot(SOURCE_PACKAGES)
        cls.published_snapshots = {
            case: _tree_snapshot(preparation.published_root)
            for case, preparation in cls.preparations.items()
        }
        cls.runtime_roots = {
            f"successful-{case}-{repetition}": result.runtime_root
            for (case, repetition), result in cls.results.items()
        } | {
            f"failure-{case}-{scenario.value}": root
            for (case, scenario), root in cls.failure_roots.items()
        }
        cls.runtime_tree_snapshots = {
            name: _tree_snapshot(root) for name, root in cls.runtime_roots.items()
        }
        cls.runtime_ledger_snapshots = {
            name: _ledger_snapshot(root) for name, root in cls.runtime_roots.items()
        }
        cls.success_observations = {
            (case, repetition): observe_completed_generated_gf2_run(
                result,
                ordinal=repetition,
            )
            for (case, repetition), result in cls.results.items()
        }
        cls.control_observations = {
            (case, scenario): observe_failed_generated_gf2_workspace(
                cls.preparations[case],
                cls.failure_roots[(case, scenario)],
                scenario=scenario,
                ordinal=1,
            )
            for case in sorted(CASES)
            for scenario in GF2_PLANNED_CONTROLS
        }

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    @classmethod
    def _run_expected_failure(
        cls,
        scenario: CalibrationScenario,
        case: str,
    ) -> Path:
        preparation = cls.preparations[case]
        authority = cls.authorities[case]
        workspace_root = cls.base / f"failure-{case}-{scenario.value}"
        try:
            run_generated_gf2_campaign(
                preparation,
                workspace_root,
                legacy_approval=authority[0],
                semantic_review_approval=authority[1],
                preflight=authority[2],
                activation=authority[3],
            )
        except Exception as exc:  # The durable workspace, not this text, is tested.
            cls.failure_exceptions[(case, scenario)] = exc
        else:
            raise AssertionError(f"{scenario.value} control unexpectedly succeeded")
        runtime_root = workspace_root / "runtime"
        if not runtime_root.is_dir():
            raise AssertionError(f"{scenario.value} control produced no runtime ledger")
        return runtime_root

    @classmethod
    def _build_failure_workspaces(cls) -> None:
        def operation_limit(
            executor: BoundedLocalCampaignExecutor,
            request: ExecutionRequest,
        ) -> ExecutionResult:
            del request
            return ExecutionResult(
                exit_code=3,
                exit_status="failed",
                stdout=b"",
                stderr=b"opaque producer diagnostic\n",
                wall_time_seconds=0.01,
                timed_out=False,
                peak_memory_bytes=None,
                isolation_backend=executor.isolation_backend,
                output_paths=(),
            )

        with patch.object(
            BoundedLocalCampaignExecutor,
            "execute",
            new=operation_limit,
        ):
            for case in sorted(CASES):
                cls.failure_roots[
                    (case, CalibrationScenario.OPERATION_LIMIT_EXHAUSTED)
                ] = cls._run_expected_failure(
                    CalibrationScenario.OPERATION_LIMIT_EXHAUSTED,
                    case,
                )

        def malformed_candidate(
            executor: BoundedLocalCampaignExecutor,
            request: ExecutionRequest,
        ) -> ExecutionResult:
            output = request.output_directory / "candidate.json"
            output.write_bytes(b"{}")
            return ExecutionResult(
                exit_code=0,
                exit_status="succeeded",
                stdout=b"",
                stderr=b"opaque producer diagnostic\n",
                wall_time_seconds=0.01,
                timed_out=False,
                peak_memory_bytes=None,
                isolation_backend=executor.isolation_backend,
                output_paths=(output,),
            )

        with patch.object(
            BoundedLocalCampaignExecutor,
            "execute",
            new=malformed_candidate,
        ):
            for case in sorted(CASES):
                cls.failure_roots[
                    (case, CalibrationScenario.MALFORMED_CANDIDATE)
                ] = cls._run_expected_failure(
                    CalibrationScenario.MALFORMED_CANDIDATE,
                    case,
                )

        discover = _load_discover(cls.preparations["positive"].source_root / "discover.py")

        def timeout_after_valid_output(
            executor: BoundedLocalCampaignExecutor,
            request: ExecutionRequest,
        ) -> ExecutionResult:
            candidate = discover.produce(
                request.input_paths[0].read_bytes(),
                operation_limit=1000,
            )
            output = request.output_directory / "candidate.json"
            output.write_bytes(candidate)
            return ExecutionResult(
                exit_code=-9,
                exit_status="timed_out",
                stdout=b"",
                stderr=b"opaque producer diagnostic\n",
                wall_time_seconds=5.0,
                timed_out=True,
                peak_memory_bytes=None,
                isolation_backend=executor.isolation_backend,
                output_paths=(output,),
            )

        with patch.object(
            BoundedLocalCampaignExecutor,
            "execute",
            new=timeout_after_valid_output,
        ):
            for case in sorted(CASES):
                cls.failure_roots[
                    (case, CalibrationScenario.TIMEOUT_AFTER_VALID_OUTPUT)
                ] = cls._run_expected_failure(
                    CalibrationScenario.TIMEOUT_AFTER_VALID_OUTPUT,
                    case,
                )

        original_execute = LocalExecutor.execute

        def validator_disagreement(
            executor: LocalExecutor,
            request: ExecutionRequest,
        ) -> ExecutionResult:
            if any(
                "verify_certificate_independent.py" in argument
                for argument in request.command
            ):
                return ExecutionResult(
                    exit_code=0,
                    exit_status="succeeded",
                    stdout=(
                        b'{"accepted":false,"reason":"opaque validator outcome",'
                        b'"schema_version":1}\n'
                    ),
                    stderr=b"",
                    wall_time_seconds=0.01,
                    timed_out=False,
                    peak_memory_bytes=None,
                    isolation_backend=executor.isolation_backend,
                    output_paths=(),
                )
            return original_execute(executor, request)

        with patch.object(LocalExecutor, "execute", new=validator_disagreement):
            for case in sorted(CASES):
                cls.failure_roots[
                    (case, CalibrationScenario.VALIDATOR_DISAGREEMENT)
                ] = cls._run_expected_failure(
                    CalibrationScenario.VALIDATOR_DISAGREEMENT,
                    case,
                )

    def _observe_control(
        self,
        case: str,
        scenario: CalibrationScenario,
        *,
        ordinal: int,
    ):
        observation = self.control_observations[(case, scenario)]
        return (
            observation
            if observation.ordinal == ordinal
            else replace(observation, ordinal=ordinal)
        )

    def _real_runs_by_case(self):
        return {
            case: (
                self.success_observations[(case, 1)],
                self.success_observations[(case, 2)],
                *(
                    self._observe_control(case, scenario, ordinal=ordinal)
                    for ordinal, scenario in enumerate(
                        self.checked_controls,
                        start=3,
                    )
                ),
            )
            for case in sorted(CASES)
        }

    def _assemble(self, runs_by_case, *, registry=None):
        return assemble_generated_gf2_batch_report(
            registry=self.checked_registry if registry is None else registry,
            generation_commitment_payload=self.commitment_payload,
            preparations=tuple(
                self.preparations[case] for case in sorted(CASES)
            ),
            runs_by_case=runs_by_case,
        )

    def test_adapter_is_read_only_and_preserves_exact_package_locks(self) -> None:
        before_trees = {
            name: _tree_snapshot(root) for name, root in self.runtime_roots.items()
        }
        before_ledgers = {
            name: _ledger_snapshot(root) for name, root in self.runtime_roots.items()
        }

        fresh_success = observe_completed_generated_gf2_run(
            self.results[("negative", 1)],
            ordinal=1,
        )
        fresh_control = observe_failed_generated_gf2_workspace(
            self.preparations["negative"],
            self.failure_roots[
                (
                    "negative",
                    CalibrationScenario.OPERATION_LIMIT_EXHAUSTED,
                )
            ],
            scenario=CalibrationScenario.OPERATION_LIMIT_EXHAUSTED,
            ordinal=1,
        )
        self.assertEqual(
            fresh_success,
            self.success_observations[("negative", 1)],
        )
        self.assertEqual(
            fresh_control,
            self.control_observations[
                (
                    "negative",
                    CalibrationScenario.OPERATION_LIMIT_EXHAUSTED,
                )
            ],
        )

        self.assertEqual(_tree_snapshot(SOURCE_PACKAGES), self.source_snapshot_before)
        self.assertEqual(self.source_snapshot_after_runs, self.source_snapshot_before)
        for case, preparation in self.preparations.items():
            self.assertEqual(
                _tree_snapshot(preparation.published_root),
                self.published_snapshots[case],
            )
            self.assertEqual(
                (preparation.published_root / "package_lock_root.json").read_bytes(),
                canonical_json_bytes(preparation.build.package_lock_root.to_dict()),
            )
            self.assertEqual(
                self.results[(case, 1)].loaded_campaign_package.package_lock_root,
                preparation.build.package_lock_root,
            )
            for lock_name in LOCK_NAMES:
                self.assertEqual(
                    (preparation.source_root / lock_name).read_bytes(),
                    dict(self.source_snapshot_before)[f"{case}/{lock_name}"],
                )

        self.assertEqual(
            {name: _tree_snapshot(root) for name, root in self.runtime_roots.items()},
            before_trees,
        )
        self.assertEqual(
            {name: _ledger_snapshot(root) for name, root in self.runtime_roots.items()},
            before_ledgers,
        )
        self.assertEqual(before_trees, self.runtime_tree_snapshots)
        self.assertEqual(before_ledgers, self.runtime_ledger_snapshots)

    def test_assembled_report_is_descriptive_and_non_authorizing(self) -> None:
        report = self._assemble(self._real_runs_by_case())

        report.require_valid_digest()
        self.assertTrue(report.assessment.passed)
        self.assertEqual(report.required_controls, self.checked_controls)
        self.assertEqual(report.assessment.case_count, 2)
        self.assertEqual(report.assessment.observation_count, 12)
        self.assertEqual(report.assessment.ordinary_observation_count, 4)
        self.assertEqual(report.assessment.control_observation_count, 8)
        self.assertEqual(report.assessment.distinct_semantic_result_count, 2)
        self.assertEqual(
            report.assessment.distinct_run_provenance_count,
            len(
                {
                    run.provenance.digest
                    for case_report in report.cases
                    for run in case_report.runs
                }
            ),
        )
        self.assertEqual(report.authority_effect, "none")
        self.assertFalse(report.nonclaims.report_confers_authority)
        self.assertFalse(report.nonclaims.real_semantic_approval_claimed)
        self.assertFalse(report.nonclaims.production_readiness_claimed)

    def test_in_memory_registry_mutation_is_rejected_by_checkout_binding(self) -> None:
        with self.assertRaisesRegex(
            GeneratedGF2BatchReportError,
            "exact checked-in registry",
        ):
            self._assemble(
                {"negative": (), "positive": ()},
                registry=self.mismatched_registry,
            )
        self.assertEqual(REGISTRY.read_bytes(), self.checked_registry_payload)

    def test_completed_run_extracts_semantics_separately_from_provenance(self) -> None:
        observations = self.success_observations
        for (case, repetition), observation in observations.items():
            result = self.results[(case, repetition)]
            self.assertIs(observation.scenario, CalibrationScenario.ORDINARY)
            self.assertIs(
                observation.disposition,
                ObservationDisposition.ELIGIBLE_CLOSURE_OBSERVED,
            )
            self.assertEqual(observation.result_identity, result.semantic_result)
            self.assertEqual(
                observation.case_key_digest,
                generated_gf2_case_key(self.preparations[case]).digest,
            )
            self.assertEqual(
                observation.provenance.campaign_spec_digest,
                result.campaign_spec.digest,
            )
            self.assertNotEqual(
                observation.result_identity.digest,
                observation.provenance.digest,
            )
            self.assertEqual(
                observation.provenance.resource_usage.attempt_count,
                len(observation.provenance.attempt_ids),
            )
            self.assertEqual(
                set(result.runner_result.attempt_ids),
                {result.producer_receipt.attempt_id},
            )
            self.assertLess(
                set(result.runner_result.attempt_ids),
                set(observation.provenance.attempt_ids),
            )
            self.assertTrue(observation.provenance.record_refs)

        for repetition in (1, 2):
            self.assertIs(
                observations[("negative", repetition)].observed_status,
                ClaimStatus.DISPROVED,
            )
            self.assertIs(
                observations[("positive", repetition)].observed_status,
                ClaimStatus.PROVED,
            )
        for case in sorted(CASES):
            self.assertEqual(
                observations[(case, 1)].result_identity,
                observations[(case, 2)].result_identity,
            )
            self.assertNotEqual(
                observations[(case, 1)].provenance.digest,
                observations[(case, 2)].provenance.digest,
            )
        self.assertNotEqual(
            observations[("negative", 1)].result_identity.digest,
            observations[("positive", 1)].result_identity.digest,
        )

    def _assert_durable_control(
        self,
        case: str,
        scenario: CalibrationScenario,
    ) -> None:
        observation = self._observe_control(case, scenario, ordinal=1)
        self.assertIs(observation.scenario, scenario)
        self.assertEqual(observation.observed_classification, scenario.value)
        self.assertIs(
            observation.disposition,
            expected_control_disposition(scenario),
        )
        self.assertIs(observation.observed_status, ClaimStatus.UNRESOLVED)
        self.assertIsNone(observation.result_identity)
        self.assertIsNone(observation.closure_record_digest)

        with RuntimeWorkspace(self.failure_roots[(case, scenario)]) as workspace:
            if scenario is CalibrationScenario.OPERATION_LIMIT_EXHAUSTED:
                receipts = campaign_records(
                    workspace,
                    ProducerIsolationReceiptV2,
                )
                self.assertTrue(
                    any(
                        item.raw_exit_status == "failed"
                        and item.raw_exit_code == 3
                        and item.expected_exit_code == 0
                        and not item.timed_out
                        for item in receipts
                    )
                )
            elif scenario is CalibrationScenario.TIMEOUT_AFTER_VALID_OUTPUT:
                executions = campaign_records(
                    workspace,
                    CampaignExecutionReceipt,
                )
                self.assertTrue(
                    any(
                        item.exit_status == "timed_out" and item.output_digests
                        for item in executions
                    )
                )
                for execution in executions:
                    for digest in execution.output_digests:
                        self.assertFalse(workspace.storage.contains(digest))
                        self.assertTrue(
                            workspace.storage.contains_quarantined(digest)
                        )
            elif scenario is CalibrationScenario.MALFORMED_CANDIDATE:
                bindings = campaign_records(workspace, AttemptOutputBinding)
                self.assertTrue(
                    any(
                        item.disposition == "rejected"
                        and item.diagnostic_class == "artifact_schema"
                        for item in bindings
                    )
                )
                for binding in bindings:
                    if binding.quarantined_payload_digest is None:
                        continue
                    self.assertFalse(
                        workspace.storage.contains(
                            binding.quarantined_payload_digest
                        )
                    )
                    self.assertTrue(
                        workspace.storage.contains_quarantined(
                            binding.quarantined_payload_digest
                        )
                    )
            else:
                grouped = {}
                for validation in workspace.typed_records(ValidationRecord):
                    grouped.setdefault(validation.artifact_digest, set()).add(
                        validation.result
                    )
                self.assertIn({False, True}, grouped.values())

    def test_failure_controls_are_classified_from_durable_records(self) -> None:
        for case in sorted(CASES):
            for scenario in GF2_PLANNED_CONTROLS:
                with self.subTest(case=case, scenario=scenario.value):
                    self._assert_durable_control(case, scenario)

    def test_failure_observation_issues_no_result_authority(self) -> None:
        for (case, scenario), runtime_root in self.failure_roots.items():
            with self.subTest(case=case, scenario=scenario.value):
                before = _ledger_snapshot(runtime_root)
                observation = self._observe_control(case, scenario, ordinal=1)
                after = _ledger_snapshot(runtime_root)
                self.assertEqual(after, before)
                self.assertIsNone(observation.result_identity)
                with RuntimeWorkspace(runtime_root) as workspace:
                    self.assertEqual(workspace.typed_records(ClosureRecord), ())
                    self.assertEqual(workspace.typed_records(ReproductionRecord), ())
                    self.assertEqual(
                        workspace.typed_records(ReproductionExecutionRecord),
                        (),
                    )

    def test_failed_ordinary_rehearsal_is_reportable_and_fails_assessment(
        self,
    ) -> None:
        failed_ordinary = observe_failed_generated_gf2_workspace(
            self.preparations["negative"],
            self.failure_roots[
                ("negative", CalibrationScenario.OPERATION_LIMIT_EXHAUSTED)
            ],
            scenario=CalibrationScenario.ORDINARY,
            ordinal=1,
        )
        runs_by_case = self._real_runs_by_case()
        runs_by_case["negative"] = (
            failed_ordinary,
            *runs_by_case["negative"][1:],
        )
        report = self._assemble(runs_by_case)

        self.assertEqual(
            failed_ordinary.observed_classification,
            CalibrationScenario.OPERATION_LIMIT_EXHAUSTED.value,
        )
        self.assertIs(failed_ordinary.observed_status, ClaimStatus.UNRESOLVED)
        self.assertTrue(report.assessment.ordinary_repetitions_satisfied)
        self.assertFalse(report.assessment.expected_outcomes_observed)
        self.assertFalse(report.assessment.passed)

    def test_control_scenario_with_an_observed_closure_fails_assessment(self) -> None:
        runs_by_case = self._real_runs_by_case()
        control_scenario = self.checked_controls[0]
        closed_control = observe_completed_generated_gf2_run(
            self.results[("negative", 1)],
            ordinal=3,
            scenario=control_scenario,
        )
        runs_by_case["negative"] = (
            *runs_by_case["negative"][:2],
            closed_control,
            *runs_by_case["negative"][3:],
        )
        report = self._assemble(runs_by_case)
        self.assertTrue(report.assessment.required_controls_covered)
        self.assertFalse(report.assessment.controls_non_authorizing)
        self.assertFalse(report.assessment.passed)
        self.assertEqual(
            report.cases[0].runs[2].observed_classification,
            "eligible-closure-observed",
        )

    def test_swapped_case_and_scenario_labels_fail_closed(self) -> None:
        operation_root = self.failure_roots[
            ("negative", CalibrationScenario.OPERATION_LIMIT_EXHAUSTED)
        ]
        mislabeled_scenario = CalibrationScenario.MALFORMED_CANDIDATE
        mislabeled = observe_failed_generated_gf2_workspace(
            self.preparations["negative"],
            operation_root,
            scenario=mislabeled_scenario,
            ordinal=3,
        )
        self.assertIs(
            mislabeled.scenario,
            mislabeled_scenario,
        )
        self.assertEqual(
            mislabeled.observed_classification,
            CalibrationScenario.OPERATION_LIMIT_EXHAUSTED.value,
        )
        mislabeled_runs = self._real_runs_by_case()
        negative_runs = list(mislabeled_runs["negative"])
        replacement_index = next(
            index
            for index, observation in enumerate(negative_runs)
            if observation.scenario is mislabeled_scenario
        )
        negative_runs[replacement_index] = mislabeled
        mislabeled_runs["negative"] = tuple(negative_runs)
        mislabeled_report = self._assemble(mislabeled_runs)
        self.assertTrue(mislabeled_report.assessment.required_controls_covered)
        self.assertFalse(mislabeled_report.assessment.controls_non_authorizing)
        self.assertFalse(mislabeled_report.assessment.passed)

        timeout_root = self.failure_roots[
            ("positive", CalibrationScenario.TIMEOUT_AFTER_VALID_OUTPUT)
        ]
        with self.assertRaises(GeneratedGF2BatchReportError):
            observe_failed_generated_gf2_workspace(
                self.preparations["negative"],
                timeout_root,
                scenario=CalibrationScenario.TIMEOUT_AFTER_VALID_OUTPUT,
                ordinal=1,
            )

        positive_control = self._observe_control(
            "positive",
            self.checked_controls[0],
            ordinal=1,
        )
        positive_ordinary = self.success_observations[("positive", 1)]
        with self.assertRaisesRegex(CalibrationBatchError, "status-free case key"):
            self._assemble(
                {
                    "negative": (positive_control,),
                    "positive": (positive_ordinary,),
                }
            )


if __name__ == "__main__":
    unittest.main()
