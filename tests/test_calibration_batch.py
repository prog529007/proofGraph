from __future__ import annotations

import ast
from dataclasses import replace
import inspect
import unittest

import proofgraph.calibration_batch as calibration_batch
from proofgraph.calibration_batch import (
    BATCH_AUTHORITY_EFFECT,
    BATCH_LIFECYCLE_CLASSIFICATION,
    BATCH_REPORT_TYPE,
    CalibrationBatchAssessment,
    CalibrationBatchError,
    CalibrationBatchNonclaims,
    CalibrationBatchReport,
    CalibrationCaseKey,
    CalibrationCaseReport,
    CalibrationRunObservation,
    CalibrationScenario,
    ObservationDisposition,
    RunProvenanceIdentity,
    RunRecordRef,
    RunResourceUsage,
    assemble_calibration_batch_report,
    derive_batch_assessment,
    expected_control_disposition,
    parse_calibration_batch_report,
    render_calibration_batch_report,
    run_ledger_snapshot_digest,
)
from proofgraph.canonical import (
    DigestValidationError,
    SchemaValidationError,
    canonical_json_bytes,
    record_digest,
    sha256_digest,
)
from proofgraph.models import ClaimStatus, ScopeRef
from proofgraph.result_identity import ClaimResultIdentity
from proofgraph.runtime import TYPED_RECORD_KINDS, typed_record_kind


ALL_CONTROLS = (
    CalibrationScenario.MALFORMED_CANDIDATE,
    CalibrationScenario.OPERATION_LIMIT_EXHAUSTED,
    CalibrationScenario.TIMEOUT_AFTER_VALID_OUTPUT,
    CalibrationScenario.VALIDATOR_DISAGREEMENT,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def make_case_key(calibration_id: str, *, seed: str | None = None) -> CalibrationCaseKey:
    selected = calibration_id if seed is None else seed
    scope = ScopeRef(
        domain_pack_and_version="test.calibration-batch@1",
        normalized_scope_digest=digest(f"{selected}:scope"),
        scope_payload={"case": selected, "dimension": 4},
    )
    return CalibrationCaseKey(
        calibration_id=calibration_id,
        problem_manifest_digest=digest(f"{selected}:manifest"),
        claim_digest=digest(f"{selected}:claim"),
        logical_scope=scope,
    ).with_digest()


def make_result(
    case_key: CalibrationCaseKey,
    status: ClaimStatus,
) -> ClaimResultIdentity:
    return ClaimResultIdentity(
        problem_manifest_digest=case_key.problem_manifest_digest,
        claim_digest=case_key.claim_digest,
        logical_scope=case_key.logical_scope,
        derived_status=status,
    ).with_digest()


def make_record_ref(
    label: str,
    *,
    kind: str = "proofgraph.test-record/1",
    record_id: str | None = None,
) -> RunRecordRef:
    envelope = digest(f"{label}:envelope")
    return RunRecordRef(
        record_id=envelope if record_id is None else record_id,
        kind=kind,
        envelope_digest=envelope,
        identity_field=None if record_id is None else "digest",
    )


def make_provenance(
    label: str,
    *,
    attempt_ids: tuple[str, ...] | None = None,
    record_refs: tuple[RunRecordRef, ...] | None = None,
    extra_record_refs: tuple[RunRecordRef, ...] = (),
) -> RunProvenanceIdentity:
    attempts = (f"{label}:attempt",) if attempt_ids is None else attempt_ids
    campaign_digest = digest(f"{label}:campaign")
    refs = (
        tuple(
            sorted(
                (
                    make_record_ref(
                        f"{label}:campaign-record",
                        kind="CampaignSpec",
                        record_id=campaign_digest,
                    ),
                    *extra_record_refs,
                ),
                key=lambda item: (
                    item.record_id,
                    item.kind,
                    item.envelope_digest,
                    item.identity_field or "",
                ),
            )
        )
        if record_refs is None
        else record_refs
    )
    return RunProvenanceIdentity(
        campaign_spec_digest=campaign_digest,
        ledger_snapshot_digest=run_ledger_snapshot_digest(refs),
        attempt_ids=attempts,
        record_refs=refs,
        resource_usage=RunResourceUsage(
            attempt_count=len(attempts),
            terminal_attempt_count=len(attempts),
            telemetry_count=len(attempts),
            token_cost=10 * len(attempts),
            compute_cost=0.25 * len(attempts),
            wall_time_seconds=0.5 * len(attempts),
            peak_memory_bytes=4096,
        ),
    ).with_digest()


def make_closed_run(
    case_key: CalibrationCaseKey,
    ordinal: int,
    *,
    status: ClaimStatus,
    scenario: CalibrationScenario = CalibrationScenario.ORDINARY,
    label: str | None = None,
) -> CalibrationRunObservation:
    selected = label or f"{case_key.calibration_id}-{ordinal}-{scenario.value}"
    closure_digest = digest(f"{selected}:closure")
    producer_digest = digest(f"{selected}:producer")
    return CalibrationRunObservation(
        ordinal=ordinal,
        case_key_digest=case_key.digest,
        scenario=scenario,
        observed_classification=(
            "eligible-closure-observed"
            if scenario is CalibrationScenario.ORDINARY
            else scenario.value
        ),
        disposition=ObservationDisposition.ELIGIBLE_CLOSURE_OBSERVED,
        observed_status=status,
        provenance=make_provenance(
            selected,
            extra_record_refs=(
                make_record_ref(
                    f"{selected}:closure-record",
                    kind="ClosureRecord",
                    record_id=closure_digest,
                ),
                make_record_ref(
                    f"{selected}:producer-record",
                    kind="ProducerIsolationReceiptV2",
                    record_id=producer_digest,
                ),
            ),
        ),
        result_identity=make_result(case_key, status),
        closure_record_digest=closure_digest,
        producer_receipt_digest=producer_digest,
    )


def make_unresolved_run(
    case_key: CalibrationCaseKey,
    ordinal: int,
    *,
    scenario: CalibrationScenario,
    disposition: ObservationDisposition | None = None,
    label: str | None = None,
    extra_record_refs: tuple[RunRecordRef, ...] = (),
) -> CalibrationRunObservation:
    selected = label or f"{case_key.calibration_id}-{ordinal}-{scenario.value}"
    producer_digest = digest(f"{selected}:producer")
    return CalibrationRunObservation(
        ordinal=ordinal,
        case_key_digest=case_key.digest,
        scenario=scenario,
        observed_classification=scenario.value,
        disposition=(
            expected_control_disposition(scenario)
            if disposition is None
            else disposition
        ),
        observed_status=ClaimStatus.UNRESOLVED,
        provenance=make_provenance(
            selected,
            extra_record_refs=(
                make_record_ref(
                    f"{selected}:producer-record",
                    kind="ProducerIsolationReceiptV2",
                    record_id=producer_digest,
                ),
                *extra_record_refs,
            ),
        ),
        producer_receipt_digest=producer_digest,
    )


def make_case(
    calibration_id: str,
    expected_status: ClaimStatus,
    *,
    controls: tuple[CalibrationScenario, ...] = (),
    ordinary_statuses: tuple[ClaimStatus, ...] | None = None,
    seed: str | None = None,
) -> CalibrationCaseReport:
    case_key = make_case_key(calibration_id, seed=seed)
    statuses = ordinary_statuses or (expected_status, expected_status)
    runs: list[CalibrationRunObservation] = [
        make_closed_run(case_key, ordinal, status=status)
        for ordinal, status in enumerate(statuses, start=1)
    ]
    for scenario in controls:
        runs.append(
            make_unresolved_run(case_key, len(runs) + 1, scenario=scenario)
        )
    return CalibrationCaseReport(
        case_key=case_key,
        declared_expected_status=expected_status,
        runs=tuple(runs),
    )


def assemble(
    cases: tuple[CalibrationCaseReport, ...],
    *,
    ordinary_repetitions: int = 2,
    required_controls: tuple[CalibrationScenario, ...] = ALL_CONTROLS,
) -> CalibrationBatchReport:
    return assemble_calibration_batch_report(
        registry_digest=digest("registry"),
        family_id="generated-gf2",
        generation_commitment_payload_digest=digest("generation-commitment"),
        cases=cases,
        ordinary_repetitions=ordinary_repetitions,
        required_controls=required_controls,
    )


def passing_report() -> CalibrationBatchReport:
    return assemble(
        (
            make_case(
                "alpha-positive",
                ClaimStatus.PROVED,
                controls=ALL_CONTROLS,
            ),
            make_case(
                "beta-negative",
                ClaimStatus.DISPROVED,
                controls=ALL_CONTROLS,
            ),
        )
    )


def resign_top_level(value: dict[str, object]) -> bytes:
    value["digest"] = record_digest(value)
    return canonical_json_bytes(value) + b"\n"


class CalibrationBatchCanonicalTests(unittest.TestCase):
    def test_passing_report_is_self_digested_and_canonical(self) -> None:
        report = passing_report()
        assessment = report.assessment

        self.assertTrue(report.verify_digest())
        self.assertEqual(report.digest, record_digest(report))
        self.assertTrue(assessment.passed)
        self.assertEqual(assessment.case_count, 2)
        self.assertEqual(assessment.observation_count, 12)
        self.assertEqual(assessment.ordinary_observation_count, 4)
        self.assertEqual(assessment.control_observation_count, 8)
        self.assertEqual(assessment.eligible_closure_observation_count, 4)
        self.assertEqual(assessment.unresolved_observation_count, 8)
        self.assertEqual(assessment.distinct_semantic_result_count, 2)
        self.assertEqual(assessment.distinct_run_provenance_count, 12)
        self.assertTrue(assessment.run_provenance_distinct)
        self.assertEqual(
            assessment,
            derive_batch_assessment(
                report.cases,
                ordinary_repetitions=2,
                required_controls=ALL_CONTROLS,
            ),
        )

        for case in report.cases:
            self.assertTrue(case.case_key.verify_digest())
            ordinary_results = tuple(
                run.result_identity
                for run in case.runs
                if run.scenario is CalibrationScenario.ORDINARY
            )
            self.assertEqual(len({item.digest for item in ordinary_results}), 1)
            self.assertEqual(
                len({run.provenance.digest for run in case.runs}),
                len(case.runs),
            )
            for run in case.runs:
                self.assertEqual(run.case_key_digest, case.case_key.digest)
                self.assertTrue(run.provenance.verify_digest())
                if run.result_identity is not None:
                    self.assertTrue(run.result_identity.verify_digest())

        payload = render_calibration_batch_report(report)
        self.assertEqual(payload, canonical_json_bytes(report.to_dict()) + b"\n")
        self.assertFalse(payload.endswith(b"\n\n"))
        parsed = parse_calibration_batch_report(payload)
        self.assertEqual(parsed, report)
        self.assertEqual(render_calibration_batch_report(parsed), payload)
        self.assertEqual(CalibrationBatchReport.from_dict(report.to_dict()), report)

    def test_report_digest_binds_run_provenance_not_only_semantic_result(self) -> None:
        original = passing_report()
        first_case = original.cases[0]
        old_run = first_case.runs[0]
        changed_run = make_closed_run(
            first_case.case_key,
            1,
            status=old_run.observed_status,
            label="different-run",
        )
        changed_case = replace(
            first_case,
            runs=(changed_run,) + first_case.runs[1:],
        )
        changed = assemble((changed_case, original.cases[1]))

        self.assertEqual(
            changed_run.result_identity.digest,
            old_run.result_identity.digest,
        )
        self.assertNotEqual(changed_run.provenance.digest, old_run.provenance.digest)
        self.assertNotEqual(changed.digest, original.digest)

    def test_outer_and_nested_digest_tampering_is_rejected(self) -> None:
        report = passing_report()

        outer = report.to_dict()
        outer["digest"] = digest("wrong-report")
        with self.assertRaises(DigestValidationError):
            CalibrationBatchReport.from_dict(outer)
        with self.assertRaises(CalibrationBatchError):
            parse_calibration_batch_report(canonical_json_bytes(outer) + b"\n")

        mutations = {
            "case key": lambda value: value["cases"][0]["case_key"].__setitem__(
                "calibration_id", "changed-calibration"
            ),
            "provenance": lambda value: value["cases"][0]["runs"][0][
                "provenance"
            ]["resource_usage"].__setitem__("token_cost", 999),
            "semantic result": lambda value: value["cases"][0]["runs"][0][
                "result_identity"
            ].__setitem__("derived_status", ClaimStatus.DISPROVED.value),
        }
        for label, mutate in mutations.items():
            with self.subTest(layer=label):
                value = report.to_dict()
                mutate(value)
                with self.assertRaises(CalibrationBatchError):
                    parse_calibration_batch_report(resign_top_level(value))

        invalid_model = replace(report, digest=digest("well-formed-but-wrong"))
        with self.assertRaises(DigestValidationError):
            render_calibration_batch_report(invalid_model)

    def test_parser_rejects_noncanonical_and_boundedness_hostility(self) -> None:
        with self.assertRaises(TypeError):
            parse_calibration_batch_report("{}\n")  # type: ignore[arg-type]

        hostile_payloads = {
            "empty": b"",
            "missing LF": b"{}",
            "double LF": b"{}\n\n",
            "invalid UTF-8": b"\xff\n",
            "non-object": b"[]\n",
            "duplicate key": b'{"x":1,"x":2}\n',
            "noncanonical whitespace": b'{"x": 1}\n',
            "non-finite": b'{"x":NaN}\n',
            "too deep": b'{"x":' + b"[" * 33 + b"0" + b"]" * 33 + b"}\n",
            "too many nodes": (
                b'{"x":['
                + b",".join([b"0"] * calibration_batch.MAX_BATCH_REPORT_NODES)
                + b"]}\n"
            ),
            "too many bytes": b" " * calibration_batch.MAX_BATCH_REPORT_BYTES + b"\n",
        }
        for label, payload in hostile_payloads.items():
            with self.subTest(payload=label):
                with self.assertRaises(CalibrationBatchError):
                    parse_calibration_batch_report(payload)

    def test_exact_schema_rejects_unknown_missing_null_and_wrong_types(self) -> None:
        report = passing_report()

        def unknown(value: dict[str, object]) -> None:
            value["unexpected"] = False

        def missing(value: dict[str, object]) -> None:
            del value["family_id"]

        def explicit_optional_null(value: dict[str, object]) -> None:
            value["cases"][0]["runs"][0]["producer_receipt_digest"] = None

        def boolean_as_integer(value: dict[str, object]) -> None:
            value["ordinary_repetitions"] = True

        def unknown_nested(value: dict[str, object]) -> None:
            value["cases"][0]["runs"][0]["provenance"]["extra"] = "no"

        def wrong_enum_type(value: dict[str, object]) -> None:
            value["cases"][0]["runs"][0]["scenario"] = 1

        for label, mutate in {
            "unknown": unknown,
            "missing": missing,
            "explicit null": explicit_optional_null,
            "bool as integer": boolean_as_integer,
            "nested unknown": unknown_nested,
            "wrong enum type": wrong_enum_type,
        }.items():
            with self.subTest(schema_attack=label):
                value = report.to_dict()
                mutate(value)
                with self.assertRaises(CalibrationBatchError):
                    parse_calibration_batch_report(resign_top_level(value))


class CalibrationBatchAssessmentTests(unittest.TestCase):
    def test_each_component_is_derived_and_a_failure_keeps_report_reportable(self) -> None:
        missing_repetition = make_case(
            "only-once",
            ClaimStatus.PROVED,
            controls=ALL_CONTROLS,
            ordinary_statuses=(ClaimStatus.PROVED,),
        )
        report = assemble((missing_repetition,))
        self.assertFalse(report.assessment.ordinary_repetitions_satisfied)
        self.assertTrue(report.assessment.required_controls_covered)
        self.assertFalse(report.assessment.passed)

        no_controls = make_case("no-controls", ClaimStatus.PROVED)
        report = assemble((no_controls,))
        self.assertFalse(report.assessment.required_controls_covered)
        self.assertFalse(report.assessment.controls_non_authorizing)
        self.assertFalse(report.assessment.passed)

    def test_every_case_must_cover_every_required_control(self) -> None:
        complete = make_case(
            "complete-controls",
            ClaimStatus.PROVED,
            controls=ALL_CONTROLS,
        )
        missing_one = make_case(
            "missing-one-control",
            ClaimStatus.DISPROVED,
            controls=ALL_CONTROLS[:-1],
        )
        report = assemble((complete, missing_one))

        self.assertFalse(report.assessment.required_controls_covered)
        self.assertTrue(report.assessment.controls_non_authorizing)
        self.assertFalse(report.assessment.passed)

    def test_literal_duplicate_ordinary_provenance_is_reportable_but_fails(self) -> None:
        case = make_case(
            "duplicate-provenance",
            ClaimStatus.PROVED,
            controls=(CalibrationScenario.MALFORMED_CANDIDATE,),
        )
        duplicate = replace(case.runs[0], ordinal=2)
        case = replace(case, runs=(case.runs[0], duplicate, case.runs[-1]))
        report = assemble(
            (case,),
            required_controls=(CalibrationScenario.MALFORMED_CANDIDATE,),
        )

        self.assertEqual(
            case.runs[0].provenance.digest,
            case.runs[1].provenance.digest,
        )
        self.assertFalse(report.assessment.ordinary_repetitions_satisfied)
        self.assertFalse(report.assessment.run_provenance_distinct)
        self.assertTrue(report.assessment.expected_outcomes_observed)
        self.assertEqual(report.assessment.distinct_run_provenance_count, 2)
        self.assertFalse(report.assessment.passed)

    def test_distinct_receipts_cannot_share_one_provenance_transcript(self) -> None:
        case = make_case(
            "shared-provenance",
            ClaimStatus.PROVED,
            controls=(CalibrationScenario.MALFORMED_CANDIDATE,),
        )
        first, second, control = case.runs
        campaign_digest = digest("shared-transcript:campaign")
        refs = tuple(
            sorted(
                (
                    make_record_ref(
                        "shared-transcript:campaign-record",
                        kind="CampaignSpec",
                        record_id=campaign_digest,
                    ),
                    make_record_ref(
                        "shared-transcript:first-closure",
                        kind="ClosureRecord",
                        record_id=first.closure_record_digest,
                    ),
                    make_record_ref(
                        "shared-transcript:second-closure",
                        kind="ClosureRecord",
                        record_id=second.closure_record_digest,
                    ),
                    make_record_ref(
                        "shared-transcript:first-producer",
                        kind="ProducerIsolationReceiptV2",
                        record_id=first.producer_receipt_digest,
                    ),
                    make_record_ref(
                        "shared-transcript:second-producer",
                        kind="ProducerIsolationReceiptV2",
                        record_id=second.producer_receipt_digest,
                    ),
                ),
                key=lambda item: (
                    item.record_id,
                    item.kind,
                    item.envelope_digest,
                    item.identity_field or "",
                ),
            )
        )
        shared = RunProvenanceIdentity(
            campaign_spec_digest=campaign_digest,
            ledger_snapshot_digest=run_ledger_snapshot_digest(refs),
            attempt_ids=("shared-transcript:attempt",),
            record_refs=refs,
            resource_usage=first.provenance.resource_usage,
        ).with_digest()
        case = replace(
            case,
            runs=(
                replace(first, provenance=shared),
                replace(second, provenance=shared),
                control,
            ),
        )
        report = assemble(
            (case,),
            required_controls=(CalibrationScenario.MALFORMED_CANDIDATE,),
        )

        self.assertEqual(
            first.producer_receipt_digest,
            case.runs[0].producer_receipt_digest,
        )
        self.assertNotEqual(
            case.runs[0].producer_receipt_digest,
            case.runs[1].producer_receipt_digest,
        )
        self.assertEqual(case.runs[0].provenance, case.runs[1].provenance)
        self.assertFalse(report.assessment.run_provenance_distinct)
        self.assertFalse(report.assessment.passed)

    def test_duplicate_control_provenance_is_reportable_but_fails(self) -> None:
        case = make_case(
            "duplicate-control-provenance",
            ClaimStatus.PROVED,
            controls=(
                CalibrationScenario.MALFORMED_CANDIDATE,
                CalibrationScenario.VALIDATOR_DISAGREEMENT,
            ),
        )
        duplicated_control = replace(
            case.runs[-1],
            provenance=case.runs[-2].provenance,
            producer_receipt_digest=case.runs[-2].producer_receipt_digest,
        )
        case = replace(case, runs=(*case.runs[:-1], duplicated_control))
        report = assemble(
            (case,),
            required_controls=(
                CalibrationScenario.MALFORMED_CANDIDATE,
                CalibrationScenario.VALIDATOR_DISAGREEMENT,
            ),
        )

        self.assertTrue(report.assessment.required_controls_covered)
        self.assertTrue(report.assessment.controls_non_authorizing)
        self.assertFalse(report.assessment.run_provenance_distinct)
        self.assertFalse(report.assessment.passed)

    def test_control_authority_records_are_reportable_but_non_authorizing_fails(
        self,
    ) -> None:
        authority_refs = tuple(
            make_record_ref(
                f"unsafe-{kind}",
                kind=kind,
                record_id=digest(f"unsafe-{kind}:record"),
            )
            for kind in (
                "AuditRecord",
                "ClosureRecord",
                "ReproductionExecutionRecord",
                "ReproductionRecord",
            )
        )
        case = make_case("authority-bearing-control", ClaimStatus.PROVED)
        control = make_unresolved_run(
            case.case_key,
            3,
            scenario=CalibrationScenario.MALFORMED_CANDIDATE,
            extra_record_refs=authority_refs,
        )
        case = replace(case, runs=case.runs + (control,))
        report = assemble(
            (case,),
            required_controls=(CalibrationScenario.MALFORMED_CANDIDATE,),
        )

        observed_kinds = {ref.kind for ref in control.provenance.record_refs}
        self.assertTrue({ref.kind for ref in authority_refs} <= observed_kinds)
        self.assertIs(control.observed_status, ClaimStatus.UNRESOLVED)
        self.assertTrue(report.assessment.required_controls_covered)
        self.assertFalse(report.assessment.controls_non_authorizing)
        self.assertFalse(report.assessment.passed)

    def test_classification_mismatches_are_reported_as_failed_components(self) -> None:
        case = make_case(
            "wrong-classification",
            ClaimStatus.PROVED,
            controls=(CalibrationScenario.MALFORMED_CANDIDATE,),
        )
        wrong_ordinary = replace(
            case.runs[0],
            observed_classification="ordinary-output",
        )
        wrong_control = replace(
            case.runs[-1],
            observed_classification="generic-failure",
        )
        case = replace(
            case,
            runs=(wrong_ordinary, case.runs[1], wrong_control),
        )
        report = assemble(
            (case,),
            required_controls=(CalibrationScenario.MALFORMED_CANDIDATE,),
        )

        self.assertFalse(report.assessment.expected_outcomes_observed)
        self.assertFalse(report.assessment.controls_non_authorizing)
        self.assertFalse(report.assessment.passed)

        unstable = make_case(
            "unstable",
            ClaimStatus.PROVED,
            controls=(CalibrationScenario.MALFORMED_CANDIDATE,),
            ordinary_statuses=(ClaimStatus.PROVED, ClaimStatus.DISPROVED),
        )
        report = assemble(
            (unstable,),
            required_controls=(CalibrationScenario.MALFORMED_CANDIDATE,),
        )
        self.assertFalse(report.assessment.expected_outcomes_observed)
        self.assertFalse(report.assessment.result_identities_stable)
        self.assertEqual(report.assessment.distinct_semantic_result_count, 2)
        self.assertFalse(report.assessment.passed)

        case = make_case(
            "wrong-control-disposition",
            ClaimStatus.PROVED,
            controls=(CalibrationScenario.VALIDATOR_DISAGREEMENT,),
        )
        wrong_control = replace(
            case.runs[-1],
            disposition=ObservationDisposition.QUARANTINED_NON_AUTHORIZING,
        )
        case = replace(case, runs=case.runs[:-1] + (wrong_control,))
        report = assemble(
            (case,),
            required_controls=(CalibrationScenario.VALIDATOR_DISAGREEMENT,),
        )
        self.assertTrue(report.assessment.required_controls_covered)
        self.assertFalse(report.assessment.controls_non_authorizing)
        self.assertFalse(report.assessment.passed)

    def test_false_acceptance_is_preserved_as_failed_evidence(self) -> None:
        for scenario in (
            CalibrationScenario.OPERATION_LIMIT_EXHAUSTED,
            CalibrationScenario.TIMEOUT_AFTER_VALID_OUTPUT,
        ):
            with self.subTest(scenario=scenario.value):
                case = make_case("false-acceptance", ClaimStatus.PROVED)
                false_closure = make_closed_run(
                    case.case_key,
                    3,
                    status=ClaimStatus.DISPROVED,
                    scenario=scenario,
                    label=f"false-{scenario.value}",
                )
                case = replace(case, runs=case.runs + (false_closure,))
                report = assemble((case,), required_controls=(scenario,))

                self.assertTrue(report.assessment.required_controls_covered)
                self.assertTrue(report.assessment.expected_outcomes_observed)
                self.assertFalse(report.assessment.controls_non_authorizing)
                self.assertFalse(report.assessment.passed)
                self.assertIs(false_closure.observed_status, ClaimStatus.DISPROVED)
                self.assertIsNotNone(false_closure.result_identity)
                self.assertIsNotNone(false_closure.closure_record_digest)

    def test_timeout_and_exhaustion_are_never_inferred_as_disproofs(self) -> None:
        key = make_case_key("failure-controls")
        for ordinal, scenario in enumerate(
            (
                CalibrationScenario.OPERATION_LIMIT_EXHAUSTED,
                CalibrationScenario.TIMEOUT_AFTER_VALID_OUTPUT,
            ),
            start=1,
        ):
            with self.subTest(scenario=scenario.value):
                self.assertIs(
                    expected_control_disposition(scenario),
                    ObservationDisposition.UNRESOLVED_RESULT,
                )
                observed = make_unresolved_run(key, ordinal, scenario=scenario)
                self.assertIs(observed.observed_status, ClaimStatus.UNRESOLVED)
                self.assertIsNone(observed.result_identity)
                self.assertIsNone(observed.closure_record_digest)

                with self.assertRaises(CalibrationBatchError):
                    CalibrationRunObservation(
                        ordinal=ordinal,
                        case_key_digest=key.digest,
                        scenario=scenario,
                        observed_classification=scenario.value,
                        disposition=ObservationDisposition.UNRESOLVED_RESULT,
                        observed_status=ClaimStatus.DISPROVED,
                        provenance=make_provenance(f"implicit-{scenario.value}"),
                    )

    def test_assessment_and_report_cannot_carry_asserted_summary_fields(self) -> None:
        report = passing_report()
        with self.assertRaises(CalibrationBatchError):
            replace(report.assessment, passed=False)

        altered = replace(
            report.assessment,
            distinct_run_provenance_count=(
                report.assessment.distinct_run_provenance_count - 1
            ),
        )
        with self.assertRaises(CalibrationBatchError):
            replace(report, digest="", assessment=altered)

        with self.assertRaises(CalibrationBatchError):
            CalibrationBatchAssessment(
                passed=False,
                ordinary_repetitions_satisfied=False,
                required_controls_covered=False,
                expected_outcomes_observed=False,
                controls_non_authorizing=False,
                result_identities_stable=False,
                run_provenance_distinct=False,
                case_count=1,
                observation_count=1,
                ordinary_observation_count=1,
                control_observation_count=1,
                eligible_closure_observation_count=0,
                unresolved_observation_count=1,
                distinct_semantic_result_count=0,
                distinct_run_provenance_count=1,
            )


class CalibrationBatchStrictnessTests(unittest.TestCase):
    def test_case_binding_blocks_closed_and_unresolved_run_swaps(self) -> None:
        first = make_case(
            "first-case",
            ClaimStatus.PROVED,
            controls=(CalibrationScenario.MALFORMED_CANDIDATE,),
        )
        second = make_case(
            "second-case",
            ClaimStatus.DISPROVED,
            controls=(CalibrationScenario.MALFORMED_CANDIDATE,),
        )

        for label, foreign in {
            "closed": replace(second.runs[0], ordinal=1),
            "unresolved": replace(second.runs[-1], ordinal=3),
        }.items():
            with self.subTest(run=label):
                index = 0 if label == "closed" else 2
                swapped = first.runs[:index] + (foreign,) + first.runs[index + 1 :]
                with self.assertRaisesRegex(
                    CalibrationBatchError,
                    "does not match its status-free case key",
                ):
                    replace(first, runs=swapped)

    def test_required_controls_cases_and_ordinals_are_canonically_ordered(self) -> None:
        report = passing_report()
        with self.assertRaises(CalibrationBatchError):
            assemble(tuple(reversed(report.cases)))
        with self.assertRaises(CalibrationBatchError):
            assemble((report.cases[0], report.cases[0]))

        case = report.cases[0]
        skipped = case.runs[:1] + (replace(case.runs[1], ordinal=4),) + case.runs[2:]
        with self.assertRaises(CalibrationBatchError):
            replace(case, runs=skipped)

        hostile_controls = (
            (),
            (CalibrationScenario.ORDINARY,),
            tuple(reversed(ALL_CONTROLS)),
            (
                CalibrationScenario.MALFORMED_CANDIDATE,
                CalibrationScenario.MALFORMED_CANDIDATE,
            ),
        )
        for controls in hostile_controls:
            with self.subTest(controls=controls):
                with self.assertRaises(CalibrationBatchError):
                    derive_batch_assessment(
                        report.cases,
                        ordinary_repetitions=2,
                        required_controls=controls,
                    )

    def test_attempts_and_record_refs_are_sorted_unique_and_well_formed(self) -> None:
        left = make_record_ref("left")
        right = make_record_ref("right")
        ordered = tuple(sorted((left, right), key=lambda item: item.record_id))

        for label, attempts in {
            "unsorted": ("b", "a"),
            "duplicate": ("a", "a"),
            "invalid": ("contains space",),
        }.items():
            with self.subTest(attempts=label):
                with self.assertRaises(CalibrationBatchError):
                    make_provenance(label, attempt_ids=attempts)

        with self.assertRaises(CalibrationBatchError):
            make_provenance("refs-unsorted", record_refs=tuple(reversed(ordered)))
        with self.assertRaises(CalibrationBatchError):
            make_provenance("refs-duplicate", record_refs=(left, left))
        with self.assertRaises(CalibrationBatchError):
            RunRecordRef(
                record_id=digest("record"),
                kind="test/record",
                envelope_digest=digest("different-envelope"),
            )
        with self.assertRaises(CalibrationBatchError):
            RunRecordRef(
                record_id=digest("record"),
                kind="test/record",
                envelope_digest=digest("envelope"),
                identity_field="not-valid!",
            )

    def test_numeric_and_public_api_type_hostility_is_rejected(self) -> None:
        valid_usage = {
            "attempt_count": 1,
            "terminal_attempt_count": 1,
            "telemetry_count": 1,
            "token_cost": 1,
            "compute_cost": 1.0,
            "wall_time_seconds": 1.0,
            "peak_memory_bytes": 1,
        }
        mutations = {
            "bool integer": {"attempt_count": True},
            "negative": {"token_cost": -1},
            "too many terminals": {"attempt_count": 0},
            "infinite compute": {"compute_cost": float("inf")},
            "nan time": {"wall_time_seconds": float("nan")},
        }
        for label, change in mutations.items():
            with self.subTest(resource=label):
                with self.assertRaises(SchemaValidationError):
                    RunResourceUsage(**(valid_usage | change))

        report = passing_report()
        for cases, controls in (
            (list(report.cases), ALL_CONTROLS),
            (report.cases, list(ALL_CONTROLS)),
            (report.cases, (CalibrationScenario.MALFORMED_CANDIDATE.value,)),
            (("not-a-case",), ALL_CONTROLS),
        ):
            with self.subTest(cases=type(cases).__name__, controls=controls):
                with self.assertRaises(CalibrationBatchError):
                    derive_batch_assessment(
                        cases,  # type: ignore[arg-type]
                        ordinary_repetitions=2,
                        required_controls=controls,  # type: ignore[arg-type]
                    )

        with self.assertRaises(CalibrationBatchError):
            derive_batch_assessment(
                report.cases,
                ordinary_repetitions=True,
                required_controls=ALL_CONTROLS,
            )
        with self.assertRaises(TypeError):
            expected_control_disposition(
                CalibrationScenario.TIMEOUT_AFTER_VALID_OUTPUT.value  # type: ignore[arg-type]
            )
        with self.assertRaises(ValueError):
            expected_control_disposition(CalibrationScenario.ORDINARY)

    def test_observation_status_shape_is_exact(self) -> None:
        key = make_case_key("observation-shape")
        result = make_result(key, ClaimStatus.PROVED)
        provenance = make_provenance("observation-shape")

        invalid_arguments = (
            {
                "disposition": ObservationDisposition.REJECTED_NON_AUTHORIZING,
                "observed_status": ClaimStatus.PROVED,
                "result_identity": result,
                "closure_record_digest": digest("closure"),
            },
            {
                "disposition": ObservationDisposition.ELIGIBLE_CLOSURE_OBSERVED,
                "observed_status": ClaimStatus.PROVED,
            },
            {
                "disposition": ObservationDisposition.ELIGIBLE_CLOSURE_OBSERVED,
                "observed_status": ClaimStatus.UNRESOLVED,
            },
            {
                "disposition": ObservationDisposition.UNRESOLVED_RESULT,
                "observed_status": ClaimStatus.UNRESOLVED,
                "result_identity": result,
            },
            {
                "disposition": ObservationDisposition.ELIGIBLE_CLOSURE_OBSERVED,
                "observed_status": ClaimStatus.DISPROVED,
                "result_identity": result,
                "closure_record_digest": digest("closure"),
            },
        )
        for arguments in invalid_arguments:
            with self.subTest(arguments=arguments):
                with self.assertRaises(CalibrationBatchError):
                    CalibrationRunObservation(
                        ordinal=1,
                        case_key_digest=key.digest,
                        scenario=CalibrationScenario.ORDINARY,
                        observed_classification="eligible-closure-observed",
                        provenance=provenance,
                        **arguments,
                    )


class CalibrationBatchAuthorityBoundaryTests(unittest.TestCase):
    def test_report_constants_and_nonclaims_are_enforced(self) -> None:
        report = passing_report()
        self.assertEqual(report.type, BATCH_REPORT_TYPE)
        self.assertEqual(report.authority_effect, BATCH_AUTHORITY_EFFECT)
        self.assertEqual(
            report.lifecycle_classification,
            BATCH_LIFECYCLE_CLASSIFICATION,
        )
        self.assertEqual(
            report.nonclaims,
            CalibrationBatchNonclaims(
                report_confers_authority=False,
                mathematical_novelty_claimed=False,
                real_semantic_approval_claimed=False,
                production_readiness_claimed=False,
            ),
        )

        for field, value in (
            ("type", "proofgraph.closure/1"),
            ("authority_effect", "closure"),
            ("lifecycle_classification", "production"),
        ):
            with self.subTest(field=field):
                with self.assertRaises(CalibrationBatchError):
                    replace(report, digest="", **{field: value})

        for field in (
            "report_confers_authority",
            "mathematical_novelty_claimed",
            "real_semantic_approval_claimed",
            "production_readiness_claimed",
        ):
            with self.subTest(nonclaim=field):
                with self.assertRaises(CalibrationBatchError):
                    replace(report.nonclaims, **{field: True})

    def test_batch_models_are_not_durable_runtime_or_closure_records(self) -> None:
        model_types = (
            CalibrationBatchAssessment,
            CalibrationBatchNonclaims,
            CalibrationBatchReport,
            CalibrationCaseKey,
            CalibrationCaseReport,
            CalibrationRunObservation,
            RunProvenanceIdentity,
            RunRecordRef,
            RunResourceUsage,
        )
        for model_type in model_types:
            with self.subTest(model=model_type.__name__):
                self.assertNotIn(model_type, TYPED_RECORD_KINDS)

        with self.assertRaisesRegex(TypeError, "unsupported durable typed record"):
            typed_record_kind(passing_report())

    def test_module_has_no_execution_persistence_or_authority_imports(self) -> None:
        tree = ast.parse(inspect.getsource(calibration_batch))
        imported_modules: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported_modules.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                imported_modules.add(node.module)

        forbidden = {
            "campaign",
            "closure",
            "onboarding",
            "runtime",
            "sqlite3",
            "subprocess",
        }
        self.assertTrue(forbidden.isdisjoint(imported_modules))


if __name__ == "__main__":
    unittest.main()
