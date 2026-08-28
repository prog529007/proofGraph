from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.models import ProposedResearchAction, ResearchCheckVerdict
import proofgraph_spider_research.end_to_end_v5_codex as v5_codex_module
from proofgraph_spider_research.end_to_end_codex import (
    CODEX_ROLE_CONSTRUCTOR,
    CODEX_ROLE_FALSIFIER,
    CODEX_ROLE_FORMALIZER,
    CODEX_ROLE_REPAIR,
    CODEX_ROLE_SKEPTIC,
)
from proofgraph_spider_research.end_to_end_v5_codex import (
    FOUR_TWOS_V5_CODEX_PROMPT_PROFILE,
    FOUR_TWOS_V5_CODEX_ROLES,
    FOUR_TWOS_V5_CODEX_TASK_MEDIA_TYPE,
    FourTwosV5CodexError,
    FourTwosV5CodexRoleTask,
    build_four_twos_v5_codex_role_action,
    four_twos_v5_codex_checker_identity,
    four_twos_v5_codex_worker_identity,
)
from proofgraph_spider_research.end_to_end_v5_fakes import (
    FOUR_TWOS_V5_FAKE_SCENARIO_MALFORMED_OUTPUT,
    FOUR_TWOS_V5_FAKE_SCENARIO_WORKER_FAILURE,
    DeterministicFourTwosV5CodexBoundary,
    build_fake_four_twos_v5_codex_executor,
)
from proofgraph_spider_research.end_to_end_v5_live import (
    FourTwosV5LiveCodexExecutorFactory,
)
from proofgraph_spider_research.end_to_end_v5_wire import (
    FOUR_TWOS_V5_EVEN_LABELS_SPEC,
    FOUR_TWOS_V5_OBLIGATION_SPECS,
    FOUR_TWOS_V5_ODD_LABELS_SPEC,
    FourTwosV5ObligationSpec,
)


ADAPTER_ID = "proofgraph.spiders.research.v5-codex-test.v1"
MODEL = "gpt-5.6-v5-test"


def _digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def _action(
    role: str,
    *,
    spec: FourTwosV5ObligationSpec = FOUR_TWOS_V5_EVEN_LABELS_SPEC,
    variant: str = "base",
):  # type: ignore[no-untyped-def]
    snapshot = f"snapshot:{variant}".encode("ascii")
    subject = f"subject:{variant}".encode("ascii")
    auxiliary = f"context:{variant}".encode("ascii")
    payloads = (
        snapshot,
        subject,
        auxiliary,
        *(
            (
                FOUR_TWOS_V5_EVEN_LABELS_SPEC.to_bytes(),
                FOUR_TWOS_V5_ODD_LABELS_SPEC.to_bytes(),
            )
            if role in {CODEX_ROLE_CONSTRUCTOR, CODEX_ROLE_FALSIFIER}
            else ()
        ),
    )
    context_digests = tuple(sorted(sha256_digest(item) for item in payloads))
    action = build_four_twos_v5_codex_role_action(
        adapter_id=ADAPTER_ID,
        role=role,
        model=MODEL,
        obligation_spec=spec,
        frontier_digest=_digest(f"frontier:{variant}"),
        snapshot_payload_digest=sha256_digest(snapshot),
        subject_payload_digest=sha256_digest(subject),
        context_payload_digests=context_digests,
        repair_round=2 if role == CODEX_ROLE_REPAIR else 0,
    )
    resolved = {
        action.envelope.target_digest: action.new_input_blobs[0].payload,
        **{sha256_digest(item): item for item in payloads},
    }
    return action, resolved


def _task(action: ProposedResearchAction) -> FourTwosV5CodexRoleTask:
    return FourTwosV5CodexRoleTask.from_bytes(action.new_input_blobs[0].payload)


class FourTwosV5CodexTaskTests(unittest.TestCase):
    def test_every_role_is_bound_to_the_full_obligation_interface(self) -> None:
        for role in FOUR_TWOS_V5_CODEX_ROLES:
            with self.subTest(role=role):
                action, _resolved = _action(role)
                task = _task(action)
                spec = FOUR_TWOS_V5_EVEN_LABELS_SPEC

                self.assertEqual(FourTwosV5CodexRoleTask.from_bytes(task.to_bytes()), task)
                self.assertEqual(task.obligation_id, spec.obligation_id)
                self.assertEqual(task.obligation_spec_digest, spec.payload_digest)
                self.assertEqual(task.theorem_summary, spec.summary)
                self.assertEqual(task.module_name, spec.module_name)
                self.assertEqual(task.source_path, spec.source_path)
                self.assertEqual(task.theorem_name, spec.theorem_name)
                self.assertEqual(task.exact_type, spec.expected_rendered_type)
                self.assertEqual(task.audit_module, spec.module_name + "Audit")
                self.assertEqual(
                    task.audit_path,
                    (spec.module_name + "Audit").replace(".", "/") + ".lean",
                )
                self.assertEqual(
                    action.new_input_blobs[0].media_type,
                    FOUR_TWOS_V5_CODEX_TASK_MEDIA_TYPE,
                )
                self.assertEqual(action.envelope.target_digest, task.payload_digest)
                self.assertEqual(action.envelope.network_policy.mode, "unrestricted")
                self.assertEqual(
                    action.binding.worker_identity_digest,
                    four_twos_v5_codex_worker_identity(task, action.envelope),
                )
                self.assertEqual(
                    action.binding.checker_identity_digest,
                    four_twos_v5_codex_checker_identity(role),
                )
                self.assertFalse(action.binding.closure_created)
                self.assertFalse(action.binding.authoritative_status_created)

    def test_dynamic_prompt_names_exact_interface_and_live_research(self) -> None:
        formalizer, _ = _action(CODEX_ROLE_FORMALIZER)
        repair, _ = _action(CODEX_ROLE_REPAIR)
        spec = FOUR_TWOS_V5_EVEN_LABELS_SPEC
        audit_module = spec.module_name + "Audit"
        audit_path = audit_module.replace(".", "/") + ".lean"

        for action in (formalizer, repair):
            instruction = action.envelope.instruction
            self.assertIn(FOUR_TWOS_V5_CODEX_PROMPT_PROFILE, instruction)
            self.assertIn(spec.obligation_id, instruction)
            self.assertIn(spec.payload_digest, instruction)
            self.assertIn(spec.summary, instruction)
            self.assertIn(spec.source_path, instruction)
            self.assertIn(spec.theorem_name, instruction)
            self.assertIn(spec.expected_rendered_type, instruction)
            self.assertIn(audit_path, instruction)
            self.assertIn(f"`import {audit_module}`", instruction)
            self.assertIn(
                "(cd work/checker && lake build ProofGraphSpiderUniversal)",
                instruction,
            )
            self.assertIn(
                "Never run `lake build` from the parent project", instruction
            )
            self.assertIn("source_payload_digest", instruction)
            self.assertIn("You may import and reuse them", instruction)
            self.assertIn("direct transport identity", instruction)
            self.assertIn("Internet research is enabled", instruction)
            self.assertIn("networked commands may be used", instruction)
            self.assertNotIn(
                f"{spec.module_name}.{spec.theorem_name}",
                instruction,
            )
        self.assertNotIn("immediately prior candidate", formalizer.envelope.instruction)
        self.assertIn("immediately prior candidate", repair.envelope.instruction)
        self.assertIn("change representation or decompose", repair.envelope.instruction)

    def test_obligations_rotate_action_and_worker_but_not_role_checker(self) -> None:
        actions = [
            _action(CODEX_ROLE_FORMALIZER, spec=spec, variant=spec.obligation_id)[0]
            for spec in FOUR_TWOS_V5_OBLIGATION_SPECS
        ]
        self.assertEqual(len({item.binding.action_digest for item in actions}), 6)
        self.assertEqual(
            len({item.binding.worker_identity_digest for item in actions}),
            6,
        )
        self.assertEqual(
            len({item.binding.checker_identity_digest for item in actions}),
            1,
        )
        self.assertTrue(
            all("v5" in item.binding.action_kind for item in actions)
        )

        baseline = actions[0]
        with mock.patch.object(
            v5_codex_module,
            "_CODEX_WORKER_SOURCE_DIGEST",
            _digest("changed generic v5 Codex worker source"),
        ):
            self.assertNotEqual(
                four_twos_v5_codex_worker_identity(
                    _task(baseline),
                    baseline.envelope,
                ),
                baseline.binding.worker_identity_digest,
            )

    def test_task_wire_fails_closed_on_spec_and_authority_mutation(self) -> None:
        action, _ = _action(CODEX_ROLE_FORMALIZER)
        task = _task(action)
        decoded = json.loads(task.to_bytes())
        mutations = (
            {**decoded, "authority_effect": "activate"},
            {**decoded, "obligation_id": "odd-labels"},
            {**decoded, "obligation_spec_digest": _digest("other-spec")},
            {
                **decoded,
                "obligation_spec": {
                    **decoded["obligation_spec"],
                    "expected_rendered_type": "True",
                },
            },
            {**decoded, "unexpected": False},
            {**decoded, "repair_round": True},
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                with self.assertRaises((FourTwosV5CodexError, ValueError)):
                    FourTwosV5CodexRoleTask.from_bytes(
                        canonical_json_bytes(mutation)
                    )
        with self.assertRaises(FourTwosV5CodexError):
            FourTwosV5CodexRoleTask.from_bytes(task.to_bytes() + b"\n")
        with self.assertRaises(FourTwosV5CodexError):
            FourTwosV5CodexRoleTask(
                adapter_id=task.adapter_id,
                role=CODEX_ROLE_REPAIR,
                model=task.model,
                obligation_spec=task.obligation_spec,
                snapshot_payload_digest=task.snapshot_payload_digest,
                subject_payload_digest=task.subject_payload_digest,
                context_payload_digests=task.context_payload_digests,
                repair_round=0,
            )

    def test_live_factory_recovers_only_the_canonical_v5_task(self) -> None:
        action, resolved = _action(CODEX_ROLE_CONSTRUCTOR)
        task = FourTwosV5LiveCodexExecutorFactory._v5_task_for_action(
            action,
            resolved,
        )
        self.assertEqual(task, _task(action))
        altered = ProposedResearchAction(
            action.binding,
            action.envelope,
            (),
        )
        self.assertEqual(
            FourTwosV5LiveCodexExecutorFactory._v5_task_for_action(
                altered,
                resolved,
            ),
            task,
        )


class FourTwosV5FakeBoundaryTests(unittest.TestCase):
    def test_all_roles_reach_real_contract_checker(self) -> None:
        for role in (
            CODEX_ROLE_CONSTRUCTOR,
            CODEX_ROLE_FALSIFIER,
            CODEX_ROLE_SKEPTIC,
            CODEX_ROLE_FORMALIZER,
            CODEX_ROLE_REPAIR,
        ):
            with self.subTest(role=role):
                action, resolved = _action(role, variant=role)
                with tempfile.TemporaryDirectory(prefix="proofgraph-v5-codex-") as root:
                    store = FilesystemContentAddressedStore(Path(root) / "store")
                    executor = build_fake_four_twos_v5_codex_executor(
                        action=action,
                        store=store,
                    )
                    attempt = executor.execute(action, resolved)
                self.assertIsNotNone(attempt.check_result)
                assert attempt.check_result is not None
                self.assertIs(
                    attempt.check_result.verdict,
                    ResearchCheckVerdict.VALID_CANDIDATE,
                )
                self.assertEqual(
                    attempt.check_result.reason_codes,
                    ("four-twos-v5-codex-role-output-contract-only",),
                )

    def test_fake_lean_is_an_obligation_bound_transport_marker(self) -> None:
        formalizer, resolved = _action(CODEX_ROLE_FORMALIZER)
        repair, repair_resolved = _action(CODEX_ROLE_REPAIR)
        first = DeterministicFourTwosV5CodexBoundary(formalizer).run(
            formalizer.envelope,
            resolved,
        )
        second = DeterministicFourTwosV5CodexBoundary(repair).run(
            repair.envelope,
            repair_resolved,
        )
        self.assertNotEqual(first.outputs, second.outputs)
        for result in (first, second):
            text = result.outputs[0][1].decode("utf-8")
            self.assertIn("obligation=even-labels", text)
            self.assertIn("candidateTransportMarker", text)
            self.assertNotIn(FOUR_TWOS_V5_EVEN_LABELS_SPEC.theorem_name, text)

    def test_malformed_and_failed_fakes_are_invalid_and_inconclusive(self) -> None:
        action, resolved = _action(CODEX_ROLE_CONSTRUCTOR)
        with tempfile.TemporaryDirectory(prefix="proofgraph-v5-codex-") as root:
            store = FilesystemContentAddressedStore(Path(root) / "store")
            malformed = build_fake_four_twos_v5_codex_executor(
                action=action,
                store=store,
                scenario=FOUR_TWOS_V5_FAKE_SCENARIO_MALFORMED_OUTPUT,
            ).execute(action, resolved)
            failed = build_fake_four_twos_v5_codex_executor(
                action=action,
                store=store,
                scenario=FOUR_TWOS_V5_FAKE_SCENARIO_WORKER_FAILURE,
            ).execute(action, resolved)
        assert malformed.check_result is not None
        assert failed.check_result is not None
        self.assertIs(
            malformed.check_result.verdict,
            ResearchCheckVerdict.INVALID_CANDIDATE,
        )
        self.assertIs(
            failed.check_result.verdict,
            ResearchCheckVerdict.INCONCLUSIVE,
        )

    def test_cas_only_action_replays(self) -> None:
        action, resolved = _action(CODEX_ROLE_FALSIFIER)
        with tempfile.TemporaryDirectory(prefix="proofgraph-v5-codex-") as root:
            store = FilesystemContentAddressedStore(Path(root) / "store")
            for digest, payload in resolved.items():
                store.put(payload, expected_id=digest)
            cas_only = ProposedResearchAction(action.binding, action.envelope, ())
            attempt = build_fake_four_twos_v5_codex_executor(
                action=cas_only,
                store=store,
            ).execute(cas_only, resolved)
        assert attempt.check_result is not None
        self.assertIs(
            attempt.check_result.verdict,
            ResearchCheckVerdict.VALID_CANDIDATE,
        )


if __name__ == "__main__":
    unittest.main()
