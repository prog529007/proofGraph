from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.research import wrap_worker_outputs
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.adaptive import (
    AdaptiveExplorationBudget,
    AdaptiveExplorationSpec,
    AdaptiveJournal,
    AdaptiveNodeBudget,
    AdaptiveNodeKind,
    AdaptiveNodeSpec,
    AdaptivePrerequisiteTerminal,
)
from proofgraph_research.adaptive_codex import (
    ADAPTIVE_CODEX_OUTPUT_ROLE_SPECS,
    AdaptiveCheckpointFile,
    AdaptiveCheckpointLimits,
    AdaptiveCodexToolchain,
    AdaptiveWorkspaceCheckpointManifest,
)
from proofgraph_research.adaptive_node_campaign import (
    ADAPTIVE_PACKET_CONTRACT_MEDIA_TYPE,
    ADAPTIVE_PACKET_EMITTER_MEDIA_TYPE,
    AdaptiveCodexNodeCampaignFactory,
    AdaptiveNodeCampaignError,
    AdaptivePacketOutcomeProjector,
)
from proofgraph_research.adaptive_packet import (
    ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE,
    ADAPTIVE_EXECUTION_BINDING_PROFILE,
    ADAPTIVE_RESEARCH_PACKET_CHECKER_CAPABILITY,
    ADAPTIVE_WORKSPACE_CHECKPOINT_BLOB_OUTPUT_MEDIA_TYPE,
    ADAPTIVE_WORKSPACE_CHECKPOINT_OUTPUT_MEDIA_TYPE,
    AdaptiveBlocker,
    AdaptiveCitation,
    AdaptiveExecutionBinding,
    AdaptiveIntentBudgetHint,
    AdaptivePacketStatus,
    AdaptiveProgressClaim,
    AdaptiveResearchPacket,
    AdaptiveSuccessorIntent,
    AdaptiveSuccessorIntentKind,
    adaptive_research_packet_checker_identity,
)
from proofgraph_research.campaign import ResearchCampaignRunner
from proofgraph_research.codex_executor import CodexCliResearchExecutor
from proofgraph_research.codex_worker import (
    CODEX_MANIFEST_SCHEMA_VERSION,
    CODEX_WORKER_PROFILE,
    CodexWorkerResult,
    CodexWorkerTelemetry,
)
from proofgraph_research.adaptive_runtime import (
    AdaptiveExpansionPolicy,
    AdaptiveExplorationCoordinator,
    adaptive_semantic_dedup_key,
)
from proofgraph_research.journal import ResearchJournal
from proofgraph_research.models import ResearchCheckVerdict
from proofgraph_research.observer import ResearchObserver
from proofgraph_research.worker_deadline import parse_deadline_instruction, validate_deadline_plan


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class AdaptiveNodeCampaignTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="proofgraph-adaptive-node-")
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.ledger = SQLiteLedger(root / "journal.sqlite3")
        self.addCleanup(self.ledger.close)
        self.store = FilesystemContentAddressedStore(root / "objects")
        self.research_journal = ResearchJournal(self.ledger, self.store)
        self.adaptive_journal = AdaptiveJournal(self.ledger)
        self.worker_identity = digest("adaptive-worker-v1")
        self.checker_implementation = digest("adaptive-checker-source-v1")
        self.checker_identity = adaptive_research_packet_checker_identity(
            implementation_identity_digest=self.checker_implementation,
            expected_worker_identity_digest=self.worker_identity,
        )
        self.projector_budget = AdaptiveNodeBudget(
            max_wall_time_ms=60_000,
            max_tool_calls=32,
            max_search_events=16,
            max_output_bytes=2 * 1024 * 1024,
        )
        # Pin the projector identity before constructing the exploration policy.
        provisional = AdaptivePacketOutcomeProjector(
            adaptive_journal=self.adaptive_journal,
            research_journal=self.research_journal,
            checker_identity_digest=self.checker_identity,
            successor_budget=self.projector_budget,
        )
        self.policy = AdaptiveExpansionPolicy(
            require_checker_identity=True,
            outcome_projection_identity_digest=provisional.identity_digest,
        )
        question = b"Prove or refute the exact finite graph-theory statement.\n"
        self.question_digest = self.store.put(question)
        self.spec = AdaptiveExplorationSpec(
            root_question_digest=self.question_digest,
            coordinator_policy_digest=self.policy.identity_digest,
            budget=AdaptiveExplorationBudget(
                max_nodes=16,
                max_depth=6,
                max_children_per_node=8,
                max_concurrent_nodes=4,
                max_total_requested_wall_time_ms=16 * 60_000,
                max_total_requested_tool_calls=16 * 32,
                max_total_requested_search_events=16 * 16,
                max_total_requested_output_bytes=16 * 2 * 1024 * 1024,
            ),
        ).with_digest()
        objective = "Develop a rigorous attack and identify independent next steps."
        expected = "Return a checked adaptive research packet with concrete progress."
        self.root_node = AdaptiveNodeSpec(
            exploration_digest=self.spec.exploration_digest,
            root_node_digest=None,
            parent_node_digests=(),
            dependency_node_digests=(),
            depth=0,
            semantic_dedup_key=adaptive_semantic_dedup_key(
                kind=AdaptiveNodeKind.ROOT,
                objective=objective,
                expected_output=expected,
                prerequisite_node_digests=(),
                checker_capability=ADAPTIVE_RESEARCH_PACKET_CHECKER_CAPABILITY,
                checker_identity_digest=self.checker_identity,
                coordinator_policy_digest=self.policy.identity_digest,
            ),
            objective=objective,
            display_label="Root analysis",
            kind=AdaptiveNodeKind.ROOT,
            expected_output=expected,
            checker_capability=ADAPTIVE_RESEARCH_PACKET_CHECKER_CAPABILITY,
            checker_identity_digest=self.checker_identity,
            priority=1_000,
            requested_budget=self.projector_budget,
        ).with_digest()
        self.coordinator = AdaptiveExplorationCoordinator(
            self.adaptive_journal,
            self.research_journal,
            self.policy,
        )
        self.coordinator.initialize(self.spec, self.root_node)

        toolchain = AdaptiveCodexToolchain.capture(
            python_executable=Path("/usr/bin/python3").resolve(strict=True),
            shell_executable=Path("/usr/bin/bash").resolve(strict=True),
            lean_executable=Path("/usr/bin/lean").resolve(strict=True),
            cadical_executable=Path("/usr/bin/cadical").resolve(strict=True),
            read_only_runtime_roots=(Path("/usr/bin"),),
        )
        self.factory = AdaptiveCodexNodeCampaignFactory(
            adaptive_journal=self.adaptive_journal,
            research_journal=self.research_journal,
            toolchain=toolchain,
            worker_identity_digest=self.worker_identity,
            checker_implementation_identity_digest=self.checker_implementation,
            sandbox_policy_digest=digest("adaptive-sandbox-v1"),
            execution_implementation_identity_digest=digest(
                "adaptive-node-execution-source-v1"
            ),
        )
        self.projector = provisional

    def deadline_plan(self):
        return {
            "research_cutoff_unix_ms": 1_800_000_000_000,
            "handoff_cutoff_unix_ms": 1_800_000_300_000,
            "accumulation_cutoff_unix_ms": 1_800_001_800_000,
            "synthesis_cutoff_unix_ms": 1_800_003_000_000,
            "deadline_unix_ms": 1_800_003_600_000,
        }

    def test_deadline_is_bound_to_action_and_child_campaign_identity(self):
        original = self.factory.materialize_with_context(self.root_node, ())
        self.factory.deadline_plan = self.deadline_plan()
        timed = self.factory.materialize_with_context(self.root_node, ())
        deadline = parse_deadline_instruction(timed.action.envelope.instruction)
        self.assertEqual(deadline["role"], "research")
        self.assertEqual(deadline["execution_cutoff_unix_ms"], self.deadline_plan()["handoff_cutoff_unix_ms"])
        self.assertNotEqual(original.action.envelope.payload_digest, timed.action.envelope.payload_digest)
        self.assertNotEqual(original.slot.campaign_digest, timed.slot.campaign_digest)
        self.assertEqual(timed.action, self.factory.materialize_with_context(self.root_node, ()).action)
        self.assertIn(sha256_digest(canonical_json_bytes(deadline)), timed.slot.initial_graph.opaque_observation_digests)

    def test_synthesis_root_selects_reserved_role_and_disables_serial_continuation(self):
        self.factory.deadline_plan = self.deadline_plan()
        self.factory.research_mode = "single-stream"
        question = canonical_json_bytes({
            "profile": "proofgraph.deadline-synthesis-input/1", "role": "accumulator",
            "execution_cutoff_unix_ms": self.deadline_plan()["accumulation_cutoff_unix_ms"],
            "findings": [],
        })
        spec = replace(self.spec, root_question_digest=self.store.put(question)).with_digest()
        node = replace(self.root_node, exploration_digest=spec.exploration_digest).with_digest()
        self.coordinator.initialize(spec, node)
        material = self.factory.materialize_with_context(node, ())
        instruction = material.action.envelope.instruction
        self.assertEqual(parse_deadline_instruction(instruction)["role"], "accumulator")
        self.assertIn("CAMPAIGN WRAP-UP OVERRIDE", instruction)
        self.assertNotIn("automatic serial continuation", instruction)
        self.assertIn("Set successor_intents to an empty list", instruction)

    def test_synthesis_root_cannot_extend_reserved_cutoff(self):
        self.factory.deadline_plan = self.deadline_plan()
        question_digest = self.store.put(canonical_json_bytes({
            "profile": "proofgraph.deadline-synthesis-input/1", "role": "synthesis",
            "execution_cutoff_unix_ms": self.deadline_plan()["deadline_unix_ms"] + 1,
        }))
        with self.assertRaisesRegex(ValueError, "execution cutoff"):
            self.factory._deadline_descriptor(question_digest)

    def test_deadline_plan_rejects_unordered_bool_and_unrecognized_fields(self):
        for patch_values in (
            {"research_cutoff_unix_ms": True},
            {"research_cutoff_unix_ms": self.deadline_plan()["deadline_unix_ms"] + 1},
            {"extra": 3},
        ):
            with self.subTest(patch_values=patch_values), self.assertRaises(ValueError):
                validate_deadline_plan({**self.deadline_plan(), **patch_values})

    def test_factory_is_deterministic_and_binds_static_checker_dynamic_context(self) -> None:
        activated = self.coordinator.activate_ready(
            self.spec.exploration_digest,
            self.factory,
        )
        self.assertEqual(len(activated), 1)
        first = self.factory.materialize_with_context(self.root_node, ())
        second = self.factory.materialize_with_context(self.root_node, ())
        self.assertEqual(first.slot.spec, second.slot.spec)
        self.assertEqual(first.slot.initial_graph, second.slot.initial_graph)
        self.assertEqual(first.action, second.action)
        self.assertEqual(first.context_manifest, second.context_manifest)
        self.assertEqual(first.execution_binding, second.execution_binding)
        self.assertEqual(first.slot.spec, activated[0].slot.spec)
        self.assertEqual(first.slot.initial_graph, activated[0].slot.initial_graph)
        self.assertEqual(
            first.action.binding.checker_identity_digest,
            self.checker_identity,
        )
        self.assertEqual(
            first.execution_binding.child_campaign_digest,
            first.slot.campaign_digest,
        )
        self.assertIn(
            first.execution_binding.payload_digest,
            first.action.envelope.context_digests,
        )

        decoded = []
        for context_digest in first.action.envelope.context_digests:
            payload = self.store.get(context_digest)
            try:
                binding = AdaptiveExecutionBinding.from_bytes(payload)
            except Exception:
                continue
            decoded.append(binding)
        self.assertEqual(decoded, [first.execution_binding])
        self.assertEqual(decoded[0].profile, ADAPTIVE_EXECUTION_BINDING_PROFILE)
        self.assertEqual(first.context_manifest.node_digest, self.root_node.node_digest)
        self.assertEqual(first.context_manifest.target.payload_digest, self.question_digest)
        self.assertEqual(first.context_manifest.checkpoint_manifest_digest, None)
        self.assertIn("live internet research", first.action.envelope.instruction)
        self.assertIn(
            "standard `cc`/`c++` compilation",
            first.action.envelope.instruction,
        )
        self.assertIn(
            "authority-inert research aids, not proof claims",
            first.action.envelope.instruction,
        )
        self.assertIn("workspace_checkpoint_output_digest", first.action.envelope.instruction)
        self.assertIn("reserve twenty percent, capped at fifteen minutes", first.action.envelope.instruction)
        self.assertEqual(first.action.envelope.network_policy.mode, "unrestricted")
        self.assertGreater(first.action.envelope.budget.max_tool_calls, 0)
        self.assertGreater(first.action.envelope.budget.max_network_requests, 0)

    def test_factory_rejects_a_node_on_another_checker_route(self) -> None:
        wrong = AdaptiveNodeSpec(
            **{
                **self.root_node.to_dict(),
                "node_digest": "",
                "checker_identity_digest": digest("wrong-checker"),
            }
        ).with_digest()
        with self.assertRaisesRegex(AdaptiveNodeCampaignError, "static packet checker"):
            self.factory.materialize(wrong, ())

    def test_bound_contract_template_emitter_passes_real_static_checker(self) -> None:
        material = self.factory.materialize_with_context(self.root_node, ())
        by_role = {
            item.semantic_role: item for item in material.context_manifest.contexts
        }
        contract_binding = by_role["packet_contract"]
        emitter_binding = by_role["packet_emitter"]
        self.assertEqual(
            contract_binding.media_type,
            ADAPTIVE_PACKET_CONTRACT_MEDIA_TYPE,
        )
        self.assertEqual(
            emitter_binding.media_type,
            ADAPTIVE_PACKET_EMITTER_MEDIA_TYPE,
        )
        self.assertEqual(
            material.execution_profile.packet_contract_digest,
            contract_binding.payload_digest,
        )
        self.assertEqual(
            material.execution_profile.packet_emitter_digest,
            emitter_binding.payload_digest,
        )
        self.assertTrue(
            {
                contract_binding.payload_digest,
                emitter_binding.payload_digest,
            }.issubset(material.slot.initial_graph.opaque_observation_digests)
        )

        contract = json.loads(self.store.get(contract_binding.payload_digest))
        self.assertEqual(
            set(contract["intent_kinds"]),
            {item.value for item in AdaptiveSuccessorIntentKind},
        )
        self.assertEqual(
            set(contract["nested_fields"]),
            {
                "blocker",
                "budget_hint",
                "citation",
                "progress_claim",
                "successor_intent",
            },
        )
        expected_nested_fields = {
            "blocker": AdaptiveBlocker._FIELDS,
            "budget_hint": AdaptiveIntentBudgetHint._FIELDS,
            "citation": AdaptiveCitation._FIELDS,
            "progress_claim": AdaptiveProgressClaim._FIELDS,
            "successor_intent": AdaptiveSuccessorIntent._FIELDS,
        }
        for name, fields in expected_nested_fields.items():
            self.assertEqual(
                set(contract["nested_fields"][name]["fields"]),
                set(fields),
            )
            self.assertEqual(
                set(contract["nested_fields"][name]["types"]),
                set(fields),
            )
        self.assertEqual(
            set(contract["packet_template"]),
            set(AdaptiveResearchPacket._FIELDS),
        )
        draft = contract["draft_template"]
        self.assertEqual(
            {item["kind"] for item in draft["successor_intents"]},
            {item.value for item in AdaptiveSuccessorIntentKind},
        )
        self.assertTrue(draft["progress_claims"])
        self.assertTrue(draft["blockers"])
        self.assertTrue(draft["citations"])
        self.assertTrue(
            all(item["budget_hint"] is not None for item in draft["successor_intents"])
        )

        temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-adaptive-packet-emitter-"
        )
        self.addCleanup(temporary.cleanup)
        workspace = Path(temporary.name)
        control = workspace / "control"
        context_root = workspace / "inputs" / "contexts"
        output_root = workspace / "outputs"
        work = workspace / "work"
        for directory in (control, context_root, output_root, work):
            directory.mkdir(parents=True, exist_ok=True)

        envelope = material.action.envelope
        target_payload = self.store.get(envelope.target_digest)
        target_path = workspace / "inputs" / "target.bin"
        target_path.write_bytes(target_payload)
        context_records = []
        emitter_path = None
        resolved_inputs = {envelope.target_digest: target_payload}
        for index, context_digest in enumerate(envelope.context_digests):
            payload = self.store.get(context_digest)
            resolved_inputs[context_digest] = payload
            path = context_root / (
                f"{index:03d}-{context_digest.removeprefix('sha256:')}.bin"
            )
            path.write_bytes(payload)
            if context_digest == emitter_binding.payload_digest:
                emitter_path = path
            context_records.append(
                {
                    "digest": context_digest,
                    "path": path.relative_to(workspace).as_posix(),
                    "size_bytes": len(payload),
                }
            )
        self.assertIsNotNone(emitter_path)

        execution_metadata = {"test_boundary": "exact-emitter-fixture",
                              "output_role_specs": [s.to_dict() for s in ADAPTIVE_CODEX_OUTPUT_ROLE_SPECS],
                              "output_limits": {"max_entries": 64, "max_file_bytes": 1024 * 1024,
                                                "max_total_bytes": 3 * 1024 * 1024}}
        request = {
            "contexts": context_records,
            "execution_metadata": execution_metadata,
            "execution_metadata_digest": sha256_digest(
                canonical_json_bytes(execution_metadata)
            ),
            "node_envelope_digest": envelope.payload_digest,
            "output_directory": "outputs",
            "profile": CODEX_WORKER_PROFILE,
            "schema_version": CODEX_MANIFEST_SCHEMA_VERSION,
            "target": {
                "digest": envelope.target_digest,
                "path": target_path.relative_to(workspace).as_posix(),
                "size_bytes": len(target_payload),
            },
        }
        (control / "request.json").write_bytes(canonical_json_bytes(request))
        (control / "envelope.json").write_bytes(envelope.to_bytes())
        draft_path = work / "adaptive-packet-draft.json"
        # The content draft need not itself be canonical; the emitter owns the
        # exact checked serialization.
        draft_path.write_text(json.dumps(draft, indent=2), encoding="utf-8")
        completed = subprocess.run(
            (
                sys.executable,
                str(emitter_path),
                "--workspace",
                str(workspace),
                "--draft",
                "work/adaptive-packet-draft.json",
                "--output",
                "outputs/adaptive-packet.json",
            ),
            cwd=workspace,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        manifest_entry = json.loads(completed.stdout)
        self.assertEqual(manifest_entry["path"], "adaptive-packet.json")
        self.assertEqual(manifest_entry["role"], "research_report")
        self.assertEqual(
            manifest_entry["media_type"],
            ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE,
        )

        packet_payload = (output_root / "adaptive-packet.json").read_bytes()
        packet = AdaptiveResearchPacket.from_bytes(packet_payload)
        self.assertEqual(
            {item.kind for item in packet.successor_intents},
            set(AdaptiveSuccessorIntentKind),
        )
        submission = wrap_worker_outputs(
            envelope,
            self.worker_identity,
            ((ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE, packet_payload),),
        )
        outcome = self.factory.checker.check(
            envelope,
            submission,
            resolved_inputs,
        )
        self.assertEqual(outcome.verdict, ResearchCheckVerdict.VALID_CANDIDATE)
        self.assertEqual(
            outcome.checked_output_digests,
            (sha256_digest(packet_payload),),
        )
        (output_root / "report.md").write_text("A bounded report, with no proof authority.")
        (output_root / "findings.json").write_text('{"claims": []}')
        (output_root / "verify.py").write_text("assert 1+1 == 2\n")
        (output_root / "__pycache__").mkdir()
        (output_root / "__pycache__/verify.cpython-314.pyc").write_bytes(b"incidental")
        complete = subprocess.run((*completed.args, "--complete-manifest"),
                                  cwd=workspace, capture_output=True, text=True, check=False)
        self.assertEqual(complete.returncode, 0, complete.stderr)
        manifest = json.loads(complete.stdout)
        self.assertEqual(set(manifest), {"schema_version", "status", "summary", "outputs", "execution_metadata_digest"})
        self.assertEqual(manifest["execution_metadata_digest"], request["execution_metadata_digest"])
        self.assertEqual(manifest["schema_version"], CODEX_MANIFEST_SCHEMA_VERSION)
        self.assertEqual([r["path"] for r in manifest["outputs"]],
                         ["adaptive-packet.json", "findings.json", "report.md", "verify.py"])
        self.assertEqual(manifest["outputs"][-1]["role"], "computation")
        for entry in manifest["outputs"]:
            data = (output_root / entry["path"]).read_bytes()
            self.assertEqual(entry["sha256"], sha256_digest(data))
            self.assertEqual(entry["size_bytes"], len(data))
        # Regression: a real editorial run's emitter passed while its 2.16 MB
        # auxiliary ledger caused the entire final manifest to be rejected.
        with (output_root / "evidence-ledger.json").open("wb") as stream:
            stream.truncate(2_159_722)
        rejected = subprocess.run(completed.args, cwd=workspace, capture_output=True,
                                  text=True, check=False)
        self.assertEqual(rejected.returncode, 2)
        self.assertIn("2159722 bytes; limit 1048576", rejected.stderr)
        self.assertEqual(rejected.stdout, "")

    def test_one_full_checked_child_campaign_projects_its_packet(self) -> None:
        self.coordinator.activate_ready(
            self.spec.exploration_digest,
            self.factory,
        )
        material = self.factory.materialize_with_context(self.root_node, ())

        class Boundary:
            def __init__(boundary_self, outer) -> None:  # type: ignore[no-untyped-def]
                boundary_self.outer = outer

            def run(boundary_self, envelope, resolved_inputs):  # type: ignore[no-untyped-def]
                bindings = []
                for payload in resolved_inputs.values():
                    try:
                        bindings.append(AdaptiveExecutionBinding.from_bytes(payload))
                    except Exception:
                        pass
                if len(bindings) != 1:
                    raise AssertionError("fake boundary lost its execution binding")
                binding = bindings[0]
                checkpoint_blob = b"exact parent checkpoint source"
                checkpoint_manifest = AdaptiveWorkspaceCheckpointManifest(
                    source_node_digest=binding.node_digest,
                    files=(
                        AdaptiveCheckpointFile(
                            path="checkpoint-source.lean",
                            payload_digest=sha256_digest(checkpoint_blob),
                            size_bytes=len(checkpoint_blob),
                            executable=False,
                        ),
                    ),
                    limits=AdaptiveCheckpointLimits(
                        max_files=4,
                        max_directories=4,
                        max_file_bytes=1024,
                        max_total_bytes=4096,
                    ),
                    directory_count=0,
                    total_size_bytes=len(checkpoint_blob),
                )
                checkpoint_manifest_payload = checkpoint_manifest.to_bytes()
                packet = AdaptiveResearchPacket(
                    exploration_digest=binding.exploration_digest,
                    node_digest=binding.node_digest,
                    child_campaign_digest=binding.child_campaign_digest,
                    node_envelope_digest=envelope.payload_digest,
                    target_input_digest=envelope.target_digest,
                    context_input_digests=envelope.context_digests,
                    status=AdaptivePacketStatus.PROGRESS,
                    summary="Established a finite reduction and one useful next lane.",
                    progress_claims=(
                        AdaptiveProgressClaim(
                            claim_id="finite_reduction",
                            statement="The target reduces to a bounded family of cases.",
                            basis="A direct case decomposition over the supplied target.",
                            related_input_digests=(envelope.target_digest,),
                        ),
                    ),
                    blockers=(),
                    citations=(),
                    workspace_checkpoint_output_digest=sha256_digest(
                        checkpoint_manifest_payload
                    ),
                    successor_intents=(
                        boundary_self.outer._intent(
                            "deepen_lane",
                            AdaptiveSuccessorIntentKind.DEEPEN,
                        ),
                    ),
                )
                payload = packet.to_bytes()
                auxiliary_lean = (
                    b"import Mathlib\n theorem handedOff : True := by trivial\n"
                )
                telemetry = CodexWorkerTelemetry(
                    status="succeeded",
                    diagnostic="",
                    exit_code=0,
                    wall_time_ms=250,
                    timed_out=False,
                    limit_exceeded=None,
                    stdout_bytes=100,
                    stderr_bytes=0,
                    event_count=4,
                    tool_calls=2,
                    network_requests=1,
                    output_files=5,
                    output_bytes=sum(
                        map(
                            len,
                            (
                                payload,
                                checkpoint_manifest_payload,
                                checkpoint_blob,
                                auxiliary_lean,
                                payload,
                            ),
                        )
                    ),
                )
                return CodexWorkerResult(
                    # A declared auxiliary may duplicate another output's
                    # exact bytes. The submission preserves both roles while
                    # graph/context material remains digest-deduplicated.
                    outputs=(
                        (ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE, payload),
                        (
                            ADAPTIVE_WORKSPACE_CHECKPOINT_OUTPUT_MEDIA_TYPE,
                            checkpoint_manifest_payload,
                        ),
                        (
                            ADAPTIVE_WORKSPACE_CHECKPOINT_BLOB_OUTPUT_MEDIA_TYPE,
                            checkpoint_blob,
                        ),
                        ("text/x-lean; charset=utf-8", auxiliary_lean),
                        ("application/octet-stream", payload),
                    ),
                    retained_artifacts=(),
                    telemetry=telemetry,
                    invocation_argv=("fake-codex",),
                )

        executor = CodexCliResearchExecutor(
            Boundary(self),
            worker_identity_digest=self.worker_identity,
            store=self.store,
            checkers={self.checker_identity: self.factory.checker},
            peak_memory_resolver=lambda _result: 1024 * 1024,
        )
        result = ResearchCampaignRunner(
            self.research_journal,
            executor,
        ).run(
            material.slot.spec,
            material.slot.initial_graph,
            material.slot.adapter,
        )
        self.assertEqual(
            len(result.state.opaque_observation_digests),
            len(material.slot.initial_graph.opaque_observation_digests) + 5,
        )
        observed = ResearchObserver(
            self.research_journal,
            campaign_digest=material.slot.campaign_digest,
        ).snapshot()
        self.assertEqual(len(observed.attempts), 1)
        self.assertEqual(len(observed.attempts[0].output_blob_digests), 5)
        outcome = self.projector.project(self.root_node, result)
        self.assertEqual(
            outcome.disposition.value,
            "progress",
        )
        self.assertIsNotNone(outcome.checked_packet_digest)
        self.assertEqual(len(outcome.successors), 1)
        self.assertEqual(outcome.successors[0].kind, AdaptiveNodeKind.DEEPEN)
        terminal = self.coordinator.record_campaign_result(
            self.spec.exploration_digest,
            self.root_node.node_digest,
            result,
            disposition=outcome.disposition,
            checked_packet_digest=outcome.checked_packet_digest,
        )
        self.assertEqual(terminal.actual_tool_calls, 2)
        self.assertEqual(terminal.actual_search_events, 1)

        successor = outcome.successors[0]
        prerequisite_digests = (self.root_node.node_digest,)
        child = AdaptiveNodeSpec(
            exploration_digest=self.spec.exploration_digest,
            root_node_digest=self.root_node.node_digest,
            parent_node_digests=prerequisite_digests,
            dependency_node_digests=successor.dependency_node_digests,
            depth=1,
            semantic_dedup_key=adaptive_semantic_dedup_key(
                kind=successor.kind,
                objective=successor.objective,
                expected_output=successor.expected_output,
                prerequisite_node_digests=prerequisite_digests,
                checker_capability=successor.checker_capability,
                checker_identity_digest=successor.checker_identity_digest,
                coordinator_policy_digest=self.policy.identity_digest,
            ),
            objective=successor.objective,
            display_label=successor.display_label,
            kind=successor.kind,
            expected_output=successor.expected_output,
            checker_capability=successor.checker_capability,
            checker_identity_digest=successor.checker_identity_digest,
            priority=successor.priority,
            requested_budget=successor.requested_budget,
        ).with_digest()
        self.coordinator.append_successor(
            child,
            proposer_terminal_digest=terminal.terminal_digest,
            rationale=successor.rationale,
        )
        decisions = self.coordinator.resolve_pending(self.spec.exploration_digest)
        self.assertEqual(len(decisions), 1)
        self.assertEqual(decisions[0].disposition.value, "materialized")
        child_material = self.factory.materialize_with_context(
            child,
            (
                AdaptivePrerequisiteTerminal(
                    node_digest=self.root_node.node_digest,
                    campaign_digest=terminal.campaign_digest,
                    campaign_terminal_digest=terminal.campaign_terminal_digest,
                ),
            ),
        )
        auxiliary = tuple(
            binding
            for binding in child_material.context_manifest.contexts
            if binding.semantic_role == "prerequisite_auxiliary_output"
        )
        self.assertEqual(len(auxiliary), 1)
        self.assertEqual(auxiliary[0].media_type, "text/x-lean; charset=utf-8")
        self.assertEqual(
            self.store.get(auxiliary[0].payload_digest),
            b"import Mathlib\n theorem handedOff : True := by trivial\n",
        )
        self.assertEqual(auxiliary[0].source_node_digest, self.root_node.node_digest)
        self.assertEqual(auxiliary[0].result_digest, terminal.terminal_digest)
        self.assertTrue(
            {
                "checked_parent_packet",
                "workspace_checkpoint",
                "checkpoint_blob",
            }.issubset(
                {
                    binding.semantic_role
                    for binding in child_material.context_manifest.contexts
                }
            )
        )
        self.assertFalse(
            any(
                binding.media_type
                in {
                    ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE,
                    ADAPTIVE_WORKSPACE_CHECKPOINT_OUTPUT_MEDIA_TYPE,
                    ADAPTIVE_WORKSPACE_CHECKPOINT_BLOB_OUTPUT_MEDIA_TYPE,
                    "application/vnd.proofgraph.codex-run-observation+json",
                }
                for binding in auxiliary
            )
        )

    def test_failed_over_budget_child_retains_actual_usage_and_bounded_charge(
        self,
    ) -> None:
        self.coordinator.activate_ready(
            self.spec.exploration_digest,
            self.factory,
        )
        material = self.factory.materialize_with_context(self.root_node, ())

        class Boundary:
            def run(boundary_self, envelope, resolved_inputs):  # type: ignore[no-untyped-def]
                del boundary_self, envelope, resolved_inputs
                return CodexWorkerResult(
                    outputs=(),
                    retained_artifacts=(),
                    telemetry=CodexWorkerTelemetry(
                        status="tool_policy_violated",
                        diagnostic=(
                            "observed-tool-or-network-use-differs-from-envelope:"
                        ),
                        exit_code=0,
                        wall_time_ms=60_001,
                        timed_out=False,
                        limit_exceeded=None,
                        stdout_bytes=100,
                        stderr_bytes=0,
                        event_count=40,
                        tool_calls=33,
                        network_requests=1,
                        output_files=0,
                        output_bytes=0,
                    ),
                    invocation_argv=("fake-codex",),
                )

        executor = CodexCliResearchExecutor(
            Boundary(),
            worker_identity_digest=self.worker_identity,
            store=self.store,
            checkers={self.checker_identity: self.factory.checker},
            peak_memory_resolver=lambda _result: 1024 * 1024,
        )
        result = ResearchCampaignRunner(
            self.research_journal,
            executor,
        ).run(
            material.slot.spec,
            material.slot.initial_graph,
            material.slot.adapter,
        )
        self.assertEqual(result.terminal.total_wall_time_ms, 60_000)
        step = result.journal_state.step_terminals[0]
        attempt = self.research_journal.load_checked_attempt(
            action_digest=step.action_digest,
            submission_digest=step.submission_digest,
            telemetry_digest=step.telemetry_digest,
            check_result_digest=step.check_result_digest,
        )
        self.assertEqual(
            attempt.telemetry.measurement_state,
            "measured_budget_exceeded",
        )
        self.assertEqual(attempt.telemetry.wall_time_ms, 60_001)
        self.assertEqual(attempt.telemetry.tool_calls, 33)

        outcome = self.projector.project(self.root_node, result)
        self.assertEqual(outcome.disposition.value, "failed")
        terminal = self.coordinator.record_campaign_result(
            self.spec.exploration_digest,
            self.root_node.node_digest,
            result,
            disposition=outcome.disposition,
            checked_packet_digest=outcome.checked_packet_digest,
        )
        self.assertEqual(terminal.actual_wall_time_ms, 60_001)
        self.assertEqual(terminal.actual_tool_calls, 33)
        self.assertEqual(terminal.actual_search_events, 1)
        replayed = self.adaptive_journal.resume(self.spec.exploration_digest)
        self.assertEqual(replayed.total_actual_wall_time_ms, 60_001)
        self.assertEqual(replayed.total_actual_tool_calls, 33)

    def _intent(
        self,
        local_id: str,
        kind: AdaptiveSuccessorIntentKind,
        *,
        siblings: tuple[str, ...] = (),
    ) -> AdaptiveSuccessorIntent:
        return AdaptiveSuccessorIntent(
            local_id=local_id,
            kind=kind,
            objective=f"Pursue the {kind.value} lane {local_id} rigorously.",
            expected_output=f"Return a checked {kind.value} dossier.",
            rationale=f"The root analysis exposes the {kind.value} lane.",
            priority_hint=700,
            budget_hint=AdaptiveIntentBudgetHint(
                max_wall_time_ms=30_000,
                max_tool_calls=16,
                max_search_events=8,
                max_output_bytes=1024 * 1024,
            ),
            local_sibling_dependency_ids=siblings,
        )

    def test_packet_projection_resolves_critic_repair_and_join_locally(self) -> None:
        material = self.factory.materialize_with_context(self.root_node, ())
        intents = (
            self._intent("critic_lane", AdaptiveSuccessorIntentKind.CRITIC),
            self._intent(
                "repair_lane",
                AdaptiveSuccessorIntentKind.REPAIR,
                siblings=("critic_lane",),
            ),
            self._intent(
                "join_lane",
                AdaptiveSuccessorIntentKind.JOIN,
                siblings=("critic_lane", "repair_lane"),
            ),
        )
        packet = AdaptiveResearchPacket(
            exploration_digest=self.spec.exploration_digest,
            node_digest=self.root_node.node_digest,
            child_campaign_digest=material.slot.campaign_digest,
            node_envelope_digest=material.action.envelope.payload_digest,
            target_input_digest=material.action.envelope.target_digest,
            context_input_digests=material.action.envelope.context_digests,
            status=AdaptivePacketStatus.PROGRESS,
            summary="Found one candidate route, a critic, a repair, and a synthesis.",
            progress_claims=(),
            blockers=(),
            citations=(),
            workspace_checkpoint_output_digest=None,
            successor_intents=intents,
        )
        projected = self.projector._successors(self.root_node, packet)
        self.assertEqual(
            tuple(item.kind for item in projected),
            (
                AdaptiveNodeKind.VERIFY,
                AdaptiveNodeKind.REPAIR,
                AdaptiveNodeKind.JOIN,
            ),
        )
        self.assertEqual(projected[0].dependency_node_digests, ())
        self.assertEqual(len(projected[1].dependency_node_digests), 1)
        self.assertEqual(len(projected[2].dependency_node_digests), 2)
        self.assertIn(
            projected[1].dependency_node_digests[0],
            projected[2].dependency_node_digests,
        )
        self.assertTrue(
            all(item.requested_budget == self.projector_budget for item in projected)
        )


if __name__ == "__main__":
    unittest.main()
