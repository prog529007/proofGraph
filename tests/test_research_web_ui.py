from __future__ import annotations

import base64
from dataclasses import replace
import hashlib
from html.parser import HTMLParser
import http.client
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading
import unittest

from proofgraph.canonical import canonical_json_bytes
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research._experimental_fleet_projection import (
    ExperimentalSQLiteFleetObserver,
)
from proofgraph_research.distributed_activity import (
    ExperimentalDistributedActivityStore,
)
from proofgraph_research.distributed_collaboration import DistributedHostBinding
from proofgraph_research.distributed_control import (
    CONTROL_SCOPES,
    DistributedControlOperator,
    DistributedControlOperatorCredential,
    ExperimentalDistributedControlPlane,
)
from proofgraph_research.codex_worker import CodexWorkerProgress
from proofgraph_research.components import (
    InProcessResearchExecutor,
    ResearchComponentRegistry,
)
from proofgraph_research.journal import ResearchJournal, ResearchStepDecision
from proofgraph_research.models import ProposedResearchAction
from proofgraph_research.observer import ResearchObserver
from proofgraph_research.protocols import coordinator_derivation_identity_digest
from proofgraph_research.runtime_activity import (
    ResearchRuntimeActivityRecord,
    ResearchRuntimeActivitySink,
)
from proofgraph_research.distributed_runtime import CoordinatorFence
from proofgraph_research.distributed_static import StaticWorkerEnrollment
from proofgraph_research.web_ui import (
    WEB_UI_CONTROL_REQUEST_PROFILE,
    create_server,
)
from proofgraph_spider_research.experiment import (
    RUNTIME_LEDGER_NAME,
    RUNTIME_STORE_NAME,
    SPIDER_CERTIFICATE_CHECKER_IDENTITY,
    SPIDER_DFS_WORKER_IDENTITY,
    SpiderCertificateChecker,
    SpiderDFSWorker,
    prepare_exact16_experiment,
    run_exact16_experiment,
)
from tests import test_research_experimental_fleet_projection as fleet_fixtures


class _ElementInventory(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.ids: list[str] = []
        self.scripts: list[str] = []
        self.stylesheets: list[str] = []

    def handle_starttag(
        self,
        tag: str,
        attrs: list[tuple[str, str | None]],
    ) -> None:
        attributes = dict(attrs)
        if attributes.get("id") is not None:
            assert attributes["id"] is not None
            self.ids.append(attributes["id"])
        if tag == "script" and attributes.get("src") is not None:
            assert attributes["src"] is not None
            self.scripts.append(attributes["src"])
        if (
            tag == "link"
            and attributes.get("rel") == "stylesheet"
            and attributes.get("href") is not None
        ):
            assert attributes["href"] is not None
            self.stylesheets.append(attributes["href"])


def _tree_manifest(root: Path) -> tuple[tuple[str, str], ...]:
    return tuple(
        (path.relative_to(root).as_posix(), hashlib.sha256(path.read_bytes()).hexdigest())
        for path in sorted(root.rglob("*"))
        if path.is_file()
    )


class _HTTPServerFixture:
    server: object
    thread: threading.Thread

    def start_server(
        self,
        *,
        ledger_path: Path,
        store_path: Path,
        campaign_digest: str,
        observation_index_path: Path,
        runtime_activity_path: Path | None = None,
        distributed_state_path: Path | None = None,
        distributed_activity_path: Path | None = None,
        control_plane: ExperimentalDistributedControlPlane | None = None,
        distributed_host_bindings: tuple[DistributedHostBinding, ...] = (),
    ) -> None:
        self.server = create_server(
            ledger_path=ledger_path,
            store_path=store_path,
            campaign_digest=campaign_digest,
            observation_index_path=observation_index_path,
            runtime_activity_path=runtime_activity_path,
            distributed_state_path=distributed_state_path,
            distributed_activity_path=distributed_activity_path,
            control_plane=control_plane,
            distributed_host_bindings=distributed_host_bindings,
            host="127.0.0.1",
            port=0,
        )
        self.thread = threading.Thread(
            target=self.server.serve_forever,  # type: ignore[attr-defined]
            name="proofgraph-web-ui-test-server",
            daemon=True,
        )
        self.thread.start()

    def stop_server(self) -> None:
        self.server.shutdown()  # type: ignore[attr-defined]
        self.thread.join(timeout=5)
        self.server.server_close()  # type: ignore[attr-defined]
        if self.thread.is_alive():
            raise AssertionError("ProofGraph web UI server did not stop")

    def request(
        self,
        path: str,
        *,
        method: str = "GET",
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        host, port = self.server.server_address[:2]  # type: ignore[attr-defined]
        connection = http.client.HTTPConnection(host, port, timeout=5)
        try:
            request_headers = {} if headers is None else dict(headers)
            if body is not None:
                request_headers.setdefault("Content-Type", "application/octet-stream")
                request_headers["Content-Length"] = str(len(body))
            connection.request(
                method,
                path,
                body=body,
                headers=request_headers,
            )
            response = connection.getresponse()
            payload = response.read()
            return (
                response.status,
                {key.lower(): value for key, value in response.getheaders()},
                payload,
            )
        finally:
            connection.close()


class ResearchWebUITerminalTests(_HTTPServerFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temporary.name) / "terminal-runtime"
        cls.result = run_exact16_experiment(cls.root)
        cls.ledger_path = cls.root / RUNTIME_LEDGER_NAME
        cls.store_path = cls.root / RUNTIME_STORE_NAME
        cls.observation_index_path = cls.root / "web-observation.sqlite3"

        ledger = SQLiteLedger(cls.ledger_path)
        try:
            observer = ResearchObserver(
                ResearchJournal(
                    ledger,
                    FilesystemContentAddressedStore(cls.store_path),
                ),
                campaign_digest=cls.result.spec.campaign_digest,
                observation_index_path=cls.observation_index_path,
            )
            cls.expected_snapshot = canonical_json_bytes(observer.snapshot().to_dict())
            cls.expected_first_page = canonical_json_bytes(
                observer.event_page(after_cursor=0, limit=3).to_dict()
            )
        finally:
            ledger.close()

        cls.start_server(
            cls,
            ledger_path=cls.ledger_path,
            store_path=cls.store_path,
            campaign_digest=cls.result.spec.campaign_digest,
            observation_index_path=cls.observation_index_path,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.stop_server(cls)
        cls.temporary.cleanup()

    def test_snapshot_and_event_pages_are_exact_deterministic_views(self) -> None:
        first_status, first_headers, first_body = self.request("/api/v1/snapshot")
        second_status, second_headers, second_body = self.request("/api/v1/snapshot")

        self.assertEqual((first_status, second_status), (200, 200))
        self.assertEqual(first_body, self.expected_snapshot)
        self.assertEqual(second_body, first_body)
        self.assertEqual(first_headers["content-type"], "application/json; charset=utf-8")
        self.assertEqual(first_headers["cache-control"], "no-store")
        self.assertEqual(first_headers["content-length"], str(len(first_body)))
        for stable_header in (
            "content-type",
            "content-length",
            "cache-control",
            "content-security-policy",
            "x-content-type-options",
        ):
            self.assertEqual(
                first_headers[stable_header],
                second_headers[stable_header],
            )
        snapshot = json.loads(first_body)
        self.assertEqual(snapshot["lifecycle_status"], "terminal")
        self.assertEqual(snapshot["campaign_digest"], self.result.spec.campaign_digest)
        self.assertEqual(snapshot["authority_effect"], "none")
        self.assertIsNotNone(snapshot["terminal_dossier"])

        page_status, page_headers, page_body = self.request(
            "/api/v1/events?after=0&limit=3"
        )
        self.assertEqual(page_status, 200)
        self.assertEqual(page_headers["cache-control"], "no-store")
        self.assertEqual(page_body, self.expected_first_page)
        page = json.loads(page_body)
        self.assertEqual(len(page["events"]), 3)
        self.assertTrue(page["has_more"])
        self.assertGreater(page["next_cursor"], 0)

        final_status, _, final_body = self.request(
            f"/api/v1/events?after={page['next_cursor']}&limit=500"
        )
        self.assertEqual(final_status, 200)
        final_page = json.loads(final_body)
        self.assertFalse(final_page["has_more"])
        self.assertEqual(final_page["next_cursor"], final_page["tail_cursor"])
        self.assertEqual(final_page["events"][-1]["event_type"], "campaign_terminal")

    def test_static_assets_load_and_expose_the_stable_accessible_dom(self) -> None:
        index_status, index_headers, index_body = self.request("/")
        script_status, script_headers, script_body = self.request("/app.js")
        style_status, style_headers, style_body = self.request("/styles.css")
        self.assertEqual((index_status, script_status, style_status), (200, 200, 200))
        self.assertEqual(index_headers["content-type"], "text/html; charset=utf-8")
        self.assertIn("javascript", script_headers["content-type"])
        self.assertIn("text/css", style_headers["content-type"])
        self.assertEqual(index_headers["cache-control"], "no-cache")
        self.assertEqual(script_headers["cache-control"], "no-cache")
        self.assertEqual(style_headers["cache-control"], "no-cache")
        self.assertTrue(script_body)
        self.assertTrue(style_body)
        self.assertIn(
            b"state.collaboration\n      )) refresh()",
            script_body,
        )
        self.assertIn(b'"Post-integration reserve"', script_body)
        self.assertIn(b"adaptiveCounts.handoff_reserve_used", script_body)
        self.assertIn(b'"Campaign window"', script_body)
        self.assertIn(b"finiteAdaptiveNodeLimit(adaptiveBudget)", script_body)
        self.assertIn(
            b"return limit === null ? String(materialized)",
            script_body,
        )
        self.assertIn(b"state.runWindow = runWindow", script_body)
        self.assertIn(b"Campaign resources", index_body)
        self.assertNotIn(
            b"${adaptiveCounts.materialized_nodes}/${adaptiveBudget.max_nodes}",
            script_body,
        )
        self.assertIn(
            b'["scheduling class", scheduling.className]',
            script_body,
        )
        self.assertIn(b"adaptiveSchedulingFacts", script_body)
        self.assertIn(b'["model priority hint", value.priority]', script_body)

        inventory = _ElementInventory()
        inventory.feed(index_body.decode("utf-8"))
        script_text = script_body.decode("utf-8")
        dom_map_start = script_text.index("  const dom = Object.fromEntries([")
        dom_map_end = script_text.index("  ].map((id) =>", dom_map_start)
        declared_dom_ids = set(
            re.findall(r'"([a-z0-9-]+)"', script_text[dom_map_start:dom_map_end])
        )
        referenced_dom_ids = set(
            re.findall(r'dom\["([a-z0-9-]+)"\]', script_text)
        )
        referenced_dom_ids.update(
            name.replace("_", "-")
            for name in re.findall(r"dom\.([a-z][a-z0-9_]*)", script_text)
        )
        self.assertEqual(referenced_dom_ids - declared_dom_ids, set())
        self.assertEqual(declared_dom_ids - set(inventory.ids), set())
        expected_ids = {
            "proof-graph",
            "execution-lane",
            "frontier-list",
            "node-detail",
            "artifact-preview",
            "dossier-panel",
            "research-readiness-badge",
            "research-readiness-detail",
            "blocker-list",
            "resource-meters",
            "connection-status",
            "filter-type",
            "filter-status",
            "filter-search",
            "show-unselected",
            "refresh-button",
            "fit-graph",
            "graph-mode-exploration",
            "graph-mode-evidence",
            "fleet-state",
            "fleet-summary",
            "fleet-work-list",
            "fleet-consumers",
            "operator-control",
            "control-state",
            "control-operator",
            "control-token",
            "control-pause-resume",
            "control-priority",
            "control-set-priority",
            "control-feedback",
            "control-workers",
            "control-audits",
            "collaboration-state",
            "collaboration-hosts",
            "collaboration-recovery",
            "collaboration-recovery-state",
            "collaboration-recovery-detail",
            "steering-control",
            "steering-state",
            "steering-target",
            "steering-priority",
            "steering-rationale",
            "steering-authenticate",
            "steering-defer",
            "steering-release",
            "steering-set-priority",
            "steering-feedback",
            "steering-audits",
            "ui-mode-label",
        }
        self.assertTrue(expected_ids.issubset(inventory.ids))
        self.assertEqual(len(inventory.ids), len(set(inventory.ids)))
        self.assertEqual(tuple(inventory.scripts), ("/app.js",))
        self.assertEqual(tuple(inventory.stylesheets), ("/styles.css",))
        for steering_button in (
            b'<button id="steering-authenticate" class="graph-button" type="button" disabled>',
            b'<button id="steering-defer" class="graph-button" type="button" disabled>',
            b'<button id="steering-release" class="graph-button" type="button" disabled>',
            b'<button id="steering-set-priority" class="graph-button control-primary" type="button" disabled>',
        ):
            self.assertIn(steering_button, index_body)

        lower_html = index_body.lower()
        for remote_prefix in (b"http://", b"https://", b"//cdn."):
            self.assertNotIn(remote_prefix, lower_html)
        for unsafe_javascript_api in (
            b".innerhtml",
            b"insertadjacenthtml",
            b"document.write",
            b"eval(",
            b"new function(",
        ):
            self.assertNotIn(unsafe_javascript_api, script_body.lower())
        self.assertNotIn(b'.split(":", 1)', script_body)
        self.assertIn(b"renderTrustedCollaborationTopology", script_body)
        self.assertIn(b'principalId: "unattributed"', script_body)
        for interaction_contract in (
            b'"data-node-id"',
            b"dataset.eventCursor",
            b"dataset.actionDigest",
            b"dataset.selected",
            b'addEventListener("visibilitychange"',
            b"document.hidden",
            b'requestJson("/api/v1/live-view", requestedCampaign)',
            b"state.graphMode = adaptive.state === \"ready\" ? \"exploration\" : \"evidence\";",
            b'edge.relation',
            b'"waiting_dependencies"',
            b"duplicate_of_node_digest",
            b'fleet.polling_complete === true',
            b'"Completion is durable and awaiting coordinator import"',
            b'"No mathematical conclusion is implied"',
            b'activity.state === "stale"',
            b'"live \xc2\xb7 non-authoritative"',
            b"attempt.failure_facts",
            b'"Failure facts"',
            b'fetch("/api/v1/control"',
            b'fetch("/api/v1/steering"',
            b'fetch("/api/v1/steering?audit_limit=100"',
            b'Authorization: `Bearer ${bearer}`',
            b'"X-ProofGraph-Operator": operator',
            b'profile: CONTROL_REQUEST_PROFILE',
            b'profile: STEERING_REQUEST_PROFILE',
            b"function renderSteering()",
            b"steering_proposal: proposal",
            b"steering_decision: decision",
            b'"Immutable operator proposal"',
            b'"Immutable coordinator decision"',
            b'authority_effect !== "none"',
            b"const exactBody = canonicalJSON(envelope);",
            b"response = await postExactEnvelope();",
        ):
            self.assertIn(interaction_contract, script_body)
        self.assertNotIn(b"localStorage", script_body)
        self.assertNotIn(b"sessionStorage", script_body)
        self.assertNotIn(b'requestJson("/api/v1/activity")', script_body)
        for graph_navigation_contract in (
            b"const MIN_GRAPH_SCALE = 0.04;",
            b"const MAX_GRAPH_SCALE = 20;",
            b"const PAN_THRESHOLD_PX = 3;",
            b"Math.exp(-normalizedDelta * 0.0017)",
            b"setPointerCapture(event.pointerId)",
            b'addEventListener("lostpointercapture"',
            b'addEventListener("dblclick"',
            b'const key = state.graphMode === "exploration" ? node.depth : node.kind;',
        ):
            self.assertIn(graph_navigation_contract, script_body)
        for semantic_display_contract in (
            b'"check-cubic3dc-lean-assembly"',
            b'"check-cubic3dc-lean-leaf"',
            b'"lean-check-four-twos"',
            b'"lean-check-four-twos-v5-module"',
            b"isLeanCheckAssessment(assessment, actions)",
            b"leanAssessmentVerdict(latestLean, checks)",
            b"latestAssessmentsBySubject(snapshot.assessments, actions)",
            b"const displayLabel = claimLabel(claim)",
            b"label: displayLabel",
            b'const heading = selection.type === "artifact"',
            b"latest_lean_diagnostic: latestLean ? latestLean.diagnostic",
            b"links.push(...artifactParentLinks(snapshot.artifacts))",
            b"label: artifactLabel(value)",
            b"artifactProvenanceEntries(value)",
            b"const action = actionForEvent(event, actions)",
            b"latestRootResearchReadiness(state.snapshot)",
            b'["checker-accepted steps", dossier.valid_candidate_checks]',
        ):
            self.assertIn(semantic_display_contract, script_body)
        self.assertNotIn(
            b'["valid checks", dossier.valid_candidate_checks]',
            script_body,
        )
        for checker_wording in (
            b'<span class="check-count valid"><b>0</b> accepted</span>',
            b'<span class="check-count invalid"><b>0</b> rejected</span>',
            b'<option value="valid">Positive research state</option>',
            b'<option value="invalid">Rejected / refuting state</option>',
        ):
            self.assertIn(checker_wording, index_body)
        for misleading_checker_wording in (
            b'<span class="check-count valid"><b>0</b> valid</span>',
            b'<span class="check-count invalid"><b>0</b> invalid</span>',
            b'<option value="valid">Valid candidate</option>',
            b'<option value="invalid">Invalid candidate</option>',
            b'<option value="valid">Checker-accepted</option>',
            b'<option value="invalid">Checker-rejected</option>',
            b'["accepted research outputs", dossier.valid_candidate_checks]',
        ):
            self.assertNotIn(
                misleading_checker_wording,
                index_body if b"<" in misleading_checker_wording else script_body,
            )
        for graph_navigation_style in (
            b"cursor: grab;",
            b"cursor: grabbing;",
            b"touch-action: none;",
        ):
            self.assertIn(graph_navigation_style, style_body)
        self.assertIn(
            b"@media (prefers-reduced-motion: reduce)",
            style_body,
        )

        node = shutil.which("node")
        if node is not None:
            source_path = (
                Path(__file__).parents[1]
                / "src"
                / "proofgraph_research"
                / "web_ui_static"
                / "app.js"
            )
            checked = subprocess.run(
                (node, "--check", str(source_path)),
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(checked.returncode, 0, checked.stderr)

            source = source_path.read_text(encoding="utf-8")
            helper_start = source.index("  function titleCase(value) {")
            helper_end = source.index("\n\n  function replace(", helper_start)
            helpers = source[helper_start:helper_end]
            semantic_fixture = subprocess.run(
                (
                    node,
                    "-e",
                    "\n".join(
                        (
                            'const LEAN_CHECK_ACTION_KINDS = new Set(["check-cubic3dc-lean-assembly", "check-cubic3dc-lean-leaf", "lean-check-four-twos", "lean-check-four-twos-v5-module"]);',
                            'const shortDigest = (value) => value;',
                            helpers,
                            'const actions = new Map([["codex", {action_kind: "formalize-four-twos-v5-obligation", decision_ordinal: 0}], ["v4", {action_kind: "lean-check-four-twos", decision_ordinal: 1}], ["v5", {action_kind: "lean-check-four-twos-v5-module", decision_ordinal: 2}], ["cubicLeaf", {action_kind: "check-cubic3dc-lean-leaf", decision_ordinal: 3}], ["cubicAssembly", {action_kind: "check-cubic3dc-lean-assembly", decision_ordinal: 4}], ["latest", {action_kind: "research", decision_ordinal: 5}]]);',
                            'const checks = new Map([["ok", {verdict: "valid_candidate", reason_codes: []}], ["bad", {verdict: "inconclusive", reason_codes: ["lean-compile_error"]}]]);',
                            'const nonLean = {action_digest: "codex", check_result_digest: "ok", diagnostic: "valid research output"};',
                            'const assessments = [{subject_claim_digest: "superseded", action_digest: "latest", kind: "empirically_supported"}, {subject_claim_digest: "superseded", action_digest: "codex", kind: "inconclusive"}, {subject_claim_digest: "current-inconclusive", action_digest: "latest", kind: "inconclusive"}, {subject_claim_digest: "current-rejected", action_digest: "v5", kind: "rejected"}, {subject_claim_digest: "current-refuted", action_digest: "cubicAssembly", kind: "refuted_by_checked_counterexample"}];',
                            'const latestKinds = Array.from(latestAssessmentsBySubject(assessments, actions).values(), ({assessment}) => assessment.kind);',
                            'const blockerKinds = latestKinds.filter((kind) => ["inconclusive", "rejected", "refuted_by_checked_counterexample"].includes(kind));',
                            'const even = claimLabel({kind: "lemma_obligation: Vertex labels form the exact canonical permutation for L = 2*k with k >= 3."});',
                            'const odd = claimLabel({kind: "lemma_obligation: Vertex labels form the exact canonical permutation for L = 2*k+1 with k >= 3."});',
                            'const finite = claimLabel({kind: "lemma_obligation: Kernel-checked exceptional FourTwos cases at long-arm lengths 2, 3, 4, and 5."});',
                            'const stable = claimLabel({kind: "lemma_obligation: All FourTwos instances with long arm L >= 6 reduce to four parity leaves."});',
                            'const memoArtifact = {artifact_digest: "memo", kind: "proofgraph.research/Cubic3DCExplorationMemo@2", parent_artifact_digests: [], provenance: {stage: "exploration", role: "memo", source: "live-stage-memo", house_of_graphs_id: 30869}};',
                            'const candidateArtifact = {artifact_digest: "candidate", kind: "proofgraph.research/Cubic3DCExplorationCandidate@1", parent_artifact_digests: ["memo"], provenance: {stage: "exploration", role: "candidate", source: "live-exploration-dual-checked-candidate", house_of_graphs_id: 30869, action_digest: "action"}};',
                            'const checkedArtifact = {artifact_digest: "checked", kind: "proofgraph.research/Cubic3DCCertificate@1", parent_artifact_digests: ["candidate"], provenance: {stage: "checked-certificate", role: "certificate"}};',
                            'const parentLinks = artifactParentLinks([memoArtifact, candidateArtifact, checkedArtifact]);',
                            'const provenance = Object.fromEntries(artifactProvenanceEntries(candidateArtifact));',
                            'const readiness = latestRootResearchReadiness({root_question_digest: "root", actions: [{action_digest: "audit", action_kind: "audit-cubic3dc-poc", strategy_id: "audit-cubic3dc-poc-v2", decision_ordinal: 9}], assessments: [{assessment_digest: "assessment", subject_claim_digest: "root", action_digest: "audit", kind: "ready_for_certification", diagnostic: "clear skeptic report passed"}]});',
                            'const blockedReadiness = latestRootResearchReadiness({root_question_digest: "root", actions: [{action_digest: "audit", action_kind: "audit-cubic3dc-poc", strategy_id: "audit-cubic3dc-poc-v2", decision_ordinal: 9}], assessments: [{assessment_digest: "blocked", subject_claim_digest: "root", action_digest: "audit", kind: "inconclusive", diagnostic: "the skeptic report blocked certification readiness"}]});',
                            'const resolvedEventAction = actionForEvent({action_digests: ["promotion"]}, new Map([["promotion", {action_kind: "promote-cubic3dc-certificate", strategy_id: "promote-cubic3dc-certificate-v1"}]]));',
                            'const terminalCaughtUp = terminalPollingComplete({lifecycle_status: "terminal", cursor: 10}, 10);',
                            'const terminalEventsBehind = terminalPollingComplete({lifecycle_status: "terminal", cursor: 10}, 9);',
                            'const openCaughtUp = terminalPollingComplete({lifecycle_status: "in_progress", cursor: 10}, 10);',
                            'const malformedCursor = terminalPollingComplete({lifecycle_status: "terminal", cursor: "invalid"}, 10);',
                            'const fleetPending = terminalPollingComplete({lifecycle_status: "terminal", cursor: 10}, 10, {polling_complete: false});',
                            'const fleetSettled = terminalPollingComplete({lifecycle_status: "terminal", cursor: 10}, 10, {polling_complete: true});',
                            'const adaptivePending = terminalPollingComplete({lifecycle_status: "terminal", cursor: 10}, 10, {polling_complete: true}, {state: "ready", polling_complete: false});',
                            'const adaptiveSettled = terminalPollingComplete({lifecycle_status: "terminal", cursor: 10}, 10, {polling_complete: true}, {state: "ready", polling_complete: true});',
                            'const collaborationPending = terminalPollingComplete({lifecycle_status: "terminal", cursor: 10}, 10, {polling_complete: true}, undefined, {state: "unavailable", polling_complete: false});',
                            'const collaborationSettled = terminalPollingComplete({lifecycle_status: "terminal", cursor: 10}, 10, {polling_complete: true}, undefined, {state: "available", polling_complete: true});',
                            'console.log(JSON.stringify({nonLeanDisplayed: isLeanCheckAssessment(nonLean, actions) ? leanAssessmentVerdict(nonLean, checks) : null, v4Lean: isLeanCheckAssessment({action_digest: "v4"}, actions), v5Lean: isLeanCheckAssessment({action_digest: "v5"}, actions), cubicLeafLean: isLeanCheckAssessment({action_digest: "cubicLeaf"}, actions), cubicAssemblyLean: isLeanCheckAssessment({action_digest: "cubicAssembly"}, actions), compileError: leanAssessmentVerdict({check_result_digest: "bad", diagnostic: ""}, checks), latestKinds, blockerKinds, even, odd, finite, stable, candidateLabel: artifactLabel(candidateArtifact), candidateSubtitle: artifactSubtitle(candidateArtifact), parentLinks, provenance, readinessLabel: readiness.label, readinessTone: readiness.tone, blockedLabel: blockedReadiness.label, blockedTone: blockedReadiness.tone, blockedDetail: blockedReadiness.detail, resolvedEventAction: resolvedEventAction.action_kind, terminalCaughtUp, terminalEventsBehind, openCaughtUp, malformedCursor, fleetPending, fleetSettled, adaptivePending, adaptiveSettled, collaborationPending, collaborationSettled}));',
                        )
                    ),
                ),
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(semantic_fixture.returncode, 0, semantic_fixture.stderr)
            semantics = json.loads(semantic_fixture.stdout)
            self.assertIsNone(semantics["nonLeanDisplayed"])
            self.assertTrue(semantics["v4Lean"])
            self.assertTrue(semantics["v5Lean"])
            self.assertTrue(semantics["cubicLeafLean"])
            self.assertTrue(semantics["cubicAssemblyLean"])
            self.assertEqual(semantics["compileError"], "compile error")
            self.assertEqual(
                semantics["latestKinds"],
                [
                    "empirically_supported",
                    "inconclusive",
                    "rejected",
                    "refuted_by_checked_counterexample",
                ],
            )
            self.assertEqual(
                semantics["blockerKinds"],
                ["inconclusive", "rejected", "refuted_by_checked_counterexample"],
            )
            self.assertEqual(semantics["even"].split(" · ", 1)[0], "Even labels")
            self.assertEqual(semantics["odd"].split(" · ", 1)[0], "Odd labels")
            self.assertEqual(semantics["finite"].split(" · ", 1)[0], "Finite handoff")
            self.assertEqual(semantics["stable"].split(" · ", 1)[0], "Stable range")
            self.assertEqual(len(set(semantics[key] for key in ("even", "odd", "finite", "stable"))), 4)
            self.assertEqual(semantics["candidateLabel"], "3DC Exploration Candidate")
            self.assertEqual(
                semantics["candidateSubtitle"],
                "exploration · candidate · HoG 30869",
            )
            self.assertEqual(
                semantics["parentLinks"],
                [["memo", "candidate"], ["candidate", "checked"]],
            )
            self.assertEqual(semantics["provenance"]["stage"], "exploration")
            self.assertEqual(semantics["provenance"]["role"], "candidate")
            self.assertEqual(semantics["provenance"]["house_of_graphs_id"], 30869)
            self.assertEqual(semantics["readinessLabel"], "Ready for certification")
            self.assertEqual(semantics["readinessTone"], "valid")
            self.assertEqual(semantics["blockedLabel"], "Blocked / inconclusive")
            self.assertEqual(semantics["blockedTone"], "warning")
            self.assertIn("blocked certification readiness", semantics["blockedDetail"])
            self.assertEqual(
                semantics["resolvedEventAction"],
                "promote-cubic3dc-certificate",
            )
            self.assertTrue(semantics["terminalCaughtUp"])
            self.assertFalse(semantics["terminalEventsBehind"])
            self.assertFalse(semantics["openCaughtUp"])
            self.assertFalse(semantics["malformedCursor"])
            self.assertFalse(semantics["fleetPending"])
            self.assertTrue(semantics["fleetSettled"])
            self.assertFalse(semantics["adaptivePending"])
            self.assertTrue(semantics["adaptiveSettled"])
            self.assertFalse(semantics["collaborationPending"])
            self.assertTrue(semantics["collaborationSettled"])

        head_status, head_headers, head_body = self.request("/", method="HEAD")
        self.assertEqual(head_status, 200)
        self.assertEqual(head_body, b"")
        self.assertEqual(head_headers["content-length"], str(len(index_body)))
        self.assertEqual(head_headers["content-type"], index_headers["content-type"])

    def test_preview_is_campaign_scoped_and_byte_exact(self) -> None:
        snapshot = json.loads(self.expected_snapshot)
        artifact = snapshot["artifacts"][0]
        payload_digest = artifact["payload_digest"]
        expected_payload = FilesystemContentAddressedStore(self.store_path).get(
            payload_digest
        )

        status, headers, body = self.request(f"/api/v1/preview/{payload_digest}")
        self.assertEqual(status, 200)
        self.assertEqual(headers["content-type"], "application/json; charset=utf-8")
        self.assertEqual(headers["cache-control"], "no-store")
        self.assertEqual(headers["content-length"], str(len(body)))
        preview = json.loads(body)
        self.assertEqual(preview["payload_digest"], payload_digest)
        self.assertIn("artifact_payload", preview["roles"])
        self.assertIn(artifact["media_type"], preview["media_types"])
        self.assertEqual(preview["authority_effect"], "none")
        self.assertEqual(preview["byte_length"], len(expected_payload))
        displayed = (
            preview["content"].encode("utf-8")
            if preview["encoding"] == "utf-8"
            else base64.b64decode(preview["content"], validate=True)
        )
        self.assertEqual(displayed, expected_payload[: preview["preview_byte_length"]])

        target_digest = snapshot["actions"][0]["target_digest"]
        self.assertTrue(FilesystemContentAddressedStore(self.store_path).contains(target_digest))
        target_status, _, _ = self.request(f"/api/v1/preview/{target_digest}")
        self.assertEqual(target_status, 404)
        absent_status, _, _ = self.request(
            "/api/v1/preview/sha256:" + ("0" * 64)
        )
        self.assertEqual(absent_status, 404)

    def test_http_boundary_is_read_only_and_fails_closed(self) -> None:
        ledger_before = hashlib.sha256(self.ledger_path.read_bytes()).hexdigest()
        store_before = _tree_manifest(self.store_path)

        for method in ("POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
            status, _, _ = self.request(
                "/api/v1/snapshot",
                method=method,
                body=b"mutation",
            )
            self.assertEqual(status, 405, method)

        bad_paths = (
            "/api/v1/events?after=-1",
            "/api/v1/events?after=not-an-integer",
            "/api/v1/events?after=0&after=1",
            "/api/v1/events?after=0&limit=0",
            "/api/v1/events?after=0&limit=501",
            "/api/v1/events?after=0&unexpected=1",
        )
        for path in bad_paths:
            status, headers, _ = self.request(path)
            self.assertEqual(status, 400, path)
            self.assertEqual(headers["cache-control"], "no-store")

        for path in (
            "/unknown",
            "/%2e%2e/pyproject.toml",
        ):
            status, _, _ = self.request(path)
            self.assertEqual(status, 404, path)
        for path in (
            "/api/v1/preview/not-a-digest",
            "/api/v1/preview/%2e%2e%2fpyproject.toml",
        ):
            invalid_digest_status, _, _ = self.request(path)
            self.assertEqual(invalid_digest_status, 400, path)

        self.assertEqual(
            hashlib.sha256(self.ledger_path.read_bytes()).hexdigest(),
            ledger_before,
        )
        self.assertEqual(_tree_manifest(self.store_path), store_before)

    def test_health_is_non_authoritative_and_non_loopback_bind_is_rejected(self) -> None:
        status, headers, body = self.request("/api/v1/health")
        self.assertEqual(status, 200)
        self.assertEqual(headers["cache-control"], "no-store")
        health = json.loads(body)
        self.assertTrue(health["ok"])
        self.assertEqual(health["campaign_digest"], self.result.spec.campaign_digest)
        self.assertEqual(health["authority_effect"], "none")
        self.assertFalse(health["distributed_fleet_configured"])
        fleet_status, _, fleet_body = self.request("/api/v1/fleet")
        self.assertEqual(fleet_status, 200)
        fleet = json.loads(fleet_body)
        self.assertEqual(fleet["state"], "unconfigured")
        self.assertTrue(fleet["polling_complete"])
        self.assertEqual(fleet["authority_effect"], "none")
        self.assertFalse(health["distributed_collaboration_configured"])
        self.assertFalse(health["adaptive_steering_configured"])
        steering_status, steering_headers, _ = self.request("/api/v1/steering")
        self.assertEqual(steering_status, 405)
        self.assertEqual(steering_headers["allow"], "GET, HEAD")
        collaboration_status, _, collaboration_body = self.request(
            "/api/v1/collaboration"
        )
        self.assertEqual(collaboration_status, 200)
        collaboration = json.loads(collaboration_body)
        self.assertEqual(collaboration["state"], "unconfigured")
        self.assertTrue(collaboration["polling_complete"])
        self.assertEqual(collaboration["authority_effect"], "none")
        self.assertFalse(collaboration["cross_store_atomic"])

        self.server.application.fleet_observer = ExperimentalSQLiteFleetObserver(
            self.root / "missing-broker.sqlite3"
        )
        try:
            unavailable_status, _, unavailable_body = self.request("/api/v1/fleet")
        finally:
            self.server.application.fleet_observer = None
        self.assertEqual(unavailable_status, 200)
        unavailable = json.loads(unavailable_body)
        self.assertEqual(unavailable["state"], "unavailable")
        self.assertFalse(unavailable["polling_complete"])

        with self.assertRaises(ValueError):
            create_server(
                ledger_path=self.ledger_path,
                store_path=self.store_path,
                campaign_digest=self.result.spec.campaign_digest,
                observation_index_path=self.observation_index_path,
                host="0.0.0.0",
                port=0,
            )


class ResearchWebUIFleetTests(_HTTPServerFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temporary.name) / "fleet-ui-runtime"
        cls.result = run_exact16_experiment(cls.root)
        cls.ledger_path = cls.root / RUNTIME_LEDGER_NAME
        cls.store_path = cls.root / RUNTIME_STORE_NAME
        cls.observation_index_path = cls.root / "web-observation.sqlite3"
        cls.fleet_fixture = fleet_fixtures.ExperimentalFleetProjectionTests(
            methodName="runTest"
        )
        cls.fleet_fixture.setUp()
        cls.fleet_work = replace(
            cls.fleet_fixture.work,
            work_digest="",
            campaign_digest=cls.result.spec.campaign_digest,
        ).with_digest()
        cls.fleet_fixture.broker.publish(
            cls.fleet_work,
            cls.fleet_fixture.action,
        )
        cls.lease = cls.fleet_fixture.broker.claim(
            "ui-observed-worker",
            cls.fleet_fixture.action.binding.worker_identity_digest,
            cls.fleet_fixture.action.binding.checker_identity_digest,
        )
        assert cls.lease is not None
        cls.activity_store = ExperimentalDistributedActivityStore(
            cls.root / "distributed-activity.sqlite3"
        )
        cls.activity_store.record(
            principal_id="host-a",
            consumer_id="ui-observed-worker",
            work_digest=cls.fleet_work.work_digest,
            generation=cls.lease.generation,
            activity=ResearchRuntimeActivityRecord(
                campaign_digest=cls.result.spec.campaign_digest,
                action_digest=cls.fleet_work.action_digest,
                node_envelope_digest=cls.fleet_work.node_envelope_digest,
                phase="model_running",
                sequence=1,
                started_at_unix_ms=1,
                updated_at_unix_ms=2,
                elapsed_ms=10,
                event_count=2,
                tool_calls=1,
                network_requests=1,
                stdout_bytes=10,
                stderr_bytes=0,
                active_tool_types=(),
                last_event_type=None,
                last_item_type=None,
            ),
        )
        cls.start_server(
            cls,
            ledger_path=cls.ledger_path,
            store_path=cls.store_path,
            campaign_digest=cls.result.spec.campaign_digest,
            observation_index_path=cls.observation_index_path,
            distributed_state_path=cls.fleet_fixture.database,
            distributed_activity_path=cls.activity_store.database_path,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.stop_server(cls)
        cls.fleet_fixture.tearDown()
        cls.temporary.cleanup()

    def test_fleet_route_and_live_view_are_read_only_authority_inert_views(self) -> None:
        status, headers, body = self.request("/api/v1/fleet")
        self.assertEqual(status, 200)
        self.assertEqual(headers["cache-control"], "no-store")
        fleet = json.loads(body)
        self.assertEqual(fleet["state"], "available")
        self.assertTrue(fleet["configured"])
        self.assertFalse(fleet["cross_store_atomic"])
        self.assertFalse(fleet["polling_complete"])
        self.assertEqual(fleet["authority_effect"], "none")
        self.assertEqual(fleet["campaign_digest"], self.result.spec.campaign_digest)
        self.assertEqual(fleet["counts"]["leased"], 1)
        self.assertEqual(fleet["work_rows"][0]["durable_status"], "leased")
        self.assertEqual(
            fleet["observed_consumers"][0]["consumer_id"],
            "ui-observed-worker",
        )
        self.assertEqual(fleet["activity"]["state"], "available")
        self.assertEqual(fleet["activity"]["counts"]["total"], 1)
        self.assertEqual(
            fleet["activity"]["activity_rows"][0]["principal_id"],
            "host-a",
        )
        self.assertEqual(
            fleet["activity"]["activity_rows"][0]["consumer_id"],
            "ui-observed-worker",
        )

        live_status, _, live_body = self.request("/api/v1/live-view")
        self.assertEqual(live_status, 200)
        live = json.loads(live_body)
        self.assertEqual(live["fleet"]["counts"], fleet["counts"])
        self.assertEqual(live["fleet"]["state"], "available")
        self.assertEqual(
            live["snapshot"]["campaign_digest"],
            live["fleet"]["campaign_digest"],
        )
        bad_status, _, _ = self.request("/api/v1/fleet?mutation=1")
        self.assertEqual(bad_status, 400)


class ResearchWebUICollaborationTests(_HTTPServerFixture, unittest.TestCase):
    OPERATOR_TOKEN = "C" * 64
    WORKER_TOKEN = "H" * 64

    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temporary.name) / "collaboration-ui-runtime"
        cls.result = run_exact16_experiment(cls.root)
        cls.ledger_path = cls.root / RUNTIME_LEDGER_NAME
        cls.store_path = cls.root / RUNTIME_STORE_NAME
        cls.observation_index_path = cls.root / "web-observation.sqlite3"

        cls.fleet_fixture = fleet_fixtures.ExperimentalFleetProjectionTests(
            methodName="runTest"
        )
        cls.fleet_fixture.setUp()
        cls.fleet_work = replace(
            cls.fleet_fixture.work,
            work_digest="",
            campaign_digest=cls.result.spec.campaign_digest,
        ).with_digest()
        cls.fleet_fixture.broker.publish(
            cls.fleet_work,
            cls.fleet_fixture.action,
        )
        cls.consumer_id = "opaque-consumer-instance"
        cls.lease = cls.fleet_fixture.broker.claim(
            cls.consumer_id,
            cls.fleet_fixture.action.binding.worker_identity_digest,
            cls.fleet_fixture.action.binding.checker_identity_digest,
        )
        assert cls.lease is not None

        cls.activity_store = ExperimentalDistributedActivityStore(
            cls.root / "distributed-activity.sqlite3"
        )
        cls.principal_id = "collaboration-worker"
        cls.activity_store.record(
            principal_id=cls.principal_id,
            consumer_id=cls.consumer_id,
            work_digest=cls.fleet_work.work_digest,
            generation=cls.lease.generation,
            activity=ResearchRuntimeActivityRecord(
                campaign_digest=cls.result.spec.campaign_digest,
                action_digest=cls.fleet_work.action_digest,
                node_envelope_digest=cls.fleet_work.node_envelope_digest,
                phase="model_running",
                sequence=1,
                started_at_unix_ms=1,
                updated_at_unix_ms=2,
                elapsed_ms=10,
                event_count=2,
                tool_calls=1,
                network_requests=0,
                stdout_bytes=10,
                stderr_bytes=0,
                active_tool_types=(),
                last_event_type=None,
                last_item_type=None,
            ),
        )

        def digest(label: str) -> str:
            return "sha256:" + hashlib.sha256(label.encode("utf-8")).hexdigest()

        cls.fence = CoordinatorFence.acquire(cls.root / "control-fence")
        enrollment = StaticWorkerEnrollment(
            principal_id=cls.principal_id,
            bootstrap_manifest_digest=digest("collaboration-bootstrap"),
            client_certificate_digest=digest("collaboration-certificate"),
            capabilities=(
                (
                    cls.fleet_fixture.action.binding.worker_identity_digest,
                    cls.fleet_fixture.action.binding.checker_identity_digest,
                ),
            ),
        )
        operator = DistributedControlOperator(
            principal_id="collaboration-operator",
            scopes=tuple(sorted(CONTROL_SCOPES)),
        )
        cls.control = ExperimentalDistributedControlPlane(
            coordinator_id="collaboration-coordinator",
            fence=cls.fence,
            operator_credentials=(
                DistributedControlOperatorCredential(
                    operator,
                    cls.OPERATOR_TOKEN,
                ),
            ),
            static_enrollments=(enrollment,),
            static_worker_credentials={cls.principal_id: cls.WORKER_TOKEN},
            campaign_digests=(cls.result.spec.campaign_digest,),
        )
        cls.binding = DistributedHostBinding(
            host_id="host-a",
            host_display_label="Compute host A",
            principal_id=cls.principal_id,
            enrollment_digest=enrollment.enrollment_digest,
            capacity_slots=4,
        ).with_digest()
        cls.start_server(
            cls,
            ledger_path=cls.ledger_path,
            store_path=cls.store_path,
            campaign_digest=cls.result.spec.campaign_digest,
            observation_index_path=cls.observation_index_path,
            distributed_state_path=cls.fleet_fixture.database,
            distributed_activity_path=cls.activity_store.database_path,
            control_plane=cls.control,
            distributed_host_bindings=(cls.binding,),
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.stop_server(cls)
        cls.control.close()
        cls.fence.close()
        cls.fleet_fixture.tearDown()
        cls.temporary.cleanup()

    def test_collaboration_route_joins_only_trusted_authenticated_identity(self) -> None:
        status, headers, body = self.request("/api/v1/collaboration")
        self.assertEqual(status, 200)
        self.assertEqual(headers["cache-control"], "no-store")
        collaboration = json.loads(body)
        self.assertEqual(collaboration["state"], "available")
        self.assertTrue(collaboration["configured"])
        self.assertFalse(collaboration["cross_store_atomic"])
        self.assertTrue(collaboration["operational_only"])
        self.assertEqual(collaboration["authority_effect"], "none")
        self.assertFalse(collaboration["polling_complete"])
        self.assertEqual(
            collaboration["coordinator"]["coordinator_id"],
            "collaboration-coordinator",
        )
        self.assertEqual(collaboration["host_count"], 1)
        self.assertEqual(collaboration["bound_worker_count"], 1)
        self.assertEqual(collaboration["unbound_worker_count"], 0)
        self.assertEqual(collaboration["attributed_consumer_count"], 1)
        host = collaboration["hosts"][0]
        self.assertEqual(host["host_id"], "host-a")
        self.assertEqual(host["display_label"], "Compute host A")
        self.assertEqual(host["capacity_slots"], 4)
        worker = host["workers"][0]
        self.assertEqual(worker["principal_id"], self.principal_id)
        self.assertEqual(worker["consumers"][0]["consumer_id"], self.consumer_id)
        assignment = worker["consumers"][0]["assignments"][0]
        self.assertEqual(assignment["action_digest"], self.fleet_work.action_digest)
        self.assertEqual(assignment["state"], "active")

        for private_name in (
            b"bootstrap_manifest_digest",
            b"client_certificate_digest",
            b"binding_digest",
            b"endpoint",
            b"bucket",
            b"key_prefix",
        ):
            self.assertNotIn(private_name, body)
        self.assertNotIn(self.OPERATOR_TOKEN.encode("ascii"), body)
        self.assertNotIn(self.WORKER_TOKEN.encode("ascii"), body)

        live_status, _, live_body = self.request("/api/v1/live-view")
        self.assertEqual(live_status, 200)
        live = json.loads(live_body)
        self.assertEqual(live["collaboration"]["state"], "available")
        self.assertEqual(
            live["collaboration"]["hosts"][0]["host_id"],
            collaboration["hosts"][0]["host_id"],
        )
        self.assertEqual(
            live["collaboration"]["attributed_assignment_count"],
            collaboration["attributed_assignment_count"],
        )
        health_status, _, health_body = self.request("/api/v1/health")
        self.assertEqual(health_status, 200)
        self.assertTrue(
            json.loads(health_body)["distributed_collaboration_configured"]
        )
        bad_status, _, _ = self.request("/api/v1/collaboration?mutation=1")
        self.assertEqual(bad_status, 400)

    def test_collaboration_source_gap_is_explicitly_unavailable(self) -> None:
        activity_observer = self.server.application.distributed_activity_observer
        self.server.application.distributed_activity_observer = None
        try:
            status, _, body = self.request("/api/v1/collaboration")
        finally:
            self.server.application.distributed_activity_observer = activity_observer
        self.assertEqual(status, 200)
        unavailable = json.loads(body)
        self.assertEqual(unavailable["state"], "unavailable")
        self.assertTrue(unavailable["configured"])
        self.assertFalse(unavailable["polling_complete"])
        self.assertFalse(unavailable["cross_store_atomic"])
        self.assertEqual(
            unavailable["reason_code"],
            "distributed_collaboration_source_not_configured",
        )


class ResearchWebUIControlTests(_HTTPServerFixture, unittest.TestCase):
    OPERATOR_TOKEN = "O" * 64
    WORKER_TOKEN = "W" * 64

    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temporary.name) / "control-runtime"
        cls.result = run_exact16_experiment(cls.root)
        cls.ledger_path = cls.root / RUNTIME_LEDGER_NAME
        cls.store_path = cls.root / RUNTIME_STORE_NAME
        cls.observation_index_path = cls.root / "web-observation.sqlite3"
        cls.fence = CoordinatorFence.acquire(cls.root / "control-fence")

        def digest(label: str) -> str:
            return "sha256:" + hashlib.sha256(label.encode("utf-8")).hexdigest()

        cls.worker_identity = digest("ui-control-worker")
        cls.checker_identity = digest("ui-control-checker")
        enrollment = StaticWorkerEnrollment(
            principal_id="ui-worker",
            bootstrap_manifest_digest=digest("ui-worker-bootstrap"),
            client_certificate_digest=digest("ui-worker-certificate"),
            capabilities=((cls.worker_identity, cls.checker_identity),),
        )
        operator = DistributedControlOperator(
            principal_id="ui-operator",
            scopes=tuple(sorted(CONTROL_SCOPES)),
        )
        cls.control = ExperimentalDistributedControlPlane(
            coordinator_id="ui-coordinator",
            fence=cls.fence,
            operator_credentials=(
                DistributedControlOperatorCredential(
                    operator,
                    cls.OPERATOR_TOKEN,
                ),
            ),
            static_enrollments=(enrollment,),
            static_worker_credentials={"ui-worker": cls.WORKER_TOKEN},
            campaign_digests=(cls.result.spec.campaign_digest,),
        )
        cls.start_server(
            cls,
            ledger_path=cls.ledger_path,
            store_path=cls.store_path,
            campaign_digest=cls.result.spec.campaign_digest,
            observation_index_path=cls.observation_index_path,
            control_plane=cls.control,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.stop_server(cls)
        cls.fence.close()
        cls.temporary.cleanup()

    def control_body(
        self,
        command: dict[str, object],
        *,
        key: str,
        expected_revision: int | None = None,
    ) -> bytes:
        snapshot = self.control.snapshot(audit_limit=0)
        now = snapshot.observed_at_unix_ms
        return canonical_json_bytes(
            {
                "command": command,
                "coordinator_epoch": snapshot.coordinator_epoch,
                "coordinator_id": snapshot.coordinator_id,
                "expected_revision": (
                    snapshot.revision
                    if expected_revision is None
                    else expected_revision
                ),
                "expires_at_unix_ms": now + 60_000,
                "idempotency_key": key,
                "issued_at_unix_ms": now,
                "operator_principal_id": "ui-operator",
                "profile": WEB_UI_CONTROL_REQUEST_PROFILE,
                "schema_version": 1,
            }
        )

    def post_control(
        self,
        body: bytes,
        *,
        token: str = OPERATOR_TOKEN,
    ) -> tuple[int, dict[str, str], bytes]:
        return self.request(
            "/api/v1/control",
            method="POST",
            body=body,
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
        )

    def test_typed_operator_commands_are_authenticated_audited_and_live(self) -> None:
        live_status, _, live_body = self.request("/api/v1/live-view")
        self.assertEqual(live_status, 200)
        live = json.loads(live_body)
        self.assertTrue(live["control"]["configured"])
        self.assertEqual(live["control"]["revision"], 0)
        self.assertEqual(live["control"]["workers"][0]["state"], "active")

        pause = self.control_body(
            {
                "campaign_digest": self.result.spec.campaign_digest,
                "command_kind": "pause",
                "schema_version": 1,
            },
            key="ui-pause",
        )
        missing_auth_status, _, _ = self.request(
            "/api/v1/control",
            method="POST",
            body=pause,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(missing_auth_status, 401)
        wrong_auth_status, _, _ = self.post_control(pause, token="X" * 64)
        self.assertEqual(wrong_auth_status, 401)

        status, headers, body = self.post_control(pause)
        self.assertEqual(status, 200)
        self.assertEqual(headers["cache-control"], "no-store")
        accepted = json.loads(body)
        self.assertFalse(accepted["application"]["replayed"])
        self.assertEqual(accepted["control"]["campaigns"][0]["state"], "paused")
        self.assertEqual(accepted["authority_effect"], "none")
        self.assertFalse(accepted["closure_created"])
        self.assertNotIn(self.OPERATOR_TOKEN.encode("ascii"), body)

        replay_status, _, replay_body = self.post_control(pause)
        self.assertEqual(replay_status, 200)
        self.assertTrue(json.loads(replay_body)["application"]["replayed"])

        stale = self.control_body(
            {
                "campaign_digest": self.result.spec.campaign_digest,
                "command_kind": "resume",
                "schema_version": 1,
            },
            key="ui-stale-resume",
            expected_revision=0,
        )
        stale_status, _, _ = self.post_control(stale)
        self.assertEqual(stale_status, 409)

        drain = self.control_body(
            {
                "command_kind": "drain",
                "principal_id": "ui-worker",
                "schema_version": 1,
            },
            key="ui-drain",
        )
        drain_status, _, drain_body = self.post_control(drain)
        self.assertEqual(drain_status, 200)
        self.assertEqual(
            json.loads(drain_body)["control"]["workers"][0]["state"],
            "drain_requested",
        )
        self.assertFalse(self.control.worker_may_claim("ui-worker"))
        audits = self.control.audit_records()
        self.assertEqual(
            tuple(item.command_kind for item in audits),
            ("pause", "drain"),
        )
        self.assertTrue(all(item.authority_effect == "none" for item in audits))

        self.fence.close()
        unavailable_status, _, unavailable_body = self.request(
            "/api/v1/live-view"
        )
        self.assertEqual(unavailable_status, 200)
        unavailable = json.loads(unavailable_body)["control"]
        self.assertEqual(unavailable["state"], "unavailable")
        self.assertEqual(unavailable["authority_effect"], "none")


class ResearchWebUILiveTests(_HTTPServerFixture, unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "open-runtime"
        self.root.mkdir(parents=True)
        self.ledger_path = self.root / RUNTIME_LEDGER_NAME
        self.store_path = self.root / RUNTIME_STORE_NAME
        self.observation_index_path = self.root / "web-observation.sqlite3"
        self.runtime_activity_path = self.root / "runtime-activity.json"
        self.ledger = SQLiteLedger(self.ledger_path)
        self.store = FilesystemContentAddressedStore(self.store_path)
        self.journal = ResearchJournal(self.ledger, self.store)
        self.spec, initial, self.adapter = prepare_exact16_experiment(self.store)
        self.journal.persist_initial_graph(initial)
        self.journal.append_campaign(self.spec)
        self.state = self.journal.resume(self.spec.campaign_digest).initial_state
        proposals = self.adapter.propose_actions(
            self.state,
            {self.adapter.seed_digest: self.adapter.seed_payload},
        )
        for proposal in proposals:
            self.journal.persist_proposed_action(
                ProposedResearchAction(proposal.binding, proposal.envelope)
            )
        self.selected = proposals[0]
        self.journal.persist_proposed_action(self.selected)
        self.decision = ResearchStepDecision(
            campaign_digest=self.spec.campaign_digest,
            ordinal=0,
            frontier_digest=self.state.frontier_digest,
            coordinator_derivation_identity_digest=(
                coordinator_derivation_identity_digest(self.adapter)
            ),
            candidate_action_digests=tuple(
                item.binding.action_digest for item in proposals
            ),
            selected_action_digest=self.selected.binding.action_digest,
            selected_envelope_digest=self.selected.envelope.payload_digest,
            input_blob_digests=(self.selected.envelope.target_digest,),
            new_input_blob_digests=(self.selected.envelope.target_digest,),
        ).with_digest()
        self.journal.append_decision(self.decision)
        self.start_server(
            ledger_path=self.ledger_path,
            store_path=self.store_path,
            campaign_digest=self.spec.campaign_digest,
            observation_index_path=self.observation_index_path,
            runtime_activity_path=self.runtime_activity_path,
        )
        self.addCleanup(self.stop_server)
        self.addCleanup(self.ledger.close)

    def test_open_decision_refreshes_as_uncommitted_components_arrive(self) -> None:
        initial_status, _, initial_body = self.request("/api/v1/snapshot")
        self.assertEqual(initial_status, 200)
        initial = json.loads(initial_body)
        self.assertEqual(initial["lifecycle_status"], "in_progress")
        self.assertEqual(initial["incomplete_reason"], "open_decision")
        self.assertEqual(initial["open_decision_digest"], self.decision.decision_digest)
        self.assertEqual(initial["attempts"][0]["status"], "selected_not_started")
        self.assertFalse(initial["attempts"][0]["journal_committed"])
        self.assertIsNone(initial.get("terminal_dossier"))

        protected_digest = self.selected.envelope.payload_digest
        locked_status, locked_headers, locked_body = self.request(
            f"/api/v1/preview/{protected_digest}"
        )
        self.assertEqual(locked_status, 423)
        self.assertEqual(locked_headers["cache-control"], "no-store")
        locked = json.loads(locked_body)
        self.assertEqual(
            locked["error"]["code"],
            "payload_preview_locked_during_execution",
        )

        unavailable_status, _, unavailable_body = self.request("/api/v1/activity")
        self.assertEqual(unavailable_status, 200)
        unavailable = json.loads(unavailable_body)
        self.assertEqual(unavailable["state"], "unavailable")
        self.assertEqual(unavailable["reason"], "activity_record_not_yet_written")
        self.assertEqual(unavailable["authority_effect"], "none")

        progress = CodexWorkerProgress(
            node_envelope_digest=self.selected.envelope.payload_digest,
            phase="model_running",
            sequence=1,
            elapsed_ms=12_000,
            event_count=9,
            tool_calls=3,
            network_requests=1,
            stdout_bytes=1_024,
            stderr_bytes=0,
            active_tool_types=("web_search",),
            last_event_type="item.started",
            last_item_type="web_search",
        )
        ResearchRuntimeActivitySink(
            self.runtime_activity_path,
            campaign_digest=self.spec.campaign_digest,
            action_digest=self.selected.binding.action_digest,
        )(progress)
        activity_status, _, activity_body = self.request("/api/v1/activity")
        self.assertEqual(activity_status, 200)
        activity = json.loads(activity_body)
        self.assertEqual(activity["state"], "active")
        self.assertEqual(activity["phase"], "model_running")
        self.assertEqual(activity["event_count"], 9)
        self.assertEqual(activity["tool_calls"], 3)
        self.assertFalse(activity["authoritative_status_created"])

        view_status, _, view_body = self.request("/api/v1/live-view")
        self.assertEqual(view_status, 200)
        live_view = json.loads(view_body)
        self.assertEqual(live_view["campaign_digest"], self.spec.campaign_digest)
        self.assertEqual(
            live_view["snapshot"]["open_decision_digest"],
            self.decision.decision_digest,
        )
        self.assertEqual(live_view["activity"]["state"], "active")
        self.assertEqual(live_view["authority_effect"], "none")

        ResearchRuntimeActivitySink(
            self.runtime_activity_path,
            campaign_digest=self.spec.campaign_digest,
            action_digest=self.selected.binding.action_digest,
            clock_ns=lambda: 1_000_000,
        )(progress)
        stale_status, _, stale_body = self.request("/api/v1/activity")
        self.assertEqual(stale_status, 200)
        stale = json.loads(stale_body)
        self.assertEqual(stale["state"], "stale")
        self.assertEqual(stale["reason"], "activity_heartbeat_expired")

        first_events_status, _, first_events_body = self.request(
            "/api/v1/events?after=0&limit=500"
        )
        self.assertEqual(first_events_status, 200)
        first_page = json.loads(first_events_body)
        first_tail = first_page["tail_cursor"]
        self.assertEqual(first_page["events"][-1]["event_type"], "step_selected")

        registry = ResearchComponentRegistry(
            workers={SPIDER_DFS_WORKER_IDENTITY: SpiderDFSWorker(self.store)},
            checkers={
                SPIDER_CERTIFICATE_CHECKER_IDENTITY: SpiderCertificateChecker()
            },
        )
        attempt = InProcessResearchExecutor(registry).execute(
            self.selected,
            {
                self.selected.envelope.target_digest: self.store.get(
                    self.selected.envelope.target_digest
                )
            },
        )
        derived = self.adapter.derive_delta(
            self.state,
            attempt,
            {
                self.selected.envelope.target_digest: self.store.get(
                    self.selected.envelope.target_digest
                )
            },
        )
        self.journal.persist_attempt(attempt)
        assert attempt.check_result is not None
        referenced_payloads = {
            *(item.payload_digest for item in derived.delta.artifacts),
            *derived.delta.opaque_observation_digests,
        }
        submission_payloads = {
            item.payload_digest for item in attempt.submission.outputs
        } if attempt.submission is not None else set()
        self.journal.persist_derived_delta(
            derived,
            promoted_output_digests=attempt.check_result.checked_output_digests,
            materialized_output_digests=tuple(
                sorted(referenced_payloads & submission_payloads)
            ),
        )

        incremental_status, _, incremental_body = self.request(
            f"/api/v1/events?after={first_tail}&limit=500"
        )
        self.assertEqual(incremental_status, 200)
        incremental = json.loads(incremental_body)
        self.assertEqual(
            tuple(event["event_type"] for event in incremental["events"]),
            (
                "attempt_submission_recorded",
                "attempt_telemetry_recorded",
                "attempt_check_recorded",
                "step_delta_recorded",
            ),
        )
        self.assertGreater(incremental["next_cursor"], first_tail)
        self.assertFalse(incremental["has_more"])

        partial_status, _, partial_body = self.request("/api/v1/snapshot")
        repeated_status, _, repeated_body = self.request("/api/v1/snapshot")
        self.assertEqual((partial_status, repeated_status), (200, 200))
        self.assertEqual(partial_body, repeated_body)
        partial = json.loads(partial_body)
        self.assertEqual(partial["lifecycle_status"], "in_progress")
        self.assertEqual(partial["attempts"][0]["status"], "executing_uncommitted")
        self.assertFalse(partial["attempts"][0]["journal_committed"])
        self.assertGreaterEqual(len(partial["uncommitted_components"]), 4)
        self.assertEqual(partial["resources"]["completed_steps"], 0)
        self.assertIsNone(partial.get("terminal_dossier"))


if __name__ == "__main__":
    unittest.main()
