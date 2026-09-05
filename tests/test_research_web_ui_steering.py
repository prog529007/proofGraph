from __future__ import annotations

import http.client
import json
from pathlib import Path
import tempfile
import threading
import unittest

from proofgraph.canonical import canonical_json_bytes
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.adaptive import AdaptiveJournal
from proofgraph_research.adaptive_steering import (
    AdaptiveSteeringJournal,
    AdaptiveSteeringService,
)
from proofgraph_research.distributed_control import (
    CONTROL_SCOPE_CAMPAIGNS_PAUSE,
    CONTROL_SCOPE_NODES_STEER,
    DistributedControlOperator,
    DistributedControlOperatorCredential,
)
from proofgraph_research.distributed_runtime import CoordinatorFence
from proofgraph_research.journal import (
    ResearchCampaignSpec,
    ResearchInitialGraph,
    ResearchJournal,
)
from proofgraph_research.models import ResearchCampaignLimits
from proofgraph_research.web_ui import (
    WEB_UI_STEERING_REQUEST_PROFILE,
    ResearchWebUIError,
    create_server,
)
from tests.test_research_adaptive_observer import _root, _spec


class ResearchWebUISteeringTests(unittest.TestCase):
    OPERATOR = "steering-ui-operator"
    TOKEN = "steering-ui-token-that-is-at-least-thirty-two-characters"
    OTHER_OPERATOR = "steering-ui-other-operator"
    OTHER_TOKEN = "steering-ui-other-token-that-is-at-least-thirty-two-chars"
    UNSCOPED_OPERATOR = "steering-ui-unscoped-operator"
    UNSCOPED_TOKEN = "steering-ui-unscoped-token-that-is-at-least-thirty-two"

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.store_path = self.root / "objects"
        store = FilesystemContentAddressedStore(self.store_path)
        self.ledger_path = self.root / "authority.sqlite3"
        self.ledger = SQLiteLedger(self.ledger_path)
        self.addCleanup(self.ledger.close)
        research_journal = ResearchJournal(self.ledger, store)
        self.adaptive_journal = AdaptiveJournal(self.ledger)

        self.spec = _spec()
        self.node = _root(self.spec)
        self.adaptive_journal.append_exploration(self.spec)
        self.adaptive_journal.append_node(self.node)

        initial = ResearchInitialGraph(
            root_question_digest=self.spec.root_question_digest,
            artifacts=(),
            claims=(),
            edges=(),
            assessments=(),
            opaque_observation_digests=(),
        ).with_digest()
        self.campaign = ResearchCampaignSpec(
            root_question_digest=initial.root_question_digest,
            initial_state_digest=initial.initial_state_digest,
            initial_frontier_digest=initial.initial_state_digest,
            adapter_id="steering-web-ui-fixture",
            limits=ResearchCampaignLimits(
                max_steps=1,
                max_failures=1,
                max_wall_time_ms=10_000,
                max_total_output_bytes=1_024,
            ),
        ).with_digest()
        research_journal.persist_initial_graph(initial)
        research_journal.append_campaign(self.campaign)

        self.clock_ns = 1_000 * 1_000_000
        self.fence = CoordinatorFence.acquire(
            self.root / "steering-fence",
            clock_ns=lambda: self.clock_ns,
            token_source=lambda: b"s" * 32,
        )
        self.addCleanup(self.fence.close)
        credential = DistributedControlOperatorCredential(
            DistributedControlOperator(
                principal_id=self.OPERATOR,
                scopes=(CONTROL_SCOPE_NODES_STEER,),
            ),
            self.TOKEN,
        )
        other_credential = DistributedControlOperatorCredential(
            DistributedControlOperator(
                principal_id=self.OTHER_OPERATOR,
                scopes=(CONTROL_SCOPE_NODES_STEER,),
            ),
            self.OTHER_TOKEN,
        )
        unscoped_credential = DistributedControlOperatorCredential(
            DistributedControlOperator(
                principal_id=self.UNSCOPED_OPERATOR,
                scopes=(CONTROL_SCOPE_CAMPAIGNS_PAUSE,),
            ),
            self.UNSCOPED_TOKEN,
        )
        self.service = AdaptiveSteeringService(
            coordinator_id="steering-ui-coordinator",
            fence=self.fence,
            journal=AdaptiveSteeringJournal(self.adaptive_journal),
            operator_credentials=(credential, other_credential, unscoped_credential),
            clock_ns=lambda: self.clock_ns,
        )
        self.server = create_server(
            ledger_path=self.ledger_path,
            store_path=self.store_path,
            campaign_digest=self.campaign.campaign_digest,
            adaptive_exploration_digest=self.spec.exploration_digest,
            adaptive_steering_service=self.service,
            observation_index_path=self.root / "observation.sqlite3",
            port=0,
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop_server)

    def _stop_server(self) -> None:
        self.server.shutdown()
        self.thread.join(timeout=5)
        self.server.server_close()
        if self.thread.is_alive():
            raise AssertionError("steering web UI server did not stop")

    def request(
        self,
        target: str,
        *,
        method: str = "GET",
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        host, port = self.server.server_address[:2]
        connection = http.client.HTTPConnection(host, port, timeout=5)
        try:
            request_headers = {} if headers is None else dict(headers)
            if body is not None:
                request_headers.setdefault("Content-Type", "application/json")
                request_headers["Content-Length"] = str(len(body))
            connection.request(
                method,
                target,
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

    def auth_headers(
        self,
        token: str = TOKEN,
        operator: str = OPERATOR,
    ) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {token}",
            "X-ProofGraph-Operator": operator,
        }

    def steering_body(
        self,
        *,
        action: str,
        revision: int,
        key: str,
        priority: int | None = None,
    ) -> bytes:
        return canonical_json_bytes(
            {
                "action": action,
                "expected_revision": revision,
                "expires_at_unix_ms": 1_500,
                "idempotency_key": key,
                "issued_at_unix_ms": 900,
                "node_digest": self.node.node_digest,
                "operator_principal_id": self.OPERATOR,
                "priority": priority,
                "profile": WEB_UI_STEERING_REQUEST_PROFILE,
                "rationale": f"Auditable UI rationale for {action}.",
                "schema_version": 1,
            }
        )

    def post(self, body: bytes, token: str = TOKEN) -> tuple[int, bytes]:
        status, _, payload = self.request(
            "/api/v1/steering",
            method="POST",
            body=body,
            headers={"Authorization": f"Bearer {token}"},
        )
        return status, payload

    def test_authenticated_snapshot_is_bounded_and_secret_free(self) -> None:
        health_status, _, health_body = self.request("/api/v1/health")
        self.assertEqual(health_status, 200)
        self.assertTrue(json.loads(health_body)["adaptive_steering_configured"])
        live_status, _, live_body = self.request("/api/v1/live-view")
        self.assertEqual(live_status, 200)
        steering_status = json.loads(live_body)["steering"]
        self.assertTrue(steering_status["configured"])
        self.assertEqual(steering_status["state"], "authentication_required")
        self.assertNotIn("recent_proposals", steering_status)

        missing_status, _, _ = self.request("/api/v1/steering")
        self.assertEqual(missing_status, 401)
        missing_bearer_status, _, _ = self.request(
            "/api/v1/steering",
            headers={"X-ProofGraph-Operator": self.OPERATOR},
        )
        self.assertEqual(missing_bearer_status, 401)
        missing_principal_status, _, _ = self.request(
            "/api/v1/steering",
            headers={"Authorization": f"Bearer {self.TOKEN}"},
        )
        self.assertEqual(missing_principal_status, 401)
        wrong_status, _, _ = self.request(
            "/api/v1/steering",
            headers=self.auth_headers("wrong-token-that-is-still-long-enough"),
        )
        self.assertEqual(wrong_status, 401)
        mismatched_status, _, _ = self.request(
            "/api/v1/steering",
            headers=self.auth_headers(self.OTHER_TOKEN),
        )
        self.assertEqual(mismatched_status, 401)
        unscoped_status, _, _ = self.request(
            "/api/v1/steering",
            headers=self.auth_headers(self.UNSCOPED_TOKEN, self.UNSCOPED_OPERATOR),
        )
        self.assertEqual(unscoped_status, 401)

        status, headers, body = self.request(
            "/api/v1/steering?audit_limit=0",
            headers=self.auth_headers(),
        )
        self.assertEqual(status, 200)
        self.assertEqual(headers["cache-control"], "no-store")
        snapshot = json.loads(body)
        self.assertEqual(body, canonical_json_bytes(snapshot))
        self.assertEqual(snapshot["state"], "available")
        self.assertEqual(snapshot["revision"], 0)
        self.assertEqual(snapshot["recent_proposals"], [])
        self.assertEqual(snapshot["recent_decisions"], [])
        self.assertEqual(snapshot["authority_effect"], "none")
        self.assertFalse(snapshot["closure_created"])
        self.assertNotIn(self.TOKEN.encode("ascii"), body)

        for target in (
            "/api/v1/steering?audit_limit=257",
            "/api/v1/steering?audit_limit=1&unexpected=1",
            "/api/v1/steering?audit_limit=01",
        ):
            bad_status, _, _ = self.request(target, headers=self.auth_headers())
            self.assertEqual(bad_status, 400, target)

    def test_submit_is_authenticated_idempotent_and_audited(self) -> None:
        deferred = self.steering_body(action="defer", revision=0, key="ui-defer")
        missing_status, _ = self.post(deferred, token="")
        self.assertEqual(missing_status, 401)
        wrong_status, _ = self.post(
            deferred,
            token="wrong-token-that-is-still-long-enough",
        )
        self.assertEqual(wrong_status, 401)
        mismatched_status, _ = self.post(deferred, token=self.OTHER_TOKEN)
        self.assertEqual(mismatched_status, 401)

        status, body = self.post(deferred)
        self.assertEqual(status, 200)
        result = json.loads(body)
        self.assertFalse(result["application"]["replayed"])
        decision = result["application"]["decision"]
        self.assertEqual(decision["disposition"], "accepted")
        self.assertTrue(decision["deferred"])
        self.assertEqual(result["authority_effect"], "none")
        self.assertFalse(result["closure_created"])
        self.assertNotIn(self.TOKEN.encode("ascii"), body)

        replay_status, replay_body = self.post(deferred)
        self.assertEqual(replay_status, 200)
        replay = json.loads(replay_body)
        self.assertTrue(replay["application"]["replayed"])
        self.assertEqual(
            replay["application"]["decision"]["decision_digest"],
            decision["decision_digest"],
        )

        changed_replay = json.loads(deferred)
        changed_replay["rationale"] = "Changed meaning for the same idempotency key."
        changed_status, _ = self.post(canonical_json_bytes(changed_replay))
        self.assertEqual(changed_status, 409)

        released = self.steering_body(action="release", revision=1, key="ui-release")
        release_status, release_body = self.post(released)
        self.assertEqual(release_status, 200)
        self.assertFalse(
            json.loads(release_body)["application"]["decision"]["deferred"]
        )
        prioritized = self.steering_body(
            action="set_priority",
            revision=2,
            key="ui-priority",
            priority=875,
        )
        priority_status, priority_body = self.post(prioritized)
        self.assertEqual(priority_status, 200)
        prioritized_result = json.loads(priority_body)
        self.assertEqual(
            prioritized_result["application"]["decision"]["effective_priority"],
            875,
        )

        snapshot_status, _, snapshot_body = self.request(
            "/api/v1/steering?audit_limit=2",
            headers=self.auth_headers(),
        )
        self.assertEqual(snapshot_status, 200)
        snapshot = json.loads(snapshot_body)
        self.assertEqual(snapshot["revision"], 3)
        self.assertEqual(len(snapshot["recent_proposals"]), 2)
        self.assertEqual(len(snapshot["recent_decisions"]), 2)
        for proposal, audit_decision in zip(
            snapshot["recent_proposals"],
            snapshot["recent_decisions"],
        ):
            self.assertEqual(
                proposal["proposal_digest"],
                audit_decision["proposal_digest"],
            )
            self.assertEqual(proposal["authority_effect"], "none")
            self.assertEqual(audit_decision["authority_effect"], "none")
            self.assertIn("Auditable UI rationale", proposal["rationale"])

        stale = self.steering_body(action="defer", revision=0, key="ui-stale")
        stale_status, _ = self.post(stale)
        self.assertEqual(stale_status, 409)
        noncanonical_status, _ = self.post(b'{"schema_version": 1}')
        self.assertEqual(noncanonical_status, 400)
        duplicate_key_status, _ = self.post(b'{"action":"defer","action":"release"}')
        self.assertEqual(duplicate_key_status, 400)
        boolean_revision = json.loads(
            self.steering_body(
                action="set_priority",
                revision=3,
                key="ui-boolean-revision",
                priority=400,
            )
        )
        boolean_revision["expected_revision"] = False
        boolean_status, _ = self.post(canonical_json_bytes(boolean_revision))
        self.assertEqual(boolean_status, 400)

        audit_state = self.service.journal.resume(self.spec.exploration_digest)
        audit_bytes = b"".join(
            tuple(item.to_bytes() for item in audit_state.proposals)
            + tuple(item.to_bytes() for item in audit_state.decisions)
        )
        for private_value in (
            self.TOKEN.encode("ascii"),
            self.OTHER_TOKEN.encode("ascii"),
            b"Authorization",
            b"Bearer ",
        ):
            self.assertNotIn(private_value, audit_bytes)

    def test_service_cannot_be_exposed_without_its_adaptive_observer(self) -> None:
        with self.assertRaises(ResearchWebUIError):
            create_server(
                ledger_path=self.ledger_path,
                store_path=self.store_path,
                campaign_digest=self.campaign.campaign_digest,
                adaptive_steering_service=self.service,
                observation_index_path=self.root / "other-observation.sqlite3",
                port=0,
            )

    def test_service_cannot_steer_a_different_observed_ledger(self) -> None:
        other_ledger_path = self.root / "other-authority.sqlite3"
        other_ledger = SQLiteLedger(other_ledger_path)
        other_research = ResearchJournal(
            other_ledger,
            FilesystemContentAddressedStore(self.store_path),
        )
        initial = ResearchInitialGraph(
            root_question_digest=self.spec.root_question_digest,
            artifacts=(),
            claims=(),
            edges=(),
            assessments=(),
            opaque_observation_digests=(),
        ).with_digest()
        other_research.persist_initial_graph(initial)
        other_research.append_campaign(self.campaign)
        other_adaptive = AdaptiveJournal(other_ledger)
        other_adaptive.append_exploration(self.spec)
        other_adaptive.append_node(self.node)
        other_ledger.close()
        with self.assertRaisesRegex(ResearchWebUIError, "ledgers differ"):
            create_server(
                ledger_path=other_ledger_path,
                store_path=self.store_path,
                campaign_digest=self.campaign.campaign_digest,
                adaptive_exploration_digest=self.spec.exploration_digest,
                adaptive_steering_service=self.service,
                observation_index_path=self.root / "crosswired-observation.sqlite3",
                port=0,
            )


if __name__ == "__main__":
    unittest.main()
