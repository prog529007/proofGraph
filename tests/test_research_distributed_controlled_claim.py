from __future__ import annotations

import unittest

from proofgraph_research._experimental_sqlite_broker import (
    ExperimentalBrokerError,
)
from proofgraph_research.distributed_backends import (
    DistributedControlledClaimBrokerBackend,
    require_active_campaign_priorities,
)
from proofgraph_research.distributed_contract import ResearchWorkOrder
from proofgraph_research.journal import ResearchStepDecision

from tests import test_research_experimental_sqlite_broker as broker_fixtures


class ControlledBrokerClaimTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = broker_fixtures.ExperimentalSQLiteBrokerTests(
            methodName="runTest"
        )
        self.fixture.setUp()
        self.addCleanup(self.fixture.tearDown)

    def _work(self, campaign_label: str) -> ResearchWorkOrder:
        action = self.fixture.action
        decision = ResearchStepDecision(
            campaign_digest=broker_fixtures.digest(campaign_label),
            ordinal=0,
            frontier_digest=action.envelope.frontier_digest,
            coordinator_derivation_identity_digest=broker_fixtures.digest(
                "durable-adapter"
            ),
            candidate_action_digests=(action.binding.action_digest,),
            selected_action_digest=action.binding.action_digest,
            selected_envelope_digest=action.envelope.payload_digest,
            input_blob_digests=self.fixture.work.input_blob_digests,
            new_input_blob_digests=self.fixture.work.input_blob_digests,
        ).with_digest()
        return ResearchWorkOrder.bind(decision, action)

    def _publish(self, *campaign_labels: str) -> dict[str, ResearchWorkOrder]:
        result: dict[str, ResearchWorkOrder] = {}
        for label in campaign_labels:
            work = self._work(label)
            self.fixture.broker.publish(work, self.fixture.action)
            result[work.campaign_digest] = work
        return result

    def _controlled_claim(
        self,
        priorities: tuple[tuple[str, int], ...],
        *,
        consumer: str = "controlled-worker",
    ):
        return self.fixture.broker.claim_controlled(
            consumer,
            self.fixture.action.binding.worker_identity_digest,
            self.fixture.action.binding.checker_identity_digest,
            priorities,
        )

    def test_structural_protocol_and_empty_policy_grant_no_new_claim(self) -> None:
        self.assertIsInstance(
            self.fixture.broker,
            DistributedControlledClaimBrokerBackend,
        )
        works = self._publish("controlled-empty")
        self.assertEqual(require_active_campaign_priorities(()), ())
        self.assertIsNone(self._controlled_claim(()))
        work = next(iter(works.values()))
        state = self.fixture.broker.state(work.work_digest)
        self.assertEqual((state.status, state.delivery_count), ("pending", 0))

    def test_empty_policy_still_expires_an_overdue_existing_lease(self) -> None:
        works = self._publish("controlled-expiry-while-paused")
        campaign_digest, work = next(iter(works.items()))
        lease = self._controlled_claim(((campaign_digest, 0),))
        self.assertIsNotNone(lease)
        assert lease is not None
        self.fixture.clock.value = lease.lease_expires_ns

        self.assertIsNone(self._controlled_claim(()))

        state = self.fixture.broker.state(work.work_digest)
        self.assertEqual((state.status, state.delivery_count), ("pending", 1))

    def test_omitted_campaign_is_paused_for_new_claims(self) -> None:
        works = self._publish("controlled-paused", "controlled-active")
        active_digest = broker_fixtures.digest("controlled-active")
        paused_digest = broker_fixtures.digest("controlled-paused")
        claim = self._controlled_claim(((active_digest, 0),))
        self.assertIsNotNone(claim)
        assert claim is not None
        self.assertEqual(claim.work.campaign_digest, active_digest)
        self.assertEqual(
            self.fixture.broker.state(works[paused_digest].work_digest).status,
            "pending",
        )

    def test_highest_campaign_priority_wins_before_digest_order(self) -> None:
        works = self._publish("controlled-low", "controlled-high")
        low_digest = broker_fixtures.digest("controlled-low")
        high_digest = broker_fixtures.digest("controlled-high")
        priorities = require_active_campaign_priorities(
            ((high_digest, 100), (low_digest, 1))
        )
        claim = self._controlled_claim(priorities)
        self.assertIsNotNone(claim)
        assert claim is not None
        self.assertEqual(claim.work.campaign_digest, high_digest)
        self.assertEqual(
            self.fixture.broker.state(works[low_digest].work_digest).status,
            "pending",
        )

    def test_equal_priority_uses_campaign_then_work_digest_tie_break(self) -> None:
        works = self._publish("controlled-tie-a", "controlled-tie-b")
        campaign_digests = tuple(sorted(works))
        priorities = tuple((campaign_digest, 7) for campaign_digest in campaign_digests)
        self.assertEqual(require_active_campaign_priorities(priorities), priorities)
        claim = self._controlled_claim(priorities)
        self.assertIsNotNone(claim)
        assert claim is not None
        self.assertEqual(claim.work.campaign_digest, campaign_digests[0])

    def test_noncanonical_policy_fails_before_broker_mutation(self) -> None:
        works = self._publish("controlled-invalid-a", "controlled-invalid-b")
        campaign_digests = tuple(sorted(works))
        invalid_policies: tuple[object, ...] = (
            list((campaign_digests[0], 1)),
            ((campaign_digests[1], 1), (campaign_digests[0], 1)),
            ((campaign_digests[0], 1), (campaign_digests[0], 0)),
            ((campaign_digests[0], True),),
            (("not-a-digest", 1),),
        )
        for index, policy in enumerate(invalid_policies):
            with self.subTest(policy=policy):
                with self.assertRaises(ExperimentalBrokerError):
                    self._controlled_claim(  # type: ignore[arg-type]
                        policy,
                        consumer=f"invalid-policy-{index}",
                    )
        for work in works.values():
            state = self.fixture.broker.state(work.work_digest)
            self.assertEqual((state.status, state.delivery_count), ("pending", 0))


if __name__ == "__main__":
    unittest.main()
