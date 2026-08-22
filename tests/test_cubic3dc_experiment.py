from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.storage import FilesystemContentAddressedStore

from proofgraph_cubic3dc.instances import FROZEN_MANIFEST
from proofgraph_cubic3dc.models import EXACT_HOG_IDS
from proofgraph_cubic3dc_research.experiment import (
    CUBIC3DC_ADAPTER_ID,
    Cubic3DCCampaignPlan,
    Cubic3DCExperimentError,
    prepare_cubic3dc_seed,
)


def _digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def _plan() -> Cubic3DCCampaignPlan:
    return Cubic3DCCampaignPlan(
        classification="knowledge-controlled-cubic3dc-poc",
        model="gpt-5.6-sol",
        repository_snapshot_digest=_digest("repository"),
        codex_boundary_manifest_digest=_digest("codex-boundary"),
        exploration_implementation_digest=_digest("exploration"),
        finder_implementation_digest=_digest("finder"),
        lean_implementation_digest=_digest("lean"),
        skeptic_implementation_digest=_digest("skeptic"),
    )


class Cubic3DCExperimentTests(unittest.TestCase):
    def test_plan_round_trips_and_rejects_noncanonical_or_changed_constants(self) -> None:
        plan = _plan()
        self.assertEqual(Cubic3DCCampaignPlan.from_bytes(plan.to_bytes()), plan)
        with self.assertRaises(Cubic3DCExperimentError):
            Cubic3DCCampaignPlan.from_bytes(
                json.dumps(plan.to_dict(), indent=2, sort_keys=True).encode()
            )
        changed = plan.to_dict()
        changed["universal_claim_created"] = True
        with self.assertRaises(Cubic3DCExperimentError):
            Cubic3DCCampaignPlan.from_bytes(canonical_json_bytes(changed))
        with self.assertRaises(Cubic3DCExperimentError):
            replace(plan, finder_implementation_digest="not-a-digest")

    def test_seed_is_result_free_exact_and_fully_materialized_in_cas(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            store = FilesystemContentAddressedStore(Path(temporary) / "store")
            plan = _plan()
            seed = prepare_cubic3dc_seed(plan, store)

            self.assertEqual(seed.spec.adapter_id, CUBIC3DC_ADAPTER_ID)
            self.assertEqual(
                seed.spec.root_question_digest, seed.root_claim.claim_digest
            )
            self.assertEqual(seed.initial_graph.root_question_digest, seed.root_claim.claim_digest)
            self.assertEqual(len(seed.initial_graph.artifacts), 8)
            self.assertEqual(len(seed.initial_graph.claims), 4)
            self.assertEqual(len(seed.initial_graph.edges), 1)
            self.assertEqual(seed.initial_graph.edges[0].kind, "depends_on")
            self.assertEqual(
                set(seed.initial_graph.edges[0].child_claim_digests),
                {item.claim_digest for item in seed.instance_claims.values()},
            )
            self.assertEqual(set(seed.graph_artifacts), set(EXACT_HOG_IDS))
            self.assertEqual(set(seed.instance_claims), set(EXACT_HOG_IDS))
            self.assertEqual(
                seed.initial_graph.opaque_observation_digests,
                (plan.payload_digest,),
            )

            self.assertEqual(store.get(plan.payload_digest), plan.to_bytes())
            self.assertEqual(
                store.get(FROZEN_MANIFEST.payload_digest),
                FROZEN_MANIFEST.to_bytes(),
            )
            for artifact in seed.initial_graph.artifacts:
                self.assertEqual(
                    sha256_digest(store.get(artifact.payload_digest)),
                    artifact.payload_digest,
                )


if __name__ == "__main__":
    unittest.main()
