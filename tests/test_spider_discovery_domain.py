from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph.domain_registry import DomainPackRegistry, DomainRegistryError
from proofgraph_spiders.discovery_domain import (
    DOMAIN_PACK_AND_VERSION,
    GRACEFUL_LABELING_ARTIFACT_KIND,
    canonical_instance_scope,
    spider_discovery_domain_registration,
)
from proofgraph_spiders.graceful import verify_graceful_labeling
from proofgraph_spiders.independent import verify_graceful_labeling_independent
from proofgraph_spiders.models import GracefulLabelingCertificate, SixArmSpiderInstance
from proofgraph_spiders.search import SpiderSearchStatus, search_graceful_spider


class SpiderDiscoveryDomainTests(unittest.TestCase):
    def test_witness_withheld_search_round_trips_through_explicit_registry(self) -> None:
        instance = SixArmSpiderInstance(arm_lengths=(2, 2, 2, 2, 2, 2))
        result = search_graceful_spider(instance, node_limit=1_000)
        self.assertIs(result.status, SpiderSearchStatus.FOUND)
        self.assertIsNotNone(result.certificate)
        certificate = result.certificate
        assert certificate is not None

        registry = DomainPackRegistry((spider_discovery_domain_registration(),))
        normalized = registry.normalize_scope(
            DOMAIN_PACK_AND_VERSION, canonical_instance_scope(instance)
        )
        self.assertEqual(normalized, instance.to_bytes())
        decoded = registry.decode_artifact(
            DOMAIN_PACK_AND_VERSION,
            GRACEFUL_LABELING_ARTIFACT_KIND,
            certificate.to_bytes(),
        )
        self.assertEqual(decoded, certificate)
        self.assertTrue(verify_graceful_labeling(instance, decoded))
        self.assertTrue(verify_graceful_labeling_independent(instance, decoded))

    def test_no_negative_or_exhaustion_artifact_is_registered(self) -> None:
        registration = spider_discovery_domain_registration()
        self.assertEqual(
            tuple(item.kind for item in registration.artifact_kinds),
            (GRACEFUL_LABELING_ARTIFACT_KIND,),
        )
        registry = DomainPackRegistry((registration,))
        with self.assertRaises(DomainRegistryError):
            registry.artifact_kind(
                DOMAIN_PACK_AND_VERSION,
                "proofgraph.spiders.discovery/SearchExhaustion@1",
            )

    def test_noncanonical_and_wrong_instance_candidates_fail(self) -> None:
        instance = SixArmSpiderInstance(arm_lengths=(2, 2, 2, 2, 2, 2))
        certificate = search_graceful_spider(instance, node_limit=1_000).certificate
        assert certificate is not None
        registry = DomainPackRegistry((spider_discovery_domain_registration(),))
        with self.assertRaises(DomainRegistryError):
            registry.decode_artifact(
                DOMAIN_PACK_AND_VERSION,
                GRACEFUL_LABELING_ARTIFACT_KIND,
                certificate.to_bytes() + b"\n",
            )
        wrong = GracefulLabelingCertificate(
            instance_payload_digest=sha256_digest(b"other instance"),
            graph_payload_digest=certificate.graph_payload_digest,
            vertex_labels=certificate.vertex_labels,
        )
        decoded = registry.decode_artifact(
            DOMAIN_PACK_AND_VERSION,
            GRACEFUL_LABELING_ARTIFACT_KIND,
            wrong.to_bytes(),
        )
        self.assertFalse(verify_graceful_labeling(instance, decoded))
        self.assertFalse(verify_graceful_labeling_independent(instance, decoded))

    def test_import_has_no_registration_or_core_policy_side_effect(self) -> None:
        repository = Path(__file__).resolve().parents[1]
        environment = dict(os.environ)
        environment["PYTHONPATH"] = str(repository / "src")
        completed = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import sys; import proofgraph_spiders.discovery_domain; "
                    "print(','.join(sorted(name for name in sys.modules "
                    "if name.startswith(('proofgraph_graphs.domain_pack', "
                    "'proofgraph_ramsey', 'proofgraph_spider_positive_calibration')))))"
                ),
            ],
            cwd=repository,
            env=environment,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, "\n")


if __name__ == "__main__":
    unittest.main()
