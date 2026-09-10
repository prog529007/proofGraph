from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_research.adaptive import AdaptiveNodeKind
from proofgraph_research.adaptive_codex import (
    AdaptiveCheckpointBlob, AdaptiveCheckpointFile, AdaptiveCheckpointLimits,
    AdaptiveWorkspaceCheckpoint, AdaptiveWorkspaceCheckpointManifest,
)
from proofgraph_research.network_placement import NetworkProfilePool, NetworkRetryPolicy, NetworkRoutingPlan
from proofgraph_research.network_portability import (
    CERTIFICATE_PROFILE, HANDOFF_PROFILE, CheckpointNotPortable, NetworkCheckpointHandoff,
    PortableCheckpointContract, canonical_record, certify_checkpoint,
)
from proofgraph_research.network_runtime import NetworkExecutionProfile, NetworkRunConfiguration
from tests.test_research_network_routing import configuration


def digest(label):
    return sha256_digest(label.encode())


def checkpoint(path="state.lean", payload=b"theorem portableState : True := by trivial\n", *, executable=False):
    blob = AdaptiveCheckpointBlob(sha256_digest(payload), payload)
    manifest = AdaptiveWorkspaceCheckpointManifest(source_node_digest=digest("source-node"),
        files=(AdaptiveCheckpointFile(path, blob.payload_digest, len(payload), executable),),
        limits=AdaptiveCheckpointLimits(), directory_count=path.count("/"), total_size_bytes=len(payload))
    return AdaptiveWorkspaceCheckpoint(manifest, (blob,))


class PortableCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.contract = PortableCheckpointContract(digest("source-checker"), digest("target-checker"))

    def certify(self, value, contract=None):
        return certify_checkpoint(self.contract if contract is None else contract, value,
            source_terminal_digest=digest("source-terminal"), target_worker_identity_digest=digest("target-worker"))

    def test_certificate_binds_exact_bytes_profiles_and_source_terminal(self):
        value = checkpoint()
        certificate = self.certify(value)
        record = canonical_record(certificate, CERTIFICATE_PROFILE)
        self.assertEqual(record["checkpoint_manifest_digest"], value.manifest.payload_digest)
        self.assertEqual(record["contract_digest"], self.contract.digest)
        self.assertEqual(record["source_terminal_digest"], digest("source-terminal"))
        self.assertTrue(record["operational_only"])
        self.assertEqual(record["authority_effect"], "none")
        self.assertNotEqual(certificate, self.certify(checkpoint(payload=b"different source\n")))
        with tempfile.TemporaryDirectory() as temporary:
            value.restore_into(Path(temporary).resolve() / "work")
            self.assertEqual((Path(temporary) / "work/state.lean").read_bytes(), value.blobs[0].payload)

    def test_binary_executable_cache_and_unsupported_files_are_rejected(self):
        for path, payload, executable in (("binary.lean", b"\x7fELF\x00\x01", False),
            ("state.py", b"print('hello')", True), (".lake/cache.lean", b"text", False),
            ("state.olean", b"text", False), ("state.txt", b"\xff", False),
            ("state.json", b"{\"value\": NaN}", False), ("state.json", b"not JSON", False)):
            with self.subTest(path=path, payload=payload), self.assertRaises(CheckpointNotPortable):
                self.certify(checkpoint(path, payload, executable=executable))

    def test_contract_limits_and_exact_fields_are_enforced(self):
        self.assertEqual(PortableCheckpointContract.from_dict(self.contract.to_dict()), self.contract)
        with self.assertRaises(ValueError):
            PortableCheckpointContract.from_dict({**self.contract.to_dict(), "allow_executables": True})
        with self.assertRaises(ValueError):
            replace(self.contract, extensions=(".so",))
        with self.assertRaises(CheckpointNotPortable):
            self.certify(checkpoint(), replace(self.contract, max_total_bytes=1))
        with self.assertRaises(ValueError):
            replace(self.contract, target_checker_identity_digest=self.contract.source_checker_identity_digest)

    def test_handoff_rejects_substituted_target_checkpoint_or_certificate(self):
        value = checkpoint()
        certificate = self.certify(value)
        record = {"profile": HANDOFF_PROFILE, "source_node_digest": value.manifest.source_node_digest,
            "target_worker_identity_digest": digest("target-worker"), "target_checker_identity_digest": digest("target-checker"),
            "workspace_mode": "portable_checkpoint", "checkpoint_manifest_digest": value.manifest.payload_digest,
            "certificate_digest": sha256_digest(certificate), "placement_digest": digest("placement")}
        handoff = NetworkCheckpointHandoff(canonical_json_bytes(record), value, self.contract, certificate)
        for key, changed in (("target_worker_identity_digest", digest("other-worker")),
                             ("certificate_digest", digest("other-certificate")),
                             ("workspace_mode", "fresh"), ("checkpoint_manifest_digest", digest("other-checkpoint"))):
            with self.subTest(key=key), self.assertRaises(ValueError):
                replace(handoff, record=canonical_json_bytes({**record, key: changed}))


class RoutingPlanTests(unittest.TestCase):
    def setUp(self):
        base = configuration()
        self.first = replace(base.execution, platform="linux-arm64")
        self.second = replace(base.additional_executions[0], platform="linux-x86_64")
        self.pool = NetworkProfilePool(AdaptiveNodeKind.FORMALIZE, tuple(sorted((
            (self.first.checker_identity_digest, 1), (self.second.checker_identity_digest, 2)))))
        self.contract = PortableCheckpointContract(self.first.checker_identity_digest, self.second.checker_identity_digest)
        self.plan = NetworkRoutingPlan((self.pool,), (self.contract,), NetworkRetryPolicy((self.second.checker_identity_digest,)))
        self.config = replace(base, execution=self.first, additional_executions=(self.second,), node_routes=(), routing_plan=self.plan)

    def test_platform_and_plan_have_exact_versioned_roundtrips(self):
        self.assertEqual(NetworkExecutionProfile.from_dict(self.first.to_dict()), self.first)
        self.assertTrue(self.first.to_dict()["profile"].endswith("/2"))
        self.assertEqual(NetworkRoutingPlan.from_dict(self.plan.to_dict()), self.plan)
        self.assertEqual(NetworkRunConfiguration.from_bytes(self.config.to_bytes()), self.config)
        self.assertTrue(self.config.to_dict()["profile"].endswith("/3"))
        self.assertNotEqual(self.plan.digest, replace(self.plan, contracts=()).digest)

    def test_unapproved_profiles_ambiguous_rules_and_unsafe_timeouts_fail(self):
        for plan in (replace(self.plan, pools=(replace(self.pool, members=((digest("unknown"), 1),)),)),
                     replace(self.plan, retry=NetworkRetryPolicy((digest("unknown"),))),
                     replace(self.plan, retry=replace(self.plan.retry, retire_after_ms=120_000))):
            with self.assertRaises(ValueError):
                replace(self.config, routing_plan=plan)
        with self.assertRaises(ValueError):
            replace(self.config, node_routes=configuration().node_routes)
        with self.assertRaises(ValueError):
            replace(self.config, execution=replace(self.first, platform=None))
        with self.assertRaises(ValueError):
            NetworkRoutingPlan.from_dict({**self.plan.to_dict(), "untrusted": True})
        with self.assertRaises(ValueError):
            replace(self.pool, members=((self.first.checker_identity_digest, 0),))
