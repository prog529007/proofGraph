from dataclasses import replace
from pathlib import Path
import plistlib
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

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
from tests.test_research_network_runtime import execution_profile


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

    def test_native_macos_profiles_participate_in_mixed_routing(self):
        for platform in ("darwin-arm64", "darwin-x86_64"):
            with self.subTest(platform=platform):
                mac = replace(self.second, platform=platform)
                self.assertEqual(NetworkExecutionProfile.from_dict(mac.to_dict()), mac)
                mixed = replace(self.config, additional_executions=(mac,))
                self.assertEqual(NetworkRunConfiguration.from_bytes(mixed.to_bytes()), mixed)
                self.assertEqual(mixed.execution.platform, "linux-arm64")
        with self.assertRaisesRegex(ValueError, "platform is unsupported"):
            replace(self.second, platform="darwin-unknown")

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


class NativeNetworkWorkerTests(unittest.TestCase):
    def test_platform_selection_uses_the_qualified_builder(self):
        from proofgraph_research.adaptive_darwin import AdaptiveDarwinComponentBuilder
        from proofgraph_research.adaptive_local import AdaptiveLocalLiveComponentBuilder
        from proofgraph_research.network_cli import _worker_platform
        linux = object.__new__(AdaptiveLocalLiveComponentBuilder)
        mac = object.__new__(AdaptiveDarwinComponentBuilder)
        with patch("proofgraph_research.network_cli.sys.platform", "linux"):
            for selected in (None, "linux-arm64", "linux-x86_64"):
                object.__setattr__(linux, "linux_profile", selected)
                self.assertEqual(_worker_platform(linux), selected or "linux-x86_64")
        with patch("proofgraph_research.network_cli.sys.platform", "darwin"):
            for selected in ("darwin-arm64", "darwin-x86_64"):
                object.__setattr__(mac, "platform", selected)
                self.assertEqual(_worker_platform(mac), selected)
            with self.assertRaisesRegex(ValueError, "qualified native"):
                _worker_platform(linux)

    def test_linux_host_identity_retains_existing_digest(self):
        from proofgraph_research.network_cli import _host_identity_digest
        machine = b"0123456789abcdef0123456789abcdef"
        with patch("proofgraph_research.network_cli.sys.platform", "linux"), \
                patch.object(Path, "read_bytes", return_value=machine + b"\n"):
            for platform in ("linux-x86_64", "linux-arm64"):
                self.assertEqual(_host_identity_digest(platform),
                    sha256_digest(b"proofgraph-network-host/1:" + machine))

    def test_darwin_hardware_identity_is_stable_and_requires_real_uuid(self):
        from proofgraph_research.network_cli import _host_identity_digest
        hardware = "ABCDEF01-2345-6789-ABCD-EF0123456789"
        expected = sha256_digest(b"proofgraph-network-host/darwin/1:" + hardware.lower().encode())
        with patch("proofgraph_research.network_cli.sys.platform", "darwin"), \
                patch("proofgraph_research.network_cli.subprocess.check_output") as probe:
            for spelling in (hardware, hardware.lower()):
                probe.return_value = plistlib.dumps([{"IOPlatformUUID": spelling}])
                for platform in ("darwin-arm64", "darwin-x86_64"):
                    self.assertEqual(_host_identity_digest(platform), expected)
            self.assertEqual(probe.call_args.args[0],
                ("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice", "-a"))
            for value in ([], {}, [{}], [{"IOPlatformUUID": "not-a-uuid"}],
                          [{"IOPlatformUUID": "00000000-0000-0000-0000-000000000000"}]):
                probe.return_value = plistlib.dumps(value)
                with self.subTest(value=value), self.assertRaisesRegex(ValueError, "hardware UUID"):
                    _host_identity_digest("darwin-arm64")
            probe.side_effect = FileNotFoundError("ioreg unavailable")
            with self.assertRaisesRegex(ValueError, "hardware UUID"):
                _host_identity_digest("darwin-arm64")

    def test_unknown_or_mismatched_worker_hosts_fail_explicitly(self):
        from proofgraph_research.network_cli import _host_identity_digest, _worker_platform
        with patch("proofgraph_research.network_cli.sys.platform", "linux"):
            for platform in ("darwin-arm64", "windows", None):
                with self.subTest(platform=platform), self.assertRaisesRegex(ValueError, "unsupported"):
                    _host_identity_digest(platform)
        with self.assertRaisesRegex(ValueError, "qualified native"):
            _worker_platform(SimpleNamespace(platform="darwin-arm64"))

    def test_network_components_export_selected_darwin_backend_not_linux_default(self):
        from proofgraph_research.adaptive_darwin import AdaptiveDarwinComponentBuilder
        from proofgraph_research.network_cli import _live_components
        from proofgraph_research.network_pki import write_private_new
        # Exercise CLI parsing, local journals and profile export while mocking
        # only hardware qualification/execution, which require a real Mac.
        builder = object.__new__(AdaptiveDarwinComponentBuilder)
        object.__setattr__(builder, "platform", "darwin-arm64")
        profile = execution_profile("native-mac-fixture")
        components = SimpleNamespace(campaign_factory=profile,
            worker_identity_digest=profile.worker_identity_digest)
        hardware = plistlib.dumps([{"IOPlatformUUID": "ABCDEF01-2345-6789-ABCD-EF0123456789"}])
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            options = root / "live-options.json"
            write_private_new(options, canonical_json_bytes(["--workers", "1", "--worker-platform", "auto"]))
            with patch("proofgraph_research.network_cli.sys.platform", "darwin"), \
                    patch("proofgraph_research.network_cli.default_live_component_builder", return_value=builder), \
                    patch("proofgraph_research.network_cli.subprocess.check_output", return_value=hardware), \
                    patch.object(AdaptiveDarwinComponentBuilder, "__call__", return_value=components):
                with _live_components(root, options, deadline_unix_ms=2_000_000_000_000) as (_, _, exported):
                    self.assertEqual(exported["execution"]["platform"], "darwin-arm64")
                    self.assertEqual(NetworkExecutionProfile.from_dict(exported["execution"]),
                        replace(profile, platform="darwin-arm64"))

    def test_network_profile_rejects_local_run_modes_and_live_probes(self):
        from proofgraph_research.network_cli import _live_components
        from proofgraph_research.network_pki import write_private_new

        cases = (
            (["--preflight-onl"], "network state or run mode"),
            (["--claude-live-preflight"], "run Claude live preflight separately"),
        )
        for options, reason in cases:
            with self.subTest(options=options), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                path = root / "live-options.json"
                write_private_new(path, canonical_json_bytes(options))
                with patch("proofgraph_research.network_cli.default_live_component_builder") as build:
                    with self.assertRaisesRegex(ValueError, reason):
                        with _live_components(root, path, deadline_unix_ms=2_000_000_000_000):
                            self.fail("unexpected network configuration accepted")
                    build.assert_not_called()

    def test_network_restricted_policy_is_rejected_before_qualification(self):
        from proofgraph_research.network_cli import _live_components
        from proofgraph_research.network_pki import write_private_new
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            options = root / "live-options.json"
            write_private_new(options, canonical_json_bytes([
                "--workers", "1", "--research-network", "disabled"]))
            with patch("proofgraph_research.network_cli.default_live_component_builder") as build:
                with self.assertRaisesRegex(ValueError, "research-network open"):
                    with _live_components(root, options, deadline_unix_ms=2_000_000_000_000):
                        self.fail("restricted network profile was accepted")
                build.assert_not_called()
