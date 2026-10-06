"""Offline deterministic launch-package fixtures; no AWS/model access."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch


REPOSITORY = Path(__file__).resolve().parents[1]
SCRIPT = REPOSITORY / "benchmarks/wegner_delta4_2026_10_04/package_launch.py"
LOADER = importlib.util.spec_from_file_location("wegner_launch_package", SCRIPT)
PACKAGE = importlib.util.module_from_spec(LOADER)
LOADER.loader.exec_module(PACKAGE)

AMI = "ami-0123456789abcdef0"
SUBNET = "subnet-0123456789abcdef0"
SECURITY_GROUP = "sg-0123456789abcdef0"


class WegnerLaunchPackageTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name).resolve()
        self.repo = self.base / "source"
        self.repo.mkdir()
        self.git("init", "-q")
        self.git("config", "user.name", "Offline Fixture")
        self.git("config", "user.email", "offline@example.invalid")
        self.write("README.md", b"tracked public source\n")
        self.write("src/public.py", b"print('public')\n")
        self.write("runtime/private/auth.json", b"SECRET-RUNTIME-FIXTURE")
        self.write("private/key.pem", b"SECRET-PRIVATE-FIXTURE")
        self.write(".env", b"SECRET-ENV-FIXTURE")
        self.write("credentials/auth.json", b"SECRET-AUTH-FIXTURE")
        self.write("public-link", b"placeholder")
        (self.repo / "public-link").unlink()
        (self.repo / "public-link").symlink_to("runtime/private/auth.json")
        self.git("add", ".")
        self.git("commit", "-qm", "known offline fixture")
        self.write("benchmarks/wegner_delta4_2026_10_04/RESEARCH_TASK.md", b"new Wegner task\n")
        self.write("src/proofgraph_research/wegner_problem.py", b"# new finite checker\n")
        self.write("src/proofgraph_research/wegner_experiment_checker.py", b"# new manual grader\n")
        self.write("tests/test_wegner_example.py", b"# new fixture test\n")
        self.write("untracked-secret.json", b"SECRET-UNTRACKED-FIXTURE")

    def git(self, *arguments):
        return subprocess.run(["git", "-C", str(self.repo), *arguments], check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout

    def write(self, name, payload):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)

    def build(self, name="package", **overrides):
        options = {"ami": AMI, "subnet": SUBNET, "security_group": SECURITY_GROUP,
                   "key_name": "public-keypair-name"}
        options.update(overrides)
        return PACKAGE.create_package(self.base / name, self.repo, **options)

    def test_archive_uses_current_public_bytes_and_exact_new_allowlist_not_credentials(self):
        self.write("src/public.py", b"print('uncommitted current bytes')\n")
        manifest = self.build()
        self.assertTrue(manifest["tracked_changes_present"])
        self.assertFalse(manifest["contains_authentication_material"])
        self.assertEqual(manifest["head_commit"], self.git("rev-parse", "HEAD").decode().strip())
        names = set(manifest["source_inventory"])
        self.assertEqual(names, {
            "README.md", "src/public.py", "benchmarks/wegner_delta4_2026_10_04/RESEARCH_TASK.md",
            "src/proofgraph_research/wegner_problem.py", "src/proofgraph_research/wegner_experiment_checker.py",
            "tests/test_wegner_example.py",
        })
        with tarfile.open(self.base / "package/source.tar.gz", "r:gz") as archive:
            self.assertEqual(set(archive.getnames()), {"proofgraph/" + name for name in names})
            self.assertEqual(archive.extractfile("proofgraph/src/public.py").read(),
                             b"print('uncommitted current bytes')\n")
            self.assertTrue(all(member.isfile() for member in archive.getmembers()))
            self.assertTrue(all(member.uid == member.gid == member.mtime == 0
                                for member in archive.getmembers()))
            self.assertFalse(any(b"SECRET-" in archive.extractfile(member).read()
                                 for member in archive.getmembers()))

    def test_archive_and_manifest_are_deterministic_and_sha256sums_cover_outputs(self):
        first, second = self.build("first"), self.build("second")
        self.assertEqual(first, second)
        first_root, second_root = self.base / "first", self.base / "second"
        for path in first_root.iterdir():
            self.assertEqual(path.read_bytes(), (second_root / path.name).read_bytes())
        self.assertEqual(first["source_archive_digest"], "sha256:" +
                         hashlib.sha256((first_root / "source.tar.gz").read_bytes()).hexdigest())
        for line in (first_root / "SHA256SUMS").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((first_root / name).read_bytes()).hexdigest(), digest)

    def test_source_only_seals_identical_archive_without_fabricating_cloud_configuration(self):
        full = self.build("full")
        source_only = PACKAGE.create_package(self.base / "source-only", self.repo, source_only=True)
        self.assertTrue(source_only["source_only"])
        self.assertEqual(source_only["source_content_digest"], full["source_content_digest"])
        self.assertEqual(source_only["source_archive_digest"], full["source_archive_digest"])
        self.assertEqual((self.base / "source-only/source.tar.gz").read_bytes(),
                         (self.base / "full/source.tar.gz").read_bytes())
        self.assertEqual({path.name for path in (self.base / "source-only").iterdir()},
                         {"source.tar.gz", "manifest.json", "SHA256SUMS", "README.md"})
        self.assertNotIn("aws_region", source_only)
        self.assertNotIn("independent_guest_stop_timer", source_only)
        self.assertEqual(source_only["launch_configuration"]["status"], "deferred")
        self.assertEqual(source_only["launch_configuration"]["aws_requests_executed"], 0)

    def test_partial_cloud_configuration_and_source_only_overrides_are_refused(self):
        for index, options in enumerate((
                {}, {"ami": AMI}, {"ami": AMI, "subnet": SUBNET},
                {"source_only": True, "ami": AMI}, {"source_only": True, "key_name": "key"})):
            with self.subTest(options=options), self.assertRaises(ValueError):
                PACKAGE.create_package(self.base / f"partial-{index}", self.repo, **options)
            self.assertFalse((self.base / f"partial-{index}").exists())

    def test_request_matches_fixed_compute_security_and_stop_defaults(self):
        self.build()
        request = json.loads((self.base / "package/launch.json").read_bytes())
        self.assertEqual(request["ImageId"], AMI)
        self.assertEqual(request["InstanceType"], "m7i.8xlarge")
        self.assertEqual(request["MinCount"], request["MaxCount"])
        self.assertEqual(request["MaxCount"], 1)
        self.assertNotIn("IamInstanceProfile", request)
        self.assertEqual(request["InstanceInitiatedShutdownBehavior"], "stop")
        self.assertEqual(request["MetadataOptions"]["HttpTokens"], "required")
        self.assertEqual(request["MetadataOptions"]["HttpPutResponseHopLimit"], 1)
        ebs = request["BlockDeviceMappings"][0]["Ebs"]
        self.assertEqual(ebs, {"VolumeSize": 500, "VolumeType": "gp3", "Encrypted": True,
                               "DeleteOnTermination": True})
        network = request["NetworkInterfaces"][0]
        self.assertEqual(network["Groups"], [SECURITY_GROUP])
        self.assertEqual(network["SubnetId"], SUBNET)
        self.assertTrue(network["AssociatePublicIpAddress"])
        user_data = base64.b64decode(request["UserData"], validate=True)
        self.assertEqual(user_data, (self.base / "package/user-data.yaml").read_bytes())
        self.assertIn(b"OnBootSec=30h", user_data)
        self.assertIn(b"/usr/bin/systemctl poweroff", user_data)
        self.assertNotIn(b"run_concurrent_proof_experiment", user_data)
        self.assertNotIn(b"auth.json", user_data)
        manifest = json.loads((self.base / "package/manifest.json").read_bytes())
        self.assertFalse(manifest["scored_research_started"])
        self.assertEqual(manifest["independent_guest_stop_timer"], "proofgraph-wegner-hardstop.timer")
        self.assertEqual(manifest["independent_guest_stop_after_boot_seconds"], 108_000)
        self.assertEqual(manifest["minimum_stop_backstop_remaining_seconds_before_start"], 90_000)

    def test_invalid_or_missing_configuration_does_not_create_package(self):
        for index, options in enumerate((
                {"ami": "current-default"}, {"subnet": "not-a-subnet"},
                {"security_group": "0.0.0.0/0"}, {"key_name": ""},
                {"key_name": "invalid\ncredential"}, {"region": ""},
                {"root_device": "/root/key.pem"})):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.build(f"bad-{index}", **options)
            self.assertFalse((self.base / f"bad-{index}").exists())

    def test_existing_destination_is_never_overwritten(self):
        self.build()
        before = {path.name: path.read_bytes() for path in (self.base / "package").iterdir()}
        with self.assertRaises(FileExistsError):
            self.build()
        self.assertEqual(before, {path.name: path.read_bytes() for path in (self.base / "package").iterdir()})

    def test_mutation_during_archive_rejects_incomplete_package(self):
        original = PACKAGE._write_archive

        def mutate(path, files):
            original(path, files)
            self.write("src/public.py", b"mutated during source freeze\n")

        with patch.object(PACKAGE, "_write_archive", mutate), self.assertRaisesRegex(ValueError, "source changed"):
            self.build()
        self.assertTrue((self.base / "package/source.tar.gz").exists())
        self.assertFalse((self.base / "package/manifest.json").exists())
        self.assertFalse((self.base / "package/launch.json").exists())

    def test_payload_content_edit_changes_package_identity_and_idempotency_token(self):
        first = self.build("first")
        self.write("src/public.py", b"new source bytes\n")
        second = self.build("second")
        self.assertNotEqual(first["source_content_digest"], second["source_content_digest"])
        self.assertNotEqual(first["source_archive_digest"], second["source_archive_digest"])
        requests = [json.loads((self.base / name / "launch.json").read_bytes()) for name in ("first", "second")]
        self.assertNotEqual(requests[0]["ClientToken"], requests[1]["ClientToken"])

    def test_symlink_parent_cannot_smuggle_private_bytes_into_new_allowlist(self):
        private = self.base / "outside-private"
        private.mkdir()
        (private / "stolen.json").write_bytes(b"SECRET-OUTSIDE-FIXTURE")
        (self.repo / "benchmarks/wegner_delta4_2026_10_04/private-link").symlink_to(private, target_is_directory=True)
        manifest = self.build()
        self.assertFalse(any("stolen" in name or "private-link" in name for name in manifest["source_inventory"]))


if __name__ == "__main__":
    unittest.main()
