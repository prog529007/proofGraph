from __future__ import annotations

import json
from pathlib import Path
import shutil
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, record_digest, sha256_digest
from proofgraph.manifest import load_problem_package
from tools.campaign_runtime_support import (
    CampaignRuntimeSupportError,
    parse_reproduction_lock,
    parse_validator_workflow_lock,
)
from tools.lock_graph_c5_package import (
    INDEPENDENT_CAPABILITY,
    LEAN_CAPABILITY,
    LOCK_INTERFACE_VERSION,
    PRIMARY_CAPABILITY,
    SEMANTIC_CAPABILITY,
    build_outputs,
)


ROOT = Path(__file__).resolve().parents[1]
CAPABILITIES = (
    SEMANTIC_CAPABILITY,
    PRIMARY_CAPABILITY,
    INDEPENDENT_CAPABILITY,
    LEAN_CAPABILITY,
)


def _framed_file_set_digest(root: Path, paths: list[str]) -> str:
    transcript = bytearray(b"ProofGraph exact file set\x00v1\x00")
    for relative in sorted(paths):
        encoded = relative.encode("utf-8")
        payload = (root / relative).read_bytes()
        transcript.extend(len(encoded).to_bytes(8, "big"))
        transcript.extend(encoded)
        transcript.extend(len(payload).to_bytes(8, "big"))
        transcript.extend(payload)
    return sha256_digest(bytes(transcript))


class C5PackageLockV2Tests(unittest.TestCase):
    def fresh_repository(self) -> tuple[Path, Path]:
        temporary = tempfile.TemporaryDirectory(prefix="proofgraph-c5-lock-v2-")
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name) / "repo"
        root.mkdir()
        for directory in ("src", "tools", "problems", "graph_pack"):
            shutil.copytree(ROOT / directory, root / directory, symlinks=True)
        for filename in ("lakefile.toml", "lean-toolchain"):
            shutil.copy2(ROOT / filename, root / filename)
        for relative, payload in build_outputs(root).items():
            destination = root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(payload)
        return root, root / "problems" / "graph_c5_calibration"

    @staticmethod
    def read_lock(package: Path, filename: str) -> dict[str, object]:
        value = json.loads((package / filename).read_text(encoding="utf-8"))
        assert type(value) is dict
        return value

    @staticmethod
    def write_lock(package: Path, filename: str, value: dict[str, object]) -> None:
        value["digest"] = record_digest(value)
        (package / filename).write_bytes(canonical_json_bytes(value))

    @staticmethod
    def update_component(
        root: Path, value: dict[str, object], relative: str
    ) -> None:
        payload = (root / relative).read_bytes()
        components = value["components"]
        assert type(components) is list
        matches = [item for item in components if item["path"] == relative]
        assert len(matches) == 1
        matches[0]["byte_length"] = len(payload)
        matches[0]["digest"] = sha256_digest(payload)

    def parse_validators(self, root: Path, package: Path) -> None:
        loaded = load_problem_package(package)
        parse_validator_workflow_lock(
            package,
            loaded,
            repository_root=root,
            required_capabilities=CAPABILITIES,
            expected_interface_version=LOCK_INTERFACE_VERSION,
        )

    def parse_reproducers(self, root: Path, package: Path) -> None:
        loaded = load_problem_package(package)
        parse_reproduction_lock(
            package,
            loaded,
            repository_root=root,
            expected_interface_version=LOCK_INTERFACE_VERSION,
        )

    def test_fresh_v2_locks_rederive_every_identity(self) -> None:
        root, package = self.fresh_repository()
        validator_lock = self.read_lock(
            package, "validator_implementations.lock.json"
        )
        self.assertEqual(
            validator_lock["interface_version"], "proofgraph.package-lock/2"
        )
        entries = validator_lock["validator_entries"]
        assert type(entries) is list
        self.assertEqual(len(entries), 6)
        self.assertTrue(
            all("implementation_closure_digest" in item for item in entries)
        )
        self.parse_validators(root, package)
        self.parse_reproducers(root, package)

    def test_runner_mutation_cannot_be_hidden_in_component_inventory(self) -> None:
        root, package = self.fresh_repository()
        relative = "tools/run_graph_c5_campaign.py"
        (root / relative).write_bytes((root / relative).read_bytes() + b"\n# drift\n")
        lock = self.read_lock(package, "validator_implementations.lock.json")
        self.update_component(root, lock, relative)
        self.write_lock(package, "validator_implementations.lock.json", lock)
        with self.assertRaisesRegex(
            CampaignRuntimeSupportError, "implementation closure drifted"
        ):
            self.parse_validators(root, package)

    def test_import_initializer_is_inside_the_approval_bound_closure(self) -> None:
        root, package = self.fresh_repository()
        relative = "src/proofgraph/__init__.py"
        (root / relative).write_bytes(
            (root / relative).read_bytes() + b"\n# import-hook drift\n"
        )
        lock = self.read_lock(package, "validator_implementations.lock.json")
        self.update_component(root, lock, relative)
        self.write_lock(package, "validator_implementations.lock.json", lock)
        with self.assertRaisesRegex(
            CampaignRuntimeSupportError, "implementation closure drifted"
        ):
            self.parse_validators(root, package)

    def test_rewritten_closure_still_cannot_forge_registry_descriptor(self) -> None:
        root, package = self.fresh_repository()
        relative = "tools/run_graph_c5_campaign.py"
        (root / relative).write_bytes((root / relative).read_bytes() + b"\n# drift\n")
        lock = self.read_lock(package, "validator_implementations.lock.json")
        self.update_component(root, lock, relative)
        entries = lock["validator_entries"]
        assert type(entries) is list
        for entry in entries:
            if relative in entry["implementation_paths"]:
                entry["implementation_closure_digest"] = _framed_file_set_digest(
                    root, entry["implementation_paths"]
                )
        self.write_lock(package, "validator_implementations.lock.json", lock)
        with self.assertRaisesRegex(
            CampaignRuntimeSupportError, "validator descriptor drifted"
        ):
            self.parse_validators(root, package)

    def test_direct_validator_closure_is_rederived(self) -> None:
        root, package = self.fresh_repository()
        relative = "src/proofgraph/coverage.py"
        (root / relative).write_bytes((root / relative).read_bytes() + b"\n# drift\n")
        lock = self.read_lock(package, "validator_implementations.lock.json")
        self.update_component(root, lock, relative)
        entries = lock["validator_entries"]
        assert type(entries) is list
        matches = [entry for entry in entries if relative in entry["implementation_paths"]]
        self.assertEqual(len(matches), 1)
        matches[0]["implementation_closure_digest"] = _framed_file_set_digest(
            root, matches[0]["implementation_paths"]
        )
        self.write_lock(package, "validator_implementations.lock.json", lock)
        with self.assertRaisesRegex(
            CampaignRuntimeSupportError, "direct validator implementation drifted"
        ):
            self.parse_validators(root, package)

    def test_result_verifier_closure_is_rederived(self) -> None:
        root, package = self.fresh_repository()
        relative = "tools/verify_graph_c5_result.py"
        (root / relative).write_bytes((root / relative).read_bytes() + b"\n# drift\n")
        lock = self.read_lock(package, "reproduction_commands.lock.json")
        self.write_lock(package, "reproduction_commands.lock.json", lock)
        with self.assertRaisesRegex(
            CampaignRuntimeSupportError, "reproducer implementation drifted"
        ):
            self.parse_reproducers(root, package)

    def test_toolchain_drift_is_rejected_by_both_parsers(self) -> None:
        root, package = self.fresh_repository()
        relative = "problems/graph_c5_calibration/toolchain.lock.json"
        (root / relative).write_bytes((root / relative).read_bytes() + b" ")
        validator_lock = self.read_lock(
            package, "validator_implementations.lock.json"
        )
        self.update_component(root, validator_lock, relative)
        self.write_lock(
            package, "validator_implementations.lock.json", validator_lock
        )
        with self.assertRaisesRegex(CampaignRuntimeSupportError, "toolchain"):
            self.parse_validators(root, package)
        with self.assertRaisesRegex(CampaignRuntimeSupportError, "toolchain"):
            self.parse_reproducers(root, package)

    def test_symlinked_validator_or_reproducer_path_is_rejected(self) -> None:
        root, package = self.fresh_repository()
        relative = "tools/run_graph_c5_campaign.py"
        alternate = root / "runner-copy.py"
        alternate.write_bytes((root / relative).read_bytes())
        (root / relative).unlink()
        (root / relative).symlink_to(alternate)
        with self.assertRaisesRegex(CampaignRuntimeSupportError, "symlink"):
            self.parse_validators(root, package)

        root, package = self.fresh_repository()
        relative = "tools/verify_graph_c5_result.py"
        alternate = root / "verifier-copy.py"
        alternate.write_bytes((root / relative).read_bytes())
        (root / relative).unlink()
        (root / relative).symlink_to(alternate)
        with self.assertRaisesRegex(CampaignRuntimeSupportError, "symlink"):
            self.parse_reproducers(root, package)

    def test_multifile_closure_cannot_collapse_to_one_transcript_surrogate(self) -> None:
        root, package = self.fresh_repository()
        lock = self.read_lock(package, "reproduction_commands.lock.json")
        entries = lock["reproducer_entries"]
        assert type(entries) is list
        result = next(
            item for item in entries if item["level"] == "result_verification"
        )
        paths = result["implementation_paths"]
        assert type(paths) is list and len(paths) > 1

        transcript = bytearray(b"ProofGraph exact file set\x00v1\x00")
        for relative in sorted(paths):
            encoded = relative.encode("utf-8")
            payload = (root / relative).read_bytes()
            transcript.extend(len(encoded).to_bytes(8, "big"))
            transcript.extend(encoded)
            transcript.extend(len(payload).to_bytes(8, "big"))
            transcript.extend(payload)
        surrogate = "tools/c5-closure-surrogate.bin"
        (root / surrogate).write_bytes(bytes(transcript))
        result["implementation_paths"] = [surrogate]
        self.write_lock(package, "reproduction_commands.lock.json", lock)
        with self.assertRaisesRegex(
            CampaignRuntimeSupportError, "reproducer implementation drifted"
        ):
            self.parse_reproducers(root, package)


if __name__ == "__main__":
    unittest.main()
