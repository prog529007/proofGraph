from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from proofgraph.bundle import (
    BundleCommand,
    BundleFile,
    ReproductionBundleManifest,
    current_platform_constraints,
)
from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.cli import main
from proofgraph.ledger import SQLiteLedger
from proofgraph.manifest import load_problem_package
from proofgraph.models import Artifact, ReproductionLevel
from proofgraph.runtime import RuntimeWorkspace
from proofgraph.sandbox import SandboxCapabilities
from proofgraph.storage import FilesystemContentAddressedStore

from tests.test_manifest import PackageFixture


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = REPOSITORY_ROOT / "src"


class _CliTestCase(unittest.TestCase):
    def run_cli(
        self, *arguments: str, cwd: Path | None = None
    ) -> subprocess.CompletedProcess[str]:
        environment = os.environ.copy()
        existing = environment.get("PYTHONPATH")
        environment["PYTHONPATH"] = (
            str(SOURCE_ROOT)
            if not existing
            else str(SOURCE_ROOT) + os.pathsep + existing
        )
        return subprocess.run(
            [sys.executable, "-m", "proofgraph.cli", *arguments],
            cwd=cwd or REPOSITORY_ROOT,
            env=environment,
            check=False,
            capture_output=True,
            text=True,
        )

    def assert_canonical_stdout(
        self, completed: subprocess.CompletedProcess[str]
    ) -> dict[str, object]:
        value = json.loads(completed.stdout)
        self.assertIsInstance(value, dict)
        self.assertEqual(
            completed.stdout,
            canonical_json_bytes(value).decode("utf-8") + "\n",
        )
        return value


class CliSubprocessTests(_CliTestCase):
    def test_version_and_usage_exit_codes(self) -> None:
        completed = self.run_cli("version")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stderr, "")
        result = self.assert_canonical_stdout(completed)
        self.assertEqual(result["command"], "version")
        self.assertEqual(result["schema_version"], 1)

        usage = self.run_cli("does-not-exist")
        self.assertEqual(usage.returncode, 2)
        self.assertEqual(usage.stdout, "")
        self.assertIn("usage:", usage.stderr)

    def test_problem_check_never_invents_approval(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = PackageFixture(Path(temporary) / "package")
            completed = self.run_cli("problem", "check", str(fixture.root))
            self.assertEqual(completed.returncode, 0, completed.stderr)
            result = self.assert_canonical_stdout(completed)
            self.assertFalse(result["eligible_for_search"])
            self.assertNotIn("approval_digest", result["identities"])
            self.assertEqual(result["identities"]["problem_id"], "example-problem")
            self.assertEqual(result["inventory_count"], len(result["inventory"]))
            inventory = result["inventory"]
            self.assertEqual(
                [item["path"] for item in inventory],
                sorted(item["path"] for item in inventory),
            )

            loaded = load_problem_package(fixture.root)
            approval = fixture.make_approval(loaded)
            approval_path = Path(temporary) / "approval.json"
            approval_path.write_bytes(canonical_json_bytes(approval.to_dict()))
            approved = self.run_cli(
                "problem",
                "check",
                str(fixture.root),
                "--approval",
                str(approval_path),
            )
            self.assertEqual(approved.returncode, 0, approved.stderr)
            approved_result = self.assert_canonical_stdout(approved)
            self.assertTrue(approved_result["eligible_for_search"])
            self.assertEqual(
                approved_result["identities"]["approval_digest"], approval.digest
            )

    def test_problem_approval_uses_strict_json(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = PackageFixture(Path(temporary) / "package")
            approval_path = Path(temporary) / "approval.json"
            approval_path.write_text('{"schema_version":1,"schema_version":1}')
            completed = self.run_cli(
                "problem",
                "check",
                str(fixture.root),
                "--approval",
                str(approval_path),
            )
            self.assertEqual(completed.returncode, 3)
            self.assertEqual(completed.stdout, "")
            self.assertIn("duplicate JSON object key", completed.stderr)

    def test_workspace_init_is_versioned_idempotent_and_auditable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary) / "workspace"
            initialized = self.run_cli("workspace", "init", str(workspace))
            self.assertEqual(initialized.returncode, 0, initialized.stderr)
            result = self.assert_canonical_stdout(initialized)
            self.assertEqual(result["workspace_layout_version"], 1)
            self.assertTrue((workspace / "v1/store/v1/objects/sha256").is_dir())
            self.assertTrue((workspace / "v1/store/v1/quarantine/sha256").is_dir())
            self.assertTrue((workspace / "v1/ledger.sqlite3").is_file())

            repeated = self.run_cli("workspace", "init", str(workspace))
            self.assertEqual(repeated.returncode, 0, repeated.stderr)

            store = FilesystemContentAddressedStore(workspace / "v1/store")
            payload_digest = store.put(b"immutable payload")
            artifact = Artifact(
                payload_digest=payload_digest,
                kind="core/TestArtifact@1",
                problem_version="problem-v1",
                domain_pack_and_version="test-v1",
                producer_attempt="attempt-1",
                parent_artifact_digests=(),
                declared_trust_requirements={},
                provenance={},
                media_type="application/octet-stream",
            ).with_digest()
            artifact_envelope = canonical_json_bytes(artifact.to_dict())
            envelope_digest = store.put(artifact_envelope)
            with SQLiteLedger(workspace / "v1/ledger.sqlite3") as ledger:
                record = ledger.append_record(
                    "Artifact",
                    artifact_envelope,
                    identity_field="artifact_digest",
                )
                self.assertEqual(record.envelope_digest, envelope_digest)

            audited = self.run_cli("workspace", "audit", str(workspace))
            self.assertEqual(audited.returncode, 0, audited.stderr)
            audit = self.assert_canonical_stdout(audited)
            self.assertEqual(audit["integrity"], "valid")
            self.assertTrue(audit["projections_rebuilt"])
            self.assertEqual(audit["record_count"], 1)
            self.assertEqual(audit["envelope_mirrors_revalidated"], 1)
            self.assertEqual(audit["blob_reference_count"], 1)
            self.assertEqual(audit["unique_blobs_revalidated"], 1)

    def test_workspace_audit_fails_on_a_missing_referenced_blob(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary) / "workspace"
            self.assertEqual(
                self.run_cli("workspace", "init", str(workspace)).returncode, 0
            )
            artifact = Artifact(
                payload_digest=sha256_digest(b"not stored"),
                kind="core/TestArtifact@1",
                problem_version="problem-v1",
                domain_pack_and_version="test-v1",
                producer_attempt="attempt-1",
                parent_artifact_digests=(),
                declared_trust_requirements={},
                provenance={},
                media_type="application/octet-stream",
            ).with_digest()
            store = FilesystemContentAddressedStore(workspace / "v1/store")
            artifact_envelope = canonical_json_bytes(artifact.to_dict())
            envelope_digest = store.put(artifact_envelope)
            with SQLiteLedger(workspace / "v1/ledger.sqlite3") as ledger:
                record = ledger.append_record(
                    "Artifact",
                    artifact_envelope,
                    identity_field="artifact_digest",
                )
                self.assertEqual(record.envelope_digest, envelope_digest)
            completed = self.run_cli("workspace", "audit", str(workspace))
            self.assertEqual(completed.returncode, 3)
            self.assertEqual(completed.stdout, "")
            self.assertIn("missing store blob", completed.stderr)

    def test_workspace_audit_does_not_guess_blob_references_from_digest_fields(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary) / "runtime"
            implementation = BundleFile.from_bytes(
                path="implementation.py",
                payload=b"print('external implementation')\n",
                media_type="text/x-python",
            )
            toolchain = BundleFile.from_bytes(
                path="toolchain.lock.json",
                payload=b'{"python":"external"}\n',
                media_type="application/json",
            )
            command = BundleCommand.create(
                level=ReproductionLevel.RESULT_VERIFICATION,
                argv=("python3", "implementation.py"),
                executable_digest=sha256_digest(b"external-python-identity"),
            )
            manifest = ReproductionBundleManifest(
                subject_digest=sha256_digest(b"subject"),
                problem_id="cli.audit.metadata",
                problem_version="1.0.0",
                problem_manifest_digest=sha256_digest(b"problem-manifest"),
                problem_specification_hash=sha256_digest(b"problem-specification"),
                acceptance_policy_digest=sha256_digest(b"policy"),
                toolchain_digest=sha256_digest(b"external-toolchain-metadata"),
                required_platform=dict(current_platform_constraints()),
                files=(implementation, toolchain),
                commands=(command,),
                provenance={"implementation_digest": sha256_digest(b"external-code")},
                citation={"title": "CLI typed-reference regression"},
                license={"spdx": "MIT"},
            ).with_digest()
            with RuntimeWorkspace(workspace) as runtime:
                runtime.persist_typed_record(manifest)
                runtime.validate_integrity()
                for declared in manifest.files:
                    self.assertFalse(runtime.storage.contains(declared.payload_digest))

            completed = self.run_cli("workspace", "audit", str(workspace))
            self.assertEqual(completed.returncode, 0, completed.stderr)
            result = self.assert_canonical_stdout(completed)
            self.assertEqual(result["record_count"], 1)
            self.assertEqual(result["blob_reference_count"], 0)
            self.assertEqual(result["unique_blobs_revalidated"], 0)

    def test_workspace_audit_rejects_tampered_or_deleted_envelope_mirrors(self) -> None:
        for mutation in ("tamper", "delete"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                workspace = Path(temporary) / "workspace"
                self.assertEqual(
                    self.run_cli("workspace", "init", str(workspace)).returncode,
                    0,
                )
                store = FilesystemContentAddressedStore(workspace / "v1/store")
                payload_digest = store.put(b"payload")
                artifact = Artifact(
                    payload_digest=payload_digest,
                    kind="core/TestArtifact@1",
                    problem_version="problem-v1",
                    domain_pack_and_version="test-v1",
                    producer_attempt="attempt-1",
                    parent_artifact_digests=(),
                    declared_trust_requirements={},
                    provenance={},
                    media_type="application/octet-stream",
                ).with_digest()
                envelope = canonical_json_bytes(artifact.to_dict())
                envelope_digest = store.put(envelope)
                with SQLiteLedger(workspace / "v1/ledger.sqlite3") as ledger:
                    record = ledger.append_record(
                        "Artifact",
                        envelope,
                        identity_field="artifact_digest",
                    )
                    self.assertEqual(record.envelope_digest, envelope_digest)

                hexadecimal = envelope_digest.removeprefix("sha256:")
                envelope_path = (
                    store.layout.objects / hexadecimal[:2] / hexadecimal[2:]
                )
                if mutation == "tamper":
                    envelope_path.write_bytes(b"tampered envelope")
                else:
                    envelope_path.unlink()

                completed = self.run_cli("workspace", "audit", str(workspace))
                self.assertEqual(completed.returncode, 3)
                self.assertEqual(completed.stdout, "")
                self.assertIn("envelope mirror", completed.stderr)

    def test_workspace_init_rejects_broad_and_unrelated_targets(self) -> None:
        broad = self.run_cli("workspace", "init", "/")
        self.assertEqual(broad.returncode, 3)
        self.assertEqual(broad.stdout, "")

        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "existing"
            target.mkdir()
            (target / "unrelated.txt").write_text("preserve me")
            completed = self.run_cli("workspace", "init", str(target))
            self.assertEqual(completed.returncode, 3)
            self.assertEqual((target / "unrelated.txt").read_text(), "preserve me")
            self.assertFalse((target / "v1").exists())

    def test_sandbox_check_emits_capabilities_for_both_exit_outcomes(self) -> None:
        completed = self.run_cli("sandbox", "check")
        self.assertIn(completed.returncode, {0, 4}, completed.stderr)
        result = self.assert_canonical_stdout(completed)
        self.assertEqual(result["usable"], completed.returncode == 0)
        self.assertEqual(result["command"], "sandbox.check")

    def test_environment_limitation_exit_code_is_stable(self) -> None:
        with mock.patch(
            "proofgraph.cli.sandbox_capabilities",
            return_value=SandboxCapabilities(
                landlock_abi=0,
                seccomp=False,
                filesystem_isolation=False,
                network_isolation=False,
                resource_limits=True,
            ),
        ):
            with mock.patch("sys.stdout") as stdout:
                self.assertEqual(main(["sandbox", "check"]), 4)
                emitted = "".join(call.args[0] for call in stdout.write.call_args_list)
        result = json.loads(emitted)
        self.assertFalse(result["usable"])

    def test_repository_historical_traces_pass_without_source_access(self) -> None:
        completed = self.run_cli("historical", "check")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        result = self.assert_canonical_stdout(completed)
        self.assertEqual(result["document_count"], 4)
        self.assertEqual(result["benchmark_count"], 2)
        self.assertFalse(result["rechecked_sources"])
        self.assertEqual(result["source_count"], 0)
        self.assertFalse(result["phase0_complete"])
        self.assertFalse(result["withholding_manifests_frozen"])
        self.assertEqual(result["validation_scope"], "provisional_historical_drafts")


class HistoricalValidationTests(_CliTestCase):
    def trace_document(
        self,
        directory: Path,
        *,
        source_root: Path | None = None,
        source_payload: bytes = b"source",
        head: str = "0" * 40,
    ) -> dict[str, object]:
        declared_root = str((source_root or directory).resolve())
        return {
            "artifact_inventory": {
                "decisive": [
                    {
                        "bytes": len(source_payload),
                        "git_state": "tracked_at_head",
                        "id": "artifact-a",
                        "path": "source.txt",
                        "role": "Test evidence.",
                        "sha256": sha256_digest(source_payload).removeprefix("sha256:"),
                    }
                ],
                "failed_or_inconclusive": [],
                "hash_algorithm": "sha256",
                "intermediate": [],
                "selection_status": "partial_manual_inventory",
            },
            "benchmark_id": "benchmark-a",
            "capture": {"source_root": declared_root},
            "chronology": [
                {
                    "artifact_ids": ["artifact-a"],
                    "date_precision": "day",
                    "description": "Reconstructed test event.",
                    "evidence_class": "reconstructed",
                    "evidence_paths": ["source.txt"],
                    "id": "event-a",
                    "occurred_at": "2026-08-11",
                    "ordering_confidence": "high",
                    "predecessor_event_ids": [],
                }
            ],
            "known_gaps": ["Test reconstruction is intentionally incomplete."],
            "known_later_refinements": {
                "items": [],
                "status": "unresolved",
                "unresolved_reason": "No reviewed refinement inventory exists.",
            },
            "leakage_free_snapshots": {
                "snapshots": [],
                "status": "unresolved",
                "unresolved_reason": "No leakage-free snapshot is sealed.",
            },
            "phase0_status": {
                "complete": False,
                "reason": "Test trace remains open.",
                "status": "open",
            },
            "planted_false_refinements": {
                "items": [],
                "status": "unresolved",
                "unresolved_reason": "No false refinement corpus is reviewed.",
            },
            "schema": "proofgraph.historical.trace.v0",
            "schema_status": "provisional",
            "schema_version": 1,
            "source_snapshot": {"head": head, "source_root": declared_root},
            "trust_path": {
                "boundaries": ["Test evidence has not been replayed."],
                "status": "reconstructed_not_replayed",
                "steps": [
                    {
                        "artifact_ids": ["artifact-a"],
                        "claim": "The selected artifact supports the test claim.",
                    }
                ],
            },
        }

    def withholding_document(
        self, directory: Path, *, trace: dict[str, object]
    ) -> dict[str, object]:
        inventory = trace["artifact_inventory"]
        assert isinstance(inventory, dict)
        decisive = inventory["decisive"]
        assert isinstance(decisive, list)
        artifact = decisive[0]
        assert isinstance(artifact, dict)
        source_snapshot = trace["source_snapshot"]
        assert isinstance(source_snapshot, dict)
        return {
            "allowed_knowledge_snapshots": {
                "chronological_cutoff": None,
                "snapshots": [],
                "status": "unresolved",
                "unresolved_reason": "The cutoff and snapshot are not frozen.",
            },
            "benchmark_id": trace["benchmark_id"],
            "budgets": {
                "resource_limits": None,
                "status": "unresolved",
                "trial_count": None,
                "unresolved_reason": "The replay budget is not frozen.",
            },
            "candidate_sets": [
                {
                    "artifacts": [
                        {
                            key: artifact[key]
                            for key in ("id", "path", "sha256")
                        }
                    ],
                    "id": "candidate-a",
                    "proposed_action": "withhold",
                    "rationale": "The artifact reveals the result.",
                }
            ],
            "draft_status": {
                "complete": False,
                "frozen": False,
                "status": "draft_not_frozen",
            },
            "freeze_checklist": ["Resolve every provisional replay field."],
            "known_gaps": ["The test manifest is not complete."],
            "parameter_sets": {
                "sets": [],
                "status": "unresolved",
                "unresolved_reason": "The parameter sets are not frozen.",
            },
            "policy_intent": "Prevent test solution leakage.",
            "schema": "proofgraph.historical.withholding_manifest.v0",
            "schema_status": "provisional",
            "schema_version": 1,
            "source_snapshot": dict(source_snapshot),
            "success_thresholds": {
                "primary_metric": None,
                "replication_rule": None,
                "status": "unresolved",
                "threshold": None,
                "unresolved_reason": "Success thresholds are not frozen.",
            },
            "trace_reference": "trace.json",
        }

    def write_document(
        self,
        directory: Path,
        *,
        filename: str = "trace.json",
        document: dict[str, object] | None = None,
    ) -> Path:
        directory.mkdir(parents=True, exist_ok=True)
        if document is None:
            document = self.trace_document(directory)
        path = directory / filename
        path.write_bytes(canonical_json_bytes(document))
        return path

    def write_pair(self, directory: Path) -> tuple[Path, Path]:
        trace = self.trace_document(directory)
        trace_path = self.write_document(directory, document=trace)
        manifest_path = self.write_document(
            directory,
            filename="withholding_manifest.draft.json",
            document=self.withholding_document(directory, trace=trace),
        )
        return trace_path, manifest_path

    def initialize_git_source(self, root: Path, payload: bytes) -> str:
        root.mkdir(parents=True)
        (root / "source.txt").write_bytes(payload)
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        subprocess.run(["git", "-C", str(root), "add", "source.txt"], check=True)
        subprocess.run(
            [
                "git",
                "-C",
                str(root),
                "-c",
                "user.name=ProofGraph Test",
                "-c",
                "user.email=proofgraph@example.invalid",
                "commit",
                "-qm",
                "test snapshot",
            ],
            check=True,
        )
        return subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

    def run_historical_fragment(
        self, root: Path, *arguments: str
    ) -> subprocess.CompletedProcess[str]:
        return self.run_cli(
            "historical", "check", str(root), *arguments, "--allow-fragments"
        )

    def test_duplicate_keys_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "trace.json").write_text(
                '{"schema_version":1,"schema_version":1,"benchmark_id":"b"}'
            )
            completed = self.run_historical_fragment(root)
            self.assertEqual(completed.returncode, 3)
            self.assertIn("duplicate JSON object key", completed.stderr)

    def test_draft_manifest_must_remain_unfrozen(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, manifest_path = self.write_pair(root)
            document = json.loads(manifest_path.read_text())
            document["draft_status"]["frozen"] = True
            manifest_path.write_bytes(canonical_json_bytes(document))
            completed = self.run_cli("historical", "check", str(root))
            self.assertEqual(completed.returncode, 3)
            self.assertIn("frozen=false", completed.stderr)

    def test_collection_pairing_and_status_aliases_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.write_document(root)
            default = self.run_cli("historical", "check", str(root))
            self.assertEqual(default.returncode, 3)
            self.assertIn("exactly one trace and one withholding manifest", default.stderr)
            fragment = self.run_historical_fragment(root)
            self.assertEqual(fragment.returncode, 0, fragment.stderr)

        for key in (
            "complete",
            "phase0_complete",
            "frozen",
            "withholding_manifests_frozen",
            "status",
        ):
            with self.subTest(key=key), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                document = self.trace_document(root)
                document[key] = False
                self.write_document(root, document=document)
                completed = self.run_historical_fragment(root)
                self.assertEqual(completed.returncode, 3)
                self.assertIn("reserved top-level status key", completed.stderr)

    def test_candidate_actions_scope_rules_and_required_coverage_fail_closed(self) -> None:
        manifest_mutations = (
            lambda value: value["candidate_sets"][0].update(
                {"proposed_action": "release_everything"}
            ),
            lambda value: value["candidate_sets"][0].update(
                {
                    "provisional_scope_rules": [
                        {"source_root": "/tmp", "path": "../escape"}
                    ]
                }
            ),
            lambda value: value["candidate_sets"][0].update(
                {
                    "provisional_scope_rules": [
                        {
                            "source_root": "/tmp",
                            "path": "source.txt",
                            "path_glob": "*.txt",
                        }
                    ]
                }
            ),
            lambda value: value["candidate_sets"][0].update(
                {
                    "provisional_scope_rules": [
                        {"source_root": "relative", "path": "source.txt"}
                    ]
                }
            ),
        )
        for mutate in manifest_mutations:
            with self.subTest(mutation=mutate), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                _, manifest_path = self.write_pair(root)
                manifest = json.loads(manifest_path.read_text())
                mutate(manifest)
                manifest_path.write_bytes(canonical_json_bytes(manifest))
                completed = self.run_cli("historical", "check", str(root))
                self.assertEqual(completed.returncode, 3)

        for inventory, known_later in (
            ("decisive", False),
            ("intermediate", True),
        ):
            with self.subTest(coverage=inventory), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                trace = self.trace_document(root)
                extra = {
                    "bytes": 1,
                    "git_state": "tracked_at_head",
                    "id": "artifact-b",
                    "path": "source-b.txt",
                    "role": "Additional evidence requiring explicit withholding review.",
                    "sha256": sha256_digest(b"b").removeprefix("sha256:"),
                }
                trace["artifact_inventory"][inventory].append(extra)
                if known_later:
                    trace["known_later_refinements"]["items"] = [
                        {"artifact_ids": ["artifact-b"], "id": "later-b"}
                    ]
                self.write_document(root, document=trace)
                self.write_document(
                    root,
                    filename="withholding_manifest.draft.json",
                    document=self.withholding_document(root, trace=trace),
                )
                completed = self.run_cli("historical", "check", str(root))
                self.assertEqual(completed.returncode, 3)
                self.assertIn("lack an explicit candidate-set entry", completed.stderr)

    def test_chronology_requires_artifacts_and_ordered_predecessors(self) -> None:
        mutations = (
            lambda event: event.pop("artifact_ids"),
            lambda event: event.update({"artifact_ids": []}),
            lambda event: event.pop("predecessor_event_ids"),
            lambda event: event.update({"predecessor_event_ids": ["missing"]}),
            lambda event: event.update({"predecessor_event_ids": ["event-a"]}),
        )
        for mutate in mutations:
            with self.subTest(mutation=mutate), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                document = self.trace_document(root)
                mutate(document["chronology"][0])
                self.write_document(root, document=document)
                completed = self.run_historical_fragment(root)
                self.assertEqual(completed.returncode, 3)

    def test_partial_replay_status_requires_recheck_evidence(self) -> None:
        for status in (
            "reconstructed_with_current_workspace_checks_not_clean_replayed",
            "reconstructed_with_executable_replay_lean_not_replayed",
        ):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                document = self.trace_document(root)
                document["trust_path"]["status"] = status
                self.write_document(root, document=document)
                completed = self.run_historical_fragment(root)
                self.assertEqual(completed.returncode, 3)
                self.assertIn("phase0_rechecks must be nonempty", completed.stderr)

    def test_sha_field_forms_are_strict(self) -> None:
        bad_values = (
            ("sha256", "sha256:" + "0" * 64),
            ("sha256", "A" * 64),
            ("subject_digest", "0" * 64),
            ("subject_digest", "sha256:" + "A" * 64),
            ("subject_digests", ["0" * 64]),
        )
        for key, value in bad_values:
            with self.subTest(key=key, value=value), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                document = self.trace_document(root)
                document[key] = value
                self.write_document(root, document=document)
                completed = self.run_historical_fragment(root)
                self.assertEqual(completed.returncode, 3)

    def test_duplicate_artifacts_events_and_unknown_references_are_rejected(self) -> None:
        mutations = (
            lambda document: document["artifact_inventory"]["decisive"].append(
                dict(document["artifact_inventory"]["decisive"][0])
            ),
            lambda document: document["chronology"].append(
                dict(document["chronology"][0])
            ),
            lambda document: document["chronology"][0].update(
                {"artifact_ids": ["missing"]}
            ),
        )
        for mutate in mutations:
            with self.subTest(mutation=mutate), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                path = self.write_document(root)
                document = json.loads(path.read_text())
                mutate(document)
                path.write_bytes(canonical_json_bytes(document))
                completed = self.run_historical_fragment(root)
                self.assertEqual(completed.returncode, 3)

    def test_chronology_requires_exact_evidence_class_and_declared_paths(self) -> None:
        mutations = (
            lambda document: document["chronology"][0].update(
                {"evidence_class": "contemporary"}
            ),
            lambda document: document["chronology"][0].update(
                {"evidence_paths": ["undeclared.txt"]}
            ),
            lambda document: document["chronology"][0].update(
                {"evidence_paths": [".git"]}
            ),
            lambda document: document["chronology"][0].update(
                {"occurred_at": "2026-02-30"}
            ),
        )
        for mutate in mutations:
            with self.subTest(mutation=mutate), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                document = self.trace_document(root)
                mutate(document)
                self.write_document(root, document=document)
                completed = self.run_historical_fragment(root)
                self.assertEqual(completed.returncode, 3)

    def test_failed_artifact_cannot_support_final_trust_path(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            document = self.trace_document(root)
            failed = {
                "bytes": 6,
                "git_state": "tracked_at_head",
                "id": "failed-a",
                "path": "failed.txt",
                "role": "Inconclusive test output.",
                "sha256": sha256_digest(b"failed").removeprefix("sha256:"),
            }
            document["artifact_inventory"]["failed_or_inconclusive"].append(failed)
            document["trust_path"]["steps"][0]["artifact_ids"] = ["failed-a"]
            self.write_document(root, document=document)
            completed = self.run_historical_fragment(root)
            self.assertEqual(completed.returncode, 3)
            self.assertIn("cannot support the final trust path", completed.stderr)

    def test_plan_required_phase0_blocks_are_mandatory(self) -> None:
        trace_fields = (
            "known_later_refinements",
            "planted_false_refinements",
            "leakage_free_snapshots",
        )
        for field in trace_fields:
            with self.subTest(kind="trace", field=field), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                document = self.trace_document(root)
                del document[field]
                self.write_document(root, document=document)
                completed = self.run_historical_fragment(root)
                self.assertEqual(completed.returncode, 3)
                self.assertIn(field, completed.stderr)

        manifest_fields = (
            "parameter_sets",
            "allowed_knowledge_snapshots",
            "budgets",
            "success_thresholds",
        )
        for field in manifest_fields:
            with self.subTest(kind="manifest", field=field), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                trace_path, manifest_path = self.write_pair(root)
                self.assertTrue(trace_path.is_file())
                document = json.loads(manifest_path.read_text())
                del document[field]
                manifest_path.write_bytes(canonical_json_bytes(document))
                completed = self.run_historical_fragment(root)
                self.assertEqual(completed.returncode, 3)
                self.assertIn(field, completed.stderr)

    def test_provisional_v0_cannot_claim_completion_or_resolved_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            document = self.trace_document(root)
            document["phase0_status"]["complete"] = True
            self.write_document(root, document=document)
            completed = self.run_historical_fragment(root)
            self.assertEqual(completed.returncode, 3)
            self.assertIn("complete=false", completed.stderr)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            document = self.trace_document(root)
            document["known_later_refinements"] = {
                "items": [{"artifact_ids": ["artifact-a"], "id": "unreviewed"}],
                "status": "resolved",
                "unresolved_reason": None,
            }
            self.write_document(root, document=document)
            completed = self.run_historical_fragment(root)
            self.assertEqual(completed.returncode, 3)
            self.assertIn("must remain unresolved", completed.stderr)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, manifest_path = self.write_pair(root)
            document = json.loads(manifest_path.read_text())
            document["parameter_sets"] = {
                "sets": [{"id": "unreviewed"}],
                "status": "resolved",
                "unresolved_reason": None,
            }
            manifest_path.write_bytes(canonical_json_bytes(document))
            completed = self.run_cli("historical", "check", str(root))
            self.assertEqual(completed.returncode, 3)
            self.assertIn("must remain unresolved", completed.stderr)

    def test_manifest_is_bound_to_exact_trace_and_artifacts(self) -> None:
        mutations = (
            lambda document: document.update({"trace_reference": "missing.json"}),
            lambda document: document.update({"benchmark_id": "benchmark-b"}),
            lambda document: document["source_snapshot"].update({"head": "f" * 40}),
            lambda document: document["candidate_sets"][0]["artifacts"][0].update(
                {"sha256": "f" * 64}
            ),
        )
        for mutate in mutations:
            with self.subTest(mutation=mutate), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                _, manifest_path = self.write_pair(root)
                document = json.loads(manifest_path.read_text())
                mutate(document)
                manifest_path.write_bytes(canonical_json_bytes(document))
                completed = self.run_historical_fragment(root)
                self.assertEqual(completed.returncode, 3)

    def test_source_path_kinds_are_fail_closed(self) -> None:
        mutations = (
            lambda artifact: artifact.update({"path": "../source.txt"}),
            lambda artifact: artifact.update({"path_kind": "source_relative"}),
            lambda artifact: artifact.update(
                {"path": "source.txt", "path_kind": "absolute_external"}
            ),
        )
        for mutate in mutations:
            with self.subTest(mutation=mutate), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                document = self.trace_document(root)
                mutate(document["artifact_inventory"]["decisive"][0])
                self.write_document(root, document=document)
                completed = self.run_historical_fragment(root)
                self.assertEqual(completed.returncode, 3)

    def test_source_paths_and_bytes_are_checked_only_on_request(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "historical"
            sources = Path(temporary) / "sources"
            head = self.initialize_git_source(sources, b"different")
            document = self.trace_document(
                root, source_root=sources, source_payload=b"source", head=head
            )
            self.write_document(root, document=document)

            unchecked = self.run_historical_fragment(root)
            self.assertEqual(unchecked.returncode, 0, unchecked.stderr)
            checked = self.run_historical_fragment(root, "--recheck-sources")
            self.assertEqual(checked.returncode, 3)
            self.assertIn("source digest mismatch", checked.stderr)

            (sources / "source.txt").write_bytes(b"source")
            valid = self.run_historical_fragment(root, "--recheck-sources")
            self.assertEqual(valid.returncode, 0, valid.stderr)
            result = self.assert_canonical_stdout(valid)
            self.assertTrue(result["rechecked_sources"])
            self.assertEqual(result["source_count"], 1)
            self.assertEqual(result["git_check_count"], 1)

    def test_source_recheck_enforces_declared_byte_length(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "historical"
            sources = Path(temporary) / "sources"
            head = self.initialize_git_source(sources, b"source")
            document = self.trace_document(root, source_root=sources, head=head)
            document["artifact_inventory"]["decisive"][0]["bytes"] = 999
            self.write_document(root, document=document)

            unchecked = self.run_historical_fragment(root)
            self.assertEqual(unchecked.returncode, 0, unchecked.stderr)
            checked = self.run_historical_fragment(root, "--recheck-sources")
            self.assertEqual(checked.returncode, 3)
            self.assertIn("byte length mismatch", checked.stderr)

    def test_duplicate_source_declaration_cannot_bypass_byte_length(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "historical"
            sources = Path(temporary) / "sources"
            head = self.initialize_git_source(sources, b"source")
            document = self.trace_document(root, source_root=sources, head=head)
            document["source_snapshot"]["duplicate_evidence"] = {
                "bytes": 999,
                "path": "source.txt",
                "sha256": sha256_digest(b"source").removeprefix("sha256:"),
            }
            self.write_document(root, document=document)
            checked = self.run_historical_fragment(root, "--recheck-sources")
            self.assertEqual(checked.returncode, 3)
            self.assertIn("byte length mismatch", checked.stderr)

    def test_git_snapshot_head_status_patch_and_head_blob_are_rechecked(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "historical"
            sources = Path(temporary) / "sources"
            original = b"original\n"
            observed = b"changed\n"
            head = self.initialize_git_source(sources, original)
            (sources / "source.txt").write_bytes(observed)
            status_bytes = subprocess.run(
                [
                    "git",
                    "-C",
                    str(sources),
                    "status",
                    "--porcelain=v1",
                    "--untracked-files=all",
                ],
                check=True,
                capture_output=True,
            ).stdout
            patch_bytes = subprocess.run(
                ["git", "-C", str(sources), "diff", "--binary", "HEAD"],
                check=True,
                capture_output=True,
            ).stdout
            document = self.trace_document(
                root,
                source_root=sources,
                source_payload=observed,
                head=head,
            )
            document["source_snapshot"]["git"] = {"commit_count_observed": 1}
            document["source_snapshot"]["working_tree"] = {
                "status_porcelain_v1_lines": status_bytes.decode("utf-8").splitlines(),
                "status_porcelain_v1_sha256": sha256_digest(status_bytes).removeprefix(
                    "sha256:"
                ),
                "tracked_patch": {
                    "changed_paths": [
                        {
                            "head_bytes": len(original),
                            "head_sha256": sha256_digest(original).removeprefix(
                                "sha256:"
                            ),
                            "observed_bytes": len(observed),
                            "observed_sha256": sha256_digest(observed).removeprefix(
                                "sha256:"
                            ),
                            "path": "source.txt",
                        }
                    ],
                    "sha256": sha256_digest(patch_bytes).removeprefix("sha256:"),
                },
            }
            path = self.write_document(root, document=document)

            valid = self.run_historical_fragment(root, "--recheck-sources")
            self.assertEqual(valid.returncode, 0, valid.stderr)
            result = self.assert_canonical_stdout(valid)
            self.assertEqual(result["git_check_count"], 5)
            self.assertEqual(result["source_count"], 1)

            mutations = (
                lambda value: value["source_snapshot"]["working_tree"].update(
                    {"status_porcelain_v1_sha256": "0" * 64}
                ),
                lambda value: value["source_snapshot"]["working_tree"][
                    "tracked_patch"
                ].update({"sha256": "0" * 64}),
                lambda value: value["source_snapshot"]["working_tree"][
                    "tracked_patch"
                ]["changed_paths"][0].update({"head_sha256": "0" * 64}),
                lambda value: value["source_snapshot"].update({"head": "f" * 40}),
                lambda value: value["source_snapshot"]["git"].update(
                    {"commit_count_observed": 2}
                ),
            )
            pristine = json.loads(path.read_text())
            for mutate in mutations:
                with self.subTest(mutation=mutate):
                    changed = json.loads(json.dumps(pristine))
                    mutate(changed)
                    path.write_bytes(canonical_json_bytes(changed))
                    checked = self.run_historical_fragment(
                        root, "--recheck-sources"
                    )
                    self.assertEqual(checked.returncode, 3)

    def test_outer_git_metadata_and_complete_head_inventory_are_rechecked(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "historical"
            sources = Path(temporary) / "sources"
            payload = b"source"
            head = self.initialize_git_source(sources, payload)
            raw_tree = subprocess.run(
                [
                    "git",
                    "-C",
                    str(sources),
                    "ls-tree",
                    "-r",
                    "-z",
                    "--full-tree",
                    "HEAD",
                ],
                check=True,
                capture_output=True,
            ).stdout
            metadata = subprocess.run(
                [
                    "git",
                    "-C",
                    str(sources),
                    "show",
                    "-s",
                    "--format=%s%x00%aI%x00%cI%x00%T",
                    "HEAD",
                ],
                check=True,
                capture_output=True,
            ).stdout.rstrip(b"\n").split(b"\x00")
            subject, author_time, commit_time, tree = [
                item.decode("utf-8") for item in metadata
            ]
            payload_digest = sha256_digest(payload).removeprefix("sha256:")
            entries = [
                {"bytes": len(payload), "path": "source.txt", "sha256": payload_digest}
            ]
            document = self.trace_document(
                root, source_root=sources, source_payload=payload, head=head
            )
            document["source_snapshot"].update(
                {
                    "git": {
                        "commit_count_observed": 1,
                        "head": head,
                        "head_author_time": author_time,
                        "head_commit_time": commit_time,
                        "head_subject": subject,
                        "head_tree": tree,
                        "tracked_file_count": 1,
                    },
                    "tracked_head_files": [
                        {
                            "bytes": len(payload),
                            "head_sha256": payload_digest,
                            "path": "source.txt",
                        }
                    ],
                    "tracked_head_inventory": {
                        "bytes": len(payload),
                        "content_manifest_algorithm": "canonical JSON test inventory",
                        "content_manifest_sha256": sha256_digest(
                            canonical_json_bytes(entries)
                        ).removeprefix("sha256:"),
                        "file_count": 1,
                        "git_ls_tree_algorithm": "raw git ls-tree -r -z --full-tree HEAD",
                        "git_ls_tree_sha256": sha256_digest(raw_tree).removeprefix(
                            "sha256:"
                        ),
                        "git_tree_object": tree,
                        "inventory_status": "complete_for_outer_head",
                        "path_classification": {"test": 1},
                    },
                }
            )
            document["chronology"][0].update(
                {
                    "date_precision": "second",
                    "evidence_paths": [".git"],
                    "git_commit": head,
                    "occurred_at": commit_time,
                }
            )
            path = self.write_document(root, document=document)

            valid = self.run_historical_fragment(root, "--recheck-sources")
            self.assertEqual(valid.returncode, 0, valid.stderr)
            result = self.assert_canonical_stdout(valid)
            self.assertEqual(result["git_check_count"], 5)

            pristine = json.loads(path.read_text())

            wrong_files = json.loads(json.dumps(pristine))
            wrong_files["source_snapshot"]["tracked_head_files"][0][
                "head_sha256"
            ] = "f" * 64
            wrong_entries = [
                {
                    "bytes": len(payload),
                    "path": "source.txt",
                    "sha256": "f" * 64,
                }
            ]
            wrong_files["source_snapshot"]["tracked_head_inventory"][
                "content_manifest_sha256"
            ] = sha256_digest(canonical_json_bytes(wrong_entries)).removeprefix(
                "sha256:"
            )
            path.write_bytes(canonical_json_bytes(wrong_files))
            rejected = self.run_historical_fragment(root, "--recheck-sources")
            self.assertEqual(rejected.returncode, 3)
            self.assertIn("tracked_head_files do not match HEAD", rejected.stderr)

            for field, value in (
                ("git_ls_tree_sha256", "f" * 64),
                ("git_tree_object", "f" * 40),
            ):
                with self.subTest(field=field):
                    changed = json.loads(json.dumps(pristine))
                    changed["source_snapshot"]["tracked_head_inventory"][field] = value
                    path.write_bytes(canonical_json_bytes(changed))
                    rejected = self.run_historical_fragment(
                        root, "--recheck-sources"
                    )
                    self.assertEqual(rejected.returncode, 3)
                    self.assertIn(field, rejected.stderr)

            wrong_subject = json.loads(json.dumps(pristine))
            wrong_subject["source_snapshot"]["git"]["head_subject"] = "invented"
            path.write_bytes(canonical_json_bytes(wrong_subject))
            rejected = self.run_historical_fragment(root, "--recheck-sources")
            self.assertEqual(rejected.returncode, 3)
            self.assertIn("head_subject mismatch", rejected.stderr)

            wrong_event_time = json.loads(json.dumps(pristine))
            wrong_event_time["chronology"][0]["occurred_at"] = (
                "2000-01-01T00:00:00+00:00"
            )
            path.write_bytes(canonical_json_bytes(wrong_event_time))
            rejected = self.run_historical_fragment(root)
            self.assertEqual(rejected.returncode, 3)
            self.assertIn("matching declared Git metadata", rejected.stderr)

    def test_external_git_chronology_is_bound_to_exact_nested_history(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "historical"
            sources = Path(temporary) / "sources"
            outer_head = self.initialize_git_source(sources, b"source")
            external = sources / "nested"
            external_head = self.initialize_git_source(external, b"external")
            external_commit_time = subprocess.run(
                ["git", "-C", str(external), "show", "-s", "--format=%cI", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            document = self.trace_document(
                root, source_root=sources, head=outer_head
            )
            document["source_snapshot"]["ignored_external_clone"] = {
                "commit_count_observed": 1,
                "commit_history": [
                    {
                        "commit": external_head,
                        "committed_at": external_commit_time,
                        "subject": "test snapshot",
                    }
                ],
                "content_manifest_algorithm": "canonical test inventory",
                "content_manifest_sha256": sha256_digest(
                    canonical_json_bytes(
                        [
                            {
                                "bytes": len(b"external"),
                                "path": "source.txt",
                                "sha256": sha256_digest(b"external").removeprefix(
                                    "sha256:"
                                ),
                            }
                        ]
                    )
                ).removeprefix("sha256:"),
                "git_ls_tree_sha256": sha256_digest(
                    subprocess.run(
                        [
                            "git",
                            "-C",
                            str(external),
                            "ls-tree",
                            "-r",
                            "-z",
                            "--full-tree",
                            "HEAD",
                        ],
                        check=True,
                        capture_output=True,
                    ).stdout
                ).removeprefix("sha256:"),
                "git_tree_object": subprocess.run(
                    ["git", "-C", str(external), "rev-parse", "HEAD^{tree}"],
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout.strip(),
                "head": external_head,
                "outer_git_state": "test external repository",
                "remote_fetch": "https://example.invalid/test.git",
                "source_root": str(external),
                "tracked_bytes": len(b"external"),
                "tracked_file_count": 1,
                "working_tree_status": "test status not independently bound",
            }
            document["artifact_inventory"]["intermediate"].append(
                {
                    "bytes": len(b"external"),
                    "git_state": (
                        "tracked_at_ignored_external_clone_head_" + external_head
                    ),
                    "id": "external-artifact",
                    "path": "nested/source.txt",
                    "role": "Nested test repository evidence.",
                    "sha256": sha256_digest(b"external").removeprefix("sha256:"),
                }
            )
            document["chronology"][0]["artifact_ids"].append("external-artifact")
            document["chronology"][0]["external_git_commit"] = external_head
            document["chronology"][0]["date_precision"] = "second"
            document["chronology"][0]["occurred_at"] = external_commit_time
            path = self.write_document(root, document=document)

            valid = self.run_historical_fragment(root, "--recheck-sources")
            self.assertEqual(valid.returncode, 0, valid.stderr)
            result = self.assert_canonical_stdout(valid)
            self.assertEqual(result["git_check_count"], 5)

            missing_field = json.loads(json.dumps(document))
            del missing_field["source_snapshot"]["ignored_external_clone"][
                "content_manifest_sha256"
            ]
            path.write_bytes(canonical_json_bytes(missing_field))
            rejected = self.run_historical_fragment(root, "--recheck-sources")
            self.assertEqual(rejected.returncode, 3)
            self.assertNotIn("Traceback", rejected.stderr)
            self.assertIn("exact v0 external snapshot fields", rejected.stderr)

            wrong_subject = json.loads(json.dumps(document))
            wrong_subject["source_snapshot"]["ignored_external_clone"][
                "commit_history"
            ][0]["subject"] = "invented subject"
            path.write_bytes(canonical_json_bytes(wrong_subject))
            rejected = self.run_historical_fragment(root, "--recheck-sources")
            self.assertEqual(rejected.returncode, 3)
            self.assertIn("timestamp or subject mismatch", rejected.stderr)

            wrong_time = json.loads(json.dumps(document))
            wrong_time["source_snapshot"]["ignored_external_clone"][
                "commit_history"
            ][0]["committed_at"] = "2000-01-01T00:00:00+00:00"
            wrong_time["chronology"][0]["occurred_at"] = (
                "2000-01-01T00:00:00+00:00"
            )
            path.write_bytes(canonical_json_bytes(wrong_time))
            rejected = self.run_historical_fragment(root, "--recheck-sources")
            self.assertEqual(rejected.returncode, 3)
            self.assertIn("timestamp or subject mismatch", rejected.stderr)

            wrong_tree_digest = json.loads(json.dumps(document))
            wrong_tree_digest["source_snapshot"]["ignored_external_clone"][
                "git_ls_tree_sha256"
            ] = "f" * 64
            path.write_bytes(canonical_json_bytes(wrong_tree_digest))
            rejected = self.run_historical_fragment(root, "--recheck-sources")
            self.assertEqual(rejected.returncode, 3)
            self.assertIn("git_ls_tree_sha256 mismatch", rejected.stderr)

            malformed = json.loads(path.read_text())
            malformed["chronology"][0]["external_git_commit"] = "A" * 40
            path.write_bytes(canonical_json_bytes(malformed))
            rejected = self.run_historical_fragment(root)
            self.assertEqual(rejected.returncode, 3)
            self.assertIn("external_git_commit is invalid", rejected.stderr)

            incomplete = json.loads(canonical_json_bytes(document))
            external_snapshot = incomplete["source_snapshot"][
                "ignored_external_clone"
            ]
            external_snapshot["commit_history"].insert(
                0,
                {
                    "commit": "f" * 40,
                    "committed_at": "2026-08-10T00:00:00Z",
                    "subject": "invented earlier history",
                },
            )
            external_snapshot["commit_count_observed"] = 2
            path.write_bytes(canonical_json_bytes(incomplete))
            rejected = self.run_historical_fragment(root, "--recheck-sources")
            self.assertEqual(rejected.returncode, 3)
            self.assertIn("commit count mismatch", rejected.stderr)

    def test_source_recheck_hashes_large_files_without_loading_them_whole(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "historical"
            sources = Path(temporary) / "sources"
            payload = b"0123456789abcdef" * (128 * 1024)
            head = self.initialize_git_source(sources, payload)
            document = self.trace_document(
                root,
                source_root=sources,
                source_payload=payload,
                head=head,
            )
            self.write_document(root, document=document)
            checked = self.run_historical_fragment(root, "--recheck-sources")
            self.assertEqual(checked.returncode, 0, checked.stderr)
            result = self.assert_canonical_stdout(checked)
            self.assertEqual(result["source_byte_count"], len(payload))


if __name__ == "__main__":
    unittest.main()
