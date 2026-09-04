from __future__ import annotations

from contextlib import closing, ExitStack
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research import single_vm_launch as launch_module
from proofgraph_research import distributed_archive as archive_module
from proofgraph_research.distributed_archive import (
    ARCHIVE_MANIFEST_FILENAME,
    CampaignArchiveManifest,
    DistributedArchiveConflictError,
    DistributedArchiveIntegrityError,
    GitRepositoryIdentity,
    capture_git_identity,
    create_campaign_archive,
    restore_campaign_archive,
    verify_campaign_archive,
)
from proofgraph_research.distributed_static import (
    StaticCoordinatorEndpoint,
    StaticDistributedTopology,
    StaticWorkerEnrollment,
)
from proofgraph_research.single_vm_launch import (
    PINNED_COORDINATOR_PORT,
    PINNED_REQUIRED_BINARIES,
    PINNED_WORKER_COUNT,
    PinnedSingleVMLaunchManifest,
    PinnedSingleVMPathLayout,
    worker_principal_id,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class DistributedCampaignArchiveTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.runs_root = self.root / "runs"
        self.repository_root = self.root / "repository"
        self.auth_file = self.root / "owner-auth" / "auth.json"
        self.runs_root.mkdir()
        self.repository_root.mkdir()
        self.auth_file.parent.mkdir()
        self.auth_file.write_text('{"token":"EXTERNAL-MODEL-SECRET"}', encoding="utf-8")

        self.patches = ExitStack()
        self.addCleanup(self.patches.close)
        self.patches.enter_context(
            mock.patch.object(launch_module, "PINNED_RUNS_ROOT", self.runs_root)
        )
        self.patches.enter_context(
            mock.patch.object(
                launch_module,
                "PINNED_REPOSITORY_ROOT",
                self.repository_root,
            )
        )
        self.patches.enter_context(
            mock.patch.object(launch_module, "PINNED_CODEX_AUTH_FILE", self.auth_file)
        )

        self.run_id = "archive-unit-campaign"
        self.paths = PinnedSingleVMPathLayout(run_id=self.run_id)
        self.run_root = self.paths.run_root
        self.run_root.mkdir(parents=True)
        self.campaigns = tuple(sorted((digest("campaign-a"), digest("campaign-b"))))
        self.routes = ((digest("worker"), digest("checker")),)
        self.topology = self._topology()
        self.launch = self._launch_manifest()

        self.connections: list[sqlite3.Connection] = []
        self.addCleanup(self._close_connections)
        self._live_database(
            self.paths.authority_ledger_path,
            table="journal_rows",
            value="authority-before-online-backup",
        )
        self._live_database(
            self.paths.broker_database_path,
            table="broker_rows",
            value="broker-before-online-backup",
        )
        self._live_database(
            self.paths.observation_index_path,
            table="observer_rows",
            value="observer-optional-sidecar",
        )

        self.store = FilesystemContentAddressedStore(self.paths.authority_store_root)
        self.ordinary_id = self.store.put(b"ordinary-campaign-artifact")
        self.quarantine_id = self.store.put_quarantined(
            b"checked-but-not-yet-authoritative"
        )

        self.paths.launch_manifest_path.write_bytes(self.launch.to_bytes())
        self.paths.topology_path.write_bytes(self.topology.to_bytes())
        self.paths.secrets_root.mkdir(parents=True)
        self.paths.tls_root.mkdir(parents=True)
        self.secret = b"TOP-SECRET-BEARER-AND-PRIVATE-KEY-MATERIAL"
        self.paths.runtime_secrets_path.write_bytes(self.secret)
        self.paths.ca_private_key_path.write_bytes(self.secret + b"-ca")
        self.paths.server_private_key_path.write_bytes(self.secret + b"-server")
        self.paths.worker_spool_root(0).mkdir(parents=True)
        (self.paths.worker_spool_root(0) / "private-outbox.json").write_bytes(
            self.secret + b"-outbox"
        )

        self.git_identity = GitRepositoryIdentity(commit="a" * 40, tree="b" * 40)

    def _close_connections(self) -> None:
        for connection in self.connections:
            connection.close()
        self.connections.clear()

    def _live_database(self, path: Path, *, table: str, value: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(path)
        connection.execute("PRAGMA journal_mode = WAL")
        connection.execute("PRAGMA wal_autocheckpoint = 0")
        connection.execute(
            f"CREATE TABLE {table} (ordinal INTEGER PRIMARY KEY, value TEXT NOT NULL)"
        )
        connection.execute(f"INSERT INTO {table}(value) VALUES (?)", (value,))
        connection.commit()
        self.connections.append(connection)

    def _topology(self) -> StaticDistributedTopology:
        assignments = tuple(self.routes for _slot in range(PINNED_WORKER_COUNT))
        return StaticDistributedTopology(
            coordinator=StaticCoordinatorEndpoint(
                coordinator_id="proofgraph-coordinator",
                base_url=f"https://127.0.0.1:{PINNED_COORDINATOR_PORT}",
                coordinator_identity_digest=digest("coordinator"),
                server_certificate_digest=digest("server-certificate"),
            ),
            broker_backend_identity_digest=digest("broker-backend"),
            object_service_identity_digest=digest("object-service"),
            campaign_digests=self.campaigns,
            workers=tuple(
                StaticWorkerEnrollment(
                    principal_id=worker_principal_id(slot),
                    bootstrap_manifest_digest=digest("bootstrap"),
                    client_certificate_digest=digest(f"worker-certificate-{slot}"),
                    capabilities=assignments[slot],
                )
                for slot in range(PINNED_WORKER_COUNT)
            ),
        )

    def _launch_manifest(self) -> PinnedSingleVMLaunchManifest:
        assignments = tuple(self.routes for _slot in range(PINNED_WORKER_COUNT))
        return PinnedSingleVMLaunchManifest(
            run_id=self.run_id,
            topology_digest=self.topology.topology_digest,
            coordinator_identity_digest=digest("coordinator"),
            bootstrap_manifest_digest=digest("bootstrap"),
            campaign_digests=self.campaigns,
            route_inventory=self.routes,
            worker_route_assignments=assignments,
            binary_bindings=tuple(
                (name, f"/opt/proofgraph/bin/{name}")
                for name in PINNED_REQUIRED_BINARIES
            ),
            paths=self.paths,
        )

    def _archive(self, name: str = "archive") -> Path:
        destination = self.root / name
        result = create_campaign_archive(
            self.run_root,
            destination,
            git_identity=self.git_identity,
        )
        self.assertEqual(result, verify_campaign_archive(destination))
        return destination

    def test_online_snapshot_restores_and_reopens_exact_sqlite_and_cas(self) -> None:
        archive = self._archive()
        manifest_payload = (archive / ARCHIVE_MANIFEST_FILENAME).read_bytes()
        manifest = CampaignArchiveManifest.from_bytes(manifest_payload)
        self.assertEqual(manifest.to_bytes(), manifest_payload)
        self.assertEqual(manifest.campaign_digests, self.campaigns)
        self.assertEqual(manifest.git_identity, self.git_identity)
        self.assertEqual(
            tuple(
                item.role
                for item in manifest.files
                if item.role.startswith("sqlite-")
            ),
            (
                "sqlite-authority-ledger",
                "sqlite-broker-control",
                "sqlite-observation-index",
            ),
        )

        restored = self.root / "restored"
        report = restore_campaign_archive(archive, restored)
        self.assertEqual(report.manifest_digest, manifest.manifest_digest)
        self.assertEqual(
            report.database_roles,
            ("authority-ledger", "broker-control", "observation-index"),
        )
        self.assertEqual(report.ordinary_content_ids, (self.ordinary_id,))
        self.assertEqual(report.quarantined_content_ids, (self.quarantine_id,))
        with closing(
            sqlite3.connect(restored / "sqlite" / "authority-ledger.sqlite3")
        ) as db:
            self.assertEqual(
                db.execute("SELECT value FROM journal_rows").fetchone()[0],
                "authority-before-online-backup",
            )
        with closing(
            sqlite3.connect(restored / "sqlite" / "broker-control.sqlite3")
        ) as db:
            self.assertEqual(
                db.execute("SELECT value FROM broker_rows").fetchone()[0],
                "broker-before-online-backup",
            )
        reopened_store = FilesystemContentAddressedStore(restored / "cas")
        self.assertEqual(reopened_store.get(self.ordinary_id), b"ordinary-campaign-artifact")
        self.assertEqual(
            reopened_store.get_quarantined(self.quarantine_id),
            b"checked-but-not-yet-authoritative",
        )

    def test_archive_surface_structurally_excludes_secrets_auth_keys_and_spools(self) -> None:
        archive = self._archive()
        relative_files = tuple(
            path.relative_to(archive).as_posix()
            for path in archive.rglob("*")
            if path.is_file()
        )
        self.assertFalse(any("secret" in path for path in relative_files))
        self.assertFalse(any("private" in path for path in relative_files))
        self.assertFalse(any("spool" in path for path in relative_files))
        self.assertFalse(any(path.endswith(".key") for path in relative_files))
        for path in archive.rglob("*"):
            if path.is_file():
                self.assertNotIn(self.secret, path.read_bytes())
                self.assertNotIn(b"EXTERNAL-MODEL-SECRET", path.read_bytes())
        roles = {item.role for item in verify_campaign_archive(archive).files}
        self.assertEqual(
            {role for role in roles if role.startswith("public-")},
            {"public-launch-manifest", "public-topology"},
        )

    def test_tamper_unmanifested_file_and_noncanonical_manifest_fail_closed(self) -> None:
        archive = self._archive("tamper-archive")
        cas_record = next(
            item
            for item in verify_campaign_archive(archive).files
            if item.role == "cas-ordinary"
        )
        with (archive / cas_record.path).open("ab") as stream:
            stream.write(b"tamper")
        with self.assertRaises(DistributedArchiveIntegrityError):
            verify_campaign_archive(archive)

        clean = self._archive("extra-archive")
        (clean / "secrets").mkdir()
        (clean / "secrets" / "stolen.key").write_bytes(b"secret")
        with self.assertRaises(DistributedArchiveIntegrityError):
            verify_campaign_archive(clean)

        noncanonical = self._archive("manifest-archive")
        manifest_path = noncanonical / ARCHIVE_MANIFEST_FILENAME
        decoded = json.loads(manifest_path.read_bytes())
        manifest_path.write_bytes(json.dumps(decoded, indent=2).encode("utf-8"))
        with self.assertRaises(DistributedArchiveIntegrityError):
            verify_campaign_archive(noncanonical)

        anchored = self._archive("anchored-manifest-archive")
        anchored_path = anchored / ARCHIVE_MANIFEST_FILENAME
        anchored_manifest = verify_campaign_archive(anchored)
        rewritten = json.loads(anchored_path.read_bytes())
        rewritten["git_identity"]["commit"] = "c" * 40
        anchored_path.write_bytes(canonical_json_bytes(rewritten))
        with self.assertRaises(DistributedArchiveIntegrityError):
            verify_campaign_archive(
                anchored,
                expected_manifest_digest=anchored_manifest.manifest_digest,
            )

    def test_manifest_path_escape_and_archive_symlink_fail_before_access(self) -> None:
        archive = self._archive("path-archive")
        manifest_path = archive / ARCHIVE_MANIFEST_FILENAME
        decoded = json.loads(manifest_path.read_bytes())
        decoded["files"][0]["path"] = "../outside.sqlite3"
        manifest_path.write_bytes(canonical_json_bytes(decoded))
        with self.assertRaises(DistributedArchiveIntegrityError):
            verify_campaign_archive(archive)

        linked = self._archive("linked-archive")
        topology = linked / "public" / "topology.json"
        topology.unlink()
        topology.symlink_to(self.paths.topology_path)
        with self.assertRaises(DistributedArchiveIntegrityError):
            verify_campaign_archive(linked)

        hardlinked = self._archive("hardlinked-archive")
        hardlinked_topology = hardlinked / "public" / "topology.json"
        hardlinked_topology.unlink()
        os.link(self.paths.topology_path, hardlinked_topology)
        with self.assertRaises(DistributedArchiveIntegrityError):
            verify_campaign_archive(hardlinked)

    def test_source_symlinks_and_corrupt_sqlite_fail_closed(self) -> None:
        run_alias = self.root / "run-root-symlink"
        run_alias.symlink_to(self.run_root, target_is_directory=True)
        with self.assertRaises(DistributedArchiveIntegrityError):
            create_campaign_archive(
                run_alias,
                self.root / "aliased-run-archive",
                git_identity=self.git_identity,
            )

        hexadecimal = self.ordinary_id.removeprefix("sha256:")
        blob = (
            self.paths.authority_store_root
            / "v1"
            / "objects"
            / "sha256"
            / hexadecimal[:2]
            / hexadecimal[2:]
        )
        outside = self.root / "outside-object"
        outside.write_bytes(b"ordinary-campaign-artifact")
        blob.unlink()
        blob.symlink_to(outside)
        with self.assertRaises(DistributedArchiveIntegrityError):
            create_campaign_archive(
                self.run_root,
                self.root / "linked-source-archive",
                git_identity=self.git_identity,
            )

        # Restore the CAS object, then make one required database non-SQLite.
        blob.unlink()
        blob.write_bytes(b"ordinary-campaign-artifact")
        self._close_connections()
        self.paths.broker_database_path.write_bytes(b"not a SQLite database")
        with self.assertRaises(DistributedArchiveIntegrityError):
            create_campaign_archive(
                self.run_root,
                self.root / "corrupt-db-archive",
                git_identity=self.git_identity,
            )

    def test_cas_growth_during_snapshot_fails_instead_of_publishing_partial_inventory(
        self,
    ) -> None:
        original_copy = archive_module._copy_hashed_regular
        injected = False

        def copy_then_publish(source: Path, destination: Path, label: str):
            nonlocal injected
            result = original_copy(source, destination, label)
            if label.startswith("CAS object ") and not injected:
                injected = True
                self.store.put(b"concurrently-published-CAS-object")
            return result

        destination = self.root / "changing-cas-archive"
        with mock.patch.object(
            archive_module,
            "_copy_hashed_regular",
            side_effect=copy_then_publish,
        ):
            with self.assertRaises(DistributedArchiveIntegrityError):
                create_campaign_archive(
                    self.run_root,
                    destination,
                    git_identity=self.git_identity,
                )
        self.assertFalse(destination.exists())

    def test_restore_requires_new_disjoint_root(self) -> None:
        archive = self._archive("restore-safety-archive")
        existing = self.root / "existing-restore"
        existing.mkdir()
        with self.assertRaises(DistributedArchiveConflictError):
            restore_campaign_archive(archive, existing)
        with self.assertRaises(DistributedArchiveIntegrityError):
            restore_campaign_archive(archive, archive / "nested-restore")


class GitRepositoryIdentityTests(unittest.TestCase):
    def test_capture_requires_clean_checkout_and_binds_commit_and_tree(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            subprocess.run(("git", "init", "-q", root.as_posix()), check=True)
            subprocess.run(
                ("git", "-C", root.as_posix(), "config", "user.email", "archive@example.test"),
                check=True,
            )
            subprocess.run(
                ("git", "-C", root.as_posix(), "config", "user.name", "Archive Test"),
                check=True,
            )
            (root / "tracked.txt").write_text("tracked\n", encoding="utf-8")
            subprocess.run(("git", "-C", root.as_posix(), "add", "tracked.txt"), check=True)
            subprocess.run(
                ("git", "-C", root.as_posix(), "commit", "-q", "-m", "fixture"),
                check=True,
            )
            identity = capture_git_identity(root)
            self.assertRegex(identity.commit, r"\A[0-9a-f]{40}\Z")
            self.assertRegex(identity.tree, r"\A[0-9a-f]{40}\Z")
            self.assertEqual(GitRepositoryIdentity.from_dict(identity.to_dict()), identity)

            (root / "untracked.txt").write_text("dirty\n", encoding="utf-8")
            with self.assertRaises(DistributedArchiveIntegrityError):
                capture_git_identity(root)


if __name__ == "__main__":
    unittest.main()
