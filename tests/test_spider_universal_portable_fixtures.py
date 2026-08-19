from __future__ import annotations

import json
from pathlib import Path, PurePosixPath
import tempfile
import unittest

from tools.bootstrap_spider_universal_fixtures import (
    ELEVENTH_ARCHIVE_FILE_COUNT,
    ELEVENTH_ARCHIVE_MEMBER_COUNT,
    ELEVENTH_CAS_OBJECT_COUNT,
    ELEVENTH_SNAPSHOT_DIGEST,
    ELEVENTH_SNAPSHOT_RELATIVE,
    EXPECTED_FIXTURE_FILE_COUNT,
    EXPECTED_STAGED_FILE_COUNT,
    FIXTURE_ROOT,
    MANIFEST_PATH,
    ROUND_RUNNERS,
    SHAN_ZHONG_PDF,
    PDFTOTEXT_PATH,
    WORKSPACE_ARCHIVE_RELATIVE,
    FixtureBootstrapError,
    _canonical_json_bytes,
    _canonical_tar_member_path,
    _sha256,
    extract_and_verify_eleventh_workspace,
    generate_fixture_manifest,
    load_and_verify_fixture_manifest,
    read_and_verify_eleventh_archive,
    round12_external_inputs_available,
    stage_fixture_sources,
    verify_external_input,
    verify_pdftotext_derivation,
)
import tarfile


class UniversalSpiderPortableFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest = load_and_verify_fixture_manifest()
        cls.archive_entry = cls.manifest.by_path[WORKSPACE_ARCHIVE_RELATIVE]
        cls.archive = read_and_verify_eleventh_archive(
            FIXTURE_ROOT / WORKSPACE_ARCHIVE_RELATIVE.as_posix(),
            expected=cls.archive_entry,
        )

    def test_manifest_is_canonical_complete_and_authority_inert(self) -> None:
        payload = MANIFEST_PATH.read_bytes()
        decoded = json.loads(payload)
        self.assertEqual(payload, _canonical_json_bytes(decoded))
        self.assertIs(decoded["authority"], False)
        self.assertEqual(len(self.manifest.files), EXPECTED_FIXTURE_FILE_COUNT)
        self.assertEqual(
            len(
                tuple(
                    item
                    for item in self.manifest.files
                    if item.path != WORKSPACE_ARCHIVE_RELATIVE
                )
            ),
            EXPECTED_STAGED_FILE_COUNT,
        )
        self.assertEqual(generate_fixture_manifest(), self.manifest)
        self.assertEqual(
            self.archive_entry.sha256,
            "sha256:233abd9466b9219812f0e78cff0dccbcb464c0d5629f3d67be07477f757f71a7",
        )
        paths = {item.path.as_posix() for item in self.manifest.files}
        self.assertNotIn(SHAN_ZHONG_PDF.default_path.name, paths)
        self.assertFalse(any(path.endswith(".pdf") for path in paths))

    def test_sources_stage_idempotently_and_refuse_destination_drift(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-fixture-stage-") as raw:
            root = Path(raw)
            repository = root / "repository"
            checkers = root / "checkers"
            checker_alias = root / "checker-alias"
            repository.mkdir()
            checkers.mkdir()
            checker_alias.symlink_to(checkers, target_is_directory=True)
            first = stage_fixture_sources(
                self.manifest,
                repository_root=repository,
                checker_root=checker_alias,
            )
            second = stage_fixture_sources(
                self.manifest,
                repository_root=repository,
                checker_root=checker_alias,
            )
            self.assertEqual(first, second)
            self.assertEqual(len(first), EXPECTED_STAGED_FILE_COUNT)
            self.assertEqual(len(tuple(checkers.iterdir())), 2)

            target = (
                repository
                / "runtime"
                / "spider_universal_first_campaign"
                / "safe_zone_followup.md"
            )
            target.write_bytes(b"drift")
            with self.assertRaisesRegex(
                FixtureBootstrapError, "differs from the reviewed fixture"
            ):
                stage_fixture_sources(
                    self.manifest,
                    repository_root=repository,
                    checker_root=checkers,
                )

    def test_archive_is_exact_and_extracts_without_tarfile_extract(self) -> None:
        self.assertEqual(
            len(self.archive.directories) + len(self.archive.files),
            ELEVENTH_ARCHIVE_MEMBER_COUNT,
        )
        self.assertEqual(len(self.archive.files), ELEVENTH_ARCHIVE_FILE_COUNT)
        cas_prefix = PurePosixPath(
            "runtime/spider_universal_eleventh_campaign/content/v1/objects/sha256"
        )
        self.assertEqual(
            sum(
                1
                for path, _ in self.archive.files
                if path.parts[: len(cas_prefix.parts)] == cas_prefix.parts
            ),
            ELEVENTH_CAS_OBJECT_COUNT,
        )

        with tempfile.TemporaryDirectory(prefix="proofgraph-fixture-extract-") as raw:
            repository = Path(raw)
            installed = extract_and_verify_eleventh_workspace(
                self.archive, repository_root=repository
            )
            self.assertEqual(
                _sha256((repository / ELEVENTH_SNAPSHOT_RELATIVE.as_posix()).read_bytes()),
                ELEVENTH_SNAPSHOT_DIGEST,
            )
            self.assertEqual(
                extract_and_verify_eleventh_workspace(
                    self.archive, repository_root=repository
                ),
                installed,
            )
            (installed / "unexpected").write_bytes(b"not reviewed")
            with self.assertRaisesRegex(
                FixtureBootstrapError, "differs from the frozen archive"
            ):
                extract_and_verify_eleventh_workspace(
                    self.archive, repository_root=repository
                )

    def test_archive_member_paths_reject_traversal_and_links_are_not_regular(self) -> None:
        traversal = tarfile.TarInfo(
            "runtime/spider_universal_eleventh_campaign/../../escape"
        )
        traversal.size = 1
        with self.assertRaisesRegex(FixtureBootstrapError, "unsafe component"):
            _canonical_tar_member_path(traversal)

        link = tarfile.TarInfo(
            "runtime/spider_universal_eleventh_campaign/content/link"
        )
        link.type = tarfile.SYMTYPE
        self.assertFalse(link.isreg())

    def test_runner_plan_is_closed_to_frozen_rounds_one_through_ten(self) -> None:
        self.assertEqual(tuple(item.round_number for item in ROUND_RUNNERS), tuple(range(1, 11)))
        self.assertEqual(len({item.workspace for item in ROUND_RUNNERS}), 10)
        self.assertTrue(
            all("run_spider_universal_research" in item.script.name for item in ROUND_RUNNERS)
        )
        self.assertFalse(
            any("round11" in item.script.name or "round12" in item.script.name for item in ROUND_RUNNERS)
        )
        self.assertIn("--safe-zone-followup", ROUND_RUNNERS[0].extra_arguments)
        self.assertIn("--hub-zero-followup", ROUND_RUNNERS[0].extra_arguments)

    def test_round12_external_preflight_rejects_nonmatching_bytes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-external-input-") as raw:
            fake = Path(raw) / "paper.pdf"
            fake.write_bytes(b"not the reviewed external paper")
            self.assertFalse(round12_external_inputs_available(fake, fake))
            with self.assertRaisesRegex(
                FixtureBootstrapError, "must be exactly|exceeds its byte boundary"
            ):
                verify_external_input(fake, SHAN_ZHONG_PDF)

    def test_round12_external_preflight_requires_exact_pdftotext_path(self) -> None:
        from unittest.mock import patch

        with patch(
            "tools.bootstrap_spider_universal_fixtures.PDFTOTEXT_PATH",
            Path("/definitely/missing/pdftotext"),
        ):
            with self.assertRaisesRegex(
                FixtureBootstrapError, "requires /usr/bin/pdftotext"
            ):
                verify_pdftotext_derivation(Path("/unused.pdf"), b"")
            self.assertFalse(round12_external_inputs_available())
        self.assertEqual(PDFTOTEXT_PATH, Path("/usr/bin/pdftotext"))


if __name__ == "__main__":
    unittest.main()
