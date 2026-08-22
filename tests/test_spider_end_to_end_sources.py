from __future__ import annotations

import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_spider_research.end_to_end_sources import (
    SPIDER_CORE_MATHEMATICAL_SOURCE_PATHS,
    SPIDER_LEAN_CACHE_BUILD_COMMAND,
    SPIDER_LEAN_CANDIDATE_CHECK_COMMAND,
    SPIDER_MODEL_RETAINED_CONTEXT_PATHS,
    SPIDER_MODEL_SOURCE_SNAPSHOT_PROFILE,
    SPIDER_MODEL_SOURCE_SNAPSHOT_TYPE,
    SPIDER_UNIVERSAL_MATHEMATICAL_SOURCE_PATHS,
    SpiderEndToEndSourceError,
    build_spider_lean_base_project,
    build_spider_model_source_snapshot,
    prepare_spider_lean_sources,
)


ROOT_LAKEFILE = b'''name = "ProofGraphSpiderUniversal"
version = "0.1.0"
defaultTargets = ["ProofGraphSpiderUniversal"]

[[require]]
name = "ProofGraphSpiders"
path = "../spider_pack"

[[lean_lib]]
name = "ProofGraphSpiderUniversal"
srcDir = "lean"
'''
CORE_LAKEFILE = b'''name = "ProofGraphSpiders"
version = "0.1.0"
defaultTargets = ["ProofGraphSpiders"]

[[lean_lib]]
name = "ProofGraphSpiders"
srcDir = "lean"
'''
TOOLCHAIN = b"leanprover/lean4:v4.32.2\n"


def _write(root: Path, relative: str, payload: bytes) -> None:
    path = root.joinpath(*relative.split("/"))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)


def _fake_repository(root: Path) -> dict[str, bytes]:
    universal = root / "spider_universal_lean_pack"
    core = root / "spider_pack"
    universal.mkdir()
    core.mkdir()
    manifest = {
        "version": "1.2.0",
        "packagesDir": ".lake/packages",
        "packages": [
            {
                "type": "path",
                "scope": "",
                "name": "ProofGraphSpiders",
                "manifestFile": "lake-manifest.json",
                "inherited": False,
                "dir": "../spider_pack",
                "configFile": "lakefile.toml",
            }
        ],
        "name": "ProofGraphSpiderUniversal",
        "lakeDir": ".lake",
        "fixedToolchain": False,
    }
    _write(root, "spider_universal_lean_pack/lakefile.toml", ROOT_LAKEFILE)
    _write(
        root,
        "spider_universal_lean_pack/lake-manifest.json",
        json.dumps(manifest, indent=1).encode(),
    )
    _write(root, "spider_universal_lean_pack/lean-toolchain", TOOLCHAIN)
    _write(root, "spider_pack/lakefile.toml", CORE_LAKEFILE)
    _write(root, "spider_pack/lean-toolchain", TOOLCHAIN)

    expected: dict[str, bytes] = {}
    for index, relative in enumerate(SPIDER_UNIVERSAL_MATHEMATICAL_SOURCE_PATHS):
        payload = f"-- universal source {index}: {relative}\n".encode()
        _write(root, f"spider_universal_lean_pack/{relative}", payload)
        expected[f"spider_universal_lean_pack/{relative}"] = payload
    for index, relative in enumerate(SPIDER_CORE_MATHEMATICAL_SOURCE_PATHS):
        payload = f"-- core source {index}: {relative}\n".encode()
        _write(root, f"spider_pack/{relative}", payload)
        expected[f"spider_pack/{relative}"] = payload
    for index, relative in enumerate(SPIDER_MODEL_RETAINED_CONTEXT_PATHS):
        payload = f"retained context {index}: {relative}\n".encode()
        _write(root, relative, payload)
        expected[relative] = payload

    # These files deliberately exist and must not leak through either archive.
    for name in (
        "FourTwosFamily.lean",
        "FourTwosFamilyAudit.lean",
        "GeneratedFourTwosFamily.lean",
        "GeneratedFourTwosFamilyAudit.lean",
    ):
        _write(
            root,
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/" + name,
            b"-- forbidden previous candidate\n",
        )
    _write(
        root,
        "spider_universal_lean_pack/.lake/build/lib/lean/"
        "ProofGraphSpiderUniversal/FourTwosFamily.olean",
        b"stale repository cache",
    )
    return expected


def _archive_files(payload: bytes) -> dict[str, bytes]:
    result: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
        for member in archive:
            stream = archive.extractfile(member)
            assert stream is not None
            result[member.name] = stream.read()
    return result


class SpiderEndToEndSourceTests(unittest.TestCase):
    def test_base_project_is_self_contained_and_excludes_repository_state(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _fake_repository(root)
            first = build_spider_lean_base_project(root)
            second = build_spider_lean_base_project(root)
            self.assertEqual(first, second)
            files = _archive_files(first)

        self.assertIn(b'path = "spider_pack"', files["lakefile.toml"])
        self.assertNotIn(b"../spider_pack", files["lakefile.toml"])
        self.assertIn(
            b'weakLeanArgs = ["-j", "1"]', files["lakefile.toml"]
        )
        self.assertIn(
            b'weakLeanArgs = ["-j", "1"]',
            files["spider_pack/lakefile.toml"],
        )
        rewritten_manifest = json.loads(files["lake-manifest.json"])
        self.assertEqual(rewritten_manifest["packages"][0]["dir"], "spider_pack")
        self.assertEqual(
            files["lean/ProofGraphSpiderUniversal.lean"],
            b"import ProofGraphSpiderUniversal.FourTwosGoal\n"
            b"import ProofGraphSpiderUniversal.WaleckiCuts\n"
            b"import ProofGraphSpiderUniversal.GeneratedFourTwosFamilyAudit\n",
        )
        self.assertIn("spider_pack/lean/ProofGraphSpiders/Spider.lean", files)
        self.assertIn(
            "lean/ProofGraphSpiderUniversal/FourTwosGoal.lean", files
        )
        self.assertFalse(any("FourTwosFamily.olean" in path for path in files))
        self.assertFalse(
            any(
                path.endswith("/FourTwosFamily.lean")
                or path.endswith("/FourTwosFamilyAudit.lean")
                for path in files
            )
        )

    def test_optional_build_is_clean_and_retains_lake_reuse_metadata(self) -> None:
        def build_step(staging: Path) -> None:
            _write(
                staging,
                ".lake/build/lib/lean/ProofGraphSpiderUniversal/WaleckiCuts.olean",
                b"root cache",
            )
            _write(
                staging,
                "spider_pack/.lake/build/lib/lean/"
                "ProofGraphSpiders/Spider.olean",
                b"dependency cache",
            )
            _write(
                staging,
                ".lake/build/lib/lean/ProofGraphSpiderUniversal.olean",
                b"temporary aggregate cache",
            )
            _write(staging, ".lake/build/ir/discarded.c", b"discarded IR")
            _write(
                staging,
                ".lake/build/lib/lean/discarded.trace",
                b"trace root=" + str(staging).encode(),
            )

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _fake_repository(root)
            first = build_spider_lean_base_project(root, build_step=build_step)
            second = build_spider_lean_base_project(root, build_step=build_step)
            files = _archive_files(first)

        self.assertEqual(first, second)
        self.assertEqual(
            files[
                ".lake/build/lib/lean/ProofGraphSpiderUniversal/"
                "WaleckiCuts.olean"
            ],
            b"root cache",
        )
        self.assertEqual(
            files[
                "spider_pack/.lake/build/lib/lean/ProofGraphSpiders/Spider.olean"
            ],
            b"dependency cache",
        )
        self.assertNotIn(".lake/build/lib/lean/ProofGraphSpiderUniversal.olean", files)
        self.assertEqual(files[".lake/build/ir/discarded.c"], b"discarded IR")
        self.assertEqual(
            files[".lake/build/lib/lean/discarded.trace"],
            b"trace root=/proofgraph/lean-base",
        )

    def test_model_snapshot_has_canonical_manifest_and_only_allowlisted_context(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            expected = _fake_repository(root)
            payload = build_spider_model_source_snapshot(root)
            files = _archive_files(payload)

        manifest_payload = files.pop("SNAPSHOT_MANIFEST.json")
        manifest = json.loads(manifest_payload)
        self.assertEqual(manifest_payload, canonical_json_bytes(manifest))
        self.assertEqual(manifest["type"], SPIDER_MODEL_SOURCE_SNAPSHOT_TYPE)
        self.assertEqual(manifest["profile"], SPIDER_MODEL_SOURCE_SNAPSHOT_PROFILE)
        self.assertIs(manifest["source_only"], True)
        self.assertEqual(
            manifest["generated_candidate_paths"],
            ["lean/ProofGraphSpiderUniversal/GeneratedFourTwosFamily.lean"],
        )
        self.assertEqual(
            manifest["proofgraph_generated_audit_paths"],
            [
                "lean/ProofGraphSpiderUniversal/"
                "GeneratedFourTwosFamilyAudit.lean"
            ],
        )
        inventory = {item["path"]: item for item in manifest["files"]}
        self.assertEqual(set(inventory), set(files))
        for path, payload_bytes in files.items():
            self.assertEqual(inventory[path]["payload_digest"], sha256_digest(payload_bytes))
            self.assertEqual(inventory[path]["size_bytes"], len(payload_bytes))
            self.assertFalse(path.startswith(".lake/") or "/.lake/" in path)
            self.assertNotIn("GeneratedFourTwosFamily", path)
            self.assertFalse(path.endswith("/FourTwosFamily.lean"))
            self.assertFalse(path.endswith("/FourTwosFamilyAudit.lean"))
        for relative in SPIDER_MODEL_RETAINED_CONTEXT_PATHS:
            self.assertEqual(files[relative], expected[relative])
        self.assertTrue(
            any("stale answer" in item["reason"] for item in manifest["exclusions"])
        )

    def test_preparer_pairs_archives_and_commands_are_single_tool_invocations(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _fake_repository(root)
            prepared = prepare_spider_lean_sources(root)
        self.assertEqual(
            prepared.base_project_payload_digest,
            sha256_digest(prepared.base_project_archive),
        )
        self.assertEqual(
            prepared.model_source_snapshot_digest,
            sha256_digest(prepared.model_source_snapshot),
        )
        self.assertEqual(
            SPIDER_LEAN_CACHE_BUILD_COMMAND,
            ("lake", "build", "ProofGraphSpiderUniversal"),
        )
        self.assertEqual(SPIDER_LEAN_CANDIDATE_CHECK_COMMAND, SPIDER_LEAN_CACHE_BUILD_COMMAND)

    def test_rejects_source_links_build_links_mutation_and_out_of_root_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _fake_repository(root)
            source = (
                root
                / "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/"
                "FourTwosGoal.lean"
            )
            source.unlink()
            source.symlink_to("HubZeroReduction.lean")
            with self.assertRaisesRegex(SpiderEndToEndSourceError, "regular file"):
                build_spider_model_source_snapshot(root)

        bad_steps = []

        def mutate(staging: Path) -> None:
            (staging / "lean/ProofGraphSpiderUniversal/FourTwosGoal.lean").write_bytes(
                b"mutated"
            )

        bad_steps.append((mutate, "modified"))

        def link(staging: Path) -> None:
            path = staging / ".lake/build/lib/lean/linked.olean"
            path.parent.mkdir(parents=True)
            path.symlink_to(staging / "lean-toolchain")

        bad_steps.append((link, "unsafe file"))

        def escape_output(staging: Path) -> None:
            _write(staging, "unexpected/result.olean", b"output")

        bad_steps.append((escape_output, "outside"))

        for step, diagnostic in bad_steps:
            with self.subTest(diagnostic=diagnostic):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    _fake_repository(root)
                    with self.assertRaisesRegex(
                        SpiderEndToEndSourceError, diagnostic
                    ):
                        build_spider_lean_base_project(root, build_step=step)

    def test_rejects_manifest_and_lakefile_dependency_drift(self) -> None:
        for relative, replacement, diagnostic in (
            (
                "spider_universal_lean_pack/lakefile.toml",
                ROOT_LAKEFILE.replace(b"../spider_pack", b"../../outside"),
                "sibling dependency",
            ),
            (
                "spider_universal_lean_pack/lake-manifest.json",
                b'{"packages": []}',
                "exactly one",
            ),
        ):
            with self.subTest(relative=relative):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    _fake_repository(root)
                    (root / relative).write_bytes(replacement)
                    with self.assertRaisesRegex(
                        SpiderEndToEndSourceError, diagnostic
                    ):
                        build_spider_lean_base_project(root)

    def test_rejects_matching_but_unpinned_lean_toolchain_files(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _fake_repository(root)
            unpinned = b"leanprover/lean4:v4.31.0\n"
            (root / "spider_universal_lean_pack/lean-toolchain").write_bytes(
                unpinned
            )
            (root / "spider_pack/lean-toolchain").write_bytes(unpinned)
            with self.assertRaisesRegex(
                SpiderEndToEndSourceError,
                "pinned exact toolchain",
            ):
                build_spider_lean_base_project(root)


if __name__ == "__main__":
    unittest.main()
