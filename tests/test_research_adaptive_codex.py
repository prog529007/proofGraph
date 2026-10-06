from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_research.adaptive_codex import (
    ADAPTIVE_CODEX_DEFAULT_EFFORT,
    ADAPTIVE_CODEX_ALLOWED_TOOL_IDS,
    ADAPTIVE_CODEX_CONFIG_OVERRIDES,
    ADAPTIVE_CODEX_FRONTIER_MODEL,
    ADAPTIVE_GRAPH_CONTEXT_PROFILE,
    NO_AUTHORITY,
    AdaptiveCheckpointCapacityError,
    AdaptiveCheckpointLimits,
    AdaptiveCodexError,
    AdaptiveCodexToolchain,
    AdaptiveGraphContextManifest,
    AdaptiveGraphPayloadBinding,
    AdaptiveWorkspaceCheckpoint,
    AdaptiveWorkspaceCheckpointManifest,
    adaptive_codex_network_policy,
    adaptive_codex_resource_budget,
    adaptive_codex_tool_policy,
    adaptive_codex_worker_config,
    adaptive_model_config,
)
from proofgraph_research.codex_worker import (
    CODEX_BUBBLEWRAP_PERMISSION_PROFILE,
    CODEX_DISABLED_HOSTED_FEATURES,
    CodexFilesystemIsolation,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class AdaptiveCodexFixture(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="proofgraph-adaptive-codex-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.scratch = self.root / "scratch"
        self.scratch.mkdir()
        self.codex_runtime = self.root / "codex-runtime"
        self.codex_runtime.mkdir()
        self.codex = self._executable(
            self.codex_runtime / "codex",
            b"#!/bin/sh\nexit 0\n",
        )
        self.tools_runtime = self.root / "research-tools"
        tool_bin = self.tools_runtime / "bin"
        tool_bin.mkdir(parents=True)
        self.python = self._executable(tool_bin / "python3", b"synthetic-python")
        self.shell = self._executable(tool_bin / "bash", b"synthetic-shell")
        self.lean = self._executable(tool_bin / "lean", b"synthetic-lean")
        self.cadical = self._executable(tool_bin / "cadical", b"synthetic-cadical")
        self.bwrap = self._executable(self.root / "bwrap", b"synthetic-bwrap")
        self.codex_home = self.root / "codex-home"
        self.codex_home.mkdir(mode=0o700)
        (self.codex_home / "auth.json").write_bytes(b'{"synthetic":"auth"}\n')
        self.toolchain = AdaptiveCodexToolchain.capture(
            python_executable=self.python,
            shell_executable=self.shell,
            lean_executable=self.lean,
            cadical_executable=self.cadical,
            read_only_runtime_roots=(self.tools_runtime,),
        )
        self.isolation = CodexFilesystemIsolation(
            mode="bubblewrap",
            bubblewrap_executable=self.bwrap,
            read_only_paths=tuple(
                sorted(
                    (self.codex_runtime, self.tools_runtime),
                    key=lambda item: item.as_posix(),
                )
            ),
            codex_home=self.codex_home,
        )

    @staticmethod
    def _executable(path: Path, payload: bytes) -> Path:
        path.write_bytes(payload)
        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        return path


class AdaptiveCodexProfileTests(AdaptiveCodexFixture):
    def test_dedicated_launcher_precedes_shared_system_tool_directory(self) -> None:
        system_runtime = self.root / "system-runtime"
        system_bin = system_runtime / "bin"
        system_bin.mkdir(parents=True)
        launcher_runtime = self.root / "launcher-runtime"
        launcher_bin = launcher_runtime / "bin"
        launcher_bin.mkdir(parents=True)
        python = self._executable(system_bin / "python", b"python")
        shell = self._executable(system_bin / "shell", b"shell")
        cadical = self._executable(system_bin / "cadical", b"cadical")
        lean = self._executable(launcher_bin / "lean", b"lean-launcher")
        with mock.patch(
            "proofgraph_research.adaptive_codex.CODEX_DEFAULT_COMMAND_SEARCH_PATHS",
            (system_bin,),
        ):
            toolchain = AdaptiveCodexToolchain.capture(
                python_executable=python,
                shell_executable=shell,
                lean_executable=lean,
                cadical_executable=cadical,
                read_only_runtime_roots=tuple(
                    sorted((launcher_runtime, system_runtime))
                ),
            )
            self.assertEqual(
                toolchain.command_search_paths,
                (launcher_bin, system_bin),
            )

    def test_profile_selection_preserves_worker_permissions(self) -> None:
        original = adaptive_codex_worker_config(codex_executable=self.codex,
            scratch_root=self.scratch, filesystem_isolation=self.isolation,
            toolchain=self.toolchain)
        selected = adaptive_model_config(original, "gpt-5.6-sol-low")
        self.assertEqual(selected.model, "gpt-5.6-sol")
        self.assertEqual(dict(selected.effective_config)["model_reasoning_effort"], '"low"')
        self.assertEqual(selected.filesystem_isolation, original.filesystem_isolation)
        self.assertEqual(selected.inherited_environment_names, ())
        self.assertEqual(selected.internet_access, original.internet_access)
        self.assertEqual(adaptive_model_config(selected, "gpt-6.1-sol-xhigh"), original)
        astra_xhigh = adaptive_model_config(original, "gpt-6-astra-xhigh")
        self.assertEqual(astra_xhigh.model, "gpt-6-astra")
        self.assertEqual(dict(astra_xhigh.effective_config)["model_reasoning_effort"], json.dumps("xhigh"))
        self.assertEqual(astra_xhigh.filesystem_isolation, original.filesystem_isolation)
        self.assertEqual(astra_xhigh.internet_access, original.internet_access)
        self.assertEqual(astra_xhigh.max_wall_time_ms, original.max_wall_time_ms)
        astra = adaptive_model_config(original, "gpt-6-astra-high")
        self.assertEqual((astra.model, dict(astra.effective_config)["model_reasoning_effort"]),
                         ("gpt-6-astra", '"high"'))
        with self.assertRaises(AdaptiveCodexError):
            adaptive_model_config(original, "unknown")

    def test_full_research_profile_is_strong_bounded_and_still_isolated(self) -> None:
        config = adaptive_codex_worker_config(
            codex_executable=self.codex,
            scratch_root=self.scratch,
            filesystem_isolation=self.isolation,
            toolchain=self.toolchain,
        )

        self.assertEqual(config.model, ADAPTIVE_CODEX_FRONTIER_MODEL)
        self.assertTrue(config.internet_access)
        self.assertEqual(config.config_overrides, ADAPTIVE_CODEX_CONFIG_OVERRIDES)
        self.assertEqual(config.inherited_environment_names, ())
        self.assertFalse(config.retain_scratch)
        self.assertEqual(config.command_search_paths, (self.tools_runtime / "bin",))
        self.assertEqual(config.model_read_only_paths, (self.tools_runtime,))
        self.assertEqual(config.max_wall_time_ms, 90 * 60 * 1000)
        self.assertEqual(config.max_total_input_bytes, 256 * 1024 * 1024)
        self.assertEqual(config.max_output_entries, 64)
        effective = dict(config.effective_config)
        self.assertEqual(effective["model_reasoning_effort"], json.dumps(ADAPTIVE_CODEX_DEFAULT_EFFORT))
        self.assertEqual(effective["web_search"], '"live"')
        self.assertEqual(
            effective[
                f"permissions.{CODEX_BUBBLEWRAP_PERMISSION_PROFILE}.network.enabled"
            ],
            "true",
        )
        filesystem = effective[
            f"permissions.{CODEX_BUBBLEWRAP_PERMISSION_PROFILE}.filesystem"
        ]
        self.assertIn(f'"{self.tools_runtime}"="read"', filesystem)
        self.assertNotIn(str(self.codex_runtime), filesystem)
        self.assertNotIn(str(self.codex_home), filesystem)
        for feature in CODEX_DISABLED_HOSTED_FEATURES:
            self.assertEqual(effective[f"features.{feature}"], "false")
        self.assertEqual(effective["agents.enabled"], "false")
        self.assertEqual(effective["orchestrator.mcp.enabled"], "false")
        self.assertEqual(effective["orchestrator.skills.enabled"], "false")

        budget = adaptive_codex_resource_budget()
        self.assertEqual(budget.max_tool_calls, 256)
        self.assertEqual(budget.max_network_requests, 128)
        self.assertEqual(budget.max_peak_memory_bytes, 24 * 1024 * 1024 * 1024)
        self.assertEqual(adaptive_codex_network_policy().mode, "unrestricted")
        policy = adaptive_codex_tool_policy(digest("adaptive-sandbox"))
        self.assertEqual(policy.allowed_tool_ids, ADAPTIVE_CODEX_ALLOWED_TOOL_IDS)

    def test_toolchain_is_exact_and_codex_cannot_become_a_model_tool(self) -> None:
        self.assertEqual(
            tuple(tool.name for tool in self.toolchain.tools),
            ("cadical", "lean", "python", "shell"),
        )
        for tool in self.toolchain.tools:
            tool.require_current_identity()

        self.lean.write_bytes(b"changed-lean")
        self.lean.chmod(self.lean.stat().st_mode | stat.S_IXUSR)
        with self.assertRaisesRegex(AdaptiveCodexError, "identity changed"):
            self.toolchain.__post_init__()

        codex_in_tools = self._executable(
            self.tools_runtime / "bin" / "codex",
            b"model-must-not-spawn-this",
        )
        isolation = CodexFilesystemIsolation(
            mode="bubblewrap",
            bubblewrap_executable=self.bwrap,
            read_only_paths=(self.tools_runtime,),
            codex_home=self.codex_home,
        )
        # Recapture after the intentional Lean mutation so the failure tested
        # below is specifically the hidden-Codex surface.
        toolchain = AdaptiveCodexToolchain.capture(
            python_executable=self.python,
            shell_executable=self.shell,
            lean_executable=self.lean,
            cadical_executable=self.cadical,
            read_only_runtime_roots=(self.tools_runtime,),
        )
        with self.assertRaisesRegex(AdaptiveCodexError, "Codex client"):
            adaptive_codex_worker_config(
                codex_executable=codex_in_tools,
                scratch_root=self.scratch,
                filesystem_isolation=isolation,
                toolchain=toolchain,
            )

    def test_toolchain_rejects_symlink_and_undeclared_runtime(self) -> None:
        symlink = self.root / "python-link"
        symlink.symlink_to(self.python)
        with self.assertRaisesRegex(AdaptiveCodexError, "canonical executable"):
            AdaptiveCodexToolchain.capture(
                python_executable=symlink,
                shell_executable=self.shell,
                lean_executable=self.lean,
                cadical_executable=self.cadical,
                read_only_runtime_roots=(self.tools_runtime,),
            )
        with self.assertRaisesRegex(AdaptiveCodexError, "outside declared"):
            AdaptiveCodexToolchain.capture(
                python_executable=self.python,
                shell_executable=self.shell,
                lean_executable=self.lean,
                cadical_executable=self.cadical,
                read_only_runtime_roots=(self.codex_runtime,),
            )


class CodexVersionQualificationTests(unittest.TestCase):
    def test_campaigns_require_a_qualified_codex_and_preflight_reports_it(self) -> None:
        import argparse
        from proofgraph_research import adaptive_local as local
        from proofgraph_research.model_client import CODEX_QUALIFIED_VERSIONS
        qualified = ".".join(map(str, CODEX_QUALIFIED_VERSIONS[-1]))
        with tempfile.TemporaryDirectory() as directory:
            def fake(version: str) -> Path:
                path = Path(directory) / f"codex-{version}"
                path.write_text(f"#!/bin/sh\necho 'codex-cli {version}'\n")
                path.chmod(path.stat().st_mode | stat.S_IXUSR)
                return path
            args = argparse.Namespace(preflight_only=False)
            local._require_qualified_codex(fake(qualified), args)
            self.assertEqual((args.codex_version, args.codex_version_qualified), (qualified, True))
            # The release range that macOS 13 and 14 reject stays unqualified.
            with self.assertRaisesRegex(local.AdaptiveLocalLaunchError, "not a qualified version"):
                local._require_qualified_codex(fake("0.159.3"), argparse.Namespace(preflight_only=False))
            preflight = argparse.Namespace(preflight_only=True)
            local._require_qualified_codex(fake("0.159.3"), preflight)
            self.assertEqual((preflight.codex_version, preflight.codex_version_qualified), ("0.159.3", False))
            with self.assertRaisesRegex(local.AdaptiveLocalLaunchError, "unreadable"):
                local._require_qualified_codex(fake("unknown"), argparse.Namespace(preflight_only=True))


class AdaptiveGraphContextTests(AdaptiveCodexFixture):
    def context_fixture(
        self,
    ) -> tuple[AdaptiveGraphContextManifest, dict[str, bytes]]:
        target_payload = b"Prove the finite graph statement."
        dependency_payload = b'{"checked":"dependency"}'
        result_payload = b"Prior node result and exact argument."
        target = AdaptiveGraphPayloadBinding.capture(
            semantic_role="theorem_statement",
            relation="target",
            media_type="text/plain; charset=utf-8",
            payload=target_payload,
        )
        dependency = AdaptiveGraphPayloadBinding.capture(
            semantic_role="checked_dependency",
            relation="dependency",
            media_type="application/json",
            payload=dependency_payload,
            source_node_digest=digest("dependency-node"),
        )
        result = AdaptiveGraphPayloadBinding.capture(
            semantic_role="parent_result",
            relation="result",
            media_type="text/plain; charset=utf-8",
            payload=result_payload,
            source_node_digest=digest("parent-node"),
            result_digest=digest("parent-result"),
        )
        manifest = AdaptiveGraphContextManifest(
            node_digest=digest("current-node"),
            source_proposal_digest=digest("source-proposal"),
            lineage_node_digests=(digest("parent-node"),),
            dependency_node_digests=(digest("dependency-node"),),
            result_digests=(digest("parent-result"),),
            target=target,
            contexts=(dependency, result),
            tools=self.toolchain.tools,
        )
        payloads = {
            target.payload_digest: target_payload,
            dependency.payload_digest: dependency_payload,
            result.payload_digest: result_payload,
        }
        return manifest, payloads

    def test_manifest_round_trip_and_worker_input_binding(self) -> None:
        manifest, payloads = self.context_fixture()
        encoded = manifest.to_bytes()
        self.assertEqual(encoded, canonical_json_bytes(json.loads(encoded)))
        self.assertEqual(manifest.authority, NO_AUTHORITY)
        self.assertEqual(manifest.profile, ADAPTIVE_GRAPH_CONTEXT_PROFILE)
        restored = AdaptiveGraphContextManifest.from_bytes(encoded)
        self.assertEqual(restored, manifest)

        target_digest, context_digests, resolved = restored.worker_inputs(payloads)
        self.assertEqual(target_digest, restored.target.payload_digest)
        self.assertEqual(context_digests, tuple(sorted(context_digests)))
        self.assertIn(restored.payload_digest, context_digests)
        self.assertEqual(resolved[restored.payload_digest], encoded)
        self.assertEqual(set(resolved), {target_digest, *context_digests})

        missing = dict(payloads)
        missing.pop(next(iter(missing)))
        with self.assertRaisesRegex(AdaptiveCodexError, "inventory differs"):
            restored.worker_inputs(missing)
        tampered = dict(payloads)
        tampered[restored.target.payload_digest] = b"tampered"
        with self.assertRaisesRegex(AdaptiveCodexError, "bytes differ"):
            restored.worker_inputs(tampered)

    def test_manifest_is_strict_and_portable_but_live_toolchain_rechecks_bytes(self) -> None:
        manifest, _payloads = self.context_fixture()
        encoded = manifest.to_bytes()
        duplicate = encoded[:-1] + b',"authority":"none"}'
        with self.assertRaisesRegex(AdaptiveCodexError, "strict JSON"):
            AdaptiveGraphContextManifest.from_bytes(duplicate)
        noncanonical = json.dumps(manifest.to_dict(), indent=2).encode("utf-8")
        with self.assertRaisesRegex(AdaptiveCodexError, "not canonical"):
            AdaptiveGraphContextManifest.from_bytes(noncanonical)

        # An archive can still decode after its old host tool changes.  A live
        # toolchain cannot be used again until its new identity is recaptured.
        self.cadical.write_bytes(b"new-cadical-build")
        self.cadical.chmod(self.cadical.stat().st_mode | stat.S_IXUSR)
        self.assertEqual(AdaptiveGraphContextManifest.from_bytes(encoded), manifest)
        with self.assertRaisesRegex(AdaptiveCodexError, "identity changed"):
            self.toolchain.__post_init__()

    def test_duplicate_payload_and_unbound_checkpoint_are_rejected(self) -> None:
        manifest, _payloads = self.context_fixture()
        duplicate = AdaptiveGraphPayloadBinding(
            semantic_role="same_bytes_second_role",
            relation="reference",
            media_type=manifest.target.media_type,
            payload_digest=manifest.target.payload_digest,
            size_bytes=manifest.target.size_bytes,
        )
        with self.assertRaisesRegex(AdaptiveCodexError, "duplicate-free"):
            AdaptiveGraphContextManifest(
                node_digest=manifest.node_digest,
                source_proposal_digest=manifest.source_proposal_digest,
                lineage_node_digests=manifest.lineage_node_digests,
                dependency_node_digests=manifest.dependency_node_digests,
                result_digests=manifest.result_digests,
                target=manifest.target,
                contexts=tuple(sorted((*manifest.contexts, duplicate), key=lambda x: x.sort_key)),
                tools=manifest.tools,
            )
        checkpoint_payload = b'{"checkpoint":1}'
        checkpoint = AdaptiveGraphPayloadBinding.capture(
            semantic_role="workspace_checkpoint",
            relation="checkpoint",
            media_type="application/json",
            payload=checkpoint_payload,
        )
        with self.assertRaisesRegex(AdaptiveCodexError, "requires checkpoint"):
            AdaptiveGraphContextManifest(
                node_digest=manifest.node_digest,
                source_proposal_digest=manifest.source_proposal_digest,
                lineage_node_digests=manifest.lineage_node_digests,
                dependency_node_digests=manifest.dependency_node_digests,
                result_digests=manifest.result_digests,
                target=manifest.target,
                contexts=tuple(sorted((*manifest.contexts, checkpoint), key=lambda x: x.sort_key)),
                tools=manifest.tools,
            )

    def test_checkpoint_manifest_is_an_exact_context_and_workspace_is_separate(self) -> None:
        workspace = self.root / "parent-work"
        workspace.mkdir()
        (workspace / "argument.md").write_bytes(b"resumable argument state\n")
        checkpoint = AdaptiveWorkspaceCheckpoint.capture(
            workspace,
            source_node_digest=digest("parent-node"),
            source_result_digest=digest("parent-result"),
        )
        target_payload = b"Continue the proof from the parent state."
        target = AdaptiveGraphPayloadBinding.capture(
            semantic_role="theorem_statement",
            relation="target",
            media_type="text/plain; charset=utf-8",
            payload=target_payload,
        )
        checkpoint_binding = AdaptiveGraphPayloadBinding.capture(
            semantic_role="workspace_checkpoint",
            relation="checkpoint",
            media_type="application/json",
            payload=checkpoint.manifest_bytes,
            source_node_digest=digest("parent-node"),
            result_digest=digest("parent-result"),
        )
        manifest = AdaptiveGraphContextManifest(
            node_digest=digest("child-node"),
            source_proposal_digest=digest("child-proposal"),
            lineage_node_digests=(digest("parent-node"),),
            dependency_node_digests=(),
            result_digests=(digest("parent-result"),),
            target=target,
            contexts=(checkpoint_binding,),
            tools=self.toolchain.tools,
            checkpoint_manifest_digest=checkpoint.manifest_digest,
        )
        payloads = {
            target.payload_digest: target_payload,
            checkpoint_binding.payload_digest: checkpoint.manifest_bytes,
        }
        _target, contexts, resolved = manifest.worker_inputs(payloads)
        self.assertIn(checkpoint.manifest_digest, contexts)
        self.assertEqual(
            resolved[checkpoint.manifest_digest],
            checkpoint.manifest_bytes,
        )
        child_work = self.root / "child-work"
        checkpoint.restore_into(child_work)
        self.assertEqual(
            (child_work / "argument.md").read_bytes(),
            b"resumable argument state\n",
        )


class AdaptiveWorkspaceCheckpointTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="proofgraph-adaptive-checkpoint-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.workspace = self.root / "work"
        self.workspace.mkdir()

    def capture(self, **changes: object) -> AdaptiveWorkspaceCheckpoint:
        values: dict[str, object] = {
            "source_node_digest": digest("source-node"),
            "source_result_digest": digest("source-result"),
            "parent_checkpoint_digest": digest("parent-checkpoint"),
        }
        values.update(changes)
        return AdaptiveWorkspaceCheckpoint.capture(
            self.workspace,
            **values,  # type: ignore[arg-type]
        )

    def test_capture_cas_round_trip_and_fresh_restore(self) -> None:
        (self.workspace / "notes.md").write_bytes(b"same payload\n")
        (self.workspace / "copy.md").write_bytes(b"same payload\n")
        source = self.workspace / "src"
        source.mkdir()
        script = source / "search.py"
        script.write_bytes(b"#!/usr/bin/python3\nprint('search')\n")
        script.chmod(0o755)

        checkpoint = self.capture()
        self.assertEqual(checkpoint.manifest.authority, NO_AUTHORITY)
        self.assertEqual(len(checkpoint.manifest.files), 3)
        self.assertEqual(len(checkpoint.blobs), 2)
        self.assertEqual(
            checkpoint.manifest.total_size_bytes,
            sum(item.size_bytes for item in checkpoint.manifest.files),
        )
        manifest_payload = checkpoint.manifest_bytes
        self.assertEqual(
            AdaptiveWorkspaceCheckpointManifest.from_bytes(manifest_payload),
            checkpoint.manifest,
        )
        reopened = AdaptiveWorkspaceCheckpoint.from_manifest_bytes(
            manifest_payload,
            checkpoint.blob_payloads(),
        )
        self.assertEqual(reopened.manifest_digest, checkpoint.manifest_digest)

        destination = self.root / "child-scratch" / "work"
        destination.parent.mkdir()
        reopened.restore_into(destination)
        self.assertEqual((destination / "notes.md").read_bytes(), b"same payload\n")
        self.assertEqual((destination / "copy.md").read_bytes(), b"same payload\n")
        self.assertEqual((destination / "src/search.py").read_bytes(), script.read_bytes())
        self.assertTrue((destination / "src/search.py").stat().st_mode & stat.S_IXUSR)
        self.assertFalse((destination / "notes.md").stat().st_mode & stat.S_IXUSR)
        with self.assertRaisesRegex(AdaptiveCodexError, "must not exist"):
            reopened.restore_into(destination)

    def test_capture_rejects_unsafe_shapes_without_capacity_classification(
        self,
    ) -> None:
        regular = self.workspace / "regular.txt"
        regular.write_bytes(b"regular")
        symlink = self.workspace / "link.txt"
        symlink.symlink_to(regular)
        with self.assertRaisesRegex(AdaptiveCodexError, "symbolic link") as caught:
            self.capture()
        self.assertNotIsInstance(caught.exception, AdaptiveCheckpointCapacityError)
        symlink.unlink()

        fifo = self.workspace / "pipe"
        os.mkfifo(fifo)
        with self.assertRaisesRegex(AdaptiveCodexError, "special file") as caught:
            self.capture()
        self.assertNotIsInstance(caught.exception, AdaptiveCheckpointCapacityError)
        fifo.unlink()

        hardlink = self.workspace / "hardlink.txt"
        os.link(regular, hardlink)
        with self.assertRaisesRegex(AdaptiveCodexError, "multiply-linked") as caught:
            self.capture()
        self.assertNotIsInstance(caught.exception, AdaptiveCheckpointCapacityError)
        hardlink.unlink()

    def test_directory_count_limit_is_checkpoint_capacity(self) -> None:
        (self.workspace / "a").mkdir()
        (self.workspace / "b").mkdir()
        with self.assertRaisesRegex(
            AdaptiveCheckpointCapacityError,
            "directory cap",
        ):
            self.capture(
                limits=AdaptiveCheckpointLimits(
                    max_files=1,
                    max_directories=1,
                    max_file_bytes=1,
                    max_total_bytes=1,
                )
            )

    def test_file_count_limit_is_checkpoint_capacity(self) -> None:
        (self.workspace / "a.txt").write_bytes(b"a")
        (self.workspace / "b.txt").write_bytes(b"b")
        with self.assertRaisesRegex(AdaptiveCheckpointCapacityError, "file cap"):
            self.capture(
                limits=AdaptiveCheckpointLimits(
                    max_files=1,
                    max_directories=1,
                    max_file_bytes=2,
                    max_total_bytes=2,
                )
            )

    def test_per_file_limit_is_checkpoint_capacity(self) -> None:
        (self.workspace / "large.bin").write_bytes(b"12345")
        with self.assertRaisesRegex(
            AdaptiveCheckpointCapacityError,
            "oversized file",
        ):
            self.capture(
                limits=AdaptiveCheckpointLimits(
                    max_files=1,
                    max_directories=1,
                    max_file_bytes=4,
                    max_total_bytes=8,
                )
            )

    def test_aggregate_byte_limit_is_checkpoint_capacity(self) -> None:
        (self.workspace / "a.bin").write_bytes(b"123")
        (self.workspace / "b.bin").write_bytes(b"456")
        with self.assertRaisesRegex(
            AdaptiveCheckpointCapacityError,
            "aggregate byte cap",
        ):
            self.capture(
                limits=AdaptiveCheckpointLimits(
                    max_files=2,
                    max_directories=1,
                    max_file_bytes=4,
                    max_total_bytes=5,
                )
            )

    def test_manifest_rejects_traversal_duplicates_and_blob_tampering(self) -> None:
        (self.workspace / "state.txt").write_bytes(b"state")
        checkpoint = self.capture()
        raw = checkpoint.manifest.to_dict()
        raw["files"][0]["path"] = "../escape"
        with self.assertRaisesRegex(AdaptiveCodexError, "unsafe component"):
            AdaptiveWorkspaceCheckpointManifest.from_bytes(canonical_json_bytes(raw))

        raw = checkpoint.manifest.to_dict()
        raw["files"].append(dict(raw["files"][0]))
        raw["total_size_bytes"] *= 2
        with self.assertRaisesRegex(AdaptiveCodexError, "duplicate-free"):
            AdaptiveWorkspaceCheckpointManifest.from_bytes(canonical_json_bytes(raw))

        blobs = checkpoint.blob_payloads()
        only_digest = next(iter(blobs))
        blobs[only_digest] = b"tampered"
        with self.assertRaisesRegex(AdaptiveCodexError, "differ from their digest"):
            AdaptiveWorkspaceCheckpoint.from_manifest_bytes(
                checkpoint.manifest_bytes,
                blobs,
            )

        raw = checkpoint.manifest.to_dict()
        raw["authority"] = "proof"
        with self.assertRaisesRegex(AdaptiveCodexError, "constants changed"):
            AdaptiveWorkspaceCheckpointManifest.from_bytes(canonical_json_bytes(raw))


if __name__ == "__main__":
    unittest.main()
